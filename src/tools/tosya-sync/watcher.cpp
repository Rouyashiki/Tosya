// SPDX-License-Identifier: GPL-2.0
#include "watcher.hpp"

#include "packages.hpp"

#include <fcntl.h>
#include <poll.h>
#include <sys/inotify.h>
#include <sys/signalfd.h>
#include <sys/timerfd.h>
#include <unistd.h>
#include <algorithm>
#include <array>
#include <cerrno>
#include <csignal>
#include <cstring>
#include <string_view>
#include <utility>

#ifdef __ANDROID__
#include <sys/system_properties.h>
#endif

namespace tosya_sync {
namespace {

constexpr std::uint32_t kDirWatchMask =
    IN_CREATE | IN_MOVED_TO | IN_CLOSE_WRITE | IN_DELETE | IN_MOVED_FROM;
constexpr std::uint32_t kSubdirOnlyMask =
    IN_CREATE | IN_MOVED_TO | IN_MOVED_FROM | IN_DELETE | IN_ONLYDIR;

[[nodiscard]] bool query_ce_available() {
#ifdef __ANDROID__
    char val[PROP_VALUE_MAX] = {};
    return __system_property_get("sys.user.0.ce_available", val) > 0 && val[0] == 't';
#else
    return true;
#endif
}

void set_oneshot_ms(int fd, long ms) {
    if (fd < 0)
        return;
    itimerspec ts{};
    ts.it_value.tv_sec = ms / 1000;
    ts.it_value.tv_nsec = (ms % 1000) * 1000000L;
    if (ts.it_value.tv_sec == 0 && ts.it_value.tv_nsec == 0)
        ts.it_value.tv_nsec = 1;
    (void)::timerfd_settime(fd, 0, &ts, nullptr);
}

void disarm_timer(int fd) {
    if (fd < 0)
        return;
    itimerspec ts{};
    (void)::timerfd_settime(fd, 0, &ts, nullptr);
}

void drain_u64(int fd) {
    std::uint64_t val = 0;
    while (::read(fd, &val, sizeof(val)) > 0) {
    }
}

[[nodiscard]] bool is_storage_mount_line(std::string_view line) {
    static constexpr std::array<std::string_view, 7> kMarkers{
        "/data/media",           "/mnt/user/",        "/mnt/pass_through/", "/mnt/installer/",
        "/mnt/androidwritable/", "/storage/emulated", "/mnt/runtime/",
    };
    return std::ranges::any_of(kMarkers, [&](std::string_view marker) {
        return line.find(marker) != std::string_view::npos;
    });
}

void fold_line(std::uint64_t& hash, std::string_view line) {
    if (!is_storage_mount_line(line))
        return;
    for (const char raw : line) {
        hash ^= static_cast<std::uint8_t>(raw);
        hash *= 0x100000001b3ull;
    }
    hash ^= static_cast<std::uint8_t>('\n');
    hash *= 0x100000001b3ull;
}

[[nodiscard]] std::uint64_t read_storage_mounts_hash(int fd) {
    if (fd < 0 || ::lseek(fd, 0, SEEK_SET) < 0)
        return 0;
    constexpr std::size_t kMaxMountinfoBytes = std::size_t{2} * 1024 * 1024;
    constexpr std::size_t kMaxLineBytes = 4096;
    std::uint64_t hash = 0xcbf29ce484222325ull;
    std::array<char, 4096> buf{};
    std::string line;
    line.reserve(256);
    std::size_t total = 0;
    while (total < kMaxMountinfoBytes) {
        const ssize_t n = ::read(fd, buf.data(), buf.size());
        if (n < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (n == 0)
            break;
        total += static_cast<std::size_t>(n);
        for (ssize_t i = 0; i < n; ++i) {
            const char c = buf[static_cast<std::size_t>(i)];
            if (c == '\n') {
                fold_line(hash, line);
                line.clear();
            } else if (line.size() < kMaxLineBytes) {
                line.push_back(c);
            }
        }
    }
    if (!line.empty())
        fold_line(hash, line);
    return hash;
}

}  // namespace

Watcher::~Watcher() {
    close_fds();
}

void Watcher::close_fds() {
    for (int* fd : {&inotify_fd_, &debounce_fd_, &retry_fd_, &ce_fd_, &sig_fd_, &mountinfo_fd_}) {
        if (*fd >= 0) {
            ::close(*fd);
            *fd = -1;
        }
    }
    watches_.clear();
    mounts_dirty_ = false;
    storage_mounts_hash_ = 0;
}

bool Watcher::open(const std::filesystem::path& override_config,
                   const std::filesystem::path& packages_xml,
                   const std::filesystem::path& users_dir, const std::filesystem::path& app_root,
                   Logger& log, const std::filesystem::path& media_root) {
    close_fds();
    override_config_ = override_config;
    packages_xml_ = packages_xml;
    users_dir_ = users_dir;
    app_root_ = app_root;
    media_root_ = media_root;
    log_ = &log;

    inotify_fd_ = ::inotify_init1(IN_CLOEXEC | IN_NONBLOCK);
    debounce_fd_ = ::timerfd_create(CLOCK_MONOTONIC, TFD_CLOEXEC | TFD_NONBLOCK);
    retry_fd_ = ::timerfd_create(CLOCK_MONOTONIC, TFD_CLOEXEC | TFD_NONBLOCK);
    ce_fd_ = ::timerfd_create(CLOCK_MONOTONIC, TFD_CLOEXEC | TFD_NONBLOCK);

    sigset_t mask;
    sigemptyset(&mask);
    sigaddset(&mask, SIGTERM);
    sigaddset(&mask, SIGINT);
    sigaddset(&mask, SIGUSR1);
    (void)::sigprocmask(SIG_BLOCK, &mask, nullptr);
    sig_fd_ = ::signalfd(-1, &mask, SFD_CLOEXEC | SFD_NONBLOCK);

    if (inotify_fd_ < 0 || debounce_fd_ < 0 || retry_fd_ < 0 || ce_fd_ < 0 || sig_fd_ < 0) {
        log.error(std::string("watcher fd init failed: ") + std::strerror(errno));
        close_fds();
        return false;
    }

    // Best-effort zero-polling mount table watch for late FUSE storage mounts.
    // Prime poll_event before reading the baseline hash so a concurrent mount
    // change cannot be swallowed without waking wait().
    mountinfo_fd_ = ::open("/proc/self/mountinfo", O_RDONLY | O_CLOEXEC);
    if (mountinfo_fd_ >= 0) {
        pollfd pfd{.fd = mountinfo_fd_, .events = POLLPRI, .revents = 0};
        (void)::poll(&pfd, 1, 0);
        storage_mounts_hash_ = read_storage_mounts_hash(mountinfo_fd_);
    }

    ce_unlocked_ = query_ce_available();
    if (!ce_unlocked_) {
        ce_backoff_sec_ = 1;
        arm_ce_timer(ce_backoff_sec_);
    }

    refresh_watches();
    return true;
}

void Watcher::arm_ce_timer(int seconds) const {
    set_oneshot_ms(ce_fd_, seconds * 1000L);
}

void Watcher::arm_retry() {
    set_oneshot_ms(retry_fd_, static_cast<long>(retry_backoff_sec_) * 1000L);
    if (retry_backoff_sec_ < 10)
        retry_backoff_sec_ = std::min(10, retry_backoff_sec_ * 2);
}

void Watcher::clear_retry() {
    disarm_timer(retry_fd_);
    retry_backoff_sec_ = 2;
}

void Watcher::refresh_watches() {
    if (inotify_fd_ < 0)
        return;

    auto targets =
        build_watch_targets(override_config_, packages_xml_, users_dir_, app_root_, media_root_);
    std::vector<ActiveWatch> updated;
    updated.reserve(targets.size());

    for (auto& t : targets) {
        const std::uint32_t mask = t.is_dir_only ? kSubdirOnlyMask : kDirWatchMask;
        const int wd = ::inotify_add_watch(inotify_fd_, t.dir.c_str(), mask);
        if (wd < 0)
            continue;

        bool merged = false;
        for (auto& aw : updated) {
            if (aw.wd == wd && aw.target.is_app_root == t.is_app_root &&
                aw.target.is_users_dir == t.is_users_dir &&
                aw.target.is_storage_dir == t.is_storage_dir) {
                aw.target.is_dir_only = aw.target.is_dir_only && t.is_dir_only;
                for (auto& pat : t.name_patterns) {
                    if (std::ranges::find(aw.target.name_patterns, pat) ==
                        aw.target.name_patterns.end())
                        aw.target.name_patterns.push_back(std::move(pat));
                }
                merged = true;
                break;
            }
        }
        if (!merged)
            updated.push_back(ActiveWatch{.wd = wd, .target = std::move(t)});
    }

    // Remove obsolete watches whose directory disappeared or is no longer wanted.
    for (const auto& old : watches_) {
        const bool still_wanted =
            std::ranges::any_of(updated, [&](const ActiveWatch& aw) { return aw.wd == old.wd; });
        if (!still_wanted)
            (void)::inotify_rm_watch(inotify_fd_, old.wd);
    }
    watches_ = std::move(updated);
}

void Watcher::arm_debounce() {
    const auto now = std::chrono::steady_clock::now();
    if (!burst_start_) {
        burst_start_ = now;
        set_oneshot_ms(debounce_fd_, kDebounce.count());
        return;
    }
    if (now - *burst_start_ >= kDebounceMax) {
        set_oneshot_ms(debounce_fd_, 1);
        return;
    }
    set_oneshot_ms(debounce_fd_, kDebounce.count());
}

void Watcher::drain_inotify(bool& config_dirty, bool& users_dirty, bool& storage_dirty,
                            bool& rearm) {
    alignas(inotify_event) std::array<char, 32768> buf{};
    for (;;) {
        const ssize_t n = ::read(inotify_fd_, buf.data(), buf.size());
        if (n <= 0)
            break;

        for (ssize_t off = 0; off < n;) {
            const auto* ev = reinterpret_cast<const inotify_event*>(buf.data() + off);
            off += static_cast<ssize_t>(sizeof(inotify_event)) + ev->len;

            if (ev->mask & IN_Q_OVERFLOW) {
                if (log_)
                    log_->warn("inotify queue overflow; scheduling full resync");
                config_dirty = true;
                users_dirty = true;
                storage_dirty = true;
                rearm = true;
                continue;
            }
            if (ev->mask & IN_IGNORED) {
                rearm = true;
                continue;
            }

            const std::string_view name =
                ev->len > 0 ? std::string_view(ev->name) : std::string_view{};
            for (const auto& aw : watches_) {
                if (aw.wd != ev->wd)
                    continue;
                const WatchTarget& t = aw.target;

                if (t.is_app_root) {
                    if ((ev->mask & IN_ISDIR) && name.starts_with("~~"))
                        pending_app_dirs_.emplace_back(name);
                    continue;
                }

                if (t.is_users_dir) {
                    if ((ev->mask & IN_ISDIR) && parse_user_id(name).has_value()) {
                        users_dirty = true;
                        rearm = true;
                    }
                    continue;
                }

                if (t.is_storage_dir) {
                    if ((ev->mask & IN_ISDIR) == 0 || name.empty())
                        continue;
                    if (t.name_patterns.empty()) {
                        if (!parse_user_id(name).has_value())
                            continue;
                    } else {
                        const bool matched = std::ranges::any_of(
                            t.name_patterns,
                            [&](const std::string& pat) { return leaf_matches_ci(name, pat); });
                        if (!matched)
                            continue;
                    }
                    if (ev->mask & (IN_CREATE | IN_MOVED_TO | IN_DELETE | IN_MOVED_FROM)) {
                        storage_dirty = true;
                        rearm = true;
                    }
                    continue;
                }

                if (t.is_dir_only && (ev->mask & IN_ISDIR) == 0)
                    continue;

                if (!t.name_patterns.empty()) {
                    if (name.empty())
                        continue;
                    const bool matched = std::ranges::any_of(
                        t.name_patterns,
                        [&](const std::string& pat) { return leaf_matches(name, pat); });
                    if (!matched)
                        continue;
                }

                if (ev->mask & (IN_CREATE | IN_MOVED_TO | IN_DELETE | IN_MOVED_FROM))
                    rearm = true;
                config_dirty = true;
            }
        }
    }
}

std::optional<WatchEvent> Watcher::wait() {
    for (;;) {
        std::array<pollfd, 6> fds{{
            {.fd = inotify_fd_, .events = POLLIN, .revents = 0},
            {.fd = debounce_fd_, .events = POLLIN, .revents = 0},
            {.fd = retry_fd_, .events = POLLIN, .revents = 0},
            {.fd = ce_fd_, .events = POLLIN, .revents = 0},
            {.fd = sig_fd_, .events = POLLIN, .revents = 0},
            {.fd = mountinfo_fd_, .events = POLLPRI, .revents = 0},
        }};
        const nfds_t nfds = mountinfo_fd_ >= 0 ? 6u : 5u;

        const int rc = ::poll(fds.data(), nfds, -1);
        if (rc < 0) {
            if (errno == EINTR)
                continue;
            if (log_)
                log_->error(std::string("poll failed: ") + std::strerror(errno));
            return std::nullopt;
        }

        if (fds[4].revents & POLLIN) {
            signalfd_siginfo si{};
            const ssize_t n = ::read(sig_fd_, &si, sizeof(si));
            if (std::cmp_equal(n, sizeof(si)) && si.ssi_signo == SIGUSR1)
                return WatchEvent{.kind = WatchEvent::Kind::ManualSync, .app_dirs = {}};
            return WatchEvent{.kind = WatchEvent::Kind::Shutdown, .app_dirs = {}};
        }

        if (nfds == 6u && (fds[5].revents & (POLLNVAL | POLLHUP)) != 0) {
            ::close(mountinfo_fd_);
            mountinfo_fd_ = -1;
        } else if (nfds == 6u && (fds[5].revents & (POLLPRI | POLLERR)) != 0) {
            const std::uint64_t next_hash = read_storage_mounts_hash(mountinfo_fd_);
            if (next_hash != storage_mounts_hash_) {
                storage_mounts_hash_ = next_hash;
                mounts_dirty_ = true;
                arm_debounce();
            }
        }

        if (fds[0].revents & POLLIN) {
            bool config_dirty = false;
            bool users_dirty = false;
            bool storage_dirty = false;
            bool rearm = false;
            drain_inotify(config_dirty, users_dirty, storage_dirty, rearm);
            if (rearm)
                refresh_watches();
            if (storage_dirty) {
                mounts_dirty_ = true;
                arm_debounce();
            }
            if (users_dirty)
                return WatchEvent{.kind = WatchEvent::Kind::UsersChanged, .app_dirs = {}};
            if (!pending_app_dirs_.empty()) {
                WatchEvent ev{.kind = WatchEvent::Kind::AppDirsChanged,
                              .app_dirs = std::move(pending_app_dirs_)};
                pending_app_dirs_.clear();
                return ev;
            }
            if (config_dirty)
                arm_debounce();
        }

        if (fds[1].revents & POLLIN) {
            drain_u64(debounce_fd_);
            burst_start_.reset();
            if (mounts_dirty_) {
                mounts_dirty_ = false;
                return WatchEvent{.kind = WatchEvent::Kind::MountsChanged, .app_dirs = {}};
            }
            return WatchEvent{.kind = WatchEvent::Kind::ConfigOrPackages, .app_dirs = {}};
        }

        if (fds[3].revents & POLLIN) {
            drain_u64(ce_fd_);
            if (!ce_unlocked_) {
                if (query_ce_available()) {
                    ce_unlocked_ = true;
                    disarm_timer(ce_fd_);
                    refresh_watches();
                    return WatchEvent{.kind = WatchEvent::Kind::CeUnlocked, .app_dirs = {}};
                }
                ce_backoff_sec_ = std::min(5, ce_backoff_sec_ * 2);
                arm_ce_timer(ce_backoff_sec_);
            }
        }

        if (fds[2].revents & POLLIN) {
            drain_u64(retry_fd_);
            refresh_watches();
            return WatchEvent{.kind = WatchEvent::Kind::Retry, .app_dirs = {}};
        }
    }
}

}  // namespace tosya_sync
