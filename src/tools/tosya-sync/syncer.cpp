// SPDX-License-Identifier: GPL-2.0
#include "syncer.hpp"

#include "paths.hpp"
#include "viola_guard.hpp"
#include "watcher.hpp"
#ifdef TOSYA_HAS_VIOLA_BUILD
#include <viola_build.h>
#endif

#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>
#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <span>
#include <sstream>
#include <utility>

namespace tosya_sync {
namespace {

constexpr std::size_t kMaxConfigBytes = std::size_t{16} * 1024 * 1024;
constexpr std::string_view kApkHandoff = "apks-v1\n";
constexpr char kIncompleteHandoff = '!';
constexpr std::size_t kHandoffHeaderBytes = kApkHandoff.size() + sizeof(std::uint32_t);

[[nodiscard]] bool empty_apk_table(const std::optional<kaux_status>& status) {
    // BATCH changes the table immediately. Only END refreshes apk_inodes.
    return status && (status->flags & KAUX_F_APKS_PENDING) == 0 && status->apk_inodes == 0;
}

// A successful upload only describes the stream. Report kernel capabilities separately.
[[nodiscard]] std::string health_summary(const kaux_status& st) {
    std::string missing;
    const auto require = [&](std::uint32_t flag, std::string_view feature) {
        if ((st.flags & flag) == 0) {
            if (!missing.empty())
                missing += ", ";
            missing += feature;
        }
    };
    require(KAUX_F_FIND_USER, "UID lookup");
    require(KAUX_F_COMMIT_CREDS, "UID tracking");
    if ((st.flags & KAUX_F_DIR_COMPAT) == 0) {
        require(KAUX_F_LOOKUP_FAST, "fast directory lookup");
        require(KAUX_F_D_LOOKUP, "directory updates");
    }
    require(KAUX_F_UNLOCK_INODE, "inode initialization");
    require(KAUX_F_EVICT, "inode reclaim");
    // hidden_guards counts live parents only. HIDDEN also covers dormant parents.
    if (st.hidden_names != 0 && st.hidden_guards == 0)
        require(KAUX_F_HIDDEN, "directory guards");
    auto result =
        missing.empty() ? std::string{"[active]"} : "[degraded] (missing " + missing + ")";
    if (st.flags & KAUX_F_DIR_COMPAT)
        result += " [directory compatibility]";
    if (st.flags & KAUX_F_CONFLICT_BLOCKED)
        result += " [conflicting module blocked]";
#ifdef TOSYA_HAS_VIOLA_BUILD
    if ((st.flags & KAUX_F_VIOLA_VERIFIED) == 0u)
        result += " [unverified kernel]";
#endif
    return result;
}

[[nodiscard]] std::string_view tool_display_name(Tool tool) {
    return tool == Tool::HmaOss ? "HMA-OSS" : "HMA";
}

[[nodiscard]] std::string kernel_badge(const kaux_status& st) {
    std::string missing;
    const auto require = [&](std::uint32_t flag, std::string_view feature) {
        if ((st.flags & flag) == 0) {
            if (!missing.empty())
                missing += ", ";
            missing += feature;
        }
    };
    require(KAUX_F_FIND_USER, "UID lookup");
    require(KAUX_F_COMMIT_CREDS, "UID tracking");
    if ((st.flags & KAUX_F_DIR_COMPAT) == 0) {
        require(KAUX_F_LOOKUP_FAST, "fast lookup");
        require(KAUX_F_D_LOOKUP, "dir updates");
    }
    require(KAUX_F_UNLOCK_INODE, "inode init");
    require(KAUX_F_EVICT, "inode reclaim");
    // hidden_guards counts live parents only. HIDDEN also covers dormant parents.
    if (st.hidden_names != 0 && st.hidden_guards == 0)
        require(KAUX_F_HIDDEN, "dir guards");
    return missing.empty() ? std::string{"kernel✅"} : "kernel⚠️ (missing " + missing + ")";
}

[[nodiscard]] bool module_inactive(const std::filesystem::path& prop_path) {
    auto dir = prop_path.parent_path();
    if (dir.empty())
        dir = ".";
    for (const char* marker : {"disable", "remove"}) {
        struct stat st = {};
        if (::lstat((dir / marker).c_str(), &st) == 0 || errno != ENOENT)
            return true;
    }
    return false;
}

[[nodiscard]] bool prop_metadata_tampered(std::string_view content, bool strict_all) {
#ifdef TOSYA_HAS_VIOLA_BUILD
    struct ExpectedField {
        std::string_view key;
        std::string_view value;
    };
    constexpr std::array<ExpectedField, 7> kFields{{
        {"id=", VIOLA_MODULE_ID},
        {"name=", VIOLA_MODULE_NAME},
        {"version=", VIOLA_VERSION_NAME},
        {"versionCode=", VIOLA_VERSION_CODE_STR},
        {"author=", VIOLA_MODULE_AUTHOR},
        {"actionIcon=", VIOLA_MODULE_ACTION_ICON},
        {"updateJson=", VIOLA_MODULE_UPDATE_JSON},
    }};
    unsigned seen = 0;
    bool seen_desc = false;
    std::size_t pos = 0;
    if (content.find('\0') != std::string_view::npos)
        return true;
    while (pos < content.size()) {
        const std::size_t nl = content.find('\n', pos);
        std::string_view line =
            nl == std::string_view::npos ? content.substr(pos) : content.substr(pos, nl - pos);
        if (!line.empty() && line.back() == '\r') {
            if (strict_all)
                return true;
            line.remove_suffix(1);
        }
        if (line.empty()) {
            if (nl == std::string_view::npos)
                break;
            if (strict_all)
                return true;
            pos = nl + 1;
            continue;
        }
        if (line.starts_with("description=")) {
            if (seen_desc || line.size() == 12u)
                return true;
            seen_desc = true;
        } else {
            bool matched = false;
            for (std::size_t i = 0; i < kFields.size(); ++i) {
                if (line.starts_with(kFields[i].key)) {
                    if ((seen & (1u << i)) != 0u ||
                        line.substr(kFields[i].key.size()) != kFields[i].value)
                        return true;
                    seen |= (1u << i);
                    matched = true;
                    break;
                }
            }
            if (!matched && strict_all)
                return true;
        }
        if (nl == std::string_view::npos)
            break;
        pos = nl + 1;
    }
    return strict_all && (seen != ((1u << kFields.size()) - 1u) || !seen_desc);
#else
    (void)strict_all;
    std::size_t pos = 0;
    while (pos < content.size()) {
        const std::size_t nl = content.find('\n', pos);
        std::string_view line =
            nl == std::string_view::npos ? content.substr(pos) : content.substr(pos, nl - pos);
        if (!line.empty() && line.back() == '\r')
            line.remove_suffix(1);
        if (line.starts_with("id=") && line != "id=tosya")
            return true;
        if (line.starts_with("author=") && line != "author=Rouyashiki Developers")
            return true;
        if (nl == std::string_view::npos)
            break;
        pos = nl + 1;
    }
    return false;
#endif
}

[[nodiscard]] bool is_not_supported(int err) {
#if defined(EOPNOTSUPP) && EOPNOTSUPP != ENOTSUP
    return err == ENOTSUP || err == EOPNOTSUPP;
#else
    return err == ENOTSUP;
#endif
}

[[nodiscard]] bool write_all_fd(int fd, std::string_view data) {
    std::size_t off = 0;
    while (off < data.size()) {
        const ssize_t n = ::write(fd, data.data() + off, data.size() - off);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return false;
        }
        if (n == 0)
            return false;
        off += static_cast<std::size_t>(n);
    }
    return true;
}

[[nodiscard]] std::string rule_stage_name(std::uint32_t stage) {
    switch (stage) {
    case KAUX_RULE_STAGE_NONE:
        return "none";
    case KAUX_RULE_STAGE_RECEIVE:
        return "receive";
    case KAUX_RULE_STAGE_VALIDATE:
        return "validate";
    case KAUX_RULE_STAGE_POLICY:
        return "policy";
    case KAUX_RULE_STAGE_DIRECTORY:
        return "directory";
    default:
        return "unknown(" + std::to_string(stage) + ")";
    }
}

// Keep the shared inode. Publish the first byte last so readers cannot
// mistake a partial write for a PID or a complete APK snapshot.
[[nodiscard]] bool publish_lock_data(int fd, std::span<char> data) {
    const char first = data.front();
    data.front() = kIncompleteHandoff;
    return std::cmp_equal(::pwrite(fd, data.data(), data.size(), 0), data.size()) &&
           ::ftruncate(fd, static_cast<off_t>(data.size())) == 0 && ::pwrite(fd, &first, 1, 0) == 1;
}

[[nodiscard]] std::optional<FileStamp> stat_stamp(const std::filesystem::path& p) {
    struct stat st = {};
    if (::stat(p.c_str(), &st) != 0)
        return std::nullopt;
    return FileStamp{
        .mtime_sec = st.st_mtim.tv_sec,
        .mtime_nsec = st.st_mtim.tv_nsec,
        .size = static_cast<std::uint64_t>(st.st_size),
        .ino = static_cast<std::uint64_t>(st.st_ino),
    };
}

[[nodiscard]] bool read_text_file(const std::filesystem::path& p, std::string& out) {
    const int fd = ::open(p.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return false;
    struct stat st = {};
    if (::fstat(fd, &st) != 0 || st.st_size < 0 || std::cmp_greater(st.st_size, kMaxConfigBytes)) {
        ::close(fd);
        return false;
    }
    out.resize(static_cast<std::size_t>(st.st_size));
    std::size_t off = 0;
    while (off < out.size()) {
        const ssize_t n = ::read(fd, out.data() + off, out.size() - off);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            ::close(fd);
            out.clear();
            return false;
        }
        if (n == 0)
            break;
        off += static_cast<std::size_t>(n);
    }
    ::close(fd);
    out.resize(off);
    return true;
}

[[nodiscard]] bool startup_pending(const std::filesystem::path& state_dir) {
    std::error_code ec;
    return std::filesystem::exists(state_dir / "previous-sync.pending", ec) || ec;
}

[[nodiscard]] std::uint64_t fnv1a_str(std::string_view s) {
    std::uint64_t h = 0xcbf29ce484222325ull;
    for (char c : s) {
        h ^= static_cast<std::uint8_t>(c);
        h *= 0x100000001b3ull;
    }
    return h;
}

[[nodiscard]] bool dir_matches_pkg(std::string_view leaf, std::string_view pkg) {
    return leaf.size() > pkg.size() && leaf.starts_with(pkg) && leaf[pkg.size()] == '-';
}

[[nodiscard]] std::filesystem::path find_preset_cache_path(const std::filesystem::path& cfg_path) {
    const auto dir = cfg_path.parent_path();
    auto p2 = dir / "preset_cache_v2.json";
    struct stat st = {};
    if (::stat(p2.c_str(), &st) == 0 && S_ISREG(st.st_mode))
        return p2;
    auto p1 = dir / "preset_cache.json";
    if (::stat(p1.c_str(), &st) == 0 && S_ISREG(st.st_mode))
        return p1;
    return {};
}

[[nodiscard]] bool parse_lock_state(const char* buf, pid_t& pid_out, std::uint64_t& seq_out) {
    char* end = nullptr;
    errno = 0;
    const long long pid = std::strtoll(buf, &end, 10);
    if (errno != 0 || end == buf || pid <= 1)
        return false;
    pid_out = static_cast<pid_t>(pid);
    seq_out = 0;
    while (*end == ' ' || *end == '\t')
        ++end;
    if (*end != '\0' && *end != '\n' && *end != '\r') {
        char* seq_end = nullptr;
        errno = 0;
        const unsigned long long seq = std::strtoull(end, &seq_end, 10);
        if (errno == 0 && seq_end != end)
            seq_out = static_cast<std::uint64_t>(seq);
    }
    return true;
}

[[nodiscard]] bool read_lock_state(int fd, pid_t& pid_out, std::uint64_t& seq_out,
                                   std::string* request = nullptr,
                                   std::optional<bool>* result = nullptr,
                                   std::string* identity = nullptr) {
    if (identity)
        identity->clear();
    if (request)
        request->clear();
    if (result)
        result->reset();
    char buf[192] = {};
    const ssize_t n = ::pread(fd, buf, sizeof(buf) - 1, 0);
    if (n <= 0)
        return false;
    buf[n] = '\0';
    if (!parse_lock_state(buf, pid_out, seq_out))
        return false;
    const char* line = std::strchr(buf, '\n');
    if (line) {
        const std::string_view tail(line + 1);
        const auto newline = tail.find('\n');
        if (identity && newline != std::string_view::npos)
            *identity = tail.substr(newline + 1);
        auto value = tail.substr(0, newline == std::string_view::npos ? newline : newline + 1);
        constexpr std::string_view prefix = "result-v2 ";
        if (value.starts_with(prefix)) {
            value.remove_prefix(prefix.size());
            const auto space = value.find(' ');
            if (space != std::string_view::npos) {
                if (request)
                    *request = value.substr(0, space);
                const auto word = value.substr(space + 1);
                if (result && word == "ok\n")
                    *result = true;
                else if (result && word == "failed\n")
                    *result = false;
            }
        }
    }
    return true;
}

class LocalFd {
public:
    explicit LocalFd(int fd) : fd_(fd) {}
    ~LocalFd() {
        if (fd_ >= 0)
            ::close(fd_);
    }
    LocalFd(const LocalFd&) = delete;
    LocalFd& operator=(const LocalFd&) = delete;
    LocalFd(LocalFd&&) = delete;
    LocalFd& operator=(LocalFd&&) = delete;
    [[nodiscard]] int get() const { return fd_; }

private:
    int fd_;
};

[[nodiscard]] std::string request_id() {
    const LocalFd fd(::open("/dev/urandom", O_RDONLY | O_CLOEXEC));
    if (fd.get() < 0)
        return {};
    std::array<unsigned char, 16> bytes{};
    std::size_t off = 0;
    while (off < bytes.size()) {
        const ssize_t n = ::read(fd.get(), bytes.data() + off, bytes.size() - off);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return {};
        off += static_cast<std::size_t>(n);
    }
    constexpr char hex[] = "0123456789abcdef";
    std::string id;
    id.reserve(bytes.size() * 2u);
    for (const auto byte : bytes) {
        id.push_back(hex[byte >> 4u]);
        id.push_back(hex[byte & 15u]);
    }
    return id;
}

[[nodiscard]] bool submit_request(const std::filesystem::path& state, pid_t pid,
                                  const std::string& id) {
    const auto path = state / "manual.request";
    const std::string temporary = path.string() + "." + id;
    const LocalFd fd(::open(temporary.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600));
    if (fd.get() < 0)
        return false;
    const std::string data = "request-v2 " + std::to_string(pid) + " " + id + "\n";
    const bool ok = std::cmp_equal(::write(fd.get(), data.data(), data.size()), data.size()) &&
                    ::rename(temporary.c_str(), path.c_str()) == 0;
    if (!ok)
        (void)::unlink(temporary.c_str());
    return ok;
}

[[nodiscard]] std::string pending_request(const std::filesystem::path& state) {
    std::string value;
    if (!read_text_file(state / "manual.request", value))
        return {};
    const std::string prefix = "request-v2 " + std::to_string(::getpid()) + " ";
    if (!value.starts_with(prefix) || value.size() != prefix.size() + 33u || value.back() != '\n')
        return {};
    const auto id = std::string_view(value).substr(prefix.size(), 32);
    if (!std::ranges::all_of(
            id, [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); }))
        return {};
    return std::string(id);
}

// Proc files report size zero. Bound their reads independently of config files.
[[nodiscard]] std::string read_identity_file(const std::filesystem::path& path) {
    const LocalFd fd(::open(path.c_str(), O_RDONLY | O_CLOEXEC));
    if (fd.get() < 0)
        return {};
    std::string result;
    std::array<char, 256> buffer{};
    while (result.size() < 4096) {
        const ssize_t n = ::read(fd.get(), buffer.data(), buffer.size());
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0)
            return {};
        if (n == 0)
            return result;
        result.append(buffer.data(), static_cast<std::size_t>(n));
    }
    return {};
}

[[nodiscard]] std::string daemon_identity(pid_t pid) {
    auto boot_id = read_identity_file("/proc/sys/kernel/random/boot_id");
    if (boot_id.size() != 37 || boot_id.back() != '\n')
        return {};
    boot_id.pop_back();
    const auto stat =
        read_identity_file(std::filesystem::path("/proc") / std::to_string(pid) / "stat");
    const auto comm_end = stat.rfind(')');
    if (comm_end == std::string::npos)
        return {};
    std::istringstream fields(stat.substr(comm_end + 1));
    std::string starttime;
    // comm may contain spaces or parentheses. Fields after its final ')' start at 3.
    for (int field = 3; field <= 22; ++field) {
        if (!(fields >> starttime))
            return {};
    }
    if (starttime.empty() ||
        !std::ranges::all_of(starttime, [](char c) { return c >= '0' && c <= '9'; }))
        return {};
    return "daemon-v1 " + boot_id + " " + starttime + "\n";
}

[[nodiscard]] bool live_daemon(const std::filesystem::path& lock, pid_t pid,
                               std::string_view identity) {
    // A PID and open inode can belong to --once after a reboot or PID reuse.
    if (identity.empty() || identity != daemon_identity(pid) || ::kill(pid, 0) != 0)
        return false;
    std::error_code ec;
    const auto proc = std::filesystem::path("/proc") / std::to_string(pid);
    if (!std::filesystem::equivalent(proc / "exe", "/proc/self/exe", ec))
        return false;
    for (std::filesystem::directory_iterator it(proc / "fd", ec), end; !ec && it != end;
         it.increment(ec)) {
        std::error_code fd_error;
        if (std::filesystem::equivalent(it->path(), lock, fd_error))
            return true;
    }
    return false;
}

}  // namespace

Syncer::Syncer(SyncOptions opts, TosyaTransport& transport, Logger& log)
    : opts_(std::move(opts)), transport_(transport), log_(log) {}

Syncer::~Syncer() {
    release_instance_lock();
}

void Syncer::release_instance_lock() {
    if (lock_fd_ >= 0) {
        ::close(lock_fd_);
        lock_fd_ = -1;
    }
}

bool Syncer::write_lock_state() const {
    if (lock_fd_ < 0)
        return opts_.state_dir.empty();
    char buf[192];
    const char* result = "pending";
    if (manual_result_)
        result = *manual_result_ ? "ok" : "failed";
    const int n = std::snprintf(
        buf, sizeof(buf), "%lld %llu apks-v1\nresult-v2 %s %s\n%s",
        static_cast<long long>(::getpid()), static_cast<unsigned long long>(manual_seq_),
        manual_request_.empty() ? "-" : manual_request_.c_str(), result, daemon_identity_.c_str());
    if (n > 0 && static_cast<std::size_t>(n) < sizeof(buf) &&
        publish_lock_data(lock_fd_, std::span(buf).first(static_cast<std::size_t>(n))))
        return true;
    log_.warn("cannot publish sync.lock PID, reboot required");
    return false;
}

// Write the requested snapshot before releasing the exclusive lock.
bool Syncer::save_apk_handoff(bool complete) const {
    std::error_code ec;
    if (lock_fd_ < 0 || (!std::filesystem::is_regular_file(opts_.state_dir / "previous-sync", ec) &&
                         !startup_pending(opts_.state_dir)))
        return true;

    if (!complete) {
        if (::pwrite(lock_fd_, &kIncompleteHandoff, 1, 0) != 1)
            log_.warn("cannot invalidate pending APK records");
        log_.warn("cannot transfer an incomplete APK table, reboot required");
        return false;
    }

    std::string data(kApkHandoff);
    const auto count = static_cast<std::uint32_t>(published_apks_.size());
    data.reserve(kHandoffHeaderBytes + (published_apks_.size() * sizeof(kaux_apk_rec)));
    data.append(reinterpret_cast<const char*>(&count), sizeof(count));
    for (const auto& [id, pub] : published_apks_) {
        // An ADD may have landed even if its confirmation was lost. Retrying
        // it is idempotent. Only carry forward a DEL that was already pending.
        const kaux_apk_rec rec{.ino = id.second,
                               .op = pub.phase == ApkPhase::Dropping ? KAUX_OP_DEL : KAUX_OP_ADD,
                               .uid = pub.entry.uid,
                               .dev = id.first,
                               .pad = 0};
        data.append(reinterpret_cast<const char*>(&rec), sizeof(rec));
    }
    if (publish_lock_data(lock_fd_, data))
        return true;
    log_.warn("cannot transfer APK records, reboot required");
    return false;
}

bool Syncer::restore_apk_handoff() {
    std::string marker;
    if (!read_text_file(opts_.state_dir / "previous-sync", marker) || marker == "unavailable\n")
        return false;
    struct stat st{};
    if (::fstat(lock_fd_, &st) != 0 || st.st_size < 0 ||
        std::cmp_greater(st.st_size,
                         kHandoffHeaderBytes + (NetlinkClient::kMaxApks * sizeof(kaux_apk_rec))))
        return false;
    std::string data(static_cast<std::size_t>(st.st_size), '\0');
    if (!std::cmp_equal(::pread(lock_fd_, data.data(), data.size(), 0), data.size()))
        return false;
    // A standalone --once can populate the kernel before a handoff is
    // requested and leave no snapshot. Check the table while holding the lock.
    if (data.empty()) {
        if (!marker.ends_with(" idle\n"))
            return false;
        return empty_apk_table(transport_.status());
    }
    if (data.size() < kHandoffHeaderBytes || !data.starts_with(kApkHandoff))
        return false;
    std::uint32_t count = 0;
    std::memcpy(&count, data.data() + kApkHandoff.size(), sizeof(count));
    if (data.size() - kHandoffHeaderBytes != count * sizeof(kaux_apk_rec))
        return false;
    for (std::size_t pos = kHandoffHeaderBytes; pos < data.size(); pos += sizeof(kaux_apk_rec)) {
        kaux_apk_rec rec{};
        std::memcpy(&rec, data.data() + pos, sizeof(rec));
        if (rec.pad != 0 || rec.op > KAUX_OP_MAX)
            return false;
        const ApkEntry entry{.ino = rec.ino, .uid = rec.uid, .dev = rec.dev};
        const auto phase = rec.op == KAUX_OP_DEL ? ApkPhase::Dropping : ApkPhase::Restored;
        published_apks_.emplace(ApkId{rec.dev, rec.ino}, PublishedApk{entry, phase});
    }
    return true;
}

Syncer::LockResult Syncer::acquire_instance_lock(LockMode mode) {
    if (opts_.state_dir.empty())
        return LockResult::Ready;
    std::error_code ec;
    std::filesystem::create_directories(opts_.state_dir, ec);
    const auto lock_path = opts_.state_dir / "sync.lock";
    const auto handoff_path = opts_.state_dir / "previous-sync";
    lock_fd_ = ::open(lock_path.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (lock_fd_ < 0) {
        log_.warn("cannot open lock file " + lock_path.string() + ": " + std::strerror(errno));
        return LockResult::Failed;
    }
    const auto deadline = std::chrono::steady_clock::now() + opts_.handoff_timeout;
    while (::flock(lock_fd_, LOCK_EX | LOCK_NB) != 0) {
        if (errno == EINTR)
            continue;
        if (errno != EWOULDBLOCK) {
            log_.warn("cannot lock " + lock_path.string() + ": " + std::strerror(errno));
            return LockResult::Failed;
        }
        if (mode == LockMode::Once)
            return LockResult::Duplicate;
        // A boot launcher must outlive a standalone Action which owns the lock.
        // A published daemon PID is accepted only while that process has this inode open.
        const bool handoff = opts_.start_mode != SyncOptions::StartMode::Normal &&
                             std::filesystem::is_regular_file(handoff_path, ec);
        bool boot_wait = opts_.start_mode == SyncOptions::StartMode::Boot;
        if (boot_wait && !handoff) {
            pid_t pid = 0;
            std::uint64_t seq = 0;
            std::string identity;
            if (read_lock_state(lock_fd_, pid, seq, nullptr, nullptr, &identity) &&
                live_daemon(lock_path, pid, identity))
                boot_wait = false;
        }
        if (handoff || boot_wait) {
            if (std::chrono::steady_clock::now() >= deadline) {
                log_.warn("timed out waiting for sync.lock during startup, full reboot required");
                return LockResult::Failed;
            }
            ::usleep(100000);
            continue;
        }
        const std::string msg =
            "another tosya-sync instance is already running (" + lock_path.string() + ")";
        if (opts_.quiet)
            log_.debug(msg);
        else
            log_.warn(msg);
        return LockResult::Duplicate;
    }
    // A service launcher can outlive the stage which spawned it. Do not let
    // it consume the snapshot between soft-reboot preparation and post-fs-data.
    if (startup_pending(opts_.state_dir)) {
        log_.warn("startup or handoff unconfirmed, full reboot required if it persists");
        return LockResult::Failed;
    }
    ec.clear();
    // Action may have opened the shared inode before the directory swap.
    // Decide whether to consume a snapshot only after acquiring the lock.
    if (!std::filesystem::is_regular_file(handoff_path, ec)) {
        if (ec && ec != std::errc::no_such_file_or_directory) {
            log_.warn("cannot check handoff marker: " + ec.message());
            return LockResult::Failed;
        }
        return LockResult::Ready;
    }
    if (mode == LockMode::Daemon) {
        // A delayed Action may still be executing the retired binary. Leave
        // both the marker and snapshot for the daemon installed by the swap.
        const auto installed = opts_.state_dir / "../bin/tosya-sync";
        if (!std::filesystem::equivalent("/proc/self/exe", installed, ec)) {
            if (ec) {
                log_.warn("cannot verify installed sync daemon: " + ec.message());
                return LockResult::Failed;
            }
            log_.debug("leaving pending handoff for the installed sync daemon");
            return LockResult::Duplicate;
        }
    }
    if (!restore_apk_handoff()) {
        log_.warn("cannot read pending APK records, full reboot required");
        return LockResult::Failed;
    }
    return LockResult::Handoff;
}

bool Syncer::refresh_packages(bool& changed_out) {
    changed_out = false;
    const auto st = stat_stamp(opts_.packages_xml);
    if (!st) {
        report_input_failure("packages", errno, "cannot stat " + opts_.packages_xml.string());
        return false;
    }
    if (!pkg_db_.empty() && pkg_stamp_.has_value() && *pkg_stamp_ == *st)
        return true;

    auto loaded = PackageDb::load_file(opts_.packages_xml, xml_buf_);
    if (!loaded.packages) {
        report_input_failure("packages", loaded.error_code, loaded.error);
        return false;
    }

    pkg_stamp_ = *st;
    if (!pkg_db_.empty() && loaded.digest == pkg_digest_) {
        log_.debug("packages.xml rewritten with identical package table; skipped");
        return true;
    }

    const std::size_t count = loaded.packages->size();
    pkg_db_.reset(std::move(*loaded.packages), loaded.digest);
    pkg_digest_ = loaded.digest;
    early_code_dirs_.clear();
    changed_out = true;
    log_.info("loaded " + opts_.packages_xml.string() + " (" + std::to_string(count) +
              " packages)");
    return true;
}

std::optional<RuleSet> Syncer::load_rules_if_changed(const std::filesystem::path& cfg_path,
                                                     Tool hint, bool& changed_out,
                                                     bool& failed_out) {
    changed_out = false;
    failed_out = false;
    const auto c_stamp = stat_stamp(cfg_path);
    if (!c_stamp) {
        failed_out = true;
        report_input_failure("config", errno, "cannot stat " + cfg_path.string());
        return std::nullopt;
    }

    // Avoid re-reading an unchanged config (and for HMA-OSS, unchanged preset cache).
    if (cached_rules_.has_value() && cfg_path == last_cfg_path_ && cfg_stamp_ == c_stamp) {
        if (cached_rules_->tool() == Tool::Hma)
            return std::nullopt;
        const auto p_path = find_preset_cache_path(cfg_path);
        const std::optional<FileStamp> p_stamp = p_path.empty() ? std::nullopt : stat_stamp(p_path);
        if (cache_stamp_ == p_stamp)
            return std::nullopt;
    }

    std::string cfg_raw;
    if (!read_text_file(cfg_path, cfg_raw)) {
        failed_out = true;
        report_input_failure("config", EIO, "cannot read " + cfg_path.string());
        return std::nullopt;
    }
    auto parsed = parse_json(cfg_raw);
    if (!parsed.value || !parsed.value->is_object()) {
        failed_out = true;
        report_input_failure("config", EINVAL,
                             "cannot parse " + cfg_path.string() + ": " + parsed.error);
        return std::nullopt;
    }
    const Tool actual_tool =
        opts_.config_override.empty() ? hint : detect_config_tool(*parsed.value, cfg_path);
    const auto p_path =
        actual_tool == Tool::HmaOss ? find_preset_cache_path(cfg_path) : std::filesystem::path{};
    const std::optional<FileStamp> p_stamp = p_path.empty() ? std::nullopt : stat_stamp(p_path);
    if (cached_rules_.has_value() && cfg_path == last_cfg_path_ && cfg_stamp_ == c_stamp &&
        cache_stamp_ == p_stamp)
        return std::nullopt;

    const std::uint64_t new_cfg_hash = fnv1a_str(cfg_raw);
    std::uint64_t new_cache_hash = 0;
    JsonParseResult cache_json;
    if (!p_path.empty()) {
        std::string cache_raw;
        if (!read_text_file(p_path, cache_raw)) {
            failed_out = true;
            report_input_failure("preset cache", EIO, "cannot read " + p_path.string());
            return std::nullopt;
        }
        cache_json = parse_json(cache_raw);
        if (!cache_json.value || !cache_json.value->is_object()) {
            failed_out = true;
            report_input_failure("preset cache", EINVAL, "cannot parse " + p_path.string());
            return std::nullopt;
        }
        new_cache_hash = fnv1a_str(cache_raw);
    }

    if (cached_rules_.has_value() && cfg_path == last_cfg_path_ && new_cfg_hash == cfg_hash_ &&
        new_cache_hash == cache_hash_) {
        cfg_stamp_ = c_stamp;
        cache_stamp_ = p_stamp;
        return std::nullopt;
    }

    PresetCache cache;
    if (actual_tool == Tool::HmaOss && cache_json.value)
        cache = parse_preset_cache(*cache_json.value, p_path.string());

    last_cfg_path_ = cfg_path;
    cfg_stamp_ = c_stamp;
    cache_stamp_ = p_stamp;
    cfg_hash_ = new_cfg_hash;
    cache_hash_ = new_cache_hash;
    changed_out = true;
    return RuleSet(actual_tool, std::move(*parsed.value), std::move(cache));
}

bool Syncer::sync_now(std::string_view reason, bool force_refresh) {
    return sync_now(reason, force_refresh, transport_.status());
}

void Syncer::report_status_failure() {
    const int error = transport_.last_errno();
    const bool mismatch = (error == EPROTONOSUPPORT || error == EKEYREJECTED);
    retry_blocked_ = mismatch;
    const auto state = mismatch ? Connection::AbiMismatch : Connection::Unreachable;
    if (connection_ != state) {
        connection_ = state;
        if (error == EKEYREJECTED) {
            log_.warn("tosya.ko Viola build signature mismatch; reboot required");
        } else if (state == Connection::AbiMismatch) {
            log_.warn("tosya.ko netlink ABI mismatch (expected v" +
                      std::to_string(KAUX_FAMILY_VERSION) + "); reboot required");
        } else {
            log_.warn("tosya netlink family unreachable (errno=" + std::to_string(error) + ")");
        }
    }
    if (error == EKEYREJECTED) {
        update_status_prop(
            "kernel⚠️ sync❌ | 内核模块构建签名不匹配，请完整重启设备 / Viola build mismatch, full "
            "reboot required");
    } else if (state == Connection::AbiMismatch) {
        update_status_prop(
            "kernel⚠️ sync❌ | 内核模块已更新，请完整重启设备 / ABI mismatch, full reboot "
            "required");
    } else {
        update_status_prop(
            "kernel❌ sync⏳ | 内核模块未响应，请完整重启设备 / kernel module unreachable (full "
            "reboot required)");
    }
}

void Syncer::report_daemon_startup_failure() {
    if (const auto st = transport_.status()) {
        update_status_prop(
            kernel_badge(*st) +
            " sync❌ | 同步守护进程启动或交接失败，请完整重启设备 / sync daemon startup failed, "
            "full reboot required");
    } else {
        report_status_failure();
    }
}

void Syncer::report_input_failure(std::string_view stage, int error, std::string_view detail) {
    input_failed_ = true;
    rules_pushed_ = false;
    retry_blocked_ = error == EINVAL || error == E2BIG || error == EOVERFLOW;
    const std::string message = "[sync failed] " + std::string(stage) +
                                " errno=" + std::to_string(error) + "; " + std::string(detail);
    if (input_failure_ != message)
        log_.warn(message);
    input_failure_ = message;
    const std::string stage_str(stage);
    const std::string prop_desc =
        committed_generation_ != 0
            ? "kernel✅ sync❌ | 读取 " + stage_str + " 失败，旧规则仍生效 / failed to read " +
                  stage_str + " (previous rules active)"
            : "kernel✅ sync❌ | 读取 " + stage_str +
                  " 失败，请查看 Action 日志 / failed to read " + stage_str + " (check Action log)";
    update_status_prop(prop_desc);
}

void Syncer::report_rules_failure(int error, const kaux_status& status, bool unconfirmed) {
    rules_pushed_ = false;
    retry_blocked_ = error == E2BIG || error == EINVAL || error == EOVERFLOW || error == ENOSPC ||
                     error == EPROTONOSUPPORT;
    const std::string result =
        unconfirmed ? "[sync unconfirmed] commit not confirmed" : "[sync failed] rules rejected";
    const std::string message =
        result + "; errno=" + std::to_string(error) +
        "; stage=" + rule_stage_name(status.rules_stage) +
        (status.rules_generation
             ? "; last observed generation " + std::to_string(status.rules_generation)
             : "; no rules observed") +
        (retry_blocked_ ? "; waiting for changed inputs or manual sync" : "; retry pending");
    if (rules_error_ != error)
        log_.warn(message);
    rules_error_ = error;
    const bool has_prev = status.rules_generation != 0;
    std::string prop_desc;
    if (unconfirmed) {
        prop_desc =
            "kernel✅ sync⏳ | 规则提交未确认，正在重试 / rule commit unconfirmed (retrying)";
    } else if (error == E2BIG || error == ENOSPC) {
        prop_desc = has_prev ? "kernel✅ sync❌ | 隐藏规则超出内核上限，请精简 HMA "
                               "列表（旧规则仍生效） / rule limit exceeded (previous rules active)"
                             : "kernel✅ sync❌ | 隐藏规则超出内核上限，请精简 HMA 列表 / "
                               "rule limit exceeded (no active rules)";
    } else {
        prop_desc = "kernel✅ sync❌ | 规则同步失败 (errno=" + std::to_string(error) +
                    ")，请查看 Action 日志 / rules rejected (errno=" + std::to_string(error) +
                    (has_prev ? ", previous rules active)" : ")");
    }
    update_status_prop(prop_desc);
}

bool Syncer::sync_now(std::string_view reason, bool force_refresh,
                      const std::optional<kaux_status>& st_before) {
    const bool ok = sync_rules_and_apks(reason, force_refresh, st_before);
    if (!ok && apk_retry_pending_ && (rules_error_ || input_failed_) &&
        connection_ == Connection::Reachable && committed_generation_ != 0) {
        // Retry only the ledger from the confirmed generation. Inputs for a
        // rejected candidate must not change its APK reconciliation target.
        const auto current = transport_.status();
        if (current && current->rules_generation == committed_generation_)
            apk_retry_pending_ = !sync_apks(true);
    }
    return ok;
}

bool Syncer::check_viola_guard(bool clear_kernel_on_fail) {
#if defined(__ANDROID__) && defined(TOSYA_HAS_VIOLA_BUILD)
    constexpr bool kEnforceAndroid = true;
    const std::filesystem::path target_dir = opts_.viola_module_dir.empty()
                                                 ? std::filesystem::path{"/data/adb/modules/tosya"}
                                                 : opts_.viola_module_dir;
#else
    constexpr bool kEnforceAndroid = false;
    if (opts_.viola_module_dir.empty())
        return true;
    const std::filesystem::path& target_dir = opts_.viola_module_dir;
#endif
    std::string reason;
    if (verify_module_viola(target_dir, kEnforceAndroid, reason))
        return true;

    log_.warn("[viola rejected] " + reason);
    if (clear_kernel_on_fail) {
        (void)transport_.push_rules(ExpandedPolicy{});
        if (!published_apks_.empty()) {
            std::vector<ApkEntry> drops;
            drops.reserve(published_apks_.size());
            for (const auto& [_, pub] : published_apks_) {
                ApkEntry del = pub.entry;
                del.op = KAUX_OP_DEL;
                drops.push_back(del);
            }
            (void)transport_.push_apks(drops);
            published_apks_.clear();
        }
        apk_target_.clear();
        pushed_rules_ = {};
        rules_pushed_ = false;
        committed_generation_ = 0;
        active_callers_ = 0;
        retry_blocked_ = true;
        update_status_prop(
            "viola❌ sync❌ | 模块文件或签名校验失败，请重新刷入官方原版包 / Viola verification "
            "failed");
    }
    return false;
}

bool Syncer::sync_rules_and_apks(std::string_view reason, bool force_refresh,
                                 const std::optional<kaux_status>& st_before) {
    if (!check_viola_guard(true))
        return false;
    if (!st_before) {
        report_status_failure();
        return false;
    }
#ifdef TOSYA_HAS_VIOLA_BUILD
#ifdef __ANDROID__
    constexpr bool kRequireKernelViolaFlag = true;
#else
    const bool kRequireKernelViolaFlag = !opts_.viola_module_dir.empty();
#endif
    if (kRequireKernelViolaFlag && (st_before->flags & KAUX_F_VIOLA_VERIFIED) == 0u) {
        log_.warn("[viola rejected] kernel module lacks KAUX_F_VIOLA_VERIFIED; clearing rules");
        (void)transport_.push_rules(ExpandedPolicy{});
        if (!published_apks_.empty()) {
            std::vector<ApkEntry> drops;
            drops.reserve(published_apks_.size());
            for (const auto& [_, pub] : published_apks_) {
                ApkEntry del = pub.entry;
                del.op = KAUX_OP_DEL;
                drops.push_back(del);
            }
            (void)transport_.push_apks(drops);
            published_apks_.clear();
        }
        apk_target_.clear();
        pushed_rules_ = {};
        rules_pushed_ = false;
        committed_generation_ = 0;
        active_callers_ = 0;
        retry_blocked_ = true;
        update_status_prop(
            "viola❌ sync❌ | 内核模块未通过 Viola 校验，请刷入官方原版包并完整重启 / unverified "
            "kernel module");
        return false;
    }
#endif
    if (rules_pushed_ && committed_generation_ != st_before->rules_generation)
        rules_pushed_ = false;
    if (connection_ != Connection::Reachable) {
        retry_blocked_ = false;
        connection_ = Connection::Reachable;
        warned_no_config_ = false;
        log_.info("tosya netlink family reachable again");
    }

    if (force_refresh) {
        if (!transport_.refresh()) {
            retry_blocked_ = false;
            log_.warn("KAUX_CMD_REFRESH failed (errno=" + std::to_string(transport_.last_errno()) +
                      ")");
            return false;
        }
    }

    const auto disc = discover_active_config(opts_.config_override);
    if (!disc) {
        retry_blocked_ = false;
        if (!warned_no_config_) {
            warned_no_config_ = true;
            log_.warn("no readable HMA / HMA-OSS config found yet");
        }
        update_status_prop(
            "kernel✅ sync⏳ | 未找到 HMA 配置，请先在 HMA 中保存设置或解锁屏幕 / waiting for HMA "
            "config");
        return false;
    }
    if (warned_no_config_) {
        warned_no_config_ = false;
        log_.info("found rule config: " + disc->config_path.string());
    }

    bool pkg_changed = false;
    if (!refresh_packages(pkg_changed))
        return false;

    const auto users_opt = list_android_users(opts_.users_dir);
    if (!users_opt) {
        report_input_failure("users", EIO,
                             "cannot read user list from " + opts_.users_dir.string());
        return false;
    }
    const bool users_changed = (*users_opt != last_users_);

    bool rules_changed = false;
    bool rules_failed = false;
    if (auto fresh =
            load_rules_if_changed(disc->config_path, disc->tool, rules_changed, rules_failed)) {
        cached_rules_.emplace(std::move(*fresh));
    }
    if (rules_failed || !cached_rules_.has_value())
        return false;
    if (input_failed_) {
        log_.info("rule inputs readable again");
        input_failed_ = false;
        input_failure_.clear();
        retry_blocked_ = false;
    }

    const bool changed = pkg_changed || rules_changed || users_changed;
    const bool manual = reason == "manual" || reason == "once";
    if (retry_blocked_ && !changed && !manual)
        return false;
    retry_blocked_ = false;
    const bool need_eval = !rules_pushed_ || changed;
    if (need_eval) {
        ExpandedPolicy exp = cached_rules_->expand(pkg_db_, *users_opt);
        last_users_ = *users_opt;

        for (const auto& mp : exp.missing_presets) {
            if (warned_missing_presets_.insert(mp).second) {
                log_.warn("preset '" + mp +
                          "' missing from preset_cache; using static names until "
                          "HMA-OSS writes cache");
            }
        }
        if (exp.error) {
            report_rules_failure(exp.error, *st_before);
            return false;
        }
        const bool push = !rules_pushed_ || exp.uid_pairs != pushed_rules_.uid_pairs ||
                          exp.names != pushed_rules_.names ||
                          exp.name_flags != pushed_rules_.name_flags ||
                          exp.name_pairs != pushed_rules_.name_pairs;
        if (push) {
            if (!transport_.push_rules(exp)) {
                const int error = transport_.last_errno();
                const auto observed = transport_.status();
                const bool rejected = observed &&
                                      observed->rules_attempt != st_before->rules_attempt &&
                                      observed->rules_errno != 0;
                report_rules_failure(error, observed.value_or(*st_before), !rejected);
                return false;
            }
            pushed_rules_ = std::move(exp);
            rules_pushed_ = true;
            committed_generation_ = st_before->rules_generation + 1u;
            if (committed_generation_ == 0u)
                committed_generation_ = 1u;
            if (rules_error_)
                log_.info("rule synchronization recovered");
            rules_error_ = 0;
            log_.info("synced " + std::string(tool_name(cached_rules_->tool())) + " (" +
                      std::string(reason) + "): " + std::to_string(pushed_rules_.active_callers) +
                      " callers, " + std::to_string(pushed_rules_.uid_pairs.size()) +
                      " uid pairs, " + std::to_string(pushed_rules_.names.size()) +
                      " package names, " + std::to_string(pushed_rules_.name_pairs.size()) +
                      " package pairs");
        } else {
            pushed_rules_.active_callers = exp.active_callers;
        }
        active_callers_ = pushed_rules_.active_callers;

        // Refresh caller UID map for prioritized APK registration.
        std::set<std::uint32_t> active_apps;
        bool wild = false;
        for (const auto& p : pushed_rules_.uid_pairs) {
            if (p.caller == 0)
                wild = true;
            else
                active_apps.insert(p.caller % kUserUidSpan);
        }
        for (const auto& n : pushed_rules_.name_pairs) {
            if (n.caller == 0)
                wild = true;
            else
                active_apps.insert(n.caller % kUserUidSpan);
        }
        caller_uids_.clear();
        for (const auto& [pkg, info] : pkg_db_.by_name()) {
            const std::uint32_t app = info.uid % kUserUidSpan;
            if (app < kFirstAppUid || app >= kFirstAppUid + kAppUidSpan)
                continue;
            if (wild || active_apps.contains(app))
                caller_uids_.emplace(pkg, app);
        }
    }

    const bool sync_files = need_eval || !apks_synced_ || apk_retry_pending_;
    bool apk_ok = true;
    if (sync_files) {
        apk_ok = sync_apks();
        apks_synced_ = true;
        apk_retry_pending_ = !apk_ok;
    }
    // Guard state can change without a new policy. Reuse the initial read on idle passes.
    const auto current = (sync_files || force_refresh) ? transport_.status() : st_before;
    if (current) {
        if (current->rules_generation != committed_generation_ || current->rules_errno != 0) {
            report_rules_failure(current->rules_errno ? -current->rules_errno : EAGAIN, *current);
            return false;
        }
        update_status_prop(format_status_summary(*current, apk_ok));
    } else {
        // Do not leave a previous success visible if the final status read failed.
        report_status_failure();
        // Keep the daemon's retry timer armed until the status can be refreshed.
        return false;
    }
    return apk_ok;
}

bool Syncer::sync_apks(bool pending_only) {
    std::map<ApkId, ApkEntry> desired;
    if (pending_only) {
        desired = apk_target_;
    } else {
        std::vector<std::pair<std::string, std::uint32_t>> ordered;
        ordered.reserve(pkg_db_.by_name().size());
        for (const auto& [pkg, app] : caller_uids_)
            ordered.emplace_back(pkg, app);
        for (const auto& [pkg, info] : pkg_db_.by_name()) {
            const std::uint32_t app = info.uid % kUserUidSpan;
            if (app < kFirstAppUid || app >= kFirstAppUid + kAppUidSpan)
                continue;
            if (caller_uids_.contains(pkg))
                continue;
            ordered.emplace_back(pkg, app);
        }

        std::set<std::string, std::less<>> seen_paths;

        for (const auto& [pkg, app_uid] : ordered) {
            std::string dir;
            if (const auto it = early_code_dirs_.find(pkg); it != early_code_dirs_.end()) {
                dir = it->second;
            } else if (const auto from_db = pkg_db_.code_dir_of(pkg)) {
                dir = std::string(*from_db);
            }
            if (dir.empty())
                continue;

            struct stat dst = {};
            std::string apk_path;
            if (::stat(dir.c_str(), &dst) == 0 && S_ISREG(dst.st_mode)) {
                apk_path = dir;
            } else {
                apk_path = dir + "/base.apk";
                if (::stat(apk_path.c_str(), &dst) != 0 || !S_ISREG(dst.st_mode))
                    continue;
            }
            if (!seen_paths.insert(apk_path).second)
                continue;

            const ApkId id{static_cast<std::uint32_t>(dst.st_dev),
                           static_cast<std::uint64_t>(dst.st_ino)};
            if (desired.size() >= NetlinkClient::kMaxApks)
                break;
            desired.try_emplace(id, ApkEntry{
                                        .ino = id.second,
                                        .op = KAUX_OP_ADD,
                                        .uid = app_uid,
                                        .dev = id.first,
                                    });
        }

        apk_target_ = desired;
    }

    bool recovering = false;
    std::vector<ApkEntry> drops;
    for (auto& [id, pub] : published_apks_) {
        recovering |= (pub.phase == ApkPhase::Adding);
        const auto want = desired.find(id);
        if (pub.phase == ApkPhase::Dropping || want == desired.end() ||
            want->second.uid != pub.entry.uid) {
            ApkEntry del = pub.entry;
            del.op = KAUX_OP_DEL;
            drops.push_back(del);
            pub.phase = ApkPhase::Dropping;
        }
    }

    if (!drops.empty()) {
        if (!transport_.push_apks(drops)) {
            log_.warn("push_apks (DEL) failed (errno=" + std::to_string(transport_.last_errno()) +
                      ")");
            return false;
        }
        for (const auto& d : drops)
            published_apks_.erase(ApkId{d.dev, d.ino});
    }

    std::vector<ApkEntry> adds;
    for (const auto& [id, entry] : desired) {
        const auto have = published_apks_.find(id);
        if (have == published_apks_.end() || have->second.phase == ApkPhase::Adding ||
            have->second.phase == ApkPhase::Restored)
            adds.push_back(entry);
    }

    if (drops.empty() && adds.empty())
        return true;

    enum class AddResult : std::uint8_t { Complete, Failed, Unreachable };
    const auto send_add_batch = [&](std::span<const ApkEntry> batch) -> AddResult {
        for (const auto& e : batch) {
            published_apks_.insert_or_assign(ApkId{e.dev, e.ino},
                                             PublishedApk{e, ApkPhase::Adding});
        }
        if (!transport_.push_apks(batch)) {
            // Kernel returns -EIO on END when any record failed, even though other
            // records in the batch landed; inspect status to distinguish.
            const auto st = transport_.status();
            if (!st || st->apk_offered != batch.size())
                return AddResult::Unreachable;
            return AddResult::Failed;
        }
        const auto st = transport_.status();
        if (!st || st->apk_offered != batch.size())
            return AddResult::Unreachable;
        if (st->apk_failed != 0u)
            return AddResult::Failed;
        for (const auto& e : batch)
            published_apks_.at(ApkId{e.dev, e.ino}).phase = ApkPhase::Confirmed;
        return AddResult::Complete;
    };

    bool complete = true;
    if (!adds.empty()) {
        if (recovering) {
            for (const auto& e : adds) {
                const auto r = send_add_batch(std::span<const ApkEntry>(&e, 1));
                if (r != AddResult::Complete)
                    complete = false;
                if (r == AddResult::Unreachable)
                    break;
            }
        } else {
            const auto r = send_add_batch(adds);
            if (r == AddResult::Failed) {
                // Confirm records one-by-one so one bad inode does not strand others.
                complete = true;
                for (const auto& e : adds) {
                    const auto one = send_add_batch(std::span<const ApkEntry>(&e, 1));
                    if (one != AddResult::Complete)
                        complete = false;
                    if (one == AddResult::Unreachable)
                        break;
                }
            } else if (r == AddResult::Unreachable) {
                complete = false;
            }
        }
    }

    log_.info("synced apks: " + std::to_string(desired.size()) + " total (" +
              std::to_string(adds.size()) + " add, " + std::to_string(drops.size()) + " del)");
    return complete;
}

bool Syncer::handle_app_dirs(const std::vector<std::string>& dirs) {
    bool ok = sync_now("app_dir_event", false);
    bool hint_changed = false;

    for (const auto& dir_name : dirs) {
        const auto base = opts_.app_root / dir_name;
        std::error_code ec;
        if (std::filesystem::is_directory(base, ec) && !ec) {
            for (std::filesystem::directory_iterator it(base, ec), end; !ec && it != end;
                 it.increment(ec)) {
                std::error_code dir_ec;
                if (!it->is_directory(dir_ec) || dir_ec)
                    continue;
                const std::string leaf = it->path().filename().string();
                for (const auto& [pkg, _] : caller_uids_) {
                    if (dir_matches_pkg(leaf, pkg)) {
                        early_code_dirs_.insert_or_assign(pkg, it->path().string());
                        hint_changed = true;
                        break;
                    }
                }
            }
        } else {
            for (auto it = early_code_dirs_.begin(); it != early_code_dirs_.end();) {
                if (std::filesystem::path(it->second).parent_path() == base) {
                    it = early_code_dirs_.erase(it);
                    hint_changed = true;
                } else {
                    ++it;
                }
            }
        }
    }

    if (hint_changed && rules_pushed_ && !rules_error_ && !input_failed_) {
        const bool apk_ok = sync_apks();
        apk_retry_pending_ = !apk_ok;
        if (!apk_ok)
            ok = false;
        if (const auto current = transport_.status()) {
            if (current->rules_generation == committed_generation_ && current->rules_errno == 0)
                update_status_prop(format_status_summary(*current, apk_ok));
        } else {
            report_status_failure();
            ok = false;
        }
    }
    return ok;
}

std::string Syncer::format_status_summary(const kaux_status& st, bool apk_ok) const {
    std::string_view sync_badge = "sync✅";
    if (st.rules_errno != 0)
        sync_badge = "sync❌";
    else if (st.rules_generation == 0 || !apk_ok)
        sync_badge = "sync⏳";
    const std::string_view tool =
        cached_rules_ ? tool_display_name(cached_rules_->tool()) : std::string_view{"HMA"};
    const std::size_t hidden_pkgs = pushed_rules_.names.size();
    std::string desc = kernel_badge(st) + " " + std::string(sync_badge) + " | " +
                       std::string(tool) + ": " + std::to_string(active_callers_) +
                       (active_callers_ == 1u ? " target app, " : " target apps, ") +
                       std::to_string(hidden_pkgs) +
                       (hidden_pkgs == 1u ? " hidden pkg" : " hidden pkgs");
    if (st.flags & KAUX_F_DIR_COMPAT)
        desc += " · dir-compat";
    if (st.flags & KAUX_F_CONFLICT_BLOCKED)
        desc += " · conflict blocked";
    if (!apk_ok)
        desc += " · apk retry pending";
    return desc;
}

void Syncer::update_status_prop(const std::string& desc) const {
    if (opts_.status_prop_path.empty() || desc.empty() ||
        desc.find_first_of("\r\n") != std::string::npos || desc.find('\0') != std::string::npos ||
        module_inactive(opts_.status_prop_path))
        return;

    const LocalFd orig_fd(
        ::open(opts_.status_prop_path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC));
    if (orig_fd.get() < 0)
        return;
    struct stat orig_st = {};
    if (::fstat(orig_fd.get(), &orig_st) != 0 || !S_ISREG(orig_st.st_mode) || orig_st.st_size < 0 ||
        std::cmp_greater(orig_st.st_size, kMaxConfigBytes))
        return;

    std::string content;
    content.resize(static_cast<std::size_t>(orig_st.st_size));
    std::size_t off = 0;
    while (off < content.size()) {
        const ssize_t n = ::read(orig_fd.get(), content.data() + off, content.size() - off);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return;
        }
        if (n == 0)
            break;
        off += static_cast<std::size_t>(n);
    }
    content.resize(off);
#if defined(__ANDROID__) && defined(TOSYA_HAS_VIOLA_BUILD)
    constexpr bool kStrictProp = true;
    if (opts_.status_prop_path != "/data/adb/modules/tosya/module.prop")
        return;
#else
    constexpr bool kStrictProp = false;
#endif
    if (prop_metadata_tampered(content, kStrictProp)) {
        log_.warn("refusing to update tampered module.prop metadata");
        return;
    }

    std::array<char, 256> selinux_ctx{};
    bool has_selinux = false;
    const ssize_t ctx_len =
        ::fgetxattr(orig_fd.get(), "security.selinux", selinux_ctx.data(), selinux_ctx.size());
    if (ctx_len > 0) {
        has_selinux = true;
    } else if (ctx_len < 0 && errno != ENODATA && !is_not_supported(errno)) {
        return;
    }

    std::string updated;
    updated.reserve(content.size() + desc.size() + 16);
    bool replaced = false;
    std::size_t pos = 0;
    while (pos < content.size()) {
        std::size_t nl = content.find('\n', pos);
        const bool has_nl = (nl != std::string::npos);
        const std::string_view line = has_nl ? std::string_view(content).substr(pos, nl - pos)
                                             : std::string_view(content).substr(pos);
        if (line.starts_with("description=")) {
            updated.append("description=");
            updated.append(desc);
            replaced = true;
        } else {
            updated.append(line);
        }
        if (has_nl)
            updated.push_back('\n');
        pos = has_nl ? nl + 1 : content.size();
    }
    if (!replaced) {
        if (!updated.empty() && updated.back() != '\n')
            updated.push_back('\n');
        updated.append("description=");
        updated.append(desc);
        updated.push_back('\n');
    }
    if (updated == content)
        return;

    auto dir_path = opts_.status_prop_path.parent_path();
    if (dir_path.empty())
        dir_path = ".";
    static std::atomic<std::uint64_t> tmp_seq{0};
    const std::uint64_t seq = tmp_seq.fetch_add(1u, std::memory_order_relaxed);
    const std::filesystem::path tmp_path =
        dir_path / (".module.prop.tmp." + std::to_string(::getpid()) + "." + std::to_string(seq));
    const auto raw_mode = static_cast<std::uint32_t>(orig_st.st_mode) & 07777u;
    const mode_t mode = static_cast<mode_t>(raw_mode != 0u ? raw_mode : 0644u);

    bool ok = false;
    {
        const LocalFd out_fd(
            ::open(tmp_path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode));
        if (out_fd.get() < 0)
            return;

        ok = ::fchmod(out_fd.get(), mode) == 0;
        if (ok && has_selinux) {
            if (::fsetxattr(out_fd.get(), "security.selinux", selinux_ctx.data(),
                            static_cast<std::size_t>(ctx_len), 0) != 0 &&
                !is_not_supported(errno)) {
                ok = false;
            }
        }
        ok = ok && write_all_fd(out_fd.get(), updated) && ::fsync(out_fd.get()) == 0;
    }

    if (ok && !module_inactive(opts_.status_prop_path) &&
        ::rename(tmp_path.c_str(), opts_.status_prop_path.c_str()) == 0) {
        const LocalFd dir_fd(::open(dir_path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC));
        if (dir_fd.get() >= 0)
            (void)::fsync(dir_fd.get());
    } else {
        (void)::unlink(tmp_path.c_str());
    }
}

int Syncer::run_once() {
    if (!check_viola_guard(true))
        return 1;
    const auto lock = acquire_instance_lock(LockMode::Once);
    if (lock == LockResult::Failed)
        return 1;
    if (lock == LockResult::Duplicate) {
        // The owner may clear previous-sync while publishing its PID. Only
        // the lock, never the absence of the marker, permits a direct sync.
        if (startup_pending(opts_.state_dir)) {
            log_.warn("startup or handoff unconfirmed, full reboot required if it persists");
            return 1;
        }
        const LocalFd serial(
            ::open((opts_.state_dir / "manual.lock").c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600));
        if (serial.get() < 0)
            return 1;
        const auto lock_deadline = std::chrono::steady_clock::now() + opts_.manual_timeout;
        while (::flock(serial.get(), LOCK_EX | LOCK_NB) != 0) {
            if (errno != EWOULDBLOCK && errno != EINTR)
                return 1;
            if (std::chrono::steady_clock::now() >= lock_deadline) {
                log_.warn("another manual sync is still pending");
                return 1;
            }
            ::usleep(50000);
        }
        pid_t pid = 0;
        std::uint64_t before_seq = 0;
        std::string protocol;
        std::string identity;
        if (!read_lock_state(lock_fd_, pid, before_seq, &protocol, nullptr, &identity) ||
            protocol.empty() || pid == ::getpid()) {
            log_.warn("sync.lock has no compatible manual request protocol");
            return 1;
        }
        if (!live_daemon(opts_.state_dir / "sync.lock", pid, identity)) {
            log_.warn("sync.lock daemon identity is stale or unconfirmed");
            return 1;
        }
        const std::string id = request_id();
        if (id.empty() || !submit_request(opts_.state_dir, pid, id) || ::kill(pid, SIGUSR1) != 0) {
            log_.warn("cannot forward the manual sync request");
            return 1;
        }
        bool done = false;
        std::optional<bool> result;
        const auto reply_deadline = std::chrono::steady_clock::now() + opts_.manual_timeout;
        while (std::chrono::steady_clock::now() < reply_deadline) {
            ::usleep(50000);
            pid_t cur_pid = 0;
            std::uint64_t cur_seq = before_seq;
            std::string completed;
            if (read_lock_state(lock_fd_, cur_pid, cur_seq, &completed, &result)) {
                if (cur_pid != pid)
                    break;
                if (completed == id && result.has_value()) {
                    done = true;
                    break;
                }
            }
            if (::kill(pid, 0) != 0)
                break;
        }
        const char* message = " -- sync not confirmed";
        if (done)
            message = result.value_or(false) ? " -- sync completed" : " -- sync failed";
        std::printf("tosya-sync: signaled running daemon (pid=%lld)%s\n",
                    static_cast<long long>(pid), message);
        return done && result.value_or(false) ? 0 : 1;
    }
    if (lock == LockResult::Handoff) {
        // Invalidate before the first kernel change. An empty lock could be
        // accepted as idle, so leave an explicitly incomplete snapshot.
        if (::pwrite(lock_fd_, &kIncompleteHandoff, 1, 0) != 1) {
            log_.warn("cannot invalidate pending APK records");
            return 1;
        }
    }
    // The directory swap can publish previous-sync while this sync is in
    // progress. Without a restored snapshot we only know our own additions.
    const auto initial = transport_.status();
    const bool complete = lock == LockResult::Handoff || empty_apk_table(initial);
    const bool synced = sync_now("once", true, initial);
    return save_apk_handoff(complete) && synced ? 0 : 1;
}

int Syncer::run_daemon() {
    if (!check_viola_guard(true))
        return 1;
    const auto lock = acquire_instance_lock(LockMode::Daemon);
    if (lock == LockResult::Duplicate) {
        release_instance_lock();
        return opts_.quiet ? 0 : 1;
    }
    if (lock == LockResult::Failed) {
        release_instance_lock();
        report_daemon_startup_failure();
        return 1;
    }

    Watcher watcher;
    if (!watcher.open(opts_.config_override, opts_.packages_xml, opts_.users_dir, opts_.app_root,
                      log_, opts_.media_root)) {
        release_instance_lock();
        report_daemon_startup_failure();
        return 1;
    }

    // Publish boot and process identity with the PID, never for standalone --once.
    daemon_identity_ = daemon_identity(::getpid());
    if (daemon_identity_.empty()) {
        log_.warn("cannot establish sync daemon identity");
        release_instance_lock();
        report_daemon_startup_failure();
        return 1;
    }
    // Only a daemon with a published PID can accept forwarded syncs or retire.
    if (!write_lock_state()) {
        release_instance_lock();
        report_daemon_startup_failure();
        return 1;
    }
    if (lock == LockResult::Handoff) {
        const auto marker = opts_.state_dir / "previous-sync";
        if (::unlink(marker.c_str()) != 0 && errno != ENOENT)
            log_.warn("cannot clear handoff marker " + marker.string() + ": " +
                      std::strerror(errno));
    }

    if (sync_now("startup", false) || (retry_blocked_ && !apk_retry_pending_))
        watcher.clear_retry();
    else
        watcher.arm_retry();

    for (;;) {
        const auto ev = watcher.wait();
        if (!ev)
            return 1;
        if (ev->kind == WatchEvent::Kind::Shutdown) {
            if (!save_apk_handoff()) {
                if (!write_lock_state())
                    return 1;
                continue;
            }
            log_.info("received termination signal; exiting cleanly");
            return 0;
        }

        bool ok = false;
        switch (ev->kind) {
        case WatchEvent::Kind::ConfigOrPackages:
            ok = sync_now("config/packages changed", false);
            break;
        case WatchEvent::Kind::UsersChanged:
            ok = sync_now("users changed", true);
            break;
        case WatchEvent::Kind::AppDirsChanged:
            ok = handle_app_dirs(ev->app_dirs);
            break;
        case WatchEvent::Kind::MountsChanged:
            log_.info("storage mounts changed; refreshing directory guards");
            ok = sync_now("mounts changed", true);
            break;
        case WatchEvent::Kind::CeUnlocked:
            log_.info("credential storage unlocked; refreshing guards and config");
            ok = sync_now("ce_unlocked", true);
            break;
        case WatchEvent::Kind::Retry:
            ok = sync_now("retry", false);
            break;
        case WatchEvent::Kind::ManualSync: {
            const auto request = pending_request(opts_.state_dir);
            if (request.empty() || request == manual_request_)
                continue;
            manual_request_ = request;
            ok = sync_now("manual", true);
            manual_result_ = ok;
            ++manual_seq_;
            if (!write_lock_state())
                return 1;
            break;
        }
        case WatchEvent::Kind::Shutdown:
            return 0;
        }

        if (ok || (retry_blocked_ && !apk_retry_pending_))
            watcher.clear_retry();
        else
            watcher.arm_retry();
    }
}

int Syncer::cmd_status() {
    if (!check_viola_guard(false))
        return 1;
    const auto st = transport_.status();
    if (!st) {
        if (transport_.last_errno() == EPROTONOSUPPORT || transport_.last_errno() == EKEYREJECTED) {
            (void)std::fprintf(
                stderr,
                "tosya-sync: status failed: active tosya.ko ABI or Viola build mismatch (expected "
                "v%u; reboot required)\n",
                KAUX_FAMILY_VERSION);
        } else {
            (void)std::fprintf(stderr, "tosya-sync: status failed (errno=%d: %s)\n",
                               transport_.last_errno(), std::strerror(transport_.last_errno()));
        }
        return 1;
    }
    std::printf("tosya status (abi=v%u):\n", st->version);
    std::printf("  flags:       0x%03x [%s%s%s%s%s%s%s%s%s%s%s%s]\n", st->flags,
                (st->flags & KAUX_F_FIND_USER) ? "FIND_USER " : "",
                (st->flags & KAUX_F_COMMIT_CREDS) ? "COMMIT_CREDS " : "",
                (st->flags & KAUX_F_LOOKUP_FAST) ? "LOOKUP_FAST " : "",
                (st->flags & KAUX_F_D_LOOKUP) ? "D_LOOKUP+RENAME " : "",
                (st->flags & KAUX_F_UNLOCK_INODE) ? "UNLOCK_INODE " : "",
                (st->flags & KAUX_F_EVICT) ? "EVICT " : "",
                (st->flags & KAUX_F_APKS) ? "APKS " : "",
                (st->flags & KAUX_F_APKS_PENDING) ? "APKS_PENDING " : "",
                (st->flags & KAUX_F_HIDDEN) ? "HIDDEN " : "",
                (st->flags & KAUX_F_DIR_COMPAT) ? "DIR_COMPAT " : "",
                (st->flags & KAUX_F_CONFLICT_BLOCKED) ? "CONFLICT_BLOCKED " : "",
                (st->flags & KAUX_F_VIOLA_VERIFIED) ? "VIOLA_VERIFIED" : "");
    std::printf("  directory:   guards=%u names=%u package_names=%u package_pairs=%u "
                "uid_pairs=%u dir_pairs=%u index_bytes=%u\n",
                st->hidden_guards, st->hidden_names, st->package_names, st->package_pairs,
                st->uid_pairs, st->dir_pairs, st->index_bytes);
    const char* result = st->rules_generation ? "[synced]" : "[waiting]";
    if (st->rules_errno)
        result = st->rules_generation ? "[failed; previous rules remain]"
                                      : "[failed; no rules committed]";
    std::printf("  rules:       generation=%u attempt=%u errno=%d stage=%s %s\n",
                st->rules_generation, st->rules_attempt, st->rules_errno,
                rule_stage_name(st->rules_stage).c_str(), result);
    std::printf("  apk shadows: inodes=%u offered=%u failed=%u total_failed=%u "
                "updates=%u\n",
                st->apk_inodes, st->apk_offered, st->apk_failed, st->apk_failed_total,
                st->apk_updates);
    std::printf("  last_error:  %d\n", st->last_error);
    std::printf("  health:      %s\n", health_summary(*st).c_str());
    return 0;
}

int Syncer::cmd_explain(std::string_view caller, std::string_view target) {
    if (!check_viola_guard(false))
        return 1;
    const auto disc = discover_active_config(opts_.config_override);
    if (!disc) {
        (void)std::fprintf(stderr, "tosya-sync: no readable HMA config found\n");
        return 1;
    }
    bool pkg_changed = false;
    if (!refresh_packages(pkg_changed))
        return 1;
    bool rules_changed = false;
    bool rules_failed = false;
    auto rs = load_rules_if_changed(disc->config_path, disc->tool, rules_changed, rules_failed);
    if (!rs)
        return 1;

    const bool sys = pkg_db_.is_system(target);
    const Decision d = rs->evaluate(caller, target, sys);
    const auto cuid = pkg_db_.uid_of(caller);
    const auto tuid = pkg_db_.uid_of(target);
    std::printf("config: %s (%.*s)\n", disc->config_path.c_str(),
                static_cast<int>(tool_name(rs->tool()).size()), tool_name(rs->tool()).data());
    std::printf("caller: %.*s (uid=%u)\n", static_cast<int>(caller.size()), caller.data(),
                cuid.value_or(0u));
    std::printf("target: %.*s (uid=%u, system=%s)\n", static_cast<int>(target.size()),
                target.data(), tuid.value_or(0u), sys ? "yes" : "no");
    std::printf("result: hidden=%s (reason=%s)\n", d.hidden ? "yes" : "no", d.reason.c_str());
    return 0;
}

int Syncer::cmd_list(std::string_view caller) {
    if (!check_viola_guard(false))
        return 1;
    const auto disc = discover_active_config(opts_.config_override);
    if (!disc) {
        (void)std::fprintf(stderr, "tosya-sync: no readable HMA config found\n");
        return 1;
    }
    bool pkg_changed = false;
    if (!refresh_packages(pkg_changed))
        return 1;
    bool rules_changed = false;
    bool rules_failed = false;
    auto rs = load_rules_if_changed(disc->config_path, disc->tool, rules_changed, rules_failed);
    if (!rs)
        return 1;

    const auto cuid = pkg_db_.uid_of(caller);
    if (!cuid) {
        (void)std::fprintf(stderr, "tosya-sync: caller '%.*s' not installed\n",
                           static_cast<int>(caller.size()), caller.data());
        return 1;
    }

    std::vector<std::string> hidden_pkgs;
    for (const auto& [pkg, info] : pkg_db_.by_name()) {
        if (pkg == caller)
            continue;
        if (rs->hides(caller, pkg, info.system))
            hidden_pkgs.push_back(pkg);
    }
    std::printf("%.*s (uid=%u) hides %zu package(s):\n", static_cast<int>(caller.size()),
                caller.data(), *cuid, hidden_pkgs.size());
    for (const auto& p : hidden_pkgs) {
        const auto u = pkg_db_.uid_of(p).value_or(0u);
        std::printf("  %s (uid=%u)\n", p.c_str(), u);
    }
    return 0;
}

}  // namespace tosya_sync
