// SPDX-License-Identifier: GPL-2.0
#include "syncer.hpp"

#include "paths.hpp"
#include "watcher.hpp"

#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#include <algorithm>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <span>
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
    if ((st.flags & KAUX_F_DIR_COMPAT) == 0)
        require(KAUX_F_LOOKUP_FAST, "fast directory lookup");
    require(KAUX_F_D_LOOKUP, "directory updates");
    require(KAUX_F_UNLOCK_INODE, "inode initialization");
    require(KAUX_F_EVICT, "inode reclaim");
    // hidden_guards counts live parents only. HIDDEN also covers dormant parents.
    if (st.hidden_names != 0 && st.hidden_guards == 0)
        require(KAUX_F_HIDDEN, "directory guards");
    auto result =
        missing.empty() ? std::string{"[active]"} : "[degraded] (missing " + missing + ")";
    if (st.flags & KAUX_F_DIR_COMPAT)
        result += " [directory compatibility]";
    return result;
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

[[nodiscard]] bool read_lock_state(int fd, pid_t& pid_out, std::uint64_t& seq_out) {
    char buf[64] = {};
    const ssize_t n = ::pread(fd, buf, sizeof(buf) - 1, 0);
    if (n <= 0)
        return false;
    buf[n] = '\0';
    return parse_lock_state(buf, pid_out, seq_out);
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
    char buf[64];
    const int n =
        std::snprintf(buf, sizeof(buf), "%lld %llu apks-v1\n", static_cast<long long>(::getpid()),
                      static_cast<unsigned long long>(manual_seq_));
    if (n > 0 && static_cast<std::size_t>(n) < sizeof(buf) &&
        publish_lock_data(lock_fd_, std::span(buf).first(static_cast<std::size_t>(n))))
        return true;
    log_.warn("cannot publish sync.lock PID, reboot required");
    return false;
}

// Both installations share the locked inode across the directory swap. Replace
// the PID line only on a pending handoff, before releasing the exclusive lock.
bool Syncer::save_apk_handoff(bool complete) const {
    std::error_code ec;
    if (lock_fd_ < 0 || !std::filesystem::is_regular_file(opts_.state_dir / "previous-sync", ec))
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
        std::string marker;
        if (!read_text_file(opts_.state_dir / "previous-sync", marker) ||
            !marker.ends_with(" idle\n"))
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
        // A standalone --once can win the race after start-sync.sh probes the lock.
        // Only the designated launcher waits. Action can see a marker left until reboot.
        if (opts_.start_mode != SyncOptions::StartMode::Normal &&
            std::filesystem::is_regular_file(handoff_path, ec)) {
            if (std::chrono::steady_clock::now() >= deadline) {
                log_.warn("timed out waiting for sync.lock during handoff, reboot required");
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
        if (opts_.start_mode == SyncOptions::StartMode::Boot)
            return LockResult::Handoff;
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
        log_.warn("cannot read pending APK records, reboot required");
        return LockResult::Failed;
    }
    return LockResult::Handoff;
}

bool Syncer::refresh_packages(bool& changed_out) {
    changed_out = false;
    const auto st = stat_stamp(opts_.packages_xml);
    if (!st) {
        log_.warn("cannot stat " + opts_.packages_xml.string());
        return false;
    }
    if (!pkg_db_.empty() && pkg_stamp_.has_value() && *pkg_stamp_ == *st)
        return true;

    auto loaded = PackageDb::load_file(opts_.packages_xml, xml_buf_);
    if (!loaded.packages) {
        log_.warn(loaded.error);
        return !pkg_db_.empty();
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
                                                     Tool hint, bool& changed_out) {
    changed_out = false;
    const auto c_stamp = stat_stamp(cfg_path);
    if (!c_stamp)
        return std::nullopt;

    const auto p_path = find_preset_cache_path(cfg_path);
    const std::optional<FileStamp> p_stamp = p_path.empty() ? std::nullopt : stat_stamp(p_path);

    if (cached_rules_.has_value() && cfg_path == last_cfg_path_ && cfg_stamp_ == c_stamp &&
        cache_stamp_ == p_stamp) {
        return std::nullopt;
    }

    std::string cfg_raw;
    if (!read_text_file(cfg_path, cfg_raw)) {
        log_.warn("cannot read " + cfg_path.string());
        return std::nullopt;
    }
    const std::uint64_t new_cfg_hash = fnv1a_str(cfg_raw);

    std::uint64_t new_cache_hash = 0;
    if (!p_path.empty()) {
        std::string cache_raw;
        if (read_text_file(p_path, cache_raw))
            new_cache_hash = fnv1a_str(cache_raw);
    }

    if (cached_rules_.has_value() && cfg_path == last_cfg_path_ && new_cfg_hash == cfg_hash_ &&
        new_cache_hash == cache_hash_) {
        cfg_stamp_ = c_stamp;
        cache_stamp_ = p_stamp;
        return std::nullopt;
    }

    auto parsed = parse_json(cfg_raw);
    if (!parsed.value || !parsed.value->is_object()) {
        log_.warn("cannot parse " + cfg_path.string() + ": " + parsed.error);
        return std::nullopt;
    }

    const Tool actual_tool =
        opts_.config_override.empty() ? hint : detect_config_tool(*parsed.value, cfg_path);
    PresetCache cache;
    if (actual_tool == Tool::HmaOss) {
        std::string warn;
        cache = load_preset_cache(cfg_path, &warn);
        if (!warn.empty())
            log_.warn(warn);
    }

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
    const auto state = error == EPROTONOSUPPORT ? Connection::AbiMismatch : Connection::Unreachable;
    if (connection_ == state)
        return;
    connection_ = state;
    if (state == Connection::AbiMismatch) {
        log_.warn("tosya.ko netlink ABI mismatch (expected v" +
                  std::to_string(KAUX_FAMILY_VERSION) + "); reboot required");
        update_status_prop("[reboot required] tosya.ko ABI mismatch");
    } else {
        log_.warn("tosya netlink family unreachable (errno=" + std::to_string(error) + ")");
        update_status_prop("[waiting] tosya.ko not reachable");
    }
}

bool Syncer::sync_now(std::string_view reason, bool force_refresh,
                      const std::optional<kaux_status>& st_before) {
    if (!st_before) {
        report_status_failure();
        return false;
    }
    if (connection_ != Connection::Reachable) {
        connection_ = Connection::Reachable;
        last_prop_desc_.clear();
        warned_no_config_ = false;
        log_.info("tosya netlink family reachable again");
    }

    if (force_refresh) {
        if (!transport_.refresh()) {
            log_.warn("KAUX_CMD_REFRESH failed (errno=" + std::to_string(transport_.last_errno()) +
                      ")");
            return false;
        }
    }

    const auto disc = discover_active_config(opts_.config_override);
    if (!disc) {
        if (!warned_no_config_) {
            warned_no_config_ = true;
            log_.warn("no readable HMA / HMA-OSS config found yet");
            update_status_prop("[waiting] no HMA config found");
        }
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
        if (!warned_no_users_) {
            warned_no_users_ = true;
            log_.warn("cannot read user list from " + opts_.users_dir.string());
        }
        return false;
    }
    if (warned_no_users_) {
        warned_no_users_ = false;
        log_.info("user list readable again");
    }
    const bool users_changed = (*users_opt != last_users_);

    bool rules_changed = false;
    if (auto fresh = load_rules_if_changed(disc->config_path, disc->tool, rules_changed)) {
        cached_rules_.emplace(std::move(*fresh));
    }
    if (!cached_rules_.has_value())
        return false;

    const bool need_eval =
        !policy_pushed_ || !names_pushed_ || pkg_changed || rules_changed || users_changed;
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

        if (exp.uid_pairs.size() > NetlinkClient::kMaxPairs) {
            log_.error("expanded policy has " + std::to_string(exp.uid_pairs.size()) +
                       " pairs (limit " + std::to_string(NetlinkClient::kMaxPairs) +
                       "); keeping previous policy");
            return false;
        }

        const bool push_pol = !policy_pushed_ || exp.uid_pairs != pushed_pairs_;
        const bool push_nms = !names_pushed_ || exp.dir_names != pushed_names_;

        if (push_pol) {
            if (!transport_.push_policy(exp.uid_pairs, push_nms)) {
                log_.warn("push_policy failed (errno=" + std::to_string(transport_.last_errno()) +
                          ")");
                return false;
            }
            pushed_pairs_ = std::move(exp.uid_pairs);
            policy_pushed_ = true;
        }

        if (push_nms) {
            if (!transport_.push_names(exp.dir_names)) {
                log_.warn("push_names failed (errno=" + std::to_string(transport_.last_errno()) +
                          ")");
                return false;
            }
            pushed_names_ = std::move(exp.dir_names);
            names_pushed_ = true;
        }

        active_callers_ = exp.active_callers;

        if (push_pol || push_nms) {
            log_.info("synced " + std::string(tool_name(cached_rules_->tool())) + " (" +
                      std::string(reason) + "): " + std::to_string(active_callers_) + " callers, " +
                      std::to_string(pushed_pairs_.size()) + " uid pairs, " +
                      std::to_string(pushed_names_.size()) + " dir names");
        }

        // Refresh caller UID map for prioritized APK registration.
        std::set<std::uint32_t> active_apps;
        bool wild = false;
        for (const auto& p : pushed_pairs_) {
            if (p.caller == 0)
                wild = true;
            else
                active_apps.insert(p.caller % kUserUidSpan);
        }
        for (const auto& n : pushed_names_) {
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
        std::string desc = format_status_summary(*current);
        if (!apk_ok)
            desc += " (apk retry pending)";
        update_status_prop(desc);
    } else {
        // Do not leave a previous success visible if the final status read failed.
        report_status_failure();
        // Keep the daemon's retry timer armed until the status can be refreshed.
        return false;
    }
    return apk_ok;
}

bool Syncer::sync_apks() {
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

    std::map<ApkId, ApkEntry> desired;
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

    if (hint_changed) {
        const bool apk_ok = sync_apks();
        apk_retry_pending_ = !apk_ok;
        if (!apk_ok)
            ok = false;
    }
    return ok;
}

std::string Syncer::format_status_summary(const kaux_status& st) const {
    char buf[256];
    (void)std::snprintf(buf, sizeof(buf),
                        "%zu callers, %zu uid / %u dir rules, %u apks, %u guards, "
                        "flags=0x%02x",
                        active_callers_, pushed_pairs_.size(), st.hidden_names, st.apk_inodes,
                        st.hidden_guards, st.flags);
    return health_summary(st) + " " + buf;
}

void Syncer::update_status_prop(const std::string& desc) {
    if (opts_.status_prop_path.empty() || desc == last_prop_desc_)
        return;

    std::string content;
    if (!read_text_file(opts_.status_prop_path, content))
        return;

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

    const std::string tmp = opts_.status_prop_path.string() + ".tmp";
    const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0)
        return;
    const ssize_t w = ::write(fd, updated.data(), updated.size());
    ::close(fd);
    if (std::cmp_equal(w, updated.size()) &&
        ::rename(tmp.c_str(), opts_.status_prop_path.c_str()) == 0) {
        last_prop_desc_ = desc;
    } else {
        (void)::unlink(tmp.c_str());
    }
}

int Syncer::run_once() {
    const auto lock = acquire_instance_lock(LockMode::Once);
    if (lock == LockResult::Failed)
        return 1;
    if (lock == LockResult::Duplicate) {
        // The owner may clear previous-sync while publishing its PID. Only
        // the lock, never the absence of the marker, permits a direct sync.
        pid_t pid = 0;
        std::uint64_t before_seq = 0;
        if (!read_lock_state(lock_fd_, pid, before_seq) || pid == ::getpid() ||
            ::kill(pid, SIGUSR1) != 0) {
            log_.warn("sync.lock is busy and cannot forward the sync request");
            return 1;
        }
        bool done = false;
        for (int i = 0; i < 100; ++i) {
            ::usleep(50000);
            pid_t cur_pid = 0;
            std::uint64_t cur_seq = before_seq;
            if (read_lock_state(lock_fd_, cur_pid, cur_seq) && cur_seq != before_seq) {
                done = true;
                break;
            }
            if (::kill(pid, 0) != 0)
                break;
        }
        std::printf("tosya-sync: signaled running daemon (pid=%lld)%s\n",
                    static_cast<long long>(pid), done ? " -- sync completed" : "");
        return 0;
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
    const auto lock = acquire_instance_lock(LockMode::Daemon);
    if (lock == LockResult::Duplicate || lock == LockResult::Failed) {
        release_instance_lock();
        return lock == LockResult::Duplicate && opts_.quiet ? 0 : 1;
    }

    Watcher watcher;
    if (!watcher.open(opts_.config_override, opts_.packages_xml, opts_.users_dir, opts_.app_root,
                      log_)) {
        release_instance_lock();
        return 1;
    }

    // Only a daemon with a published PID can accept forwarded syncs or retire.
    if (!write_lock_state()) {
        release_instance_lock();
        return 1;
    }
    if (lock == LockResult::Handoff) {
        const auto marker = opts_.state_dir / "previous-sync";
        if (::unlink(marker.c_str()) != 0 && errno != ENOENT)
            log_.warn("cannot clear handoff marker " + marker.string() + ": " +
                      std::strerror(errno));
    }

    if (sync_now("startup", false))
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
        case WatchEvent::Kind::CeUnlocked:
            log_.info("credential storage unlocked; refreshing guards and config");
            ok = sync_now("ce_unlocked", true);
            break;
        case WatchEvent::Kind::Retry:
            ok = sync_now("retry", false);
            break;
        case WatchEvent::Kind::ManualSync:
            ok = sync_now("manual", true);
            ++manual_seq_;
            if (!write_lock_state())
                return 1;
            break;
        case WatchEvent::Kind::Shutdown:
            return 0;
        }

        if (ok)
            watcher.clear_retry();
        else
            watcher.arm_retry();
    }
}

int Syncer::cmd_status() {
    const auto st = transport_.status();
    if (!st) {
        if (transport_.last_errno() == EPROTONOSUPPORT) {
            (void)std::fprintf(
                stderr,
                "tosya-sync: status failed: active tosya.ko ABI mismatch (expected v%u; reboot "
                "required)\n",
                KAUX_FAMILY_VERSION);
        } else {
            (void)std::fprintf(stderr, "tosya-sync: status failed (errno=%d: %s)\n",
                               transport_.last_errno(), std::strerror(transport_.last_errno()));
        }
        return 1;
    }
    std::printf("tosya status (abi=v%u):\n", st->version);
    std::printf("  flags:       0x%02x [%s%s%s%s%s%s%s%s%s%s]\n", st->flags,
                (st->flags & KAUX_F_FIND_USER) ? "FIND_USER " : "",
                (st->flags & KAUX_F_COMMIT_CREDS) ? "COMMIT_CREDS " : "",
                (st->flags & KAUX_F_LOOKUP_FAST) ? "LOOKUP_FAST " : "",
                (st->flags & KAUX_F_D_LOOKUP) ? "D_LOOKUP+RENAME " : "",
                (st->flags & KAUX_F_UNLOCK_INODE) ? "UNLOCK_INODE " : "",
                (st->flags & KAUX_F_EVICT) ? "EVICT " : "",
                (st->flags & KAUX_F_APKS) ? "APKS " : "",
                (st->flags & KAUX_F_APKS_PENDING) ? "APKS_PENDING " : "",
                (st->flags & KAUX_F_HIDDEN) ? "HIDDEN " : "",
                (st->flags & KAUX_F_DIR_COMPAT) ? "DIR_COMPAT" : "");
    std::printf("  dir hiding:  guards=%u names=%u failed=%u updates=%u\n", st->hidden_guards,
                st->hidden_names, st->hidden_failed, st->names_updates);
    std::printf("  uid policy:  updates=%u\n", st->policy_updates);
    std::printf("  apk shadows: inodes=%u offered=%u failed=%u total_failed=%u "
                "updates=%u\n",
                st->apk_inodes, st->apk_offered, st->apk_failed, st->apk_failed_total,
                st->apk_updates);
    std::printf("  last_error:  %d\n", st->last_error);
    std::printf("  health:      %s\n", health_summary(*st).c_str());
    return 0;
}

int Syncer::cmd_explain(std::string_view caller, std::string_view target) {
    const auto disc = discover_active_config(opts_.config_override);
    if (!disc) {
        (void)std::fprintf(stderr, "tosya-sync: no readable HMA config found\n");
        return 1;
    }
    bool pkg_changed = false;
    if (!refresh_packages(pkg_changed))
        return 1;
    bool rules_changed = false;
    auto rs = load_rules_if_changed(disc->config_path, disc->tool, rules_changed);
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
    const auto disc = discover_active_config(opts_.config_override);
    if (!disc) {
        (void)std::fprintf(stderr, "tosya-sync: no readable HMA config found\n");
        return 1;
    }
    bool pkg_changed = false;
    if (!refresh_packages(pkg_changed))
        return 1;
    bool rules_changed = false;
    auto rs = load_rules_if_changed(disc->config_path, disc->tool, rules_changed);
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

[[nodiscard]] bool read_lock_state(int fd, pid_t& pid_out, std::uint64_t& seq_out) {
    char buf[64] = {};
    const ssize_t n = ::pread(fd, buf, sizeof(buf) - 1, 0);
    if (n <= 0)
        return false;
    buf[n] = '\0';
    return parse_lock_state(buf, pid_out, seq_out);
}

}  // namespace tosya_sync
