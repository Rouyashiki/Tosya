// SPDX-License-Identifier: GPL-2.0
#include "syncer.hpp"

#include <fcntl.h>
#include <sys/file.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>
#include <algorithm>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <fstream>
#include <iterator>

// Only the Linux test executable intercepts the lock file operations.
static std::filesystem::path marker_on_lock;
static std::filesystem::path remove_after_read;
static std::size_t write_limit = SIZE_MAX;
static bool fail_truncate = false;
static bool fail_publish = false;
extern "C" int __real_flock(int fd, int operation);
extern "C" int __wrap_flock(int fd, int operation) {
    if (!marker_on_lock.empty()) {
        std::filesystem::rename(marker_on_lock.parent_path() / "staged", marker_on_lock);
        marker_on_lock.clear();
    }
    return __real_flock(fd, operation);
}

extern "C" ssize_t __real_pread(int fd, void* buf, std::size_t size, off_t off);
extern "C" ssize_t __wrap_pread(int fd, void* buf, std::size_t size, off_t off) {
    const auto n = __real_pread(fd, buf, size, off);
    if (n > 0 && !remove_after_read.empty()) {
        std::filesystem::remove(remove_after_read);
        remove_after_read.clear();
    }
    return n;
}

extern "C" ssize_t __real_pwrite(int fd, const void* buf, std::size_t size, off_t off);
extern "C" ssize_t __wrap_pwrite(int fd, const void* buf, std::size_t size, off_t off) {
    if (write_limit == 0 || (fail_publish && size == 1)) {
        errno = EIO;
        return -1;
    }
    return __real_pwrite(fd, buf, std::min(size, write_limit), off);
}

extern "C" int __real_ftruncate(int fd, off_t size);
extern "C" int __wrap_ftruncate(int fd, off_t size) {
    if (fail_truncate) {
        errno = EIO;
        return -1;
    }
    return __real_ftruncate(fd, size);
}

namespace {
using namespace tosya_sync;

// Keep the same kernel-side records across consecutive Syncer instances.
struct Transport final : TosyaTransport {
    std::map<std::pair<std::uint32_t, std::uint64_t>, std::uint32_t> apks;
    kaux_status st{};
    int error = 0;
    std::filesystem::path request_handoff;
    std::filesystem::path marker_on_status;
    bool stop_after_push = false;
    bool exit_after_push = false;
    bool lose_first_confirmation = false;
    std::size_t deletes = 0;
    std::size_t rule_calls = 0;
    int rule_fail_errno = 0;
    int apk_fail_errno = 0;
    unsigned apk_failures_left = 0;
    std::filesystem::path reject_config_on_apk_failure;
    int operation_errno = 0;
    bool commit_on_error = false;
    int manual_ready_fd = -1;
    int manual_release_fd = -1;
    bool pause_manual = false;
    bool after_refresh = false;
    bool delay_repeat_refresh = false;
    std::size_t refresh_calls = 0;
    std::size_t stop_at_refresh = 0;

    bool ping() override { return !error; }
    bool refresh() override {
        if (delay_repeat_refresh && after_refresh)
            ::usleep(200000);
        after_refresh = true;
        ++refresh_calls;
        if (stop_at_refresh != 0 && refresh_calls >= stop_at_refresh)
            std::raise(SIGTERM);
        return !error;
    }
    int last_errno() const override { return error ? error : operation_errno; }
    std::optional<kaux_status> status() override {
        if (pause_manual && after_refresh) {
            pause_manual = false;
            char token = 'r';
            if (::write(manual_ready_fd, &token, 1) != 1 ||
                ::read(manual_release_fd, &token, 1) != 1)
                ::_exit(90);
        }
        if (!marker_on_status.empty()) {
            std::ofstream(marker_on_status) << "1:1\n";
            marker_on_status.clear();
        }
        if (lose_first_confirmation && st.apk_updates == 1) {
            lose_first_confirmation = false;
            return std::nullopt;
        }
        if (error)
            return std::nullopt;
        return st;
    }
    bool push_rules(const ExpandedPolicy& rules) override {
        ++rule_calls;
        ++st.rules_attempt;
        operation_errno = rule_fail_errno;
        if (rule_fail_errno && !commit_on_error) {
            st.rules_errno = -rule_fail_errno;
            return false;
        }
        st.rules_errno = 0;
        ++st.rules_generation;
        st.package_names = rules.names.size();
        st.package_pairs = rules.name_pairs.size();
        st.uid_pairs = rules.uid_pairs.size();
        st.dir_pairs = st.package_pairs + st.uid_pairs;
        return !rule_fail_errno;
    }
    bool push_apks(std::span<const ApkEntry> entries) override {
        if (apk_failures_left) {
            --apk_failures_left;
            operation_errno = EAGAIN;
            if (!reject_config_on_apk_failure.empty()) {
                std::ofstream(reject_config_on_apk_failure)
                    << R"({"scope":{"test.caller":{"extraAppList":["test.target"]}}})";
                reject_config_on_apk_failure.clear();
                rule_fail_errno = ENOSPC;
            }
            return false;
        }
        if (apk_fail_errno) {
            operation_errno = apk_fail_errno;
            return false;
        }
        for (const auto& e : entries) {
            const auto id = std::pair{e.dev, e.ino};
            if (e.op == KAUX_OP_DEL) {
                ++deletes;
                apks.erase(id);
            } else {
                apks.try_emplace(id, e.uid);
            }
        }
        st.apk_inodes = apks.size();
        st.apk_offered = entries.size();
        ++st.apk_updates;
        if (exit_after_push)
            ::_exit(42);
        if (!request_handoff.empty()) {
            std::ofstream(request_handoff) << "1:1\n";
            request_handoff.clear();
            stop_after_push = true;
        }
        if (stop_after_push) {
            // The event loop consumes SIGTERM after the current sync finishes.
            stop_after_push = false;
            std::raise(SIGTERM);
        }
        return true;
    }
};

std::string read_file(const std::filesystem::path& path) {
    std::ifstream file(path);
    return std::string(std::istreambuf_iterator<char>(file), {});
}

bool check_status(const SyncOptions& opts, Logger& log) {
    Transport transport;
    transport.st.flags = KAUX_F_FIND_USER | KAUX_F_COMMIT_CREDS | KAUX_F_LOOKUP_FAST |
                         KAUX_F_D_LOOKUP | KAUX_F_UNLOCK_INODE | KAUX_F_EVICT;
    Syncer daemon(opts, transport, log);
    const auto check_failure = [&](int error, std::string_view message) {
        transport.error = error;
        if (daemon.sync_now("test") ||
            read_file(opts.status_prop_path).find(message) == std::string::npos)
            return false;
        const auto last_log = read_file(opts.log_path);
        return !daemon.sync_now("retry") && read_file(opts.log_path) == last_log;
    };
    if (!daemon.sync_now("startup") || !check_failure(ENOENT, "unreachable") ||
        !check_failure(EPROTONOSUPPORT, "ABI mismatch") || !check_failure(ENOENT, "unreachable"))
        return false;
    transport.error = 0;
    return daemon.sync_now("recovery") &&
           read_file(opts.status_prop_path).find("kernel✅ sync✅") != std::string::npos;
}

bool check_timeout(SyncOptions opts, Transport& transport, Logger& log) {
    opts.quiet = true;
    opts.handoff_timeout = std::chrono::milliseconds{100};
    const auto snapshot = read_file(opts.state_dir / "sync.lock");
    const auto marker = read_file(opts.state_dir / "previous-sync");
    for (const auto mode : {SyncOptions::StartMode::Handoff, SyncOptions::StartMode::Boot}) {
        opts.start_mode = mode;
        Syncer blocked(opts, transport, log);
        const auto before = read_file(opts.log_path).size();
        const auto start = std::chrono::steady_clock::now();
        if (blocked.run_daemon() != 1 ||
            std::chrono::steady_clock::now() - start < opts.handoff_timeout)
            return false;
        const auto messages = read_file(opts.log_path);
        if (messages.find("timed out waiting for sync.lock", before) == std::string::npos ||
            messages.find("reboot required", before) == std::string::npos ||
            read_file(opts.state_dir / "sync.lock") != snapshot ||
            read_file(opts.state_dir / "previous-sync") != marker)
            return false;
    }
    return true;
}

bool check_watcher_failure(const SyncOptions& opts, Transport& transport, Logger& log) {
    const auto snapshot = read_file(opts.state_dir / "sync.lock");
    const auto marker = read_file(opts.state_dir / "previous-sync");
    // Leave room for the lock but not for all five watcher descriptors.
    struct rlimit original{};
    if (::getrlimit(RLIMIT_NOFILE, &original) != 0)
        return false;
    auto limited = original;
    limited.rlim_cur = 6;
    Syncer failed(opts, transport, log);
    if (::setrlimit(RLIMIT_NOFILE, &limited) != 0)
        return false;
    const int rc = failed.run_daemon();
    if (::setrlimit(RLIMIT_NOFILE, &original) != 0)
        return false;
    auto* probe = std::fopen((opts.state_dir / "sync.lock").c_str(), "r");
    if (!probe)
        return false;
    const bool unlocked = ::flock(::fileno(probe), LOCK_EX | LOCK_NB) == 0;
    std::fclose(probe);
    return rc == 1 && unlocked &&
           read_file(opts.log_path).find("watcher fd init failed") != std::string::npos &&
           read_file(opts.state_dir / "sync.lock") == snapshot &&
           read_file(opts.state_dir / "previous-sync") == marker;
}

bool check_rules_retry(SyncOptions opts, Logger& log) {
    opts.state_dir.clear();
    const auto first = opts.app_root / "retry-first.apk";
    std::ofstream(first) << "apk";
    std::ofstream(opts.packages_xml)
        << "<packages><package name=\"test.caller\" userId=\"10100\"/>"
        << "<package name=\"test.first\" userId=\"10200\" codePath=\"" << first.string()
        << "\"/><package name=\"test.second\" userId=\"10201\"/></packages>";
    const auto config_mtime = std::filesystem::last_write_time(opts.config_override);
    const auto configure = [&](std::string_view name, unsigned padding) {
        std::ofstream(opts.config_override)
            << "{\"scope\":{\"test.caller\":{\"extraAppList\":[\"" << name << "\"]}},\"unused\":\""
            << std::string(padding * 16u, 'x') << "\"}";
        // Exercise filesystems where rapid writes have the same timestamp.
        std::filesystem::last_write_time(opts.config_override, config_mtime);
    };
    configure("test.first", 0);
    Transport transport;
    Syncer daemon(opts, transport, log);
    transport.rule_fail_errno = ENOMEM;
    if (daemon.sync_now("startup") || transport.rule_calls != 1 || transport.st.apk_updates)
        return false;
    transport.rule_fail_errno = 0;
    if (!daemon.sync_now("retry") || transport.rule_calls != 2 || transport.st.apk_updates != 1)
        return false;
    const auto first_generation = transport.st.rules_generation;
    configure("test.second", 1);
    transport.rule_fail_errno = ENOMEM;
    if (daemon.sync_now("config/packages changed") ||
        transport.st.rules_generation != first_generation)
        return false;
    transport.rule_fail_errno = 0;
    if (!daemon.sync_now("retry") || transport.rule_calls != 4)
        return false;
    configure("test.first", 2);
    transport.rule_fail_errno = ENOSPC;
    if (daemon.sync_now("config/packages changed") || transport.rule_calls != 5)
        return false;
    const auto log_before = read_file(opts.log_path);
    if (daemon.sync_now("retry") || transport.rule_calls != 5 ||
        read_file(opts.log_path) != log_before)
        return false;
    if (daemon.sync_now("manual", true) || transport.rule_calls != 6)
        return false;
    configure("test.second", 3);
    transport.rule_fail_errno = 0;
    if (!daemon.sync_now("config/packages changed") || transport.rule_calls != 7)
        return false;
    configure("test.first", 4);
    transport.commit_on_error = true;
    transport.rule_fail_errno = ETIMEDOUT;
    if (daemon.sync_now("config/packages changed") || transport.rule_calls != 8 ||
        read_file(opts.status_prop_path).find("commit unconfirmed") == std::string::npos)
        return false;
    transport.rule_fail_errno = 0;
    if (!daemon.sync_now("retry") || transport.rule_calls != 9)
        return false;
    const auto committed = transport.rule_calls;
    transport.error = ENOENT;
    if (daemon.sync_now("test"))
        return false;
    transport.error = 0;
    if (!daemon.sync_now("retry") || transport.rule_calls != committed)
        return false;
    std::ofstream(opts.config_override) << "{}";
    return true;
}

bool check_apk_retry_with_rejected_rules(SyncOptions opts, Logger& log, bool dropping) {
    opts.state_dir.clear();
    const auto apk = opts.app_root / "independent-retry.apk";
    std::ofstream(apk) << "apk";
    const auto packages = [&](bool with_path) {
        std::ofstream file(opts.packages_xml);
        file << "<packages><package name=\"test.caller\" userId=\"10100\"/>"
             << "<package name=\"test.first\" userId=\"10200\"";
        if (with_path)
            file << " codePath=\"" << apk.string() << "\"";
        file << "/><package name=\"test.second\" userId=\"10201\"/></packages>";
    };
    packages(true);
    std::ofstream(opts.config_override)
        << R"({"scope":{"test.caller":{"extraAppList":["test.first"]}}})";
    Transport transport;
    Syncer daemon(opts, transport, log);
    if (dropping) {
        if (!daemon.sync_now("startup") || transport.apks.size() != 1)
            return false;
        packages(false);
    }
    transport.apk_fail_errno = EAGAIN;
    if (daemon.sync_now("packages changed"))
        return false;
    std::ofstream(opts.config_override)
        << R"({"scope":{"test.caller":{"extraAppList":["test.second"]}}})";
    transport.rule_fail_errno = ENOSPC;
    if (daemon.sync_now("config changed"))
        return false;
    const auto rules = transport.rule_calls;
    transport.apk_fail_errno = 0;
    if (daemon.sync_now("retry") || transport.rule_calls != rules ||
        transport.apks.size() != (dropping ? 0u : 1u))
        return false;
    const auto description = read_file(opts.status_prop_path);
    return description.find("sync❌") != std::string::npos &&
           description.find("rule limit exceeded") != std::string::npos;
}

bool check_apk_replacement_retry(SyncOptions opts, Logger& log, bool change_uid) {
    opts.state_dir.clear();
    const auto first = opts.app_root / "replacement-a.apk";
    const auto second = opts.app_root / "replacement-b.apk";
    std::ofstream(first) << "apk-a";
    std::ofstream(second) << "apk-b";
    const auto packages = [&](const std::filesystem::path& path, unsigned uid) {
        std::ofstream(opts.packages_xml)
            << "<packages><package name=\"test.caller\" userId=\"10100\"/>"
            << "<package name=\"test.target\" userId=\"" << uid << "\" codePath=\"" << path.string()
            << "\"/></packages>";
    };
    packages(first, 10200);
    std::ofstream(opts.config_override) << "{}";
    Transport transport;
    Syncer daemon(opts, transport, log);
    if (!daemon.sync_now("startup") || transport.apks.size() != 1)
        return false;
    const auto old_id = transport.apks.begin()->first;
    // Ensure the package stamp changes even on coarse-timestamp filesystems.
    packages(change_uid ? first : second, change_uid ? 10203 : 10200);
    {
        std::ofstream file(opts.packages_xml, std::ios::app);
        file << "\n ";
    }
    transport.apk_fail_errno = EAGAIN;
    if (daemon.sync_now("packages changed"))
        return false;
    std::ofstream(opts.config_override)
        << R"({"scope":{"test.caller":{"extraAppList":["test.target"]}}})";
    transport.rule_fail_errno = ENOSPC;
    if (daemon.sync_now("config changed"))
        return false;
    const auto rules = transport.rule_calls;
    transport.apk_fail_errno = 0;
    if (daemon.sync_now("retry") || transport.rule_calls != rules || transport.apks.size() != 1)
        return false;
    const auto& [id, uid] = *transport.apks.begin();
    return change_uid ? id == old_id && uid == 10203 : id != old_id && uid == 10200;
}

bool check_apk_retry_timer(SyncOptions opts, Logger& log) {
    opts.state_dir /= "independent-apk-timer";
    const auto apk = opts.app_root / "timer.apk";
    std::ofstream(apk) << "apk";
    std::ofstream(opts.packages_xml)
        << "<packages><package name=\"test.caller\" userId=\"10100\" codePath=\"" << apk.string()
        << "\"/><package name=\"test.target\" userId=\"10200\"/></packages>";
    std::ofstream(opts.config_override) << "{}";
    const pid_t child = ::fork();
    if (child == 0) {
        ::alarm(8);
        Transport transport;
        transport.apk_failures_left = 2;
        transport.reject_config_on_apk_failure = opts.config_override;
        transport.stop_after_push = true;
        Syncer daemon(opts, transport, log);
        const int rc = daemon.run_daemon();
        ::_exit(rc == 0 && transport.rule_calls == 2 && transport.apks.size() == 1 ? 0 : 1);
    }
    int status = 0;
    return child > 0 && ::waitpid(child, &status, 0) == child && WIFEXITED(status) &&
           WEXITSTATUS(status) == 0;
}

bool check_users_retry_recovery(SyncOptions opts, Logger& log) {
    opts.state_dir.clear();
    std::ofstream(opts.packages_xml)
        << R"(<packages><package name="test.caller" userId="10100"/><package name="test.target" userId="10200"/></packages>)";
    std::ofstream(opts.config_override)
        << R"({"scope":{"test.caller":{"extraAppList":["test.target"]}}})";
    Transport transport;
    transport.rule_fail_errno = ENOSPC;
    Syncer daemon(opts, transport, log);
    if (daemon.sync_now("startup") || transport.rule_calls != 1)
        return false;
    std::ofstream(opts.packages_xml)
        << R"(<packages><package name="test.caller" userId="10100"/></packages>)";
    const auto saved_users = opts.users_dir.string() + ".saved";
    std::filesystem::rename(opts.users_dir, saved_users);
    const bool failed = !daemon.sync_now("config/packages changed");
    std::filesystem::rename(saved_users, opts.users_dir);
    transport.rule_fail_errno = 0;
    const bool recovered = daemon.sync_now("retry");
    std::ofstream(opts.config_override) << "{}";
    return failed && recovered && transport.rule_calls == 2 && transport.st.package_pairs == 0;
}

bool check_shared_uid_statistics(SyncOptions opts, Logger& log) {
    opts.state_dir.clear();
    std::ofstream(opts.packages_xml)
        << R"(<packages><package name="test.first" userId="10100"/><package name="test.second" userId="10100"/><package name="test.target" userId="10200"/></packages>)";
    std::ofstream(opts.config_override)
        << R"({"scope":{"test.first":{"extraAppList":["test.target"]}}})";
    Transport transport;
    Syncer daemon(opts, transport, log);
    if (!daemon.sync_now("startup") || transport.rule_calls != 1)
        return false;
    std::ofstream(opts.config_override)
        << R"({"scope":{"test.first":{"extraAppList":["test.target"]},"test.second":{"extraAppList":["test.target"]}}})";
    const bool synced = daemon.sync_now("config/packages changed");
    const auto description = read_file(opts.status_prop_path);
    std::ofstream(opts.config_override) << "{}";
    return synced && transport.rule_calls == 1 &&
           description.find("2 target apps") != std::string::npos;
}

bool check_input_failure(SyncOptions opts, Logger& log) {
    opts.state_dir.clear();
    const std::string initial =
        R"(<packages><package name="test.input" userId="10101"/></packages>)";
    const std::string packages =
        R"(<packages><package name="test.input" userId="10101"/><package name="test.next" userId="10201"/></packages>)";
    const std::string config = R"({"scope":{"test.input":{"extraAppList":["test.next"]}}})";
    std::ofstream(opts.packages_xml) << initial;
    std::ofstream(opts.config_override) << config;
    Transport transport;
    Syncer daemon(opts, transport, log);
    if (!daemon.sync_now("startup") || transport.st.package_pairs != 0)
        return false;
    auto generation = transport.st.rules_generation;
    // The package stamp is consumed before the config error is discovered.
    std::ofstream(opts.packages_xml) << packages;
    std::ofstream(opts.config_override) << "{";
    if (daemon.sync_now("manual") || transport.st.rules_generation != generation ||
        read_file(opts.status_prop_path).find("failed to read config") == std::string::npos)
        return false;
    const auto log_before = read_file(opts.log_path);
    if (daemon.sync_now("retry") || read_file(opts.log_path) != log_before)
        return false;
    std::ofstream(opts.config_override) << config;
    if (!daemon.sync_now("config/packages changed") ||
        transport.st.rules_generation != generation + 1 || transport.st.package_pairs != 1)
        return false;
    generation = transport.st.rules_generation;
    std::ofstream(opts.packages_xml) << "not xml";
    if (daemon.sync_now("manual") || transport.st.rules_generation != generation ||
        read_file(opts.status_prop_path).find("failed to read packages") == std::string::npos)
        return false;
    std::ofstream(opts.packages_xml) << packages;
    if (!daemon.sync_now("config/packages changed"))
        return false;
    generation = transport.st.rules_generation;
    const auto alternate = opts.packages_xml.string() + ".saved";
    std::filesystem::rename(opts.packages_xml, alternate);
    if (daemon.sync_now("manual") || transport.st.rules_generation != generation)
        return false;
    std::filesystem::rename(alternate, opts.packages_xml);
    const bool recovered =
        daemon.sync_now("retry") && transport.st.rules_generation == generation + 1;
    std::ofstream(opts.config_override) << "{}";
    return recovered;
}

bool check_manual_result(SyncOptions opts, Logger& log, bool success, bool legacy) {
    const char* name = success ? "manual-ok" : "manual-failed";
    if (legacy)
        name = "manual-legacy";
    opts.state_dir = opts.state_dir.parent_path() / name;
    std::filesystem::create_directories(opts.state_dir);
    const auto lock = opts.state_dir / "sync.lock";
    std::filesystem::remove(lock);
    std::ofstream(opts.config_override) << "{}";
    const pid_t child = ::fork();
    if (child == 0) {
        if (legacy) {
            sigset_t set;
            sigemptyset(&set);
            sigaddset(&set, SIGUSR1);
            sigprocmask(SIG_BLOCK, &set, nullptr);
            const int fd = ::open(lock.c_str(), O_RDWR | O_CREAT, 0600);
            if (fd < 0 || ::flock(fd, LOCK_EX) != 0)
                ::_exit(2);
            std::ofstream(lock) << ::getpid() << " 0 apks-v1\n";
            int signal = 0;
            sigwait(&set, &signal);
            std::ofstream(lock) << ::getpid() << " 1 apks-v1\n";
            ::sleep(2);
            ::_exit(0);
        }
        Transport transport;
        if (!success)
            transport.error = ENOENT;
        Syncer daemon(opts, transport, log);
        ::_exit(daemon.run_daemon());
    }
    if (child < 0)
        return false;
    const auto prefix = std::to_string(child) + " 0 apks-v1\n";
    bool ready = false;
    for (int i = 0; i < 100; ++i) {
        if (read_file(lock).starts_with(prefix)) {
            ready = true;
            break;
        }
        ::usleep(20000);
    }
    int rc = -1;
    if (ready) {
        Transport unused;
        Syncer once(opts, unused, log);
        rc = once.run_once();
    }
    const auto contents = read_file(lock);
    ::kill(child, legacy ? SIGKILL : SIGTERM);
    int status = 0;
    ::waitpid(child, &status, 0);
    return ready && rc == (success && !legacy ? 0 : 1) &&
           (legacy || (contents.find("result-v2 ") != std::string::npos &&
                       contents.find(success ? " ok\n" : " failed\n") != std::string::npos));
}

bool check_classic_cache(SyncOptions opts, Logger& log) {
    opts.state_dir.clear();
    const auto cache = opts.config_override.parent_path() / "preset_cache_v2.json";
    std::ofstream(opts.config_override) << "{}";
    std::ofstream(opts.packages_xml)
        << R"(<packages><package name="test.caller" userId="10001"/></packages>)";
    std::ofstream(cache) << "{broken";
    Transport transport;
    Syncer daemon(opts, transport, log);
    const bool classic = daemon.sync_now("startup");
    std::ofstream(opts.config_override) << R"({"scope":{"test.caller":{"applyPresets":["test"]}}})";
    const bool oss_rejected = !daemon.sync_now("manual");
    std::ofstream(cache) << "{}";
    const bool recovered = daemon.sync_now("manual");
    std::filesystem::remove(cache);
    std::ofstream(opts.config_override) << "{}";
    return classic && oss_rejected && recovered;
}

bool check_hma_oss_cache_fast_path(SyncOptions opts, Logger& log) {
    opts.state_dir.clear();
    const auto cache_v2 = opts.config_override.parent_path() / "preset_cache_v2.json";
    const auto cache_v1 = opts.config_override.parent_path() / "preset_cache.json";
    const std::string oss_cfg = R"({"scope":{"test.caller":{"applyPresets":["demo"]}}})";
    std::ofstream(opts.config_override) << oss_cfg;
    std::ofstream(cache_v2) << R"({"cache":{"demo":["test.target"]}})";
    std::ofstream(cache_v1) << R"({"cache":{"demo":["test.legacy"]}})";
    std::ofstream(opts.packages_xml)
        << R"(<packages><package name="test.caller" userId="10100"/>)"
        << R"(<package name="test.target" userId="10200"/>)"
        << R"(<package name="test.legacy" userId="10201"/></packages>)";
    Transport transport;
    Syncer daemon(opts, transport, log);
    if (!daemon.sync_now("startup") || transport.st.package_pairs != 1 || transport.rule_calls != 1)
        return false;

    // Overwrite config with invalid JSON of identical size and timestamp.
    // An unchanged HMA-OSS config + preset cache must short-circuit without reading config.
    const auto saved_mtime = std::filesystem::last_write_time(opts.config_override);
    std::ofstream(opts.config_override) << "{" << std::string(oss_cfg.size() - 1u, ' ');
    std::filesystem::last_write_time(opts.config_override, saved_mtime);
    std::ofstream(opts.packages_xml) << R"(<packages><package name="test.caller" userId="10100"/>)"
                                     << R"(<package name="test.target" userId="10200"/>)"
                                     << R"(<package name="test.legacy" userId="10201"/>)"
                                     << R"(<package name="test.extra" userId="10202"/></packages>)";
    const bool short_circuited =
        daemon.sync_now("config/packages changed") && transport.rule_calls == 1;

    // Restore valid config and corrupt preset_cache_v2.json while preset_cache.json stays valid.
    // Sync must fail strictly instead of silently falling back to preset_cache.json.
    std::ofstream(opts.config_override) << oss_cfg;
    std::ofstream(cache_v2) << "{broken";
    const bool no_fallback =
        !daemon.sync_now("manual") &&
        read_file(opts.status_prop_path).find("preset cache") != std::string::npos;

    // Repair preset_cache_v2.json with a new payload and confirm single-pass parsing picks it up.
    std::ofstream(cache_v2) << R"({"cache":{"demo":["test.target","test.extra"]}})";
    const bool updated = daemon.sync_now("manual") && transport.st.package_pairs == 2;
    std::filesystem::remove(cache_v2);
    std::filesystem::remove(cache_v1);
    std::ofstream(opts.config_override) << "{}";
    return short_circuited && no_fallback && updated;
}

bool check_boot_temporary_owner(SyncOptions opts, Logger& log, int stale_pid = 0) {
    opts.state_dir = opts.state_dir.parent_path() / ("boot-temporary-" + std::to_string(stale_pid));
    opts.start_mode = SyncOptions::StartMode::Boot;
    opts.quiet = true;
    opts.handoff_timeout = std::chrono::seconds{2};
    std::filesystem::create_directories(opts.state_dir);
    const auto lock = opts.state_dir / "sync.lock";
    const int owner = ::open(lock.c_str(), O_CREAT | O_RDWR | O_TRUNC, 0600);
    if (owner < 0 || ::flock(owner, LOCK_EX) != 0)
        return false;
    const auto apk = opts.app_root / "boot.apk";
    std::ofstream(apk) << "apk";
    std::ofstream(opts.packages_xml)
        << "<packages><package name=\"test.boot\" userId=\"10100\" codePath=\"" << apk.string()
        << "\"/></packages>";
    std::ofstream(opts.config_override) << "{}";
    const pid_t child = ::fork();
    if (child == 0) {
        if (stale_pid) {
            const pid_t old_pid = stale_pid == 1 ? ::getppid() : ::getpid();
            std::ofstream(lock) << old_pid << " 42 apks-v1\nresult-v2 - pending\n"
                                << "daemon-v1 00000000-0000-0000-0000-000000000000 1\n";
        }
        ::close(owner);
        Transport transport;
        transport.stop_after_push = true;
        Syncer daemon(opts, transport, log);
        ::_exit(daemon.run_daemon());
    }
    ::usleep(150000);
    int status = 0;
    const bool waiting = child > 0 && ::waitpid(child, &status, WNOHANG) == 0;
    ::close(owner);
    if (waiting)
        ::waitpid(child, &status, 0);
    return waiting && WIFEXITED(status) && WEXITSTATUS(status) == 0 &&
           read_file(lock).starts_with(std::to_string(child) + " 0 apks-v1\n");
}

bool check_boot_existing_daemon(SyncOptions opts, Logger& log) {
    opts.state_dir = opts.state_dir.parent_path() / "boot-existing";
    opts.quiet = true;
    opts.handoff_timeout = std::chrono::milliseconds{300};
    std::filesystem::create_directories(opts.state_dir);
    std::ofstream(opts.config_override) << "{}";
    const auto lock = opts.state_dir / "sync.lock";
    const pid_t server = ::fork();
    if (server == 0) {
        Transport transport;
        Syncer daemon(opts, transport, log);
        ::_exit(daemon.run_daemon());
    }
    if (server < 0)
        return false;
    bool published = false;
    for (int i = 0; i < 100; ++i) {
        const auto contents = read_file(lock);
        published = contents.starts_with(std::to_string(server) + " ") &&
                    contents.find("\ndaemon-v1 ") != std::string::npos;
        if (published)
            break;
        ::usleep(20000);
    }
    opts.start_mode = SyncOptions::StartMode::Boot;
    Transport transport;
    Syncer duplicate(opts, transport, log);
    const int result = duplicate.run_daemon();
    ::kill(server, SIGTERM);
    int status = 0;
    ::waitpid(server, &status, 0);
    return published && result == 0 && transport.rule_calls == 0 && WIFEXITED(status) &&
           WEXITSTATUS(status) == 0;
}

bool check_manual_stale_identity(SyncOptions opts, Logger& log) {
    opts.state_dir = opts.state_dir.parent_path() / "manual-stale-identity";
    std::filesystem::create_directories(opts.state_dir);
    const auto lock = opts.state_dir / "sync.lock";
    int ready[2];
    if (::pipe(ready))
        return false;
    const pid_t owner = ::fork();
    if (owner == 0) {
        ::close(ready[0]);
        sigset_t signals;
        ::sigemptyset(&signals);
        ::sigaddset(&signals, SIGUSR1);
        ::sigprocmask(SIG_BLOCK, &signals, nullptr);
        const int fd = ::open(lock.c_str(), O_CREAT | O_RDWR | O_TRUNC, 0600);
        if (fd < 0 || ::flock(fd, LOCK_EX) != 0)
            ::_exit(90);
        std::ofstream(lock) << ::getpid() << " 9 apks-v1\nresult-v2 - pending\n"
                            << "daemon-v1 00000000-0000-0000-0000-000000000000 1\n";
        const char token = 'r';
        if (::write(ready[1], &token, 1) != 1)
            ::_exit(91);
        int signal = 0;
        ::sigwait(&signals, &signal);
        ::_exit(signal == SIGUSR1 ? 42 : 92);
    }
    ::close(ready[1]);
    char token = 0;
    const bool published = owner > 0 && ::read(ready[0], &token, 1) == 1;
    ::close(ready[0]);
    Transport transport;
    Syncer once(opts, transport, log);
    const int result = published ? once.run_once() : 0;
    int status = 0;
    const bool alive = owner > 0 && ::waitpid(owner, &status, WNOHANG) == 0;
    if (alive) {
        ::kill(owner, SIGTERM);
        ::waitpid(owner, &status, 0);
    }
    return published && result == 1 && alive && transport.rule_calls == 0;
}

bool check_manual_overlap(SyncOptions opts, Logger& log, bool timeout_first) {
    opts.state_dir = opts.state_dir.parent_path() /
                     (timeout_first ? "manual-timeout-overlap" : "manual-overlap");
    std::filesystem::create_directories(opts.state_dir);
    const auto lock = opts.state_dir / "sync.lock";
    std::ofstream(opts.config_override) << "{}";
    std::ofstream(opts.packages_xml)
        << R"(<packages><package name="test.caller" userId="10001"/></packages>)";
    int ready[2], release[2];
    if (::pipe(ready) || ::pipe(release))
        return false;
    const pid_t server = ::fork();
    if (server == 0) {
        ::close(ready[0]);
        ::close(release[1]);
        Transport transport;
        transport.pause_manual = true;
        transport.delay_repeat_refresh = true;
        transport.manual_ready_fd = ready[1];
        transport.manual_release_fd = release[0];
        Syncer daemon(opts, transport, log);
        ::_exit(daemon.run_daemon());
    }
    ::close(ready[1]);
    ::close(release[0]);
    if (server < 0)
        return false;
    for (int i = 0; i < 100 && !read_file(lock).starts_with(std::to_string(server) + " "); ++i)
        ::usleep(20000);
    const auto request = [&](std::optional<std::chrono::milliseconds> timeout = std::nullopt) {
        const pid_t child = ::fork();
        if (child == 0) {
            ::close(ready[0]);
            ::close(release[1]);
            SyncOptions once_opts = opts;
            if (timeout)
                once_opts.manual_timeout = *timeout;
            Transport transport;
            Syncer once(once_opts, transport, log);
            ::_exit(once.run_once());
        }
        return child;
    };
    const pid_t first =
        request(timeout_first ? std::optional{std::chrono::milliseconds{200}} : std::nullopt);
    char token = 0;
    const bool blocked = ::read(ready[0], &token, 1) == 1;
    const auto first_request = read_file(opts.state_dir / "manual.request");
    int first_status = 0, second_status = 0, server_status = 0;
    if (timeout_first)
        ::waitpid(first, &first_status, 0);
    // First request already read valid config. Only the second must reject this.
    std::ofstream(opts.config_override) << "{broken";
    const pid_t second = request();
    ::usleep(150000);
    // Multiple wakeups are allowed to coalesce while the first request runs.
    ::kill(server, SIGUSR1);
    ::kill(server, SIGUSR1);
    token = 'g';
    const bool released = ::write(release[1], &token, 1) == 1;
    if (!timeout_first)
        ::waitpid(first, &first_status, 0);
    ::waitpid(second, &second_status, 0);
    const auto second_request = read_file(opts.state_dir / "manual.request");
    const auto completed = read_file(lock);
    const auto id_start = second_request.rfind(' ');
    const bool matching_result =
        id_start != std::string::npos &&
        completed.find("result-v2 " + second_request.substr(id_start + 1, 32) + " failed\n") !=
            std::string::npos;
    ::kill(server, SIGTERM);
    ::waitpid(server, &server_status, 0);
    ::close(ready[0]);
    ::close(release[1]);
    std::ofstream(opts.config_override) << "{}";
    return blocked && released && first_request != second_request && matching_result &&
           completed.starts_with(std::to_string(server) + " 2 apks-v1\n") &&
           WIFEXITED(first_status) && WEXITSTATUS(first_status) == (timeout_first ? 1 : 0) &&
           WIFEXITED(second_status) && WEXITSTATUS(second_status) == 1;
}

enum class Handoff { Direct, Interleaved, LateMarker };

bool check_handoff(SyncOptions opts, Logger& log, Handoff mode) {
    Transport transport;
    const auto first = opts.app_root / "first.apk";
    const auto second = opts.app_root / "second.apk";
    std::ofstream(first) << "first";
    std::ofstream(second) << "second";
    std::ofstream(opts.packages_xml)
        << "<packages><package name=\"test.first\" userId=\"10001\" codePath=\"" << first.string()
        << "\"/><package name=\"test.second\" userId=\"10002\" codePath=\"" << second.string()
        << "\"/></packages>";
    {
        Syncer old(opts, transport, log);
        transport.request_handoff = opts.state_dir / "previous-sync";
        if (old.run_daemon() != 0 || transport.apks.size() != 2)
            return false;
        // The old Syncer still owns the lock until it goes out of scope.
        if (mode == Handoff::Direct) {
            if (!check_timeout(opts, transport, log))
                return false;
            std::puts("PASS a busy handoff times out without consuming the records");
        }
    }
    if (mode == Handoff::LateMarker) {
        // Action starts before the directory swap. By flock time the retiring
        // daemon has left its snapshot in the shared inode and exited.
        marker_on_lock = opts.state_dir / "previous-sync";
        std::filesystem::rename(marker_on_lock, opts.state_dir / "staged");
    } else {
        opts.start_mode = SyncOptions::StartMode::Handoff;
    }
    if (mode == Handoff::Direct) {
        if (!check_watcher_failure(opts, transport, log))
            return false;
        std::puts("PASS watcher initialization failure leaves the handoff available for retry");
    }
    // A standalone sync can acquire the shared lock before the replacement.
    if (mode == Handoff::Interleaved) {
        const auto third = opts.app_root / "third.apk";
        std::ofstream(third) << "third";
        std::ofstream(opts.packages_xml)
            << "<packages><package name=\"test.second\" userId=\"10002\" codePath=\""
            << second.string() << "\"/><package name=\"test.third\" userId=\"10004\" codePath=\""
            << third.string() << "\"/></packages>";
        Syncer once(opts, transport, log);
        if (once.run_once() != 0 || transport.apks.size() != 2 ||
            !std::filesystem::exists(opts.state_dir / "previous-sync"))
            return false;
        std::filesystem::remove(third);
    }
    // One APK disappears and another keeps the inode but changes owner.
    std::filesystem::remove(first);
    std::ofstream(opts.packages_xml)
        << "<packages><package name=\"test.second\" userId=\"10003\" codePath=\"" << second.string()
        << "\"/></packages>";
    Syncer next(opts, transport, log);
    transport.stop_after_push = true;
    return next.run_daemon() == 0 && marker_on_lock.empty() &&
           !std::filesystem::exists(opts.state_dir / "previous-sync") &&
           transport.apks.size() == 1 && transport.apks.begin()->second == 10003;
}

bool check_idle_handoff(SyncOptions opts, Logger& log) {
    Transport transport;
    opts.state_dir = opts.state_dir.parent_path() / "idle-state";
    const auto lock = opts.state_dir / "sync.lock";
    const auto marker = opts.state_dir / "previous-sync";
    const auto apk = opts.app_root / "idle.apk";
    std::ofstream(apk) << "idle";
    std::ofstream(opts.packages_xml)
        << "<packages><package name=\"test.idle\" userId=\"10005\" codePath=\"" << apk.string()
        << "\"/></packages>";
    {
        Syncer once(opts, transport, log);
        if (once.run_once() != 0 || transport.apks.size() != 1 || !read_file(lock).empty())
            return false;
    }
    // A standalone sync finished before staging. The installer saw an idle
    // lock, but changing the UID now needs a DEL for the old owner.
    std::ofstream(marker) << "1:1 idle\n";
    std::ofstream(opts.packages_xml)
        << "<packages><package name=\"test.idle\" userId=\"10006\" codePath=\"" << apk.string()
        << "\"/></packages>";
    {
        Syncer once(opts, transport, log);
        if (once.run_once() != 1 || !read_file(lock).empty() || transport.st.apk_updates != 1)
            return false;
    }
    opts.start_mode = SyncOptions::StartMode::Handoff;
    for (const bool interrupted : {false, true}) {
        // Before END, BATCH has already modified the table but the count
        // still describes the previous, empty table.
        if (interrupted) {
            transport.st.apk_inodes = 0;
            transport.st.flags |= KAUX_F_APKS_PENDING;
        }
        Syncer blocked(opts, transport, log);
        transport.stop_after_push = true;
        if (blocked.run_daemon() != 1 || !read_file(lock).empty() ||
            !std::filesystem::exists(marker) || transport.st.apk_updates != 1)
            return false;
    }
    // A genuinely empty kernel table still permits the idle hot update.
    transport.apks.clear();
    transport.st.flags &= ~KAUX_F_APKS_PENDING;
    Syncer next(opts, transport, log);
    transport.stop_after_push = true;
    return next.run_daemon() == 0 && !std::filesystem::exists(marker) &&
           transport.apks.size() == 1 && transport.apks.begin()->second == 10006;
}

enum class OnceFailure { Busy, Interrupted, ShortWrite, Invalidation };

bool check_once_failure(SyncOptions opts, Logger& log, OnceFailure failure) {
    Transport transport;
    opts.state_dir = opts.state_dir.parent_path() / "once-state";
    std::filesystem::create_directories(opts.state_dir);
    const auto lock = opts.state_dir / "sync.lock";
    const auto marker = opts.state_dir / "previous-sync";
    const std::string snapshot = "apks-v1\n" + std::string(sizeof(std::uint32_t), '\0');
    std::ofstream(lock) << snapshot;
    std::ofstream(marker) << "1:1\n";
    const auto apk = opts.app_root / "once.apk";
    std::ofstream(apk) << "once";
    std::ofstream(opts.packages_xml)
        << "<packages><package name=\"test.once\" userId=\"10007\" codePath=\"" << apk.string()
        << "\"/></packages>";

    if (failure == OnceFailure::Busy) {
        // The replacement clears the marker just after --once reads the
        // binary snapshot instead of a PID. The replacement still owns flock.
        auto* owner = std::fopen(lock.c_str(), "r");
        if (!owner)
            return false;
        const bool locked = ::flock(::fileno(owner), LOCK_EX | LOCK_NB) == 0;
        remove_after_read = marker;
        Syncer once(opts, transport, log);
        const int rc = once.run_once();
        std::fclose(owner);
        return locked && remove_after_read.empty() && rc == 1 && transport.st.apk_updates == 0;
    }

    if (failure == OnceFailure::Interrupted) {
        // Exit after the transport accepts ADD, before run_once can save.
        const pid_t child = ::fork();
        if (child == 0) {
            transport.exit_after_push = true;
            Syncer once(opts, transport, log);
            ::_exit(once.run_once());
        }
        int status = 0;
        if (child < 0 || ::waitpid(child, &status, 0) != child || !WIFEXITED(status) ||
            WEXITSTATUS(status) != 42)
            return false;
    } else {
        // Writing just the magic over the old snapshot can leave the old
        // count and records looking complete even after a failed save.
        write_limit = failure == OnceFailure::Invalidation ? 0 : 8;
        Syncer once(opts, transport, log);
        const int rc = once.run_once();
        write_limit = SIZE_MAX;
        if (rc != 1 || !std::filesystem::exists(marker))
            return false;
        if (failure == OnceFailure::Invalidation)
            return transport.st.apk_updates == 0 && read_file(lock) == snapshot;
        if (transport.st.apk_updates != 1)
            return false;
    }

    const auto updates = transport.st.apk_updates;
    const auto incomplete = read_file(lock);
    {
        Syncer retry(opts, transport, log);
        if (retry.run_once() != 1)
            return false;
    }
    opts.start_mode = SyncOptions::StartMode::Handoff;
    transport.stop_after_push = true;
    Syncer replacement(opts, transport, log);
    return replacement.run_daemon() == 1 && transport.st.apk_updates == updates &&
           std::filesystem::exists(marker) && !incomplete.empty() && read_file(lock) == incomplete;
}

enum class InitialApks { Empty, Existing, Pending, Unavailable };

bool check_late_once(SyncOptions opts, Logger& log, InitialApks initial) {
    Transport transport;
    opts.state_dir = opts.state_dir.parent_path() / "late-once";
    const auto marker = opts.state_dir / "previous-sync";
    const auto lock = opts.state_dir / "sync.lock";
    std::filesystem::create_directories(opts.state_dir);
    std::filesystem::remove(marker);
    std::ofstream{lock};
    const auto apk = opts.app_root / "late.apk";
    std::ofstream(apk) << "late";
    std::ofstream(opts.packages_xml)
        << "<packages><package name=\"test.late\" userId=\"10008\" codePath=\"" << apk.string()
        << "\"/></packages>";
    if (initial == InitialApks::Existing) {
        Syncer first(opts, transport, log);
        if (first.run_once() != 0 || transport.apks.size() != 1 || !read_file(lock).empty())
            return false;
        // The next sync cannot enumerate the records the first one left behind.
        opts.packages_xml = opts.state_dir / "missing.xml";
    } else if (initial == InitialApks::Pending) {
        transport.st.flags |= KAUX_F_APKS_PENDING;
    } else if (initial == InitialApks::Unavailable) {
        transport.error = ENOENT;
    }

    // The directory swap occurs after flock and before the first kernel update.
    transport.marker_on_status = marker;
    Syncer once(opts, transport, log);
    const int rc = once.run_once();
    const auto saved = read_file(lock);
    if (!std::filesystem::exists(marker))
        return false;
    if (initial == InitialApks::Empty)
        return rc == 0 && saved.starts_with("apks-v1\n") &&
               saved.size() == 8 + sizeof(std::uint32_t) + sizeof(kaux_apk_rec);
    return rc == 1 && !saved.starts_with("apks-v1\n");
}

enum class PidFailure { Write, ShortWrite, Truncate, Publish };

bool check_pid_failure(SyncOptions opts, Logger& log, PidFailure failure) {
    Transport transport;
    opts.state_dir = opts.state_dir.parent_path() / "pid-state";
    opts.start_mode = SyncOptions::StartMode::Handoff;
    std::filesystem::create_directories(opts.state_dir);
    const auto lock = opts.state_dir / "sync.lock";
    const auto marker = opts.state_dir / "previous-sync";
    const std::string snapshot = "apks-v1\n" + std::string(sizeof(std::uint32_t), '\0');
    std::ofstream(lock) << snapshot;
    std::ofstream(marker) << "1:1\n";
    const auto apk = opts.app_root / "pid.apk";
    std::ofstream(apk) << "pid";
    std::ofstream(opts.packages_xml)
        << "<packages><package name=\"test.pid\" userId=\"10009\" codePath=\"" << apk.string()
        << "\"/></packages>";
    transport.stop_after_push = true;
    Syncer daemon(opts, transport, log);
    const auto before = read_file(opts.log_path).size();
    if (failure == PidFailure::Write)
        write_limit = 0;
    if (failure == PidFailure::ShortWrite)
        write_limit = 3;
    fail_truncate = failure == PidFailure::Truncate;
    fail_publish = failure == PidFailure::Publish;
    const int rc = daemon.run_daemon();
    write_limit = SIZE_MAX;
    fail_truncate = false;
    fail_publish = false;

    auto* probe = std::fopen(lock.c_str(), "r");
    if (!probe)
        return false;
    const bool unlocked = ::flock(::fileno(probe), LOCK_EX | LOCK_NB) == 0;
    std::fclose(probe);
    const auto contents = read_file(lock);
    return rc == 1 && unlocked && transport.st.apk_updates == 0 && read_file(marker) == "1:1\n" &&
           read_file(opts.log_path).find("reboot required", before) != std::string::npos &&
           (failure == PidFailure::Write ? contents == snapshot : contents.starts_with('!'));
}

bool check_unconfirmed_add(SyncOptions opts, Logger& log) {
    Transport transport;
    const auto apk = opts.app_root / "unchanged.apk";
    std::ofstream(apk) << "unchanged";
    std::ofstream(opts.packages_xml)
        << "<packages><package name=\"test.unchanged\" userId=\"10004\" codePath=\"" << apk.string()
        << "\"/></packages>";
    {
        Syncer old(opts, transport, log);
        transport.lose_first_confirmation = true;
        transport.request_handoff = opts.state_dir / "previous-sync";
        if (old.run_daemon() != 0 || transport.lose_first_confirmation ||
            transport.apks.size() != 1)
            return false;
    }
    opts.start_mode = SyncOptions::StartMode::Handoff;
    transport.stop_after_push = true;
    Syncer next(opts, transport, log);
    return next.run_daemon() == 0 && transport.st.apk_updates == 2 && transport.deletes == 0 &&
           transport.apks.size() == 1 && transport.apks.begin()->second == 10004;
}

bool check_status_prop_formatting(SyncOptions opts, Logger& log) {
    opts.state_dir.clear();
    const auto dir = opts.status_prop_path.parent_path() / "prop-format";
    std::filesystem::create_directories(dir);
    opts.status_prop_path = dir / "module.prop";
    opts.config_override = dir / "hma_oss_config.json";
    std::ofstream(opts.status_prop_path) << "id=tosya\ndescription=default\n";
    std::ofstream(opts.packages_xml)
        << R"(<packages><package name="test.caller" userId="10100"/><package name="test.target" userId="10200"/></packages>)";
    std::ofstream(opts.config_override)
        << R"({"scope":{"test.caller":{"extraAppList":["test.target"]}}})";
    Transport transport;
    transport.st.flags = KAUX_F_FIND_USER | KAUX_F_COMMIT_CREDS | KAUX_F_D_LOOKUP |
                         KAUX_F_UNLOCK_INODE | KAUX_F_EVICT;
    Syncer degraded(opts, transport, log);
    if (!degraded.sync_now("startup"))
        return false;
    const auto deg_desc = read_file(opts.status_prop_path);
    const bool deg_ok =
        deg_desc.find("kernel⚠️ (missing fast lookup)") != std::string::npos &&
        deg_desc.find("sync✅ | HMA: 1 target app, 1 hidden pkg") != std::string::npos;

    transport.st.flags |= KAUX_F_DIR_COMPAT;
    std::ofstream(opts.config_override)
        << R"({"scope":{"test.caller":{"extraAppList":["test.target"],"applyPresets":[]}}})";
    const bool compat_ok = degraded.sync_now("config/packages changed");
    const auto compat_desc = read_file(opts.status_prop_path);
    const bool compat_match =
        compat_desc.find("kernel✅ sync✅ | HMA-OSS: 1 target app, 1 hidden pkg · dir-compat") !=
        std::string::npos;

    transport.st.flags |= KAUX_F_CONFLICT_BLOCKED;
    const bool blocked_ok = degraded.sync_now("manual", true);
    const auto blocked_desc = read_file(opts.status_prop_path);

    // Pure-VFS extreme-inlining mode sets KAUX_F_DIR_COMPAT without KAUX_F_D_LOOKUP
    // or KAUX_F_LOOKUP_FAST; directory updates are covered by VFS callbacks.
    transport.st.flags =
        KAUX_F_FIND_USER | KAUX_F_COMMIT_CREDS | KAUX_F_UNLOCK_INODE | KAUX_F_EVICT;
    const bool missing_dl_ok = degraded.sync_now("manual", true);
    const auto missing_dl_desc = read_file(opts.status_prop_path);
    transport.st.flags |= KAUX_F_DIR_COMPAT;
    const bool pure_vfs_ok = degraded.sync_now("manual", true);
    const auto pure_vfs_desc = read_file(opts.status_prop_path);

    return deg_ok && compat_ok && compat_match && blocked_ok &&
           blocked_desc.find("kernel✅ sync✅ | HMA-OSS: 1 target app, 1 hidden pkg · dir-compat · "
                             "conflict blocked") != std::string::npos &&
           missing_dl_ok &&
           missing_dl_desc.find("kernel⚠️ (missing fast lookup, dir updates)") !=
               std::string::npos &&
           pure_vfs_ok &&
           pure_vfs_desc.find(
               "kernel✅ sync✅ | HMA-OSS: 1 target app, 1 hidden pkg · dir-compat") !=
               std::string::npos;
}

bool check_status_prop_disabled_guard(SyncOptions opts, Logger& log) {
    opts.state_dir.clear();
    const auto dir = opts.status_prop_path.parent_path() / "prop-disabled";
    std::filesystem::create_directories(dir);
    opts.status_prop_path = dir / "module.prop";
    const auto disable = dir / "disable";
    std::ofstream(opts.status_prop_path) << "id=tosya\ndescription=original\n";
    std::ofstream(opts.config_override) << "{}";
    std::ofstream{disable};
    Transport transport;
    transport.st.flags = KAUX_F_FIND_USER | KAUX_F_COMMIT_CREDS | KAUX_F_LOOKUP_FAST |
                         KAUX_F_D_LOOKUP | KAUX_F_UNLOCK_INODE | KAUX_F_EVICT;
    Syncer daemon(opts, transport, log);
    if (!daemon.sync_now("startup") ||
        read_file(opts.status_prop_path).find("description=original") == std::string::npos)
        return false;
    std::filesystem::remove(disable);
    if (!daemon.sync_now("manual", true) ||
        read_file(opts.status_prop_path).find("kernel✅ sync✅") == std::string::npos)
        return false;

    // External overwrites (both in-place and atomic rename, e.g. soft-reboot cleanup)
    // must be refreshed even when the computed status string has not changed.
    std::ofstream(opts.status_prop_path) << "id=tosya\ndescription=disabled⏸️ | external\n";
    if (!daemon.sync_now("manual", true) ||
        read_file(opts.status_prop_path).find("kernel✅ sync✅") == std::string::npos)
        return false;
    const auto ext_tmp = dir / "module.prop.ext";
    std::ofstream(ext_tmp) << "id=tosya\ndescription=disabled⏸️ | replaced inode\n";
    std::filesystem::rename(ext_tmp, opts.status_prop_path);
    return daemon.sync_now("manual", true) &&
           read_file(opts.status_prop_path).find("kernel✅ sync✅") != std::string::npos;
}

bool check_status_prop_startup_and_app_dirs(SyncOptions opts, Logger& log) {
    const auto dir = opts.status_prop_path.parent_path() / "prop-edge";
    std::filesystem::create_directories(dir / "state");
    opts.state_dir = dir / "state";
    opts.status_prop_path = dir / "module.prop";
    opts.app_root = dir / "app";
    std::filesystem::create_directories(opts.app_root);

    // A daemon startup failure before sync_now("startup") must replace 'starting'.
    std::ofstream(opts.status_prop_path) << "id=tosya\ndescription=kernel⏳ sync⏳ | starting\n";
    std::ofstream(opts.state_dir / "previous-sync") << "unavailable\n";
    Transport startup_transport;
    startup_transport.st.flags = KAUX_F_FIND_USER | KAUX_F_COMMIT_CREDS | KAUX_F_LOOKUP_FAST |
                                 KAUX_F_D_LOOKUP | KAUX_F_UNLOCK_INODE | KAUX_F_EVICT;
    Syncer failed_daemon(opts, startup_transport, log);
    if (failed_daemon.run_daemon() == 0)
        return false;
    const auto startup_desc = read_file(opts.status_prop_path);
    if (startup_desc.find("kernel✅ sync❌") == std::string::npos ||
        startup_desc.find("sync daemon startup failed") == std::string::npos)
        return false;

    // Early app-dir APK push failure must refresh module.prop to apk retry pending immediately.
    opts.state_dir.clear();
    std::ofstream(opts.packages_xml)
        << R"(<packages><package name="test.caller" userId="10100"/><package name="test.target" userId="10200"/></packages>)";
    std::ofstream(opts.config_override)
        << R"({"scope":{"test.caller":{"extraAppList":["test.target"]}}})";
    Transport app_transport;
    app_transport.st.flags = startup_transport.st.flags;
    Syncer daemon(opts, app_transport, log);
    if (!daemon.sync_now("startup") ||
        read_file(opts.status_prop_path).find("kernel✅ sync✅") == std::string::npos)
        return false;

    const auto early_pkg_dir = opts.app_root / "~~slotA" / "test.caller-abc";
    std::filesystem::create_directories(early_pkg_dir);
    std::ofstream(early_pkg_dir / "base.apk") << "apk";
    app_transport.apk_fail_errno = EAGAIN;
    if (daemon.handle_app_dirs({"~~slotA"}))
        return false;
    const auto pending_desc = read_file(opts.status_prop_path);
    if (pending_desc.find("kernel✅ sync⏳") == std::string::npos ||
        pending_desc.find("apk retry pending") == std::string::npos)
        return false;

    app_transport.apk_fail_errno = 0;
    return daemon.sync_now("retry") &&
           read_file(opts.status_prop_path).find("kernel✅ sync✅") != std::string::npos &&
           read_file(opts.status_prop_path).find("apk retry pending") == std::string::npos;
}

bool check_storage_dir_watch(SyncOptions opts, Logger& log) {
    const auto dir = opts.status_prop_path.parent_path() / "storage-watch";
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir / "state");
    std::filesystem::create_directories(dir / "media" / "0");
    std::filesystem::create_directories(dir / "bin");
    std::filesystem::create_symlink("/proc/self/exe", dir / "bin/tosya-sync");
    opts.state_dir = dir / "state";
    opts.media_root = dir / "media";
    opts.status_prop_path = dir / "module.prop";
    std::ofstream(opts.status_prop_path) << "id=tosya\ndescription=test\n";
    std::ofstream(opts.config_override) << "{}";

    int ready_pipe[2] = {-1, -1};
    if (::pipe(ready_pipe) != 0)
        return false;

    const pid_t child = ::fork();
    if (child == 0) {
        ::close(ready_pipe[0]);
        ::alarm(8);
        Transport transport;
        transport.st.flags = KAUX_F_FIND_USER | KAUX_F_COMMIT_CREDS | KAUX_F_LOOKUP_FAST |
                             KAUX_F_D_LOOKUP | KAUX_F_UNLOCK_INODE | KAUX_F_EVICT;
        transport.stop_at_refresh = 2;
        // Signal readiness once initial startup status() runs inside run_daemon().
        const auto ready_marker = dir / "ready";
        transport.marker_on_status = ready_marker;
        ::close(ready_pipe[1]);
        Syncer daemon(opts, transport, log);
        const int rc = daemon.run_daemon();
        ::_exit(rc == 0 && transport.refresh_calls == 2 ? 0 : 1);
    }
    ::close(ready_pipe[1]);
    ::close(ready_pipe[0]);
    if (child < 0)
        return false;

    for (int i = 0; i < 100 && !std::filesystem::exists(dir / "ready"); ++i)
        ::usleep(20000);
    if (!std::filesystem::exists(dir / "ready")) {
        ::kill(child, SIGKILL);
        ::waitpid(child, nullptr, 0);
        return false;
    }

    // Unrelated /data/media/0/DCIM directory must not trigger KAUX_CMD_REFRESH.
    std::filesystem::create_directories(opts.media_root / "0" / "DCIM");
    // Late creation of Android + case-variant OBB triggers refresh #1 (after 300ms debounce).
    std::filesystem::create_directories(opts.media_root / "0" / "Android" / "OBB");
    ::usleep(550000);
    // Package-level child creation inside Android/OBB must NOT fire parent watch.
    std::filesystem::create_directories(opts.media_root / "0" / "Android" / "OBB" /
                                        "com.hidden.pkg");
    ::usleep(400000);
    if (::waitpid(child, nullptr, WNOHANG) == child)
        return false;

    // Creating Android/media triggers refresh #2, which raises SIGTERM and exits cleanly.
    std::filesystem::create_directories(opts.media_root / "0" / "Android" / "media");
    int status = 0;
    return ::waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}
}  // namespace

int main(int argc, char** argv) {
    if (argc != 2 || argv[1][0] == '\0' || !std::filesystem::path(argv[1]).is_absolute())
        return 2;
    const std::filesystem::path root(argv[1]);
    SyncOptions opts;
    opts.config_override = root / "config.json";
    opts.packages_xml = root / "packages.xml";
    opts.users_dir = root / "users";
    opts.app_root = root / "app";
    opts.media_root = root / "media";
    opts.state_dir = root / "state";
    opts.log_path = root / "sync.log";
    opts.status_prop_path = root / "module.prop";
    std::filesystem::create_directories(opts.users_dir / "0");
    std::filesystem::create_directories(opts.app_root);
    std::filesystem::create_directories(root / "bin");
    std::filesystem::create_symlink("/proc/self/exe", root / "bin/tosya-sync");
    std::ofstream(opts.config_override) << "{}";
    std::ofstream(opts.packages_xml)
        << "<packages><package name=\"test.app\" userId=\"10000\"/></packages>";
    std::ofstream(opts.status_prop_path) << "description=test\n";
    Logger log;
    log.configure(opts.log_path.string(), false, false);
    bool passed = true;
    const auto report = [&](bool ok, const char* message) {
        std::printf("%s %s\n", ok ? "PASS" : "FAIL", message);
        passed = passed && ok;
    };
    report(check_classic_cache(opts, log), "classic HMA ignores unrelated malformed preset cache");
    report(check_hma_oss_cache_fast_path(opts, log),
           "HMA-OSS short-circuits unchanged config/cache and rejects corrupt v2 cache strictly");
    report(check_boot_temporary_owner(opts, log),
           "boot daemon waits for an unmarked temporary lock owner");
    report(check_boot_temporary_owner(opts, log, 1),
           "boot rejects a stale PID reused by the temporary lock owner");
    report(check_boot_temporary_owner(opts, log, 2),
           "boot rejects a stale PID reused by its own launcher");
    report(check_boot_existing_daemon(opts, log),
           "boot recognizes a daemon with current kernel and process identity");
    report(check_users_retry_recovery(opts, log),
           "user input recovery re-evaluates changed packages after capacity rejection");
    report(check_apk_retry_with_rejected_rules(opts, log, false),
           "pending APK ADD retries while rejected rules remain paused");
    report(check_apk_retry_with_rejected_rules(opts, log, true),
           "pending APK DEL retries while rejected rules remain paused");
    report(check_apk_retry_timer(opts, log),
           "daemon timer completes pending APK work while rule retries are paused");
    report(check_apk_replacement_retry(opts, log, false),
           "APK replacement retains its ADD after DEL fails and new rules are rejected");
    report(check_apk_replacement_retry(opts, log, true),
           "APK UID replacement retains its ADD after DEL fails and new rules are rejected");
    report(check_shared_uid_statistics(opts, log),
           "shared UID caller statistics refresh without a redundant rules upload");
    report(check_manual_stale_identity(opts, log),
           "manual forwarding does not signal a process with stale daemon identity");
    report(check_manual_overlap(opts, log, false),
           "overlapping manual requests cannot share an earlier success");
    report(check_manual_overlap(opts, log, true),
           "timed-out manual completion cannot satisfy the next request");
    report(check_status(opts, log),
           "status tracks connection errors and suppresses duplicate warnings");
    report(check_status_prop_formatting(opts, log),
           "status prop renders kernel warnings, tool name, singular counts, and dir-compat");
    report(check_status_prop_disabled_guard(opts, log),
           "status prop skips updates while disabled, resumes, and refreshes external overrides");
    report(check_status_prop_startup_and_app_dirs(opts, log),
           "status prop reports early daemon startup failure and handle_app_dirs APK retry state");
    report(
        check_storage_dir_watch(opts, log),
        "watcher refreshes guards on late Android/{data,obb,media} creation without child noise");
    report(check_rules_retry(opts, log),
           "rules retry after changes, pause on capacity, recover and reconcile lost ACK");
    report(check_input_failure(opts, log),
           "malformed or missing inputs cannot report cached success");
    report(check_manual_result(opts, log, true, false), "manual result confirms actual success");
    report(check_manual_result(opts, log, false, false), "manual result propagates daemon failure");
    report(check_manual_result(opts, log, true, true), "legacy sequence alone is unconfirmed");
    report(check_handoff(opts, log, Handoff::Direct),
           "daemon handoff reconciles removed APKs and changed UIDs");
    report(check_handoff(opts, log, Handoff::Interleaved),
           "standalone sync preserves the pending handoff");
    report(check_unconfirmed_add(opts, log),
           "unconfirmed ADD retries without deleting an unchanged APK");
    report(check_idle_handoff(opts, log), "idle handoff requires a current, zero kernel APK count");
    report(check_handoff(opts, log, Handoff::LateMarker),
           "Action restores a marker published just before flock");
    report(check_once_failure(opts, log, OnceFailure::Busy),
           "busy --once cannot sync after the marker disappears");
    report(check_once_failure(opts, log, OnceFailure::Interrupted),
           "interrupted --once invalidates the old snapshot");
    report(check_once_failure(opts, log, OnceFailure::ShortWrite),
           "a short write cannot publish a stale snapshot");
    report(check_once_failure(opts, log, OnceFailure::Invalidation),
           "failed invalidation prevents APK changes");
    report(check_late_once(opts, log, InitialApks::Empty),
           "late --once can transfer a clean start");
    report(check_late_once(opts, log, InitialApks::Existing), "late --once preserves unknown APKs");
    report(check_late_once(opts, log, InitialApks::Pending), "late --once rejects a pending count");
    report(check_late_once(opts, log, InitialApks::Unavailable),
           "late --once requires initial status");
    report(check_pid_failure(opts, log, PidFailure::Write), "PID write failure preserves handoff");
    report(check_pid_failure(opts, log, PidFailure::ShortWrite),
           "short PID write stops activation");
    report(check_pid_failure(opts, log, PidFailure::Truncate),
           "failed PID truncate stops activation");
    report(check_pid_failure(opts, log, PidFailure::Publish),
           "failure to publish the first PID byte stops activation");
    return passed ? 0 : 1;
}
