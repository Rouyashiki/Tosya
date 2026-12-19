// SPDX-License-Identifier: GPL-2.0
#include "syncer.hpp"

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

    bool ping() override { return !error; }
    bool refresh() override { return !error; }
    int last_errno() const override { return error; }
    std::optional<kaux_status> status() override {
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
    bool push_policy(std::span<const PolicyPair>, bool) override { return true; }
    bool push_names(std::span<const HiddenName>) override { return true; }
    bool push_apks(std::span<const ApkEntry> entries) override {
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
    if (!daemon.sync_now("startup") || !check_failure(ENOENT, "not reachable") ||
        !check_failure(EPROTONOSUPPORT, "ABI mismatch") || !check_failure(ENOENT, "not reachable"))
        return false;
    transport.error = 0;
    return daemon.sync_now("recovery") &&
           read_file(opts.status_prop_path).find("[active]") != std::string::npos;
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
}  // namespace

int main(int argc, char** argv) {
    if (argc != 2)
        return 2;
    const std::filesystem::path root(argv[1]);
    SyncOptions opts;
    opts.config_override = root / "config.json";
    opts.packages_xml = root / "packages.xml";
    opts.users_dir = root / "users";
    opts.app_root = root / "app";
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
    report(check_status(opts, log),
           "status tracks connection errors and suppresses duplicate warnings");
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
