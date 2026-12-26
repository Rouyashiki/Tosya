// SPDX-License-Identifier: GPL-2.0
#include "log.hpp"
#include "netlink.hpp"
#include "syncer.hpp"
#include "viola_guard.hpp"

#include <fcntl.h>
#if defined(__linux__) || defined(__ANDROID__)
#include <sys/prctl.h>
#endif
#include <sys/stat.h>
#include <unistd.h>
#include <array>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <string>
#include <string_view>

namespace {

void print_usage(const char* prog) {
    (void)std::fprintf(stderr,
                       "usage: %s [options] [command]\n"
                       "commands:\n"
                       "  (default)                run background sync daemon\n"
                       "  --once                   sync once and exit\n"
                       "  ping                     check tosya netlink v11 connectivity\n"
                       "  status                   print tosya kernel status\n"
                       "  refresh                  trigger KAUX_CMD_REFRESH\n"
                       "  explain CALLER TARGET    explain one (caller, target) hiding "
                       "decision\n"
                       "  list CALLER              list all packages hidden from CALLER\n"
                       "options:\n"
                       "  --config PATH            override HMA/HMA-OSS config.json path\n"
                       "  --packages PATH          override packages.xml path\n"
                       "  --users-dir PATH         override /data/system/users directory\n"
                       "  --app-root PATH          override /data/app directory\n"
                       "  --state-dir PATH         directory for sync.lock\n"
                       "  --wait-for-handoff       retry a busy lock during hot update\n"
                       "  --boot                   start the daemon after the boot stage\n"
                       "  --log PATH               rotating log file path (256 KiB cap)\n"
                       "  --status-prop PATH       module.prop whose description= is updated\n"
                       "  --quiet                  do not mirror log lines to stderr\n"
                       "  --verbose                enable debug logging\n",
                       prog);
}

[[nodiscard]] bool has_ld_environment() {
    for (char* const* env = ::environ; env && *env; ++env) {
        if (std::strncmp(*env, "LD_", 3) == 0)
            return true;
    }
#if defined(__linux__) || defined(__ANDROID__)
    const int fd = ::open("/proc/self/environ", O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return false;
    std::array<char, 4096> buf{};
    bool at_start = true;
    unsigned matched = 0;
    for (;;) {
        const ssize_t n = ::read(fd, buf.data(), buf.size());
        if (n < 0) {
            if (errno == EINTR)
                continue;
            ::close(fd);
            return false;
        }
        if (n == 0)
            break;
        for (ssize_t i = 0; i < n; ++i) {
            const char c = buf[static_cast<std::size_t>(i)];
            if (c == '\0') {
                at_start = true;
                matched = 0;
                continue;
            }
            if (!at_start)
                continue;
            if ((matched == 0u && c == 'L') || (matched == 1u && c == 'D')) {
                ++matched;
            } else if (matched == 2u && c == '_') {
                ::close(fd);
                return true;
            } else {
                at_start = false;
                matched = 0;
            }
        }
    }
    ::close(fd);
#endif
    return false;
}

}  // namespace

int main(int argc, char** argv) {
    ::umask(022);
#if defined(__linux__) || defined(__ANDROID__)
    if (::geteuid() == 0)
        (void)::prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
#endif
    if (has_ld_environment()) {
        (void)std::fprintf(stderr, "tosya-sync: untrusted LD_* environment rejected\n");
        return 1;
    }

    tosya_sync::SyncOptions opts;
    bool mirror_stderr = true;
    std::string cmd;
    std::string arg1;
    std::string arg2;

    for (int i = 1; i < argc; ++i) {
        const std::string_view a = argv[i];
        auto need_val = [&](const char* flag) -> const char* {
            if (i + 1 >= argc) {
                (void)std::fprintf(stderr, "tosya-sync: missing value for %s\n", flag);
                return nullptr;
            }
            return argv[++i];
        };

        if (a == "--once") {
            opts.once = true;
        } else if (a == "--wait-for-handoff") {
            opts.start_mode = tosya_sync::SyncOptions::StartMode::Handoff;
        } else if (a == "--boot") {
            opts.start_mode = tosya_sync::SyncOptions::StartMode::Boot;
        } else if (a == "--quiet") {
            opts.quiet = true;
            mirror_stderr = false;
        } else if (a == "--verbose") {
            opts.verbose = true;
        } else if (a == "--config") {
            const char* v = need_val("--config");
            if (!v)
                return 2;
            opts.config_override = v;
        } else if (a == "--packages") {
            const char* v = need_val("--packages");
            if (!v)
                return 2;
            opts.packages_xml = v;
        } else if (a == "--users-dir") {
            const char* v = need_val("--users-dir");
            if (!v)
                return 2;
            opts.users_dir = v;
        } else if (a == "--app-root") {
            const char* v = need_val("--app-root");
            if (!v)
                return 2;
            opts.app_root = v;
        } else if (a == "--state-dir") {
            const char* v = need_val("--state-dir");
            if (!v)
                return 2;
            opts.state_dir = v;
        } else if (a == "--log") {
            const char* v = need_val("--log");
            if (!v)
                return 2;
            opts.log_path = v;
        } else if (a == "--status-prop") {
            const char* v = need_val("--status-prop");
            if (!v)
                return 2;
            opts.status_prop_path = v;
        } else if (a == "-h" || a == "--help") {
            print_usage(argc > 0 ? argv[0] : "tosya-sync");
            return 0;
        } else if (a == "ping" || a == "status" || a == "refresh") {
            cmd = std::string(a);
        } else if (a == "explain" || a == "--explain") {
            if (i + 2 >= argc) {
                print_usage(argc > 0 ? argv[0] : "tosya-sync");
                return 2;
            }
            cmd = "explain";
            arg1 = argv[++i];
            arg2 = argv[++i];
        } else if (a == "list" || a == "--list") {
            if (i + 1 >= argc) {
                print_usage(argc > 0 ? argv[0] : "tosya-sync");
                return 2;
            }
            cmd = "list";
            arg1 = argv[++i];
        } else {
            (void)std::fprintf(stderr, "tosya-sync: unknown argument '%s'\n", argv[i]);
            print_usage(argc > 0 ? argv[0] : "tosya-sync");
            return 2;
        }
    }

    tosya_sync::Logger log;
    log.configure(opts.log_path.string(), mirror_stderr, opts.verbose);

    tosya_sync::NetlinkClient nl;
    if (cmd == "ping") {
#if defined(__ANDROID__) && defined(TOSYA_HAS_VIOLA_BUILD)
        std::string reason;
        if (!tosya_sync::verify_module_viola("/data/adb/modules/tosya", true, reason)) {
            (void)std::fprintf(stderr, "tosya-sync: Viola verification failed: %s\n",
                               reason.c_str());
            return 1;
        }
#endif
        if (nl.ping()) {
#if defined(__ANDROID__) && defined(TOSYA_HAS_VIOLA_BUILD)
            const auto st = nl.status();
            if (!st || (st->flags & KAUX_F_VIOLA_VERIFIED) == 0u) {
                (void)std::fprintf(
                    stderr,
                    "tosya-sync: active tosya.ko lacks Viola verification; full reboot required\n");
                return 3;
            }
#endif
            return 0;
        }
        const int err = nl.last_errno();
        return (err == EPROTONOSUPPORT || err == EKEYREJECTED) ? 3 : 1;
    }
    if (cmd == "refresh") {
#if defined(__ANDROID__) && defined(TOSYA_HAS_VIOLA_BUILD)
        std::string reason;
        if (!tosya_sync::verify_module_viola("/data/adb/modules/tosya", true, reason)) {
            (void)std::fprintf(stderr, "tosya-sync: Viola verification failed: %s\n",
                               reason.c_str());
            return 1;
        }
#endif
        if (!nl.refresh()) {
            (void)std::fprintf(stderr, "tosya-sync: refresh failed (errno=%d: %s)\n",
                               nl.last_errno(), std::strerror(nl.last_errno()));
            return 1;
        }
        return 0;
    }

    tosya_sync::Syncer syncer(opts, nl, log);
    if (cmd == "status")
        return syncer.cmd_status();
    if (cmd == "explain")
        return syncer.cmd_explain(arg1, arg2);
    if (cmd == "list")
        return syncer.cmd_list(arg1);
    if (opts.once)
        return syncer.run_once();
    return syncer.run_daemon();
}
