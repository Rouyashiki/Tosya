// SPDX-License-Identifier: GPL-2.0
#pragma once

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "log.hpp"
#include "netlink.hpp"
#include "packages.hpp"
#include "rules.hpp"

namespace tosya_sync {

struct SyncOptions {
    enum class StartMode : std::uint8_t { Normal, Handoff, Boot };
    std::filesystem::path config_override;
    std::filesystem::path packages_xml = kDefaultPackagesXml;
    std::filesystem::path users_dir = kDefaultUsersDir;
    std::filesystem::path app_root = "/data/app";
    std::filesystem::path state_dir = "/data/adb/modules/tosya/state";
    std::filesystem::path log_path;
    std::filesystem::path status_prop_path;
    bool once = false;
    StartMode start_mode = StartMode::Normal;
    std::chrono::milliseconds handoff_timeout = std::chrono::seconds{30};
    bool quiet = false;
    bool verbose = false;
};

struct FileStamp {
    std::int64_t mtime_sec = 0;
    std::int64_t mtime_nsec = 0;
    std::uint64_t size = 0;
    std::uint64_t ino = 0;

    [[nodiscard]] bool operator==(const FileStamp& o) const = default;
};

class Syncer {
public:
    Syncer(SyncOptions opts, TosyaTransport& transport, Logger& log);
    ~Syncer();

    Syncer(const Syncer&) = delete;
    Syncer& operator=(const Syncer&) = delete;
    Syncer(Syncer&&) = delete;
    Syncer& operator=(Syncer&&) = delete;

    [[nodiscard]] bool sync_now(std::string_view reason, bool force_refresh = false);
    [[nodiscard]] bool handle_app_dirs(const std::vector<std::string>& dirs);
    [[nodiscard]] int run_once();
    [[nodiscard]] int run_daemon();

    [[nodiscard]] int cmd_explain(std::string_view caller, std::string_view target);
    [[nodiscard]] int cmd_list(std::string_view caller);
    [[nodiscard]] int cmd_status();

private:
    enum class LockMode : std::uint8_t { Daemon, Once };
    enum class LockResult : std::uint8_t { Ready, Handoff, Duplicate, Failed };
    enum class Connection : std::uint8_t { Reachable, Unreachable, AbiMismatch };
    using ApkId = std::pair<std::uint32_t, std::uint64_t>;
    enum class ApkPhase : std::uint8_t { Confirmed, Adding, Dropping, Restored };
    struct PublishedApk {
        ApkEntry entry;
        ApkPhase phase = ApkPhase::Adding;
    };

    [[nodiscard]] LockResult acquire_instance_lock(LockMode mode);
    void release_instance_lock();
    [[nodiscard]] bool refresh_packages(bool& changed_out);
    [[nodiscard]] std::optional<RuleSet> load_rules_if_changed(
        const std::filesystem::path& cfg_path, Tool hint, bool& changed_out);
    [[nodiscard]] bool sync_now(std::string_view reason, bool force_refresh,
                                const std::optional<kaux_status>& st_before);
    [[nodiscard]] bool sync_apks();
    [[nodiscard]] bool save_apk_handoff(bool complete = true) const;
    [[nodiscard]] bool restore_apk_handoff();
    [[nodiscard]] bool write_lock_state() const;
    void report_status_failure();
    void update_status_prop(const std::string& desc);
    [[nodiscard]] std::string format_status_summary(const kaux_status& st) const;

    SyncOptions opts_;
    TosyaTransport& transport_;
    Logger& log_;
    int lock_fd_ = -1;
    std::uint64_t manual_seq_ = 0;

    std::vector<std::uint8_t> xml_buf_;
    PackageDb pkg_db_;
    std::optional<FileStamp> pkg_stamp_;
    std::uint64_t pkg_digest_ = 0;

    std::filesystem::path last_cfg_path_;
    std::optional<FileStamp> cfg_stamp_;
    std::optional<FileStamp> cache_stamp_;
    std::uint64_t cfg_hash_ = 0;
    std::uint64_t cache_hash_ = 0;
    std::optional<RuleSet> cached_rules_;
    std::vector<std::uint32_t> last_users_;

    bool policy_pushed_ = false;
    bool names_pushed_ = false;
    bool apks_synced_ = false;
    bool apk_retry_pending_ = false;
    bool warned_no_config_ = false;
    bool warned_no_users_ = false;
    Connection connection_ = Connection::Reachable;
    std::set<std::string, std::less<>> warned_missing_presets_;

    std::vector<PolicyPair> pushed_pairs_;
    std::vector<HiddenName> pushed_names_;
    std::size_t active_callers_ = 0;

    std::map<std::string, std::uint32_t, std::less<>> caller_uids_;
    std::map<std::string, std::string, std::less<>> early_code_dirs_;
    std::map<ApkId, PublishedApk> published_apks_;

    std::string last_prop_desc_;
};

}  // namespace tosya_sync
