// SPDX-License-Identifier: GPL-2.0
#include "paths.hpp"

#include "packages.hpp"

#include <sys/stat.h>
#include <algorithm>

namespace tosya_sync {
namespace {

struct Candidate {
    std::filesystem::path path;
    Tool tool = Tool::HmaOss;
    int priority = 0;  // higher wins tie
    std::int64_t mtime_sec = 0;
    std::int64_t mtime_nsec = 0;
};

void probe_glob_dir(const std::filesystem::path& parent, std::string_view dir_pattern, Tool tool,
                    int priority, std::vector<Candidate>& out) {
    std::error_code ec;
    for (std::filesystem::directory_iterator it(parent, ec), end; !ec && it != end;
         it.increment(ec)) {
        std::error_code dir_ec;
        if (!it->is_directory(dir_ec) || dir_ec)
            continue;
        if (!leaf_matches(it->path().filename().string(), dir_pattern))
            continue;
        const auto cfg = it->path() / "config.json";
        struct stat st = {};
        if (::stat(cfg.c_str(), &st) == 0 && S_ISREG(st.st_mode)) {
            out.push_back(Candidate{
                .path = cfg,
                .tool = tool,
                .priority = priority,
                .mtime_sec = st.st_mtim.tv_sec,
                .mtime_nsec = st.st_mtim.tv_nsec,
            });
        }
    }
}

void probe_direct_file(const std::filesystem::path& cfg, Tool tool, int priority,
                       std::vector<Candidate>& out) {
    struct stat st = {};
    if (::stat(cfg.c_str(), &st) == 0 && S_ISREG(st.st_mode)) {
        out.push_back(Candidate{
            .path = cfg,
            .tool = tool,
            .priority = priority,
            .mtime_sec = st.st_mtim.tv_sec,
            .mtime_nsec = st.st_mtim.tv_nsec,
        });
    }
}

void add_unique_watch(std::vector<WatchTarget>& list, WatchTarget target) {
    for (auto& existing : list) {
        if (existing.dir == target.dir && existing.is_app_root == target.is_app_root &&
            existing.is_users_dir == target.is_users_dir &&
            existing.is_storage_dir == target.is_storage_dir) {
            existing.is_dir_only = existing.is_dir_only && target.is_dir_only;
            for (auto& pat : target.name_patterns) {
                if (std::ranges::find(existing.name_patterns, pat) == existing.name_patterns.end())
                    existing.name_patterns.push_back(std::move(pat));
            }
            return;
        }
    }
    list.push_back(std::move(target));
}

[[nodiscard]] constexpr char ascii_lower(char c) {
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + ('a' - 'A')) : c;
}

[[nodiscard]] bool eq_ascii_ci(std::string_view a, std::string_view b) {
    if (a.size() != b.size())
        return false;
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (ascii_lower(a[i]) != ascii_lower(b[i]))
            return false;
    }
    return true;
}

}  // namespace

bool leaf_matches(std::string_view name, std::string_view pattern) {
    const std::size_t star = pattern.find('*');
    if (star == std::string_view::npos)
        return name == pattern;
    const std::string_view prefix = pattern.substr(0, star);
    const std::string_view suffix = pattern.substr(star + 1);
    return name.size() >= prefix.size() + suffix.size() && name.starts_with(prefix) &&
           name.ends_with(suffix);
}

bool leaf_matches_ci(std::string_view name, std::string_view pattern) {
    const std::size_t star = pattern.find('*');
    if (star == std::string_view::npos)
        return eq_ascii_ci(name, pattern);
    const std::string_view prefix = pattern.substr(0, star);
    const std::string_view suffix = pattern.substr(star + 1);
    return name.size() >= prefix.size() + suffix.size() &&
           eq_ascii_ci(name.substr(0, prefix.size()), prefix) &&
           eq_ascii_ci(name.substr(name.size() - suffix.size()), suffix);
}

std::optional<DiscoveredConfig> discover_active_config(const std::filesystem::path& override_path) {
    if (!override_path.empty()) {
        struct stat st = {};
        if (::stat(override_path.c_str(), &st) != 0 || !S_ISREG(st.st_mode))
            return std::nullopt;
        const Tool t =
            override_path.parent_path().filename().string().starts_with("hide_my_applist_")
                ? Tool::HmaOss
                : Tool::Hma;
        return DiscoveredConfig{.config_path = override_path, .tool = t};
    }

    std::vector<Candidate> found;
    probe_glob_dir("/data/misc", "hide_my_applist_*", Tool::HmaOss, 3, found);
    probe_glob_dir("/data/system", "hide_my_applist_*", Tool::HmaOss, 2, found);
    probe_direct_file("/data/user/0/com.tsng.hidemyapplist/files/config.json", Tool::Hma, 1, found);
    if (found.empty()) {
        probe_direct_file("/data/data/com.tsng.hidemyapplist/files/config.json", Tool::Hma, 1,
                          found);
    }
    if (found.empty())
        return std::nullopt;

    // Prefer the most recently modified valid config, breaking ties by priority.
    std::ranges::sort(found, [](const Candidate& a, const Candidate& b) {
        if (a.mtime_sec != b.mtime_sec)
            return a.mtime_sec > b.mtime_sec;
        if (a.mtime_nsec != b.mtime_nsec)
            return a.mtime_nsec > b.mtime_nsec;
        if (a.priority != b.priority)
            return a.priority > b.priority;
        return a.path.string() < b.path.string();
    });
    return DiscoveredConfig{.config_path = found.front().path, .tool = found.front().tool};
}

std::vector<WatchTarget> build_watch_targets(const std::filesystem::path& override_config,
                                             const std::filesystem::path& packages_xml,
                                             const std::filesystem::path& users_dir,
                                             const std::filesystem::path& app_root,
                                             const std::filesystem::path& media_root) {
    std::vector<WatchTarget> out;
    const std::vector<std::string> cfg_names = {
        "config.json",
        "preset_cache_v2.json",
        "preset_cache.json",
    };

    if (!override_config.empty()) {
        add_unique_watch(out, WatchTarget{
                                  .dir = override_config.parent_path(),
                                  .name_patterns = {override_config.filename().string(),
                                                    "preset_cache_v2.json", "preset_cache.json"},
                              });
    } else {
        // Watch DE roots so newly created hide_my_applist_* directories are
        // noticed.
        add_unique_watch(out, WatchTarget{
                                  .dir = "/data/misc",
                                  .name_patterns = {"hide_my_applist_*"},
                                  .is_dir_only = true,
                              });
        add_unique_watch(out, WatchTarget{
                                  .dir = "/data/system",
                                  .name_patterns = {"hide_my_applist_*"},
                                  .is_dir_only = true,
                              });

        // Watch every existing HMA-OSS config directory.
        for (const auto& parent :
             {std::filesystem::path("/data/misc"), std::filesystem::path("/data/system")}) {
            std::error_code ec;
            for (std::filesystem::directory_iterator it(parent, ec), end; !ec && it != end;
                 it.increment(ec)) {
                std::error_code dir_ec;
                if (!it->is_directory(dir_ec) || dir_ec)
                    continue;
                if (leaf_matches(it->path().filename().string(), "hide_my_applist_*")) {
                    add_unique_watch(out, WatchTarget{
                                              .dir = it->path(),
                                              .name_patterns = cfg_names,
                                          });
                }
            }
        }

        // Watch classic HMA directory if present (CE storage).
        const std::filesystem::path hma_dir("/data/user/0/com.tsng.hidemyapplist/files");
        const std::filesystem::path hma_alt("/data/data/com.tsng.hidemyapplist/files");
        std::error_code ec;
        if (std::filesystem::is_directory(hma_dir, ec) && !ec) {
            add_unique_watch(out, WatchTarget{
                                      .dir = hma_dir,
                                      .name_patterns = {"config.json"},
                                  });
        } else if (ec.clear(), std::filesystem::is_directory(hma_alt, ec) && !ec) {
            add_unique_watch(out, WatchTarget{
                                      .dir = hma_alt,
                                      .name_patterns = {"config.json"},
                                  });
        }
    }

    // Watch packages.xml parent directory (exact filename filter).
    if (!packages_xml.empty() && packages_xml.has_parent_path()) {
        add_unique_watch(out, WatchTarget{
                                  .dir = packages_xml.parent_path(),
                                  .name_patterns = {packages_xml.filename().string()},
                              });
    }

    // Watch /data/system/users for numeric user directory creation/deletion only
    // (ignores frequent 0.xml / userlist.xml writes).
    if (!users_dir.empty()) {
        add_unique_watch(out, WatchTarget{
                                  .dir = users_dir,
                                  .name_patterns = {},
                                  .is_dir_only = true,
                                  .is_users_dir = true,
                              });
    }

    // Watch /data/app for "~~*" install directory creation/removal.
    if (!app_root.empty()) {
        add_unique_watch(out, WatchTarget{
                                  .dir = app_root,
                                  .name_patterns = {},
                                  .is_dir_only = true,
                                  .is_app_root = true,
                              });
    }

    // Watch /data/media, /data/media/<uid>, and /data/media/<uid>/Android so
    // late creation or deletion/recreation of Android/{data,obb,media} parents
    // triggers KAUX_CMD_REFRESH immediately without package-subdir event noise.
    if (!media_root.empty()) {
        add_unique_watch(out, WatchTarget{
                                  .dir = media_root,
                                  .name_patterns = {},
                                  .is_dir_only = true,
                                  .is_storage_dir = true,
                              });
        std::vector<std::uint32_t> uids;
        if (!users_dir.empty()) {
            if (auto listed = list_android_users(users_dir))
                uids = std::move(*listed);
        }
        std::error_code ec;
        for (std::filesystem::directory_iterator it(media_root, ec), end; !ec && it != end;
             it.increment(ec)) {
            std::error_code dir_ec;
            if (!it->is_directory(dir_ec) || dir_ec)
                continue;
            if (const auto uid = parse_user_id(it->path().filename().string())) {
                if (std::ranges::find(uids, *uid) == uids.end())
                    uids.push_back(*uid);
            }
        }
        if (uids.empty())
            uids.push_back(0u);
        for (const auto uid : uids) {
            const auto user_media = media_root / std::to_string(uid);
            add_unique_watch(out, WatchTarget{
                                      .dir = user_media,
                                      .name_patterns = {"Android"},
                                      .is_dir_only = true,
                                      .is_storage_dir = true,
                                  });
            std::filesystem::path android_dir = user_media / "Android";
            std::error_code android_ec;
            if (!std::filesystem::is_directory(android_dir, android_ec) || android_ec) {
                std::error_code scan_ec;
                for (std::filesystem::directory_iterator it(user_media, scan_ec), end;
                     !scan_ec && it != end; it.increment(scan_ec)) {
                    std::error_code sub_ec;
                    if (it->is_directory(sub_ec) && !sub_ec &&
                        eq_ascii_ci(it->path().filename().string(), "Android")) {
                        android_dir = it->path();
                        break;
                    }
                }
            }
            add_unique_watch(out, WatchTarget{
                                      .dir = std::move(android_dir),
                                      .name_patterns = {"data", "obb", "media"},
                                      .is_dir_only = true,
                                      .is_storage_dir = true,
                                  });
        }
    }

    return out;
}

}  // namespace tosya_sync
