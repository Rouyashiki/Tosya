// SPDX-License-Identifier: GPL-2.0
#include "rules.hpp"

#include <array>
#include <cerrno>
#include <cstdio>
#include <set>
#include <sstream>

using namespace tosya_sync;

namespace {
bool report_scale() {
    PackageDb::Map packages;
    std::ostringstream config;
    config << R"({"scope":{)";
    for (unsigned i = 0; i < 84; ++i)
        packages.emplace("target.p" + std::to_string(i),
                         PackageInfo{.uid = 12000 + i, .system = false, .code_dir = {}});
    packages.emplace("target.system", PackageInfo{.uid = 1000, .system = false, .code_dir = {}});
    for (unsigned i = 0; i < 102; ++i) {
        const auto caller = "caller.p" + std::to_string(i);
        packages.emplace(caller, PackageInfo{.uid = 10000 + i, .system = false, .code_dir = {}});
        if (i)
            config << ',';
        config << '"' << caller << R"(":{"extraAppList":[)";
        bool first = true;
        for (unsigned j = 0; j < 84; ++j) {
            if ((j + 84 - i % 24) % 84 < 3)
                continue;
            if (!first)
                config << ',';
            first = false;
            config << '"' << "target.p" << j << '"';
        }
        if (i < 101)
            config << R"(,"target.system")";
        config << "]}";
    }
    config << "}}";
    auto parsed = parse_json(config.str());
    if (!parsed.value)
        return false;
    RuleSet rules(Tool::Hma, std::move(*parsed.value), {});
    PackageDb db;
    db.reset(std::move(packages), 1);
    const std::array<std::uint32_t, 3> users{0, 10, 999};
    const auto result = rules.expand(db, users);
    if (result.error || result.active_callers != 102 || result.names.size() != 85 ||
        result.name_pairs.size() != 8363 || result.uid_pairs.size() != 24786)
        return false;
    std::map<std::uint32_t, std::vector<std::uint32_t>> targets;
    for (const auto& pair : result.uid_pairs)
        targets[pair.caller].push_back(pair.target);
    std::set<std::vector<std::uint32_t>> groups;
    for (const auto& [_, list] : targets)
        groups.insert(list);
    for (const auto& pair : result.name_pairs)
        if (pair.name_id == 0 || pair.name_id > result.names.size())
            return false;
    return groups.size() == 24;
}

ExpandedPolicy dense(unsigned callers, unsigned targets, bool shared_uid,
                     std::span<const std::uint32_t> users) {
    PackageDb::Map packages;
    std::ostringstream config;
    config << R"({"templates":{"all":{"appList":[)";
    for (unsigned j = 0; j < targets; ++j) {
        const auto target = "target.p" + std::to_string(j);
        packages.emplace(
            target,
            PackageInfo{.uid = 12000 + (shared_uid ? 0 : j), .system = false, .code_dir = {}});
        if (j)
            config << ',';
        config << '"' << target << '"';
    }
    config << R"(]}},"scope":{)";
    for (unsigned i = 0; i < callers; ++i) {
        const auto caller = "caller.p" + std::to_string(i);
        packages.emplace(caller, PackageInfo{.uid = 10000 + i, .system = false, .code_dir = {}});
        if (i)
            config << ',';
        config << '"' << caller << R"(":{"applyTemplates":["all"]})";
    }
    config << "}}";
    auto parsed = parse_json(config.str());
    if (!parsed.value) {
        ExpandedPolicy failed;
        failed.error = EINVAL;
        return failed;
    }
    RuleSet rules(Tool::Hma, std::move(*parsed.value), {});
    PackageDb db;
    db.reset(std::move(packages), 1);
    return rules.expand(db, users);
}

bool data_app_name_flags() {
    PackageDb::Map packages;
    packages.emplace(
        "caller.app",
        PackageInfo{.uid = 10100, .system = false, .code_dir = "/data/app/~~c==/caller.app-1=="});
    packages.emplace(
        "target.userapp",
        PackageInfo{
            .uid = 10200, .system = false, .code_dir = "/data/app/~~a==/target.userapp-1=="});
    packages.emplace(
        "target.sysupd",
        PackageInfo{.uid = 10201, .system = true, .code_dir = "/data/app/~~b==/target.sysupd-1=="});
    packages.emplace(
        "target.sysrom",
        PackageInfo{.uid = 10202, .system = true, .code_dir = "/system/priv-app/SysRom"});
    packages.emplace("target.nodir", PackageInfo{.uid = 10203, .system = false, .code_dir = {}});
    auto parsed = parse_json(
        R"({"scope":{"caller.app":{"extraAppList":["target.userapp","target.sysupd","target.sysrom","target.nodir"]}}})");
    if (!parsed.value)
        return false;
    RuleSet rules(Tool::Hma, std::move(*parsed.value), {});
    PackageDb db;
    db.reset(std::move(packages), 1);
    const std::array<std::uint32_t, 1> users{0};
    const auto res = rules.expand(db, users);
    if (res.error || res.names.size() != 4 || res.name_flags.size() != 4)
        return false;
    std::map<std::string, std::uint16_t> by_name;
    for (std::size_t i = 0; i < res.names.size(); ++i)
        by_name.emplace(res.names[i], res.name_flags[i]);
    return by_name["target.userapp"] == KAUX_NAME_F_DATA_APP &&
           by_name["target.sysupd"] == KAUX_NAME_F_DATA_APP && by_name["target.sysrom"] == 0u &&
           by_name["target.nodir"] == 0u;
}
}  // namespace

int main() {
    bool passed = true;
    const auto check = [&](bool ok, const char* label) {
        std::printf("%s %s\n", ok ? "PASS" : "FAIL", label);
        passed &= ok;
    };
    check(report_scale(), "report fixture expands 8363 package and 24786 UID pairs with 85 names");
    check(data_app_name_flags(), "/data/app/ code_dir sets KAUX_NAME_F_DATA_APP flag accurately");
    const std::array<std::uint32_t, 1> one{0};
    const std::array<std::uint32_t, 3> repeated{0, 10, 10};
    for (const auto& [callers, targets] :
         {std::pair{32u, 256u}, {1u, 8193u}, {128u, 256u}, {256u, 256u}}) {
        const auto result = dense(callers, targets, false, one);
        check(!result.error && result.name_pairs.size() == callers * targets &&
                  result.names.size() == targets,
              "name dictionary and relations grow independently");
    }
    check(dense(256, 257, false, one).error == E2BIG, "package relation overflow is bounded");
    check(dense(256, 256, false, repeated).error == E2BIG, "UID relation overflow is bounded");
    const auto dedup = dense(2, 5, true, repeated);
    check(!dedup.error && dedup.names.size() == 5 && dedup.name_pairs.size() == 10 &&
              dedup.uid_pairs.size() == 4,
          "shared UIDs and repeated users are deduplicated");
    const std::array<std::uint32_t, 1> huge{UINT32_MAX};
    check(dense(1, 1, false, huge).error == EOVERFLOW, "UID multiplication cannot wrap");
    return passed ? 0 : 1;
}
