// SPDX-License-Identifier: GPL-2.0
#include "viola_guard.hpp"

#ifdef TOSYA_HAS_VIOLA_BUILD
#include <viola_build.h>
#include "viola.h"

#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string_view>
#include <utility>
#include <vector>

namespace tosya_sync {
namespace {

class UniqueFd {
public:
    UniqueFd() = default;
    explicit UniqueFd(int fd) noexcept : fd_(fd) {}
    ~UniqueFd() { reset(); }

    UniqueFd(const UniqueFd&) = delete;
    UniqueFd& operator=(const UniqueFd&) = delete;

    UniqueFd(UniqueFd&& other) noexcept : fd_(other.fd_) { other.fd_ = -1; }
    UniqueFd& operator=(UniqueFd&& other) noexcept {
        if (this != &other) {
            reset();
            fd_ = other.fd_;
            other.fd_ = -1;
        }
        return *this;
    }

    [[nodiscard]] int get() const noexcept { return fd_; }
    [[nodiscard]] int release() noexcept {
        const int cur = fd_;
        fd_ = -1;
        return cur;
    }
    void reset(int next = -1) noexcept {
        if (fd_ >= 0)
            ::close(fd_);
        fd_ = next;
    }

private:
    int fd_ = -1;
};

[[nodiscard]] bool trusted_dir_stat(const struct stat& st, bool allow_system_data) {
    if (!S_ISDIR(st.st_mode) || (st.st_mode & S_IWOTH) != 0)
        return false;
    if (st.st_uid == 0 && (st.st_mode & S_IWGRP) == 0)
        return true;
    return allow_system_data && st.st_uid == 1000 && st.st_gid == 1000;
}

[[nodiscard]] UniqueFd open_module_dir_nofollow(std::string_view path, bool enforce_ownership) {
    if (path.empty() || path.front() != '/' || path.size() >= 4096u)
        return {};
    UniqueFd fd(::open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    if (fd.get() < 0)
        return {};

    std::size_t pos = 0;
    unsigned depth = 0;
    while (pos < path.size()) {
        while (pos < path.size() && path[pos] == '/')
            ++pos;
        if (pos >= path.size())
            break;
        std::size_t end = path.find('/', pos);
        if (end == std::string_view::npos)
            end = path.size();
        const std::string_view part = path.substr(pos, end - pos);
        pos = end;

        if (part == "." || part == ".." || part.size() >= 256u)
            return {};
        std::array<char, 256> name{};
        std::memcpy(name.data(), part.data(), part.size());
        name[part.size()] = '\0';

        UniqueFd next(
            ::openat(fd.get(), name.data(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
        if (next.get() < 0)
            return {};
        if (enforce_ownership) {
            struct stat st = {};
            const bool allow_data = (depth == 0u && part == "data");
            if (::fstat(next.get(), &st) != 0 || !trusted_dir_stat(st, allow_data))
                return {};
        }
        fd = std::move(next);
        ++depth;
    }
    return fd;
}

[[nodiscard]] UniqueFd open_relative_regular(int dir_fd, std::string_view relative) {
    if (relative.empty() || relative.front() == '/' || relative.size() >= 256u)
        return {};
    UniqueFd fd(::fcntl(dir_fd, F_DUPFD_CLOEXEC, 3));
    if (fd.get() < 0)
        return {};

    std::size_t pos = 0;
    while (pos < relative.size()) {
        std::size_t slash = relative.find('/', pos);
        const bool is_dir = (slash != std::string_view::npos);
        if (!is_dir)
            slash = relative.size();
        const std::string_view part = relative.substr(pos, slash - pos);
        if (part.empty() || part == "." || part == "..")
            return {};
        std::array<char, 256> name{};
        std::memcpy(name.data(), part.data(), part.size());
        name[part.size()] = '\0';

        UniqueFd next(
            ::openat(fd.get(), name.data(),
                     O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK | (is_dir ? O_DIRECTORY : 0)));
        if (next.get() < 0)
            return {};
        fd = std::move(next);
        pos = is_dir ? slash + 1u : relative.size();
    }

    struct stat st = {};
    if (::fstat(fd.get(), &st) != 0 || !S_ISREG(st.st_mode))
        return {};
    return fd;
}

[[nodiscard]] bool read_exact_fd(int fd, void* dst, std::size_t len) {
    auto* out = static_cast<std::uint8_t*>(dst);
    std::size_t done = 0;
    while (done < len) {
        const ssize_t n = ::pread(fd, out + done, len - done, static_cast<off_t>(done));
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return false;
        done += static_cast<std::size_t>(n);
    }
    std::uint8_t extra = 0;
    ssize_t n = 0;
    do {
        n = ::pread(fd, &extra, 1, static_cast<off_t>(len));
    } while (n < 0 && errno == EINTR);
    return n == 0;
}

[[nodiscard]] bool read_bounded_rel(int dir_fd, std::string_view rel,
                                    std::vector<std::uint8_t>& out, std::size_t cap) {
    const UniqueFd fd = open_relative_regular(dir_fd, rel);
    if (fd.get() < 0)
        return false;
    struct stat st = {};
    if (::fstat(fd.get(), &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
        std::cmp_greater(st.st_size, cap)) {
        return false;
    }
    out.resize(static_cast<std::size_t>(st.st_size));
    return read_exact_fd(fd.get(), out.data(), out.size());
}

[[nodiscard]] bool catalog_covers(const viola_manifest_view& catalog, std::string_view rel) {
    for (unsigned i = 0; i < catalog.entry_count; ++i) {
        viola_entry entry{};
        std::array<char, 128> expected{};
        if (viola_entry_at(&catalog, i, &entry) == 0 &&
            viola_entry_path(&entry, expected.data(), expected.size()) == 0 &&
            rel == expected.data()) {
            return true;
        }
    }
    return false;
}

[[nodiscard]] bool is_decimal_pair(std::string_view s) {
    const std::size_t dot = s.find('.');
    if (dot == std::string_view::npos || dot == 0u || dot + 1u >= s.size())
        return false;
    auto all_digits = [](std::string_view part) {
        for (char c : part) {
            if (c < '0' || c > '9')
                return false;
        }
        return !part.empty();
    };
    return all_digits(s.substr(0, dot)) && all_digits(s.substr(dot + 1u));
}

[[nodiscard]] bool allowed_prop_temp_entry(std::string_view name, const struct stat& st) {
    if (!S_ISREG(st.st_mode) || (st.st_mode & 0111) != 0 || st.st_size < 0 || st.st_size > 16384) {
        return false;
    }
    if (name.starts_with(".module.prop.tmp."))
        return is_decimal_pair(name.substr(17u));
    if (name.starts_with(".module.prop.restore."))
        return is_decimal_pair(name.substr(21u));
    return false;
}

[[nodiscard]] bool allowed_root_entry(std::string_view name, mode_t mode) {
    if (S_ISDIR(mode))
        return name == "bin" || name == "ko" || name == "state";
    if (!S_ISREG(mode))
        return false;
    return name == "viola.manifest" || name == "viola.sig" || name == "viola.pgp" ||
           name == "module.prop" || name == "module.prop.orig" || name == "customize.sh" ||
           name == "verify.sh" || name == "files.list" || name == "disable" || name == "remove" ||
           name == "update" || name == "skip_mount";
}

[[nodiscard]] bool verify_subdir_allowlist(int root_fd, std::string_view subdir,
                                           const viola_manifest_view& catalog,
                                           std::string& reason_out) {
    UniqueFd fd;
    if (subdir.empty()) {
        fd.reset(::fcntl(root_fd, F_DUPFD_CLOEXEC, 3));
    } else {
        std::array<char, 64> sub_name{};
        if (subdir.size() >= sub_name.size())
            return false;
        std::memcpy(sub_name.data(), subdir.data(), subdir.size());
        fd.reset(
            ::openat(root_fd, sub_name.data(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    }
    if (fd.get() < 0) {
        reason_out = "missing module directory component";
        return false;
    }
    const int raw_fd = fd.release();
    DIR* dir = ::fdopendir(raw_fd);
    if (!dir) {
        ::close(raw_fd);
        reason_out = "fdopendir failed";
        return false;
    }

    bool ok = true;
    for (;;) {
        errno = 0;
        const dirent* item = ::readdir(dir);
        if (!item) {
            if (errno != 0) {
                reason_out = "readdir failed";
                ok = false;
            }
            break;
        }
        const std::string_view name(item->d_name);
        if (name == "." || name == "..")
            continue;

        struct stat st = {};
        if (::fstatat(raw_fd, item->d_name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
            reason_out = "fstatat failed on " + std::string(name);
            ok = false;
            break;
        }
        if (subdir.empty() && allowed_prop_temp_entry(name, st))
            continue;
        const std::string rel =
            subdir.empty() ? std::string(name) : (std::string(subdir) + "/" + std::string(name));
        if (rel.size() > 7u && std::string_view(rel).ends_with(".sha256")) {
            if (!S_ISREG(st.st_mode) || (st.st_mode & 0111) != 0 || st.st_size < 64 ||
                st.st_size > 128) {
                reason_out = "invalid checksum sidecar: " + rel;
                ok = false;
                break;
            }
            const std::string_view base = std::string_view(rel).substr(0, rel.size() - 7u);
            if (catalog_covers(catalog, base) ||
                (subdir.empty() && allowed_root_entry(base, S_IFREG))) {
                continue;
            }
            reason_out = "unexpected checksum entry: " + rel;
            ok = false;
            break;
        }
        if (subdir.empty() && allowed_root_entry(name, st.st_mode))
            continue;
        if (!S_ISREG(st.st_mode) || !catalog_covers(catalog, rel)) {
            reason_out = "unexpected module entry: " + rel;
            ok = false;
            break;
        }
    }
    (void)::closedir(dir);
    return ok;
}

[[nodiscard]] bool verify_canonical_prop_lines(std::string_view content) {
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
    if (content.empty() || content.find('\0') != std::string_view::npos ||
        content.find('\r') != std::string_view::npos) {
        return false;
    }
    unsigned seen = 0;
    bool seen_desc = false;
    std::size_t pos = 0;
    while (pos < content.size()) {
        const std::size_t nl = content.find('\n', pos);
        const std::string_view line =
            nl == std::string_view::npos ? content.substr(pos) : content.substr(pos, nl - pos);
        if (line.empty()) {
            if (nl == std::string_view::npos)
                break;
            return false;
        }
        if (line.starts_with("description=")) {
            if (seen_desc || line.size() == 12u)
                return false;
            seen_desc = true;
        } else {
            bool matched = false;
            for (std::size_t i = 0; i < kFields.size(); ++i) {
                if (line.starts_with(kFields[i].key)) {
                    if ((seen & (1u << i)) != 0u ||
                        line.substr(kFields[i].key.size()) != kFields[i].value) {
                        return false;
                    }
                    seen |= (1u << i);
                    matched = true;
                    break;
                }
            }
            if (!matched)
                return false;
        }
        if (nl == std::string_view::npos)
            break;
        pos = nl + 1u;
    }
    return seen == ((1u << kFields.size()) - 1u) && seen_desc;
}

[[nodiscard]] bool hash_fd_matches(int fd, const viola_entry& entry) {
    struct stat st = {};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0 ||
        std::cmp_not_equal(st.st_size, entry.size)) {
        return false;
    }
    std::array<std::uint8_t, 16384> chunk{};
    std::array<std::uint8_t, VIOLA_DIGEST_SIZE> digest{};
    viola_sha512_ctx ctx{};
    viola_sha512_init(&ctx);
    std::uint64_t offset = 0;
    while (offset < entry.size) {
        const std::size_t want = entry.size - offset > chunk.size()
                                     ? chunk.size()
                                     : static_cast<std::size_t>(entry.size - offset);
        const ssize_t n = ::pread(fd, chunk.data(), want, static_cast<off_t>(offset));
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return false;
        viola_sha512_update(&ctx, chunk.data(), static_cast<std::size_t>(n));
        offset += static_cast<std::size_t>(n);
    }
    viola_sha512_final(&ctx, digest.data());
    if (::fstat(fd, &st) != 0 || std::cmp_not_equal(st.st_size, entry.size))
        return false;
    return viola_verify64(digest.data(), entry.sha512) == 0;
}

[[nodiscard]] bool verify_optional_fixed_file(
    int dir_fd, const char* name, const std::array<std::uint8_t, VIOLA_DIGEST_SIZE>& expected) {
    struct stat st = {};
    if (::fstatat(dir_fd, name, &st, AT_SYMLINK_NOFOLLOW) != 0)
        return errno == ENOENT;
    if (!S_ISREG(st.st_mode))
        return false;
    std::vector<std::uint8_t> bytes;
    std::array<std::uint8_t, VIOLA_DIGEST_SIZE> digest{};
    return read_bounded_rel(dir_fd, name, bytes, 262144u) &&
           viola_hash(digest.data(), bytes.data(), bytes.size()) == 0 &&
           viola_verify64(digest.data(), expected.data()) == 0;
}

}  // namespace

bool verify_module_viola(const std::filesystem::path& module_dir, bool enforce_android_self,
                         std::string& reason_out) {
    static constexpr std::array<std::uint8_t, VIOLA_DIGEST_SIZE> kExpectedInitialProp = {
        VIOLA_INITIAL_PROP_SHA512_BYTES};
    static constexpr std::array<std::uint8_t, VIOLA_DIGEST_SIZE> kExpectedPublisherPgp = {
        VIOLA_PUBLISHER_PGP_SHA512_BYTES};
    static constexpr std::array<std::uint8_t, VIOLA_DIGEST_SIZE> kExpectedCustomizeSh = {
        VIOLA_CUSTOMIZE_SH_SHA512_BYTES};
    static constexpr std::array<std::uint8_t, VIOLA_DIGEST_SIZE> kExpectedVerifySh = {
        VIOLA_VERIFY_SH_SHA512_BYTES};

    const std::string dir_str = module_dir.string();
    if (enforce_android_self && dir_str != "/data/adb/modules/tosya") {
        reason_out = "non-canonical module path";
        return false;
    }

    const UniqueFd dir_fd = open_module_dir_nofollow(dir_str, enforce_android_self);
    if (dir_fd.get() < 0) {
        reason_out = "cannot open module directory securely";
        return false;
    }

    std::vector<std::uint8_t> pgp_bytes;
    std::array<std::uint8_t, VIOLA_DIGEST_SIZE> pgp_digest{};
    if (!read_bounded_rel(dir_fd.get(), "viola.pgp", pgp_bytes, 65536u) ||
        viola_hash(pgp_digest.data(), pgp_bytes.data(), pgp_bytes.size()) != 0 ||
        viola_verify64(pgp_digest.data(), kExpectedPublisherPgp.data()) != 0) {
        reason_out = "viola.pgp tampered or missing";
        return false;
    }

    std::vector<std::uint8_t> manifest_bytes;
    std::vector<std::uint8_t> sig_bytes;
    if (!read_bounded_rel(dir_fd.get(), "viola.manifest", manifest_bytes, VIOLA_MANIFEST_MAX) ||
        !read_bounded_rel(dir_fd.get(), "viola.sig", sig_bytes, VIOLA_SIGNATURE_MAX)) {
        reason_out = "viola.manifest or viola.sig missing";
        return false;
    }

    viola_manifest_view catalog{};
    const int verify_rc = viola_manifest_verify(manifest_bytes.data(), manifest_bytes.size(),
                                                sig_bytes.data(), sig_bytes.size(), &catalog);
    if (verify_rc != VIOLA_OK) {
        reason_out = std::string("signature/manifest rejected: ") + viola_result_string(verify_rc);
        return false;
    }

    for (std::string_view sub :
         {std::string_view{}, std::string_view{"bin"}, std::string_view{"ko"}}) {
        if (!verify_subdir_allowlist(dir_fd.get(), sub, catalog, reason_out))
            return false;
    }

    std::vector<std::uint8_t> prop_bytes;
    std::vector<std::uint8_t> orig_bytes;
    std::array<std::uint8_t, VIOLA_DIGEST_SIZE> orig_digest{};
    if (!read_bounded_rel(dir_fd.get(), "module.prop", prop_bytes, 16384u) ||
        !read_bounded_rel(dir_fd.get(), "module.prop.orig", orig_bytes, 16384u) ||
        viola_hash(orig_digest.data(), orig_bytes.data(), orig_bytes.size()) != 0 ||
        viola_verify64(orig_digest.data(), kExpectedInitialProp.data()) != 0) {
        reason_out = "module.prop.orig tampered or missing";
        return false;
    }
    const std::string_view prop_view(reinterpret_cast<const char*>(prop_bytes.data()),
                                     prop_bytes.size());
    if (!verify_canonical_prop_lines(prop_view)) {
        reason_out = "module.prop canonical metadata tampered";
        return false;
    }
    if (!verify_optional_fixed_file(dir_fd.get(), "customize.sh", kExpectedCustomizeSh) ||
        !verify_optional_fixed_file(dir_fd.get(), "verify.sh", kExpectedVerifySh)) {
        reason_out = "installer script tampered";
        return false;
    }

    std::uint32_t selected_kmi = 0;
    std::vector<std::uint8_t> kmi_bytes;
    if (read_bounded_rel(dir_fd.get(), "state/selected_kmi", kmi_bytes, 64u)) {
        std::string kmi_str(reinterpret_cast<const char*>(kmi_bytes.data()), kmi_bytes.size());
        while (!kmi_str.empty() && (kmi_str.back() == '\n' || kmi_str.back() == '\r'))
            kmi_str.pop_back();
        const int id = viola_kmi_id(kmi_str.c_str());
        if (id <= 0) {
            reason_out = "invalid state/selected_kmi";
            return false;
        }
        selected_kmi = static_cast<std::uint32_t>(id);
        viola_entry ko_entry{};
        if (viola_manifest_find(&catalog, VIOLA_ROLE_KO, VIOLA_ABI_ARM64, selected_kmi,
                                &ko_entry) != VIOLA_OK) {
            reason_out = "selected KMI missing from signed manifest";
            return false;
        }
    } else if (enforce_android_self) {
        reason_out = "missing state/selected_kmi";
        return false;
    }

    for (unsigned i = 0; i < catalog.entry_count; ++i) {
        viola_entry entry{};
        if (viola_entry_at(&catalog, i, &entry) != VIOLA_OK) {
            reason_out = "corrupt manifest entry";
            return false;
        }
        std::array<char, 128> rel_path{};
        if (viola_entry_path(&entry, rel_path.data(), rel_path.size()) != VIOLA_OK) {
            reason_out = "invalid manifest entry path";
            return false;
        }
        if (selected_kmi != 0u && entry.role == VIOLA_ROLE_KO && entry.kmi != selected_kmi) {
            struct stat st = {};
            if (::fstatat(dir_fd.get(), rel_path.data(), &st, AT_SYMLINK_NOFOLLOW) != 0) {
                if (errno == ENOENT)
                    continue;
                reason_out = std::string("cannot stat optional kernel entry: ") + rel_path.data();
                return false;
            }
        }
        const UniqueFd item_fd = open_relative_regular(dir_fd.get(), rel_path.data());
        if (item_fd.get() < 0 || !hash_fd_matches(item_fd.get(), entry)) {
            reason_out = std::string("payload digest mismatch: ") + rel_path.data();
            return false;
        }
        if (enforce_android_self && entry.role == VIOLA_ROLE_SYNC) {
            struct stat self_st = {};
            struct stat sync_st = {};
            if (::stat("/proc/self/exe", &self_st) != 0 || ::fstat(item_fd.get(), &sync_st) != 0 ||
                self_st.st_dev != sync_st.st_dev || self_st.st_ino != sync_st.st_ino) {
                reason_out = "running tosya-sync executable differs from verified bin/tosya-sync";
                return false;
            }
        }
    }
    return true;
}

}  // namespace tosya_sync

#else  // !TOSYA_HAS_VIOLA_BUILD

namespace tosya_sync {

bool verify_module_viola(const std::filesystem::path& module_dir, bool enforce_android_self,
                         std::string& reason_out) {
    (void)module_dir;
    (void)enforce_android_self;
    reason_out.clear();
    return true;
}

}  // namespace tosya_sync

#endif  // TOSYA_HAS_VIOLA_BUILD
