// SPDX-License-Identifier: GPL-2.0
/*
 * Self-contained Tosya Viola verifier, authenticated LKM loader, and
 * TOCTOU-free tosya-sync launcher.
 */
#include <viola_build.h>
#include "kaux.h"
#include "module_loader.h"
#include "viola.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/genetlink.h>
#include <linux/netlink.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#if defined(__linux__) || defined(__ANDROID__)
#include <sys/prctl.h>
#endif
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <unistd.h>

#ifndef AT_EMPTY_PATH
#define AT_EMPTY_PATH 0x1000
#endif

#define TOSYA_CANONICAL_MODULE_DIR "/data/adb/modules/tosya"

struct package {
    int dirfd;
    char directory[PATH_MAX];
    unsigned char manifest[VIOLA_MANIFEST_MAX];
    unsigned char signature[VIOLA_SIGNATURE_MAX];
    size_t manifest_size;
    size_t signature_size;
    struct viola_manifest_view catalog;
};

static void report_failure(const char* stage, int error) {
    const char* msg = error > 0 ? viola_result_string(error) : strerror(-error);
    (void)fprintf(stderr, "viola: %s: %s (%d)\n", stage, msg, error);
}

/* Execute security-sensitive admission syscalls directly from Viola's .text VMA. */
static long admission_syscall6(long number, unsigned long a0, unsigned long a1, unsigned long a2,
                               unsigned long a3, unsigned long a4, unsigned long a5) {
#if defined(__ANDROID__) && defined(__aarch64__)
    register unsigned long x0 __asm__("x0") = a0;
    register unsigned long x1 __asm__("x1") = a1;
    register unsigned long x2 __asm__("x2") = a2;
    register unsigned long x3 __asm__("x3") = a3;
    register unsigned long x4 __asm__("x4") = a4;
    register unsigned long x5 __asm__("x5") = a5;
    register long x8 __asm__("x8") = number;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x8)
                     : "memory", "cc");
    if ((long)x0 < 0 && (long)x0 >= -4095) {
        errno = -(long)x0;
        return -1;
    }
    return (long)x0;
#else
    return syscall(number, a0, a1, a2, a3, a4, a5);
#endif
}

static long admission_syscall(long number, unsigned long a0, unsigned long a1, unsigned long a2) {
    return admission_syscall6(number, a0, a1, a2, 0UL, 0UL, 0UL);
}

static int trusted_dir_stat(const struct stat* st, int allow_system_data) {
    if (!S_ISDIR(st->st_mode) || (st->st_mode & S_IWOTH) != 0)
        return 0;
    if (st->st_uid == 0 && (st->st_mode & S_IWGRP) == 0)
        return 1;
    if (allow_system_data && st->st_uid == 1000 && st->st_gid == 1000)
        return 1;
    return 0;
}

/* Resolve every directory component without following symlinks. */
static int open_directory(const char* path, int enforce_ownership) {
    char copy[PATH_MAX];
    char* part = NULL;
    char* save = NULL;
    size_t len = 0;
    int fd = -1;
    unsigned depth = 0;

    if (!path || path[0] != '/')
        return -EINVAL;
    len = strlen(path);
    if (len >= sizeof(copy))
        return -EINVAL;
    memcpy(copy, path, len + 1);
    fd = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0)
        return -errno;
    for (part = strtok_r(copy, "/", &save); part; part = strtok_r(NULL, "/", &save)) {
        struct stat st;
        int next = -1;

        if (strcmp(part, ".") == 0 || strcmp(part, "..") == 0) {
            close(fd);
            return -EINVAL;
        }
        next = openat(fd, part, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        close(fd);
        if (next < 0)
            return -errno;
        if (enforce_ownership) {
            int allow_data = (depth == 0 && strcmp(part, "data") == 0) ? 1 : 0;
            if (fstat(next, &st) != 0 || !trusted_dir_stat(&st, allow_data)) {
                close(next);
                return -EACCES;
            }
        }
        fd = next;
        ++depth;
    }
    return fd;
}

static int open_relative(int directory, const char* relative) {
    char path[256];
    char* part = NULL;
    char* save = NULL;
    struct stat st;
    size_t len = 0;
    int fd = -1;

    if (!relative || relative[0] == '/')
        return -EINVAL;
    len = strlen(relative);
    if (len >= sizeof(path))
        return -EINVAL;
    memcpy(path, relative, len + 1);
    fd = fcntl(directory, F_DUPFD_CLOEXEC, 3);
    if (fd < 0)
        return -errno;
    part = strtok_r(path, "/", &save);
    while (part) {
        char* next_part = strtok_r(NULL, "/", &save);
        int next = -1;

        if (strcmp(part, ".") == 0 || strcmp(part, "..") == 0) {
            close(fd);
            return -EINVAL;
        }
        next =
            openat(fd, part,
                   O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK | (next_part ? O_DIRECTORY : 0));
        close(fd);
        if (next < 0)
            return -errno;
        fd = next;
        part = next_part;
    }
    if (fstat(fd, &st) != 0) {
        int err = errno;
        close(fd);
        return -err;
    }
    if (!S_ISREG(st.st_mode)) {
        close(fd);
        return -EINVAL;
    }
    return fd;
}

static int read_exact(int fd, void* data, size_t length) {
    unsigned char* cursor = (unsigned char*)data;
    size_t done = 0;
    unsigned char extra = 0;
    ssize_t count = 0;

    while (done < length) {
        count = pread(fd, cursor + done, length - done, (off_t)done);
        if (count < 0 && errno == EINTR)
            continue;
        if (count <= 0)
            return count < 0 ? -errno : -EIO;
        done += (size_t)count;
    }
    do {
        count = pread(fd, &extra, 1, (off_t)length);
    } while (count < 0 && errno == EINTR);
    if (count == 0)
        return 0;
    return count < 0 ? -errno : -EFBIG;
}

static int read_small(int dir, const char* name, void* data, size_t cap, size_t* size) {
    struct stat st;
    int fd = open_relative(dir, name);
    int result = 0;

    if (fd < 0)
        return fd;
    result = fstat(fd, &st) ? -errno : 0;
    if (!result && (!S_ISREG(st.st_mode) || st.st_size <= 0 || (uint64_t)st.st_size > cap))
        result = -EFBIG;
    if (!result) {
        *size = (size_t)st.st_size;
        result = read_exact(fd, data, *size);
    }
    close(fd);
    return result;
}

static int load_package(struct package* package, const char* directory, int enforce_ownership) {
    static const uint8_t expected_pgp[VIOLA_DIGEST_SIZE] = VIOLA_PUBLISHER_PGP_SHA512_BYTES;
    unsigned char pgp[65536];
    uint8_t pgp_digest[VIOLA_DIGEST_SIZE];
    size_t pgp_size = 0;
    size_t dir_len = strlen(directory);
    int result = 0;

    if (dir_len >= sizeof(package->directory))
        return -ENAMETOOLONG;
    memcpy(package->directory, directory, dir_len + 1);
    package->dirfd = open_directory(directory, enforce_ownership);
    if (package->dirfd < 0)
        return package->dirfd;
    result = read_small(package->dirfd, "viola.pgp", pgp, sizeof(pgp), &pgp_size);
    if (!result) {
        if (viola_hash(pgp_digest, pgp, pgp_size) || viola_verify64(pgp_digest, expected_pgp))
            result = -EKEYREJECTED;
    }
    if (!result) {
        result = read_small(package->dirfd, "viola.manifest", package->manifest,
                            sizeof(package->manifest), &package->manifest_size);
    }
    if (!result) {
        result = read_small(package->dirfd, "viola.sig", package->signature,
                            sizeof(package->signature), &package->signature_size);
    }
    if (!result) {
        result =
            viola_manifest_verify(package->manifest, package->manifest_size, package->signature,
                                  package->signature_size, &package->catalog);
    }
    return result;
}

static int hash_fd(int fd, const struct viola_entry* entry) {
    unsigned char chunk[16384];
    unsigned char digest[64];
    struct viola_sha512_ctx hash;
    struct stat st;
    uint64_t offset = 0;

    if (fstat(fd, &st))
        return -errno;
    if (!S_ISREG(st.st_mode) || st.st_size < 0 || (uint64_t)st.st_size != entry->size)
        return -EBADMSG;
    viola_sha512_init(&hash);
    while (offset < entry->size) {
        size_t amount =
            entry->size - offset > sizeof(chunk) ? sizeof(chunk) : (size_t)(entry->size - offset);
        ssize_t count = pread(fd, chunk, amount, (off_t)offset);

        if (count < 0 && errno == EINTR)
            continue;
        if (count <= 0)
            return count < 0 ? -errno : -EIO;
        viola_sha512_update(&hash, chunk, (size_t)count);
        offset += (size_t)count;
    }
    viola_sha512_final(&hash, digest);
    if (fstat(fd, &st) || (uint64_t)st.st_size != entry->size)
        return -EBADMSG;
    return viola_verify64(digest, entry->sha512) ? -EBADMSG : 0;
}

static int open_entry(struct package* package, const struct viola_entry* entry) {
    char path[128];
    int result = viola_entry_path(entry, path, sizeof(path));

    return result ? -EINVAL : open_relative(package->dirfd, path);
}

static int catalog_covers_path(const struct viola_manifest_view* catalog, const char* relative) {
    unsigned i = 0;

    for (i = 0; i < catalog->entry_count; ++i) {
        struct viola_entry entry;
        char expected[128];

        if (!viola_entry_at(catalog, i, &entry) &&
            !viola_entry_path(&entry, expected, sizeof(expected)) &&
            strcmp(relative, expected) == 0)
            return 1;
    }
    return 0;
}

static int is_decimal_pair(const char* s) {
    const char* p = s;

    if (!p || *p < '0' || *p > '9')
        return 0;
    while (*p >= '0' && *p <= '9')
        ++p;
    if (*p != '.')
        return 0;
    ++p;
    if (*p < '0' || *p > '9')
        return 0;
    while (*p >= '0' && *p <= '9')
        ++p;
    return *p == '\0';
}

static int allowed_prop_temp_entry(const char* name, const struct stat* st) {
    const char* tail = NULL;

    if (!S_ISREG(st->st_mode) || (st->st_mode & 0111) != 0 || st->st_size < 0 ||
        st->st_size > 16384)
        return 0;
    if (strncmp(name, ".module.prop.tmp.", 17) == 0)
        tail = name + 17;
    else if (strncmp(name, ".module.prop.restore.", 21) == 0)
        tail = name + 21;
    else
        return 0;
    return is_decimal_pair(tail);
}

static int allowed_root_meta(const char* name, mode_t mode) {
    if (S_ISDIR(mode)) {
        return strcmp(name, "bin") == 0 || strcmp(name, "ko") == 0 || strcmp(name, "state") == 0;
    }
    if (!S_ISREG(mode))
        return 0;
    return strcmp(name, "viola.manifest") == 0 || strcmp(name, "viola.sig") == 0 ||
           strcmp(name, "viola.pgp") == 0 || strcmp(name, "module.prop") == 0 ||
           strcmp(name, "module.prop.orig") == 0 || strcmp(name, "customize.sh") == 0 ||
           strcmp(name, "verify.sh") == 0 || strcmp(name, "files.list") == 0 ||
           strcmp(name, "disable") == 0 || strcmp(name, "remove") == 0 ||
           strcmp(name, "update") == 0 || strcmp(name, "skip_mount") == 0;
}

static int verify_one_directory(struct package* package, const char* subdir) {
    int fd = -1;
    DIR* directory = NULL;
    int result = 0;

    if (subdir[0] == '\0') {
        fd = fcntl(package->dirfd, F_DUPFD_CLOEXEC, 3);
    } else {
        fd = openat(package->dirfd, subdir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    }
    if (fd < 0)
        return -errno;
    directory = fdopendir(fd);
    if (!directory) {
        int error = errno;

        close(fd);
        return -error;
    }
    for (;;) {
        struct dirent* item = NULL;
        struct stat st;
        char relative[256];
        char base[256];
        size_t rel_len = 0;
        int is_sidecar = 0;

        errno = 0;
        item = readdir(directory);
        if (!item) {
            if (errno)
                result = -errno;
            break;
        }
        if (strcmp(item->d_name, ".") == 0 || strcmp(item->d_name, "..") == 0)
            continue;
        if (fstatat(fd, item->d_name, &st, AT_SYMLINK_NOFOLLOW)) {
            result = -errno;
            break;
        }
        if (subdir[0] == '\0' && allowed_prop_temp_entry(item->d_name, &st))
            continue;
        if (subdir[0] == '\0') {
            if (snprintf(relative, sizeof(relative), "%s", item->d_name) >= (int)sizeof(relative)) {
                result = -ENAMETOOLONG;
                break;
            }
        } else {
            if (snprintf(relative, sizeof(relative), "%s/%s", subdir, item->d_name) >=
                (int)sizeof(relative)) {
                result = -ENAMETOOLONG;
                break;
            }
        }
        rel_len = strlen(relative);
        is_sidecar = rel_len > 7 && strcmp(relative + rel_len - 7, ".sha256") == 0;
        if (is_sidecar) {
            if (!S_ISREG(st.st_mode) || (st.st_mode & 0111) != 0 || st.st_size < 64 ||
                st.st_size > 128) {
                result = -EINVAL;
                break;
            }
            memcpy(base, relative, rel_len - 7);
            base[rel_len - 7] = '\0';
            if (catalog_covers_path(&package->catalog, base) ||
                (subdir[0] == '\0' && allowed_root_meta(base, S_IFREG)))
                continue;
            (void)fprintf(stderr, "viola: unexpected checksum entry: %s\n", relative);
            result = -EINVAL;
            break;
        }
        if (subdir[0] == '\0' && allowed_root_meta(item->d_name, st.st_mode))
            continue;
        if (!S_ISREG(st.st_mode) || !catalog_covers_path(&package->catalog, relative)) {
            (void)fprintf(stderr, "viola: unexpected module entry: %s\n", relative);
            result = -EINVAL;
            break;
        }
    }
    (void)closedir(directory);
    return result;
}

static int verify_module_prop_lines(const char* text, size_t size) {
    static const struct {
        const char* key;
        const char* expected;
    } fields[] = {
        {"id=", VIOLA_MODULE_ID},
        {"name=", VIOLA_MODULE_NAME},
        {"version=", VIOLA_VERSION_NAME},
        {"versionCode=", VIOLA_VERSION_CODE_STR},
        {"author=", VIOLA_MODULE_AUTHOR},
        {"actionIcon=", VIOLA_MODULE_ACTION_ICON},
        {"updateJson=", VIOLA_MODULE_UPDATE_JSON},
    };
    unsigned seen = 0;
    unsigned seen_desc = 0;
    size_t pos = 0;

    if (!size || memchr(text, '\0', size) != NULL || memchr(text, '\r', size) != NULL)
        return -EBADMSG;
    while (pos < size) {
        const char* line = text + pos;
        const char* nl = (const char*)memchr(line, '\n', size - pos);
        size_t len = nl ? (size_t)(nl - line) : (size - pos);
        unsigned i = 0;
        int matched = 0;

        if (!len) {
            if (!nl)
                break;
            return -EBADMSG;
        }
        if (len >= 12 && memcmp(line, "description=", 12) == 0) {
            if (seen_desc || len == 12)
                return -EBADMSG;
            seen_desc = 1;
            matched = 1;
        }
        for (i = 0; !matched && i < sizeof(fields) / sizeof(fields[0]); ++i) {
            size_t klen = strlen(fields[i].key);
            size_t vlen = strlen(fields[i].expected);

            if (len >= klen && memcmp(line, fields[i].key, klen) == 0) {
                if ((seen & (1u << i)) != 0u || len != klen + vlen ||
                    memcmp(line + klen, fields[i].expected, vlen) != 0)
                    return -EBADMSG;
                seen |= 1u << i;
                matched = 1;
            }
        }
        if (!matched)
            return -EBADMSG;
        if (!nl)
            break;
        pos = (size_t)(nl - text) + 1;
    }
    return seen == ((1u << (sizeof(fields) / sizeof(fields[0]))) - 1u) && seen_desc ? 0 : -EBADMSG;
}

static int verify_fixed_digest_file(int dirfd, const char* relative,
                                    const uint8_t expected[VIOLA_DIGEST_SIZE], int required) {
    unsigned char chunk[16384];
    unsigned char digest[VIOLA_DIGEST_SIZE];
    struct viola_sha512_ctx hash;
    struct stat st;
    uint64_t size = 0;
    uint64_t offset = 0;
    int fd = -1;

    if (fstatat(dirfd, relative, &st, AT_SYMLINK_NOFOLLOW) != 0) {
        if (!required && errno == ENOENT)
            return 0;
        return -errno;
    }
    if (!S_ISREG(st.st_mode))
        return -EINVAL;
    fd = open_relative(dirfd, relative);
    if (fd < 0)
        return fd;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0) {
        close(fd);
        return -EBADMSG;
    }
    size = (uint64_t)st.st_size;
    viola_sha512_init(&hash);
    while (offset < size) {
        size_t amount = size - offset > sizeof(chunk) ? sizeof(chunk) : (size_t)(size - offset);
        ssize_t count = pread(fd, chunk, amount, (off_t)offset);

        if (count < 0 && errno == EINTR)
            continue;
        if (count <= 0) {
            int err = count < 0 ? -errno : -EIO;
            close(fd);
            return err;
        }
        viola_sha512_update(&hash, chunk, (size_t)count);
        offset += (size_t)count;
    }
    viola_sha512_final(&hash, digest);
    if (fstat(fd, &st) != 0 || (uint64_t)st.st_size != size) {
        close(fd);
        return -EBADMSG;
    }
    close(fd);
    return viola_verify64(digest, expected) ? -EKEYREJECTED : 0;
}

static int verify_installer_scripts(int dirfd, int required) {
    static const uint8_t expected_customize[VIOLA_DIGEST_SIZE] = VIOLA_CUSTOMIZE_SH_SHA512_BYTES;
    static const uint8_t expected_verify[VIOLA_DIGEST_SIZE] = VIOLA_VERIFY_SH_SHA512_BYTES;
    int result = verify_fixed_digest_file(dirfd, "customize.sh", expected_customize, required);

    if (!result)
        result = verify_fixed_digest_file(dirfd, "verify.sh", expected_verify, required);
    if (result)
        (void)fputs("viola: installer script tampered\n", stderr);
    return result;
}

static int verify_module_metadata(struct package* package, int require_orig) {
    static const uint8_t expected_initial[VIOLA_DIGEST_SIZE] = VIOLA_INITIAL_PROP_SHA512_BYTES;
    char prop[16384];
    char orig[16384];
    uint8_t digest[VIOLA_DIGEST_SIZE];
    size_t prop_size = 0;
    size_t orig_size = 0;
    struct stat st;
    int has_orig = 0;
    int result = 0;

    result = read_small(package->dirfd, "module.prop", prop, sizeof(prop), &prop_size);
    if (result)
        return result;
    has_orig = fstatat(package->dirfd, "module.prop.orig", &st, AT_SYMLINK_NOFOLLOW) == 0;
    if (!has_orig && errno != ENOENT)
        return -errno;
    if (require_orig && !has_orig)
        return -ENOENT;
    if (has_orig) {
        result = read_small(package->dirfd, "module.prop.orig", orig, sizeof(orig), &orig_size);
        if (result)
            return result;
        if (viola_hash(digest, orig, orig_size) || viola_verify64(digest, expected_initial)) {
            (void)fputs("viola: module.prop.orig tampered\n", stderr);
            return -EKEYREJECTED;
        }
        if (verify_module_prop_lines(prop, prop_size)) {
            (void)fputs("viola: module.prop identity tampered\n", stderr);
            return -EKEYREJECTED;
        }
    } else {
        if (viola_hash(digest, prop, prop_size) || viola_verify64(digest, expected_initial)) {
            (void)fputs("viola: initial module.prop tampered\n", stderr);
            return -EKEYREJECTED;
        }
    }
    return 0;
}

static int verify_self_exe_matches(int verified_viola_fd) {
#ifdef __ANDROID__
    struct stat self_st;
    struct stat bin_st;

    if (stat("/proc/self/exe", &self_st) != 0 || fstat(verified_viola_fd, &bin_st) != 0)
        return -EACCES;
    if (self_st.st_dev != bin_st.st_dev || self_st.st_ino != bin_st.st_ino) {
        (void)fputs("viola: running executable differs from verified bin/viola\n", stderr);
        return -EACCES;
    }
#else
    (void)verified_viola_fd;
#endif
    return 0;
}

static int verify_package(struct package* package, uint32_t selected_kmi, int require_orig) {
    static const char* const dirs[] = {"", "bin", "ko"};
    unsigned i = 0;
    int result = 0;

    for (i = 0; i < sizeof(dirs) / sizeof(dirs[0]); ++i) {
        result = verify_one_directory(package, dirs[i]);
        if (result)
            return result;
    }
    result = verify_module_metadata(package, require_orig);
    if (result)
        return result;
    result = verify_installer_scripts(package->dirfd, 0);
    if (result)
        return result;
    if (selected_kmi) {
        struct viola_entry kernel;

        result = viola_manifest_find(&package->catalog, VIOLA_ROLE_KO, VIOLA_ABI_ARM64,
                                     selected_kmi, &kernel);
        if (result)
            return result;
    }
    for (i = 0; i < package->catalog.entry_count; ++i) {
        struct viola_entry entry;
        int fd = -1;

        result = viola_entry_at(&package->catalog, i, &entry);
        if (result)
            return result;
        if (selected_kmi && entry.role == VIOLA_ROLE_KO && entry.kmi != selected_kmi) {
            char rel[128];
            struct stat st;

            if (viola_entry_path(&entry, rel, sizeof(rel)) != 0)
                return -EINVAL;
            if (fstatat(package->dirfd, rel, &st, AT_SYMLINK_NOFOLLOW) != 0) {
                if (errno == ENOENT)
                    continue;
                return -errno;
            }
        }
        fd = open_entry(package, &entry);
        if (fd < 0)
            return fd;
        result = hash_fd(fd, &entry);
        if (!result && entry.role == VIOLA_ROLE_VIOLA)
            result = verify_self_exe_matches(fd);
        close(fd);
        if (result) {
            const char* role_name = viola_role_name(entry.role);
            (void)fprintf(stderr, "viola: payload role=%u (%s) kmi=%u rejected\n", entry.role,
                          role_name ? role_name : "unknown", entry.kmi);
            return result;
        }
    }
    return 0;
}

static int android17_uses_kg5(const char* tag) {
    const char* gen = tag + strlen("android17");
    size_t len = 0;

    if (*gen != '-')
        return 0;
    ++gen;
    len = strcspn(gen, "-");
    while (len > 1 && *gen == '0') {
        ++gen;
        --len;
    }
    return len == 1 && *gen >= '0' && *gen <= '5';
}

static int parse_uint_token(const char* src, unsigned* out, const char** end_out) {
    char* end = NULL;
    unsigned long val = 0;

    if (!src || *src < '0' || *src > '9')
        return 0;
    errno = 0;
    val = strtoul(src, &end, 10);
    if (errno != 0 || end == src || val > UINT_MAX)
        return 0;
    *out = (unsigned)val;
    if (end_out)
        *end_out = end;
    return 1;
}

static int read_trimmed_line(int dirfd, const char* relative, char* out, size_t cap) {
    size_t size = 0;

    if (read_small(dirfd, relative, out, cap - 1, &size) || memchr(out, '\0', size) != NULL)
        return -EINVAL;
    while (size > 0 && (out[size - 1] == '\n' || out[size - 1] == '\r'))
        --size;
    if (!size)
        return -EINVAL;
    out[size] = '\0';
    return 0;
}

static uint32_t detect_kmi(struct package* package) {
    struct utsname uts;
    char name[64];
    char saved_kmi[64];
    char saved_release[256];
    unsigned major = 0;
    unsigned minor = 0;
    unsigned android = 0;
    const char* part = NULL;
    const char* after_major = NULL;

    if (!read_trimmed_line(package->dirfd, "state/selected_kmi", saved_kmi, sizeof(saved_kmi)) &&
        !read_trimmed_line(package->dirfd, "state/selected_release", saved_release,
                           sizeof(saved_release))) {
        if (!uname(&uts) && strcmp(saved_release, uts.release) == 0) {
            int id = viola_kmi_id(saved_kmi);

            if (id > 0)
                return (uint32_t)id;
        }
    }

    if (uname(&uts))
        return 0;
    for (const char* p = uts.release; (p = strstr(p, "android")) != NULL; ++p) {
        char first = p[strlen("android")];

        if (first >= '0' && first <= '9')
            part = p;
    }
    if (parse_uint_token(uts.release, &major, &after_major) && after_major != NULL &&
        *after_major == '.' && parse_uint_token(after_major + 1, &minor, NULL) && part != NULL &&
        parse_uint_token(part + strlen("android"), &android, NULL)) {
        const char* suffix = "";
        int kmi = 0;

        if (android == 17 && major == 6 && minor == 18)
            suffix = android17_uses_kg5(part) ? "-kg5" : "-kg6";
        (void)snprintf(name, sizeof(name), "android%u-%u.%u%s", android, major, minor, suffix);
        kmi = viola_kmi_id(name);
        if (kmi > 0)
            return (uint32_t)kmi;
    }

    if (!read_trimmed_line(package->dirfd, "state/selected_kmi", saved_kmi, sizeof(saved_kmi))) {
        int id = viola_kmi_id(saved_kmi);

        if (id > 0)
            return (uint32_t)id;
    }
    return 0;
}

static int module_inactive(int dirfd) {
    static const char* const markers[] = {"disable", "remove"};
    unsigned i = 0;

    for (i = 0; i < sizeof(markers) / sizeof(markers[0]); ++i) {
        struct stat st;

        if (!fstatat(dirfd, markers[i], &st, AT_SYMLINK_NOFOLLOW) || errno != ENOENT)
            return 1;
    }
    return 0;
}

static int fgetpriority_loaded(void) {
    struct stat st;
    FILE* file = NULL;
    char line[512];
    int found = 0;

    if (!lstat("/sys/module/fgetpriority", &st))
        return 1;
    file = fopen("/proc/modules", "re");
    if (!file)
        return 0;
    while (fgets(line, sizeof(line), file)) {
        size_t tok_len = strcspn(line, " \t\r\n");

        if (tok_len == strlen("fgetpriority") && memcmp(line, "fgetpriority", tok_len) == 0) {
            found = 1;
            break;
        }
    }
    (void)fclose(file);
    return found;
}

static int nl_send_all(int fd, const void* buf, size_t len, int use_admission) {
    for (;;) {
        ssize_t n = use_admission ? admission_syscall6(SYS_sendto, (unsigned long)fd,
                                                       (unsigned long)buf, len, 0UL, 0UL, 0UL)
                                  : send(fd, buf, len, 0);

        if (n >= 0 && (size_t)n == len)
            return 0;
        if (n < 0 && errno == EINTR)
            continue;
        return n < 0 ? -errno : -EIO;
    }
}

static ssize_t nl_recv_seq(int fd, void* buf, size_t cap, uint32_t want_seq, int* err_out) {
    int tries = 0;

    for (tries = 0; tries < 8; ++tries) {
        const struct nlmsghdr* nlh = NULL;
        ssize_t n = recv(fd, buf, cap, 0);

        if (n < 0) {
            if (errno == EINTR)
                continue;
            *err_out = -errno;
            return -1;
        }
        if ((size_t)n < NLMSG_HDRLEN) {
            *err_out = -EIO;
            return -1;
        }
        nlh = (const struct nlmsghdr*)buf;
        if (nlh->nlmsg_len < NLMSG_HDRLEN || (size_t)nlh->nlmsg_len > (size_t)n) {
            *err_out = -EPROTO;
            return -1;
        }
        if (nlh->nlmsg_seq == want_seq)
            return n;
    }
    *err_out = -EPROTO;
    return -1;
}

static int nl_connect_family(uint16_t* family_out) {
    struct sockaddr_nl sa;
    struct timeval tv;
    unsigned char buf[4096];
    struct nlmsghdr* nlh = (struct nlmsghdr*)buf;
    struct genlmsghdr* gh = (struct genlmsghdr*)NLMSG_DATA(nlh);
    struct nlattr* attr = NULL;
    const char fam[] = KAUX_FAMILY_NAME;
    size_t total = 0;
    size_t msg_len = 0;
    size_t off = 0;
    ssize_t n = 0;
    int fd = -1;
    int err = 0;

    *family_out = 0;
    fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_GENERIC);
    if (fd < 0)
        return -errno;
    memset(&sa, 0, sizeof(sa));
    sa.nl_family = AF_NETLINK;
    if (bind(fd, (struct sockaddr*)&sa, sizeof(sa)) < 0) {
        err = -errno;
        close(fd);
        return err;
    }
    memset(&tv, 0, sizeof(tv));
    tv.tv_sec = 5;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
#ifdef NETLINK_CAP_ACK
    {
        int cap_ack = 1;

        (void)setsockopt(fd, SOL_NETLINK, NETLINK_CAP_ACK, &cap_ack, sizeof(cap_ack));
    }
#endif

    memset(buf, 0, sizeof(buf));
    nlh->nlmsg_type = GENL_ID_CTRL;
    nlh->nlmsg_flags = NLM_F_REQUEST;
    nlh->nlmsg_seq = 1;
    gh->cmd = CTRL_CMD_GETFAMILY;
    gh->version = 1;
    total = NLMSG_HDRLEN + GENL_HDRLEN;
    attr = (struct nlattr*)(buf + total);
    attr->nla_type = CTRL_ATTR_FAMILY_NAME;
    attr->nla_len = (uint16_t)(NLA_HDRLEN + sizeof(fam));
    memcpy(buf + total + NLA_HDRLEN, fam, sizeof(fam));
    total += NLA_ALIGN(attr->nla_len);
    nlh->nlmsg_len = (uint32_t)total;

    err = nl_send_all(fd, buf, total, 0);
    if (err) {
        close(fd);
        return err;
    }
    n = nl_recv_seq(fd, buf, sizeof(buf), 1, &err);
    if (n < 0) {
        close(fd);
        return err;
    }
    if (nlh->nlmsg_type == NLMSG_ERROR) {
        const struct nlmsgerr* nlerr = NULL;

        if ((size_t)n < NLMSG_HDRLEN + sizeof(*nlerr) ||
            nlh->nlmsg_len < NLMSG_HDRLEN + sizeof(*nlerr)) {
            close(fd);
            return -EPROTO;
        }
        nlerr = (const struct nlmsgerr*)NLMSG_DATA(nlh);
        close(fd);
        return nlerr->error < 0 ? nlerr->error : -ENOENT;
    }
    msg_len = nlh->nlmsg_len;
    if (msg_len > (size_t)n || msg_len < NLMSG_HDRLEN + GENL_HDRLEN) {
        close(fd);
        return -EPROTO;
    }
    off = NLMSG_HDRLEN + GENL_HDRLEN;
    while (msg_len - off >= NLA_HDRLEN) {
        struct nlattr ra;
        size_t step = 0;

        memcpy(&ra, buf + off, sizeof(ra));
        if (ra.nla_len < NLA_HDRLEN || ra.nla_len > msg_len - off)
            break;
        if ((ra.nla_type & NLA_TYPE_MASK) == CTRL_ATTR_FAMILY_ID &&
            ra.nla_len >= NLA_HDRLEN + sizeof(uint16_t)) {
            uint16_t id = 0;

            memcpy(&id, buf + off + NLA_HDRLEN, sizeof(id));
            if (id != 0) {
                *family_out = id;
                return fd;
            }
        }
        step = NLA_ALIGN(ra.nla_len);
        if (step > msg_len - off)
            break;
        off += step;
    }
    close(fd);
    return -ENOENT;
}

static int nl_read_verified_status(int fd, uint16_t family_id, uint32_t seq) {
    unsigned char rep[4096];
    struct nlmsghdr* nlh = (struct nlmsghdr*)rep;
    struct genlmsghdr* gh = (struct genlmsghdr*)NLMSG_DATA(nlh);
    size_t msg_len = 0;
    size_t off = 0;
    ssize_t n = 0;
    int err = 0;
    int verified = 0;

    memset(rep, 0, sizeof(rep));
    nlh->nlmsg_type = family_id;
    nlh->nlmsg_flags = NLM_F_REQUEST;
    nlh->nlmsg_seq = seq;
    gh->cmd = KAUX_CMD_STATUS;
    gh->version = KAUX_FAMILY_VERSION;
    nlh->nlmsg_len = NLMSG_HDRLEN + GENL_HDRLEN;

    err = nl_send_all(fd, rep, nlh->nlmsg_len, 1);
    if (err)
        return err;
    n = nl_recv_seq(fd, rep, sizeof(rep), seq, &err);
    if (n < 0)
        return err;
    if (nlh->nlmsg_type == NLMSG_ERROR) {
        const struct nlmsgerr* nlerr = NULL;

        if ((size_t)n < NLMSG_HDRLEN + sizeof(*nlerr))
            return -EPROTO;
        nlerr = (const struct nlmsgerr*)NLMSG_DATA(nlh);
        return nlerr->error < 0 ? nlerr->error : -EPROTO;
    }
    msg_len = nlh->nlmsg_len;
    if (msg_len > (size_t)n || msg_len < NLMSG_HDRLEN + GENL_HDRLEN)
        return -EPROTO;
    off = NLMSG_HDRLEN + GENL_HDRLEN;
    while (msg_len - off >= NLA_HDRLEN) {
        struct nlattr ra;
        size_t step = 0;

        memcpy(&ra, rep + off, sizeof(ra));
        if (ra.nla_len < NLA_HDRLEN || ra.nla_len > msg_len - off)
            break;
        if ((ra.nla_type & NLA_TYPE_MASK) == KAUX_ATTR_STATUS &&
            ra.nla_len >= NLA_HDRLEN + sizeof(struct kaux_status)) {
            struct kaux_status st;

            memcpy(&st, rep + off + NLA_HDRLEN, sizeof(st));
            if (st.magic == KAUX_STATUS_MAGIC && st.size == sizeof(st) &&
                st.version == KAUX_FAMILY_VERSION && (st.flags & KAUX_F_VIOLA_VERIFIED) != 0) {
                verified = 1;
                break;
            }
        }
        step = NLA_ALIGN(ra.nla_len);
        if (step > msg_len - off)
            break;
        off += step;
    }
    return verified ? 0 : -EKEYREJECTED;
}

static int nl_probe_running_kernel(void) {
    uint16_t family_id = 0;
    int fd = nl_connect_family(&family_id);
    int rc = 0;

    if (fd < 0)
        return fd;
    rc = nl_read_verified_status(fd, family_id, 2);
    close(fd);
    if (rc == 0)
        return 0;
    if (rc == -EPROTONOSUPPORT || rc == -EKEYREJECTED || rc == -EPERM || rc == -EACCES)
        return -EKEYREJECTED;
    return rc;
}

static int nl_install_catalog_and_verify(const struct package* package) {
    uint16_t family_id = 0;
    int fd = nl_connect_family(&family_id);
    size_t cap = 0;
    size_t total = 0;
    unsigned char* buf = NULL;
    struct nlmsghdr* nlh = NULL;
    struct genlmsghdr* gh = NULL;
    struct nlattr* na = NULL;
    unsigned char rep[4096];
    ssize_t n = 0;
    int err = 0;

    if (fd < 0)
        return fd;
    cap = NLMSG_HDRLEN + GENL_HDRLEN + NLA_ALIGN(NLA_HDRLEN + package->manifest_size) +
          NLA_ALIGN(NLA_HDRLEN + package->signature_size) + 64;
    buf = (unsigned char*)calloc(1, cap);
    if (!buf) {
        close(fd);
        return -ENOMEM;
    }
    nlh = (struct nlmsghdr*)buf;
    gh = (struct genlmsghdr*)NLMSG_DATA(nlh);
    nlh->nlmsg_type = family_id;
    nlh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    nlh->nlmsg_seq = 2;
    gh->cmd = KAUX_CMD_VIOLA;
    gh->version = KAUX_FAMILY_VERSION;
    total = NLMSG_HDRLEN + GENL_HDRLEN;

    na = (struct nlattr*)(buf + total);
    na->nla_type = KAUX_ATTR_VIOLA_MANIFEST;
    na->nla_len = (uint16_t)(NLA_HDRLEN + package->manifest_size);
    memcpy(buf + total + NLA_HDRLEN, package->manifest, package->manifest_size);
    total += NLA_ALIGN(na->nla_len);

    na = (struct nlattr*)(buf + total);
    na->nla_type = KAUX_ATTR_VIOLA_SIGNATURE;
    na->nla_len = (uint16_t)(NLA_HDRLEN + package->signature_size);
    memcpy(buf + total + NLA_HDRLEN, package->signature, package->signature_size);
    total += NLA_ALIGN(na->nla_len);
    nlh->nlmsg_len = (uint32_t)total;

    err = nl_send_all(fd, buf, total, 1);
    free(buf);
    if (err) {
        close(fd);
        return err;
    }
    n = nl_recv_seq(fd, rep, sizeof(rep), 2, &err);
    if (n < 0) {
        close(fd);
        return err;
    }
    nlh = (struct nlmsghdr*)rep;
    if (nlh->nlmsg_type != NLMSG_ERROR || (size_t)n < NLMSG_HDRLEN + sizeof(struct nlmsgerr) ||
        nlh->nlmsg_len < NLMSG_HDRLEN + sizeof(struct nlmsgerr)) {
        close(fd);
        return -EPROTO;
    }
    {
        const struct nlmsgerr* nlerr = (const struct nlmsgerr*)NLMSG_DATA(nlh);

        if (nlerr->error != 0) {
            close(fd);
            return nlerr->error < 0 ? nlerr->error : -EIO;
        }
    }

    err = nl_read_verified_status(fd, family_id, 3);
    close(fd);
    return err;
}

static int load_command(struct package* package, int debug_on, int* kernel_mismatch,
                        int* verify_failed) {
    struct viola_entry entry;
    uint32_t kmi = 0;
    int fd = -1;
    int result = 0;
    void* buffer = NULL;

    if (module_inactive(package->dirfd)) {
        (void)fputs("viola: module disabled or pending removal\n", stderr);
        return -EPERM;
    }
    kmi = detect_kmi(package);
    if (!kmi) {
        (void)fputs("viola: cannot detect or confirm KMI for running kernel\n", stderr);
        return -ENOTSUP;
    }
    result = verify_package(package, kmi, 1);
    if (result) {
        *verify_failed = 1;
        return result;
    }

    result = nl_install_catalog_and_verify(package);
    if (result == 0)
        return 0;
    if (result == -EPROTONOSUPPORT || result == -EKEYREJECTED || result == -EOPNOTSUPP) {
        *kernel_mismatch = 1;
        (void)fputs("viola: active tosya.ko in RAM differs from this build; full reboot required\n",
                    stderr);
        return result;
    }
    if (result != -ENOENT)
        return result;

    if (fgetpriority_loaded()) {
        (void)fputs("viola: conflicting fgetpriority module is loaded\n", stderr);
        return -EBUSY;
    }

    result = viola_manifest_find(&package->catalog, VIOLA_ROLE_KO, VIOLA_ABI_ARM64, kmi, &entry);
    if (result)
        return result;
    fd = open_entry(package, &entry);
    if (fd < 0)
        return fd;
    buffer =
        mmap(NULL, (size_t)entry.size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (buffer == MAP_FAILED) {
        result = -errno;
        close(fd);
        return result;
    }
    result = read_exact(fd, buffer, (size_t)entry.size);
    close(fd);
    if (!result)
        result = viola_check_payload(&entry, buffer, (size_t)entry.size);
    if (!result && mprotect(buffer, (size_t)entry.size, PROT_READ))
        result = -errno;
    if (!result) {
        const char* params = debug_on ? "debug=1" : "";

        result = viola_load_verified_kernel(buffer, (size_t)entry.size, params, admission_syscall);
    }
    (void)munmap(buffer, (size_t)entry.size);
    if (result)
        return result;
    return nl_install_catalog_and_verify(package);
}

static int close_other_fds(int keep_image) {
    DIR* directory = opendir("/proc/self/fd");
    int iterator_fd = -1;
    struct dirent* entry = NULL;

    if (!directory)
        return -errno;
    iterator_fd = dirfd(directory);
    while ((entry = readdir(directory)) != NULL) {
        char* end = NULL;
        long fd = strtol(entry->d_name, &end, 10);

        if (*end || fd < 3 || fd > INT_MAX || (int)fd == keep_image || (int)fd == iterator_fd)
            continue;
        close((int)fd);
    }
    (void)closedir(directory);
    return 0;
}

static int exec_sync_command(struct package* package, int sync_argc, char** sync_argv) {
    struct viola_entry entry;
    char executable[PATH_MAX];
    char** arguments = NULL;
    char* environment[] = {"PATH=/system/bin:/system/xbin", NULL};
    uint32_t kmi = 0;
    int fd = -1;
    int count = 0;
    int i = 0;
    int result = 0;

    if (module_inactive(package->dirfd)) {
        (void)fputs("viola: module disabled or pending removal\n", stderr);
        return -EPERM;
    }
    kmi = detect_kmi(package);
    if (!kmi)
        return -ENOTSUP;
    result = verify_package(package, kmi, 1);
    if (result)
        return result;
    result = viola_manifest_find(&package->catalog, VIOLA_ROLE_SYNC, VIOLA_ABI_ARM64, 0, &entry);
    if (result)
        return result;
    fd = open_entry(package, &entry);
    if (fd < 0)
        return fd;
    result = hash_fd(fd, &entry);
    if (result) {
        close(fd);
        return result;
    }
    count = snprintf(executable, sizeof(executable), "%s/bin/tosya-sync", package->directory);
    if (count < 0 || (size_t)count >= sizeof(executable)) {
        close(fd);
        return -ENAMETOOLONG;
    }
    arguments = (char**)calloc((size_t)sync_argc + 2u, sizeof(*arguments));
    if (!arguments) {
        close(fd);
        return -ENOMEM;
    }
    arguments[0] = executable;
    for (i = 0; i < sync_argc; ++i)
        arguments[i + 1] = sync_argv[i];
    arguments[sync_argc + 1] = NULL;

    result = close_other_fds(fd);
    if (!result) {
        (void)syscall(SYS_execveat, fd, "", arguments, environment, AT_EMPTY_PATH);
        result = -errno;
    }
    free((void*)arguments);
    close(fd);
    return result;
}

static int has_ld_proc_environ(void) {
#if defined(__linux__) || defined(__ANDROID__)
    char buf[4096];
    int fd = open("/proc/self/environ", O_RDONLY | O_CLOEXEC);
    int at_entry_start = 1;
    unsigned matched = 0;

    if (fd < 0)
        return 0;
    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf));
        ssize_t i = 0;

        if (n < 0) {
            if (errno == EINTR)
                continue;
            close(fd);
            return 0;
        }
        if (n == 0)
            break;
        for (i = 0; i < n; ++i) {
            char c = buf[i];
            if (c == '\0') {
                at_entry_start = 1;
                matched = 0;
                continue;
            }
            if (!at_entry_start)
                continue;
            if ((matched == 0 && c == 'L') || (matched == 1 && c == 'D')) {
                ++matched;
            } else if (matched == 2 && c == '_') {
                close(fd);
                return 1;
            } else {
                at_entry_start = 0;
                matched = 0;
            }
        }
    }
    close(fd);
#endif
    return 0;
}

int main(int argc, char** argv) {
    const char* directory = NULL;
    const char* installer_directory = NULL;
    int debug_on = 0;
    int sync_arg_start = -1;
    int is_verify = 0;
    int is_ping = 0;
    int is_load = 0;
    int is_exec_sync = 0;
    int enforce_canonical = 0;
    int kernel_mismatch = 0;
    int verify_failed = 0;
    struct package* package = NULL;
    int i = 0;
    int result = 0;

#if defined(__linux__) || defined(__ANDROID__)
    if (geteuid() == 0)
        (void)prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
#endif
    for (char** variable = environ; variable && *variable; ++variable) {
        if (strncmp(*variable, "LD_", 3) == 0) {
            report_failure("loader environment", -EPERM);
            return 1;
        }
    }
    if (has_ld_proc_environ()) {
        report_failure("loader environment", -EPERM);
        return 1;
    }
    if (argc < 4) {
        (void)fputs("usage:\n"
                    "  viola verify --module-dir ABSOLUTE_DIRECTORY [--installer-dir "
                    "ABSOLUTE_DIRECTORY]\n"
                    "  viola ping --module-dir ABSOLUTE_DIRECTORY\n"
                    "  viola load --module-dir ABSOLUTE_DIRECTORY [--debug 0|1]\n"
                    "  viola exec-sync --module-dir ABSOLUTE_DIRECTORY [-- ARGS...]\n",
                    stderr);
        return 2;
    }
    is_verify = strcmp(argv[1], "verify") == 0;
    is_ping = strcmp(argv[1], "ping") == 0;
    is_load = strcmp(argv[1], "load") == 0;
    is_exec_sync = strcmp(argv[1], "exec-sync") == 0;
    if (!is_verify && !is_ping && !is_load && !is_exec_sync)
        return 2;

    for (i = 2; i < argc; ++i) {
        if (is_exec_sync && strcmp(argv[i], "--") == 0) {
            sync_arg_start = i + 1;
            break;
        }
        if (i + 1 >= argc)
            return 2;
        if (strcmp(argv[i], "--module-dir") == 0 && !directory) {
            directory = argv[++i];
        } else if (is_verify && strcmp(argv[i], "--installer-dir") == 0 && !installer_directory) {
            installer_directory = argv[++i];
        } else if (is_load && strcmp(argv[i], "--debug") == 0) {
            const char* val = argv[++i];

            if (strcmp(val, "1") == 0)
                debug_on = 1;
            else if (strcmp(val, "0") == 0)
                debug_on = 0;
            else
                return 2;
        } else {
            return 2;
        }
    }
    if (!directory || directory[0] != '/')
        return 2;
    if (installer_directory && installer_directory[0] != '/')
        return 2;
    if (!is_verify && geteuid() != 0) {
        report_failure("root required", -EPERM);
        return 1;
    }
#ifdef __ANDROID__
    if (is_load || is_exec_sync) {
        enforce_canonical = 1;
        if (strcmp(directory, TOSYA_CANONICAL_MODULE_DIR) != 0) {
            report_failure("module directory must be " TOSYA_CANONICAL_MODULE_DIR, -EPERM);
            return 1;
        }
    }
#endif
    package = (struct package*)calloc(1, sizeof(*package));
    if (!package)
        return 1;
    package->dirfd = -1;
    result = load_package(package, directory, enforce_canonical);
    if (result) {
        verify_failed = 1;
    } else if (is_verify || is_ping) {
        struct stat st;
        uint32_t kmi = 0;

        if (!fstatat(package->dirfd, "state/selected_kmi", &st, AT_SYMLINK_NOFOLLOW)) {
            kmi = detect_kmi(package);
            if (!kmi)
                result = -ENOTSUP;
        }
        if (!result)
            result = verify_package(package, kmi, 0);
        if (!result && is_verify && installer_directory) {
            int installer_fd = open_directory(installer_directory, 0);

            if (installer_fd < 0) {
                result = installer_fd;
            } else {
                result = verify_installer_scripts(installer_fd, 1);
                close(installer_fd);
            }
        }
        if (result) {
            verify_failed = 1;
        } else if (is_ping) {
            result = nl_probe_running_kernel();
            if (result == -EPROTONOSUPPORT || result == -EKEYREJECTED)
                kernel_mismatch = 1;
        }
    } else if (is_load) {
        result = load_command(package, debug_on, &kernel_mismatch, &verify_failed);
    } else if (is_exec_sync) {
        int count = sync_arg_start >= 0 ? (argc - sync_arg_start) : 0;
        char** forward = sync_arg_start >= 0 ? &argv[sync_arg_start] : NULL;

        result = exec_sync_command(package, count, forward);
    }
    if (package->dirfd >= 0)
        close(package->dirfd);
    free(package);
    if (result) {
        if (!is_ping || result != -ENOENT)
            report_failure(argv[1], result);
        if ((is_load || is_ping) && kernel_mismatch)
            return 3;
        if ((is_load || is_ping) && verify_failed)
            return 4;
        return 1;
    }
    if (!is_exec_sync && !is_ping)
        (void)printf("viola: %s succeeded\n", argv[1]);
    return 0;
}
