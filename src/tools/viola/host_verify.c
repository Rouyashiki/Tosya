// SPDX-License-Identifier: GPL-2.0
/* Portable host package verification with the production Viola parser. */
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#include <viola_build.h>
#include "viola.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static FILE* package_file(const char* directory, const char* relative) {
    char path[4096];
    int count = snprintf(path, sizeof(path), "%s/%s", directory, relative);

    return count < 0 || (size_t)count >= sizeof(path) ? NULL : fopen(path, "rb");
}

static int read_bounded(const char* directory, const char* relative, void* buffer, size_t capacity,
                        size_t* length) {
    FILE* file = package_file(directory, relative);
    int failed;

    if (!file)
        return 1;
    *length = fread(buffer, 1, capacity, file);
    failed = ferror(file) || fgetc(file) != EOF || ferror(file);
    if (fclose(file))
        failed = 1;
    return failed;
}

static int verify_fixed_script(const char* directory, const char* relative,
                               const uint8_t expected[VIOLA_DIGEST_SIZE]) {
    uint8_t buffer[16384], digest[VIOLA_DIGEST_SIZE];
    struct viola_sha512_ctx hash;
    FILE* file = package_file(directory, relative);
    size_t bytes;
    uint64_t total = 0;
    int failed;

    if (!file)
        return 1;
    viola_sha512_init(&hash);
    while ((bytes = fread(buffer, 1, sizeof(buffer), file))) {
        total += bytes;
        viola_sha512_update(&hash, buffer, bytes);
    }
    failed = ferror(file);
    if (fclose(file))
        failed = 1;
    viola_sha512_final(&hash, digest);
    return failed || !total || viola_verify64(digest, expected);
}

int main(int argc, char** argv) {
    static const uint8_t expected_prop[VIOLA_DIGEST_SIZE] = VIOLA_INITIAL_PROP_SHA512_BYTES;
    static const uint8_t expected_pgp[VIOLA_DIGEST_SIZE] = VIOLA_PUBLISHER_PGP_SHA512_BYTES;
    static const uint8_t expected_customize[VIOLA_DIGEST_SIZE] = VIOLA_CUSTOMIZE_SH_SHA512_BYTES;
    static const uint8_t expected_verify[VIOLA_DIGEST_SIZE] = VIOLA_VERIFY_SH_SHA512_BYTES;
    uint8_t manifest[VIOLA_MANIFEST_MAX], signature[VIOLA_SIGNATURE_MAX];
    uint8_t prop[16384], pgp[65536];
    uint8_t prop_digest[VIOLA_DIGEST_SIZE], pgp_digest[VIOLA_DIGEST_SIZE];
    size_t manifest_size, signature_size, prop_size, pgp_size;
    struct viola_manifest_view view;
    unsigned i;
    int result;

    if (argc != 4 || strcmp(argv[1], "verify") || strcmp(argv[2], "--module-dir")) {
        fputs("usage: viola-host verify --module-dir DIRECTORY\n", stderr);
        return 2;
    }
    if (read_bounded(argv[3], "viola.manifest", manifest, sizeof(manifest), &manifest_size) ||
        read_bounded(argv[3], "viola.sig", signature, sizeof(signature), &signature_size) ||
        read_bounded(argv[3], "viola.pgp", pgp, sizeof(pgp), &pgp_size) ||
        read_bounded(argv[3], "module.prop", prop, sizeof(prop), &prop_size))
        return 1;
    if (verify_fixed_script(argv[3], "customize.sh", expected_customize) ||
        verify_fixed_script(argv[3], "verify.sh", expected_verify)) {
        fputs("viola-host: installer script rejected\n", stderr);
        return 1;
    }
    if (!pgp_size || viola_hash(pgp_digest, pgp, pgp_size) ||
        viola_verify64(pgp_digest, expected_pgp)) {
        fputs("viola-host: viola.pgp certificate rejected\n", stderr);
        return 1;
    }
    if (!prop_size || viola_hash(prop_digest, prop, prop_size) ||
        viola_verify64(prop_digest, expected_prop)) {
        fputs("viola-host: module.prop metadata rejected\n", stderr);
        return 1;
    }
    result = viola_manifest_verify(manifest, manifest_size, signature, signature_size, &view);
    if (result) {
        fprintf(stderr, "viola-host: %s\n", viola_result_string(result));
        return 1;
    }
    for (i = 0; i < view.entry_count; ++i) {
        struct viola_entry entry;
        char relative[128];
        uint8_t buffer[16384], digest[64];
        uint64_t count = 0;
        struct viola_sha512_ctx hash;
        FILE* file;
        size_t bytes;
        int failed;

        if (viola_entry_at(&view, i, &entry) ||
            viola_entry_path(&entry, relative, sizeof(relative)))
            return 1;
        file = package_file(argv[3], relative);
        if (!file)
            return 1;
        viola_sha512_init(&hash);
        while ((bytes = fread(buffer, 1, sizeof(buffer), file))) {
            if (count > entry.size || bytes > entry.size - count) {
                fclose(file);
                return 1;
            }
            count += bytes;
            viola_sha512_update(&hash, buffer, bytes);
        }
        failed = ferror(file);
        if (fclose(file))
            failed = 1;
        viola_sha512_final(&hash, digest);
        if (failed || count != entry.size || viola_verify64(digest, entry.sha512)) {
            fprintf(stderr, "viola-host: payload rejected: %s\n", relative);
            return 1;
        }
    }
    puts("viola-host: core signature, identity, metadata and payloads verified");
    return 0;
}
