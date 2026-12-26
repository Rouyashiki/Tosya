// SPDX-License-Identifier: GPL-2.0
#pragma once

#include <filesystem>
#include <string>

namespace tosya_sync {

// Cryptographically verifies the module directory's OpenPGP P-521 ECDSA-SHA512
// Viola signature, build identity, viola.pgp certificate, directory allowlist,
// canonical module.prop/module.prop.orig metadata, and every active payload's
// SHA-512 digest (plus /proc/self/exe identity when enforce_android_self is set).
[[nodiscard]] bool verify_module_viola(const std::filesystem::path& module_dir,
                                       bool enforce_android_self, std::string& reason_out);

}  // namespace tosya_sync
