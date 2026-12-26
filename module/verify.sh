#!/system/bin/sh
# SPDX-License-Identifier: MIT
#
# Tosya - Verified package extraction.
# Adapted from RikkaApps/Riru-ModuleTemplate, template/magisk_module/verify.sh
# at 98a1203492fe56258fa15e06d5239333f3b342d0.
# Copyright (c) 2020 Rikka
# Copyright (c) 2026 Rouyashiki <https://rouyashiki.org> and contributors
# License: MIT (full terms retained in module/LICENSE-ModuleTemplate).

abort_verify() {
  ui_print "! $1"
  [ -n "${TOSYA_VERIFY_DIR:-}" ] && rm -rf "$TOSYA_VERIFY_DIR"
  abort "! This ZIP may be corrupted; please try downloading again"
}

# Only generated relative file names are accepted by unzip's pattern interface.
tosya_verify_path() {
  case "$1" in
    '' | /* | */ | *//* | *[!A-Za-z0-9_./+-]* | *.sha256)
      abort_verify "Invalid package file name: $1"
      ;;
  esac
  case "/$1/" in
    */../* | */./*)
      abort_verify "Invalid package file name: $1"
      ;;
  esac
}

# extract <zip> <file> <target dir>; checksum sidecars stay in temporary storage.
extract() {
  verify_zip=$1
  verify_file=$2
  verify_dir=$3
  tosya_verify_path "$verify_file"
  verify_path="$verify_dir/$verify_file"
  verify_hash_path="$TOSYA_VERIFY_DIR/hashes/$verify_file.sha256"

  unzip -o "$verify_zip" "$verify_file" -d "$verify_dir" >&2 ||
    abort_verify "Unable to extract $verify_file"
  if [ ! -f "$verify_path" ] || [ -L "$verify_path" ]; then
    abort_verify "Missing package file: $verify_file"
  fi
  if [ -e "$verify_hash_path" ] || [ -L "$verify_hash_path" ]; then
    abort_verify "Duplicate package file: $verify_file"
  fi
  unzip -o "$verify_zip" "$verify_file.sha256" -d "$TOSYA_VERIFY_DIR/hashes" >&2 ||
    abort_verify "Unable to extract $verify_file.sha256"
  if [ ! -f "$verify_hash_path" ] || [ -L "$verify_hash_path" ]; then
    abort_verify "Missing checksum: $verify_file"
  fi
  verify_hash="$(cat "$verify_hash_path")"
  [ "${#verify_hash}" -eq 64 ] || abort_verify "Invalid checksum: $verify_file"
  case "$verify_hash" in
    *[!0-9a-f]*) abort_verify "Invalid checksum: $verify_file" ;;
  esac
  (cd "$verify_dir" && printf '%s  %s\n' "$verify_hash" "$verify_file" | sha256sum -c - >/dev/null) ||
    abort_verify "Failed to verify $verify_file"
}

tosya_verify_archive_count() {
  verify_expected=$1
  verify_listing="$(LC_ALL=C unzip -l "$ZIPFILE" 2>/dev/null)" ||
    abort_verify "Unable to inspect package archive"
  verify_stage=0
  verify_count=0
  while IFS= read -r verify_line; do
    case "$verify_line" in
      *'----'*)
        case "$verify_line" in
          *[!-' ']*) ;;
          *)
            if [ "$verify_stage" -eq 0 ]; then
              verify_stage=1
            elif [ "$verify_stage" -eq 1 ]; then
              verify_stage=2
            else
              abort_verify "Malformed package archive listing"
            fi
            continue
            ;;
        esac
        ;;
    esac
    if [ "$verify_stage" -eq 1 ]; then
      verify_count=$((verify_count + 1))
    fi
  done <<EOF
$verify_listing
EOF
  [ "$verify_stage" -eq 2 ] && [ "$verify_count" -eq "$verify_expected" ] ||
    abort_verify "Unexpected or duplicate entries in package archive"
}

tosya_verify_package() {
  ui_print "- Checking package integrity"
  mkdir -p "$TOSYA_VERIFY_DIR/hashes" || abort_verify "Cannot create checksum directory"
  extract "$ZIPFILE" files.list "$TOSYA_VERIFY_DIR"
  [ -s "$TOSYA_VERIFY_DIR/files.list" ] || abort_verify "Empty package file list"
  verify_payloads=0
  while IFS= read -r package_file || [ -n "$package_file" ]; do
    case "$package_file" in
      files.list)
        abort_verify "Invalid package file list"
        ;;
      customize.sh | verify.sh)
        extract "$ZIPFILE" "$package_file" "$TOSYA_VERIFY_DIR"
        ;;
      *)
        extract "$ZIPFILE" "$package_file" "$MODPATH"
        ;;
    esac
    verify_payloads=$((verify_payloads + 1))
  done < "$TOSYA_VERIFY_DIR/files.list"
  tosya_verify_archive_count "$((verify_payloads * 2 + 2))"
  ui_print "- Package integrity verified"
}
