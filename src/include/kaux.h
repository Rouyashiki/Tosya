/* SPDX-License-Identifier: GPL-2.0 */
/*
 * kaux.h - Generic Netlink v10 wire format shared between tosya.ko and userspace.
 *
 *   KAUX_CMD_PING     -> ACK
 *   KAUX_CMD_BEGIN    KAUX_ATTR_KIND (u32: POLICY / APKS / NAMES)
 *   KAUX_CMD_BATCH    KAUX_ATTR_COUNT (u32) + KAUX_ATTR_RECORDS (binary)
 *   KAUX_CMD_END      optional KAUX_ATTR_FLAGS (u32: KAUX_END_F_*)
 *   KAUX_CMD_STATUS   -> reply: KAUX_ATTR_STATUS = struct kaux_status (60 bytes)
 *   KAUX_CMD_REFRESH  re-scan protected parent directories
 *
 * Little-endian, naturally aligned, no packing.
 */
#ifndef TOSYA_KAUX_H
#define TOSYA_KAUX_H

#ifdef __KERNEL__
#include <linux/types.h>
#else
#include <stdint.h>
#endif

#ifdef __cplusplus
#define KAUX_STATIC_ASSERT(cond, msg) static_assert(cond, msg)
#else
#define KAUX_STATIC_ASSERT(cond, msg) _Static_assert(cond, msg)
#endif

#define KAUX_FAMILY_NAME "tosya"
#define KAUX_FAMILY_VERSION 10u
#define KAUX_BATCH_BYTES 32768u

enum {
	KAUX_ATTR_UNSPEC,
	KAUX_ATTR_KIND, /* u32: KAUX_KIND_* (KAUX_CMD_BEGIN) */
	KAUX_ATTR_FLAGS, /* u32: KAUX_END_F_* (optional on KAUX_CMD_END) */
	KAUX_ATTR_COUNT, /* u32: record count (KAUX_CMD_BATCH) */
	KAUX_ATTR_RECORDS, /* binary: record payload (KAUX_CMD_BATCH) */
	KAUX_ATTR_STATUS, /* binary: struct kaux_status (KAUX_CMD_STATUS reply) */
	__KAUX_ATTR_MAX
};
#define KAUX_ATTR_MAX (__KAUX_ATTR_MAX - 1)

enum {
	KAUX_CMD_UNSPEC,
	KAUX_CMD_PING,
	KAUX_CMD_BEGIN,
	KAUX_CMD_BATCH,
	KAUX_CMD_END,
	KAUX_CMD_STATUS,
	KAUX_CMD_REFRESH, /* resolve protected directories again (e.g. user added) */
	__KAUX_CMD_MAX
};
#define KAUX_CMD_MAX (__KAUX_CMD_MAX - 1)

/* Stream kinds accepted by KAUX_CMD_BEGIN (KAUX_ATTR_KIND). */
#define KAUX_KIND_POLICY 0u
#define KAUX_KIND_APKS 1u
/* Package names hidden under protected data directories; replaced whole at END. */
#define KAUX_KIND_NAMES 2u
#define KAUX_KIND_MAX KAUX_KIND_NAMES

/* Record operations for KAUX_KIND_APKS (incremental add/drop ledger). */
#define KAUX_OP_ADD 0u
#define KAUX_OP_DEL 1u
#define KAUX_OP_MAX KAUX_OP_DEL

/* Optional flags on KAUX_CMD_END (KAUX_ATTR_FLAGS; absent or 0 = apply immediately). */
#define KAUX_END_F_DEFER_DIR 0x1u

/* One APK/library shadow record (fixed 24 bytes, 8-byte aligned). */
struct kaux_apk_rec {
	uint64_t ino; /* st_ino of the APK or library */
	uint32_t op; /* KAUX_OP_* */
	uint32_t uid;
	uint32_t dev; /* encoded st_dev */
	uint32_t pad; /* must be 0 */
};

/* One policy line: (caller, target) uid pair. */
struct kaux_policy_rec {
	uint32_t caller;
	uint32_t target;
};

/*
 * One hidden name header: who may not see it (0 = every caller, otherwise an
 * app uid), followed by name_len bytes zero-padded to a 4-byte boundary.
 */
struct kaux_name_rec {
	uint32_t caller;
	uint32_t name_len;
};

/* Fixed-size module status returned in KAUX_ATTR_STATUS. */
struct kaux_status {
	uint32_t magic; /* KAUX_STATUS_MAGIC */
	uint32_t size; /* sizeof(struct kaux_status) */
	uint32_t version; /* KAUX_FAMILY_VERSION */
	uint32_t flags; /* KAUX_F_* */
	uint32_t apk_inodes;
	uint32_t apk_offered;
	uint32_t apk_failed; /* last apply */
	uint32_t apk_failed_total; /* since load */
	int32_t last_error;
	uint32_t apk_updates;
	uint32_t hidden_names;
	uint32_t hidden_guards;
	uint32_t hidden_failed;
	uint32_t policy_updates;
	uint32_t names_updates;
};

/* Protocol marker ("kaux" in little-endian bytes). */
#define KAUX_STATUS_MAGIC 0x7875616bu

/* Callsite hook installation and runtime subsystem flags reported via status. */
#define KAUX_F_FIND_USER 0x1u
#define KAUX_F_COMMIT_CREDS 0x2u
#define KAUX_F_LOOKUP_FAST 0x4u
#define KAUX_F_UNLOCK_INODE 0x8u
#define KAUX_F_EVICT 0x10u
/* The last APK stream left every entry in place. */
#define KAUX_F_APKS 0x20u
/* The directory guard is protecting at least one parent (live or dormant). */
#define KAUX_F_HIDDEN 0x40u
#define KAUX_F_D_LOOKUP 0x80u
/* APK records may have changed since the last END counted active inodes. */
#define KAUX_F_APKS_PENDING 0x100u
/* Directory-only REF-walk / s_op fallback; does not imply APK reclaim. */
#define KAUX_F_DIR_COMPAT 0x200u

KAUX_STATIC_ASSERT(sizeof(struct kaux_apk_rec) == 24,
		   "kaux_apk_rec is the wire image");
KAUX_STATIC_ASSERT(sizeof(struct kaux_policy_rec) == 8,
		   "kaux_policy_rec is the wire image");
KAUX_STATIC_ASSERT(sizeof(struct kaux_name_rec) == 8,
		   "kaux_name_rec is the wire image");
KAUX_STATIC_ASSERT(sizeof(struct kaux_status) == 60,
		   "kaux_status is the wire image");

#endif
