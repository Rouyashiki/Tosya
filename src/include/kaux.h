/* SPDX-License-Identifier: GPL-2.0 */
/*
 * kaux.h - Generic Netlink v12 wire format shared between tosya.ko and userspace.
 *
 * RULES begins with declared counts and carries typed UID, dictionary and
 * relation batches. END validates and publishes the whole candidate.
 * APKS remains incremental. STATUS reports active counts and last rule result.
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
#define KAUX_FAMILY_VERSION 12u
#define KAUX_BATCH_BYTES 32768u
#define KAUX_MAX_UID_PAIRS 65536u
#define KAUX_MAX_PACKAGE_PAIRS 65536u
#define KAUX_MAX_DIR_PAIRS 131072u
#define KAUX_MAX_NAMES 65535u
#define KAUX_MAX_NAME_LEN 255u
#define KAUX_INDEX_BUDGET (64u * 1024u * 1024u)

enum {
	KAUX_ATTR_UNSPEC,
	KAUX_ATTR_KIND,
	KAUX_ATTR_COUNTS, /* struct kaux_rule_counts, RULES BEGIN only */
	KAUX_ATTR_COUNT,
	KAUX_ATTR_RECORDS,
	KAUX_ATTR_STATUS,
	KAUX_ATTR_SECTION, /* KAUX_SECTION_*, RULES BATCH only */
	KAUX_ATTR_VIOLA_MANIFEST, /* signed viola.manifest bytes */
	KAUX_ATTR_VIOLA_SIGNATURE, /* OpenPGP P-521 detached viola.sig bytes */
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
	KAUX_CMD_VIOLA, /* verify and latch signed Viola manifest in kernel */
	__KAUX_CMD_MAX
};
#define KAUX_CMD_MAX (__KAUX_CMD_MAX - 1)

#define KAUX_KIND_RULES 0u
#define KAUX_KIND_APKS 1u
#define KAUX_KIND_MAX KAUX_KIND_APKS

#define KAUX_SECTION_UIDS 0u
#define KAUX_SECTION_NAMES 1u
#define KAUX_SECTION_RELATIONS 2u

struct kaux_rule_counts {
	uint32_t uid_pairs;
	uint32_t names;
	uint32_t package_pairs;
};

#define KAUX_RULE_STAGE_NONE 0u
#define KAUX_RULE_STAGE_RECEIVE 1u
#define KAUX_RULE_STAGE_VALIDATE 2u
#define KAUX_RULE_STAGE_POLICY 3u
#define KAUX_RULE_STAGE_DIRECTORY 4u

#define KAUX_OP_ADD 0u
#define KAUX_OP_DEL 1u
#define KAUX_OP_MAX KAUX_OP_DEL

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

/* Dictionary name flags in kaux_name_rec.flags. */
#define KAUX_NAME_F_DATA_APP 0x1u /* package codePath lives under /data/app/ */
#define KAUX_NAME_F_VALID KAUX_NAME_F_DATA_APP

/* Sequential one-based dictionary IDs, followed by padded name bytes. */
struct kaux_name_rec {
	uint32_t name_id;
	uint16_t name_len;
	uint16_t flags; /* KAUX_NAME_F_* */
};

/* A package relation references an existing dictionary ID. */
struct kaux_name_pair {
	uint32_t caller;
	uint32_t name_id;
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
	uint32_t rules_generation;
	uint32_t package_names;
	uint32_t package_pairs;
	uint32_t uid_pairs;
	uint32_t dir_pairs;
	int32_t rules_errno;
	uint32_t rules_stage;
	uint32_t rules_attempt;
	uint32_t index_bytes;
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
/* At least one conflicting kernel module load was blocked after activation. */
#define KAUX_F_CONFLICT_BLOCKED 0x400u
/* Signed Viola manifest verified in kernel and caller admission active. */
#define KAUX_F_VIOLA_VERIFIED 0x800u

KAUX_STATIC_ASSERT(sizeof(struct kaux_apk_rec) == 24,
		   "kaux_apk_rec is the wire image");
KAUX_STATIC_ASSERT(sizeof(struct kaux_policy_rec) == 8,
		   "kaux_policy_rec is the wire image");
KAUX_STATIC_ASSERT(sizeof(struct kaux_rule_counts) == 12, "rule counts");
KAUX_STATIC_ASSERT(sizeof(struct kaux_name_pair) == 8, "name relation");
KAUX_STATIC_ASSERT(sizeof(struct kaux_name_rec) == 8,
		   "kaux_name_rec is the wire image");
KAUX_STATIC_ASSERT(sizeof(struct kaux_status) == 96,
		   "kaux_status is the wire image");

#endif
