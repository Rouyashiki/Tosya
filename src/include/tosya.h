/* SPDX-License-Identifier: GPL-2.0 */
// tosya: kernel-side uid existence guard (userspace-resolved policy).
#ifndef TOSYA_H
#define TOSYA_H

#include <linux/jump_label.h>
#include <linux/sched.h>
#include <linux/types.h>
#include <linux/uidgid.h>

/*
 * Android package name validation (FrameworkParsingPackageUtils.validateName):
 * each '.'-delimited segment starts with a letter; digits and '_' follow.
 */
static inline bool tosya_package_name_ok(const u8 *name, u32 len)
{
	bool front = true;
	u32 i;

	if (len == 0)
		return false;
	for (i = 0; i < len; i++) {
		u8 c = name[i];

		if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
			front = false;
			continue;
		}
		if (!front && ((c >= '0' && c <= '9') || c == '_'))
			continue;
		if (c == '.') {
			front = true;
			continue;
		}
		return false;
	}
	return true;
}

#define POLICY_MAX_PAIRS 65536

/*
 * Two-table UID hiding layout: target slots mirror the kernel's uidhash lines
 * (POLICY_WAY slots per 64-byte line, probing up to POLICY_PROBE_MAX lines)
 * with interned caller bitmasks; callers are indexed densely by app id.
 */
#define POLICY_WAY 8
#define POLICY_PROBE_MAX 4
#define POLICY_MIN_LINES 16
#define POLICY_MAX_LINES 32768
#define POLICY_MAX_CALLERS 4096
/*
 * High bit OR'd into a hidden UID inside find_user(): bit 30 sits above
 * 2 * UIDHASH_BITS for every Linux UIDHASH_BITS (<= 15), so
 * __uidhashfn(uid | POLICY_UID_MASK_BIT) == __uidhashfn(uid) without a
 * replacement pool or runtime uidhash probing, while never matching a real UID
 * or INVALID_UID (-1).
 */
#define POLICY_UID_MASK_BIT (1u << 30)
#define POLICY_ID_NONE 0xffffffffu
#define POLICY_APP_ID_MIN 10000u
#define POLICY_APP_ID_SPAN 10000u
#define TOSYA_CALLER_LONGS ((POLICY_APP_ID_SPAN + 63u) / 64u)
#define POLICY_WILD_FLAG (1u << 15)

struct uid_pair { // 8 bytes; POLICY_WAY fill one cache line
	u32 target;
	u16 flags; // POLICY_WILD_FLAG
	u16 mask_id; // index into interned caller mask pool; 0 = empty
};

struct uid_pair64 { // 16 bytes; inline 64-bit mask when nmask_words == 1
	u32 target;
	u32 flags; // POLICY_WILD_FLAG
	u64 mask;
};

struct policy;
int policy_prepare(const u32 *pairs, u32 npairs, struct policy **out);
void policy_commit(struct policy *candidate);
void policy_abort(struct policy *candidate);
int policy_apply(const u32 *pairs, u32 npairs);

/* Diagnostics jump label; patched to NOP when disabled. */
extern struct static_key_false tosya_debug_key;
#define TOSYA_DEBUG_ON() static_branch_unlikely(&tosya_debug_key)
void tosya_debug_init(bool on);

u32 policy_lookup_as(uid_t caller, uid_t target);

/*
 * Birth identity tag in free high bits of thread_info.flags:
 *   bits 40..53: app_id + 1 (0 = untagged)
 *   bit 54:      task is inside guarded iterate_shared/iterate (bypass dcache masking
 *                so FUSE READDIRPLUS fuse_direntplus_link never binds a real inode
 *                onto a negative mask dentry)
 *   bit 55:      pending isolated child awaiting first APK/lib open
 * Written once at credential birth and inherited across fork.
 */
#define TOSYA_TAG_SHIFT 40
#define TOSYA_TAG_MASK 0x3fffUL
#define TOSYA_APP_MIN POLICY_APP_ID_MIN
#define TOSYA_APP_SPAN POLICY_APP_ID_SPAN
// Per-user app domains: 10000..19999 app, 20000..29999 sandbox, 30000..39999 pcc.
#define TOSYA_DOMAIN_END 40000u
#define TOSYA_ISOLATED_START 90000u
#define TOSYA_TAG_IN_READDIR (1UL << 54)
#define TOSYA_TAG_PENDING (1UL << 55)
#define TOSYA_TAG_EXT_CREATE_DENY (1UL << 56)

/*
 * Per-inode guard metadata in free high bits of inode->i_data.flags
 * (Linux AS_* uses 0..25, SuSFS 33..39, Kasumi 40..45):
 *   bits 46..56: dir_guard pool slot + 1 (0 = unguarded)
 *   bit 57:      stat_guard active on this inode
 *   bit 58:      dir_guard readdir filtering active on this inode
 *   bit 59:      APK/lib shadow active on this inode
 */
#define TOSYA_IDATA_SLOT_SHIFT 46
#define TOSYA_IDATA_SLOT_BITS 11
#define TOSYA_IDATA_SLOT_MASK 0x7ffUL
#define TOSYA_IDATA_STAT_BIT 57
#define TOSYA_IDATA_READDIR_BIT 58
#define TOSYA_IDATA_SHADOW_BIT 59
#define TOSYA_IDATA_STAT (1UL << TOSYA_IDATA_STAT_BIT)
#define TOSYA_IDATA_READDIR (1UL << TOSYA_IDATA_READDIR_BIT)
#define TOSYA_IDATA_SHADOW (1UL << TOSYA_IDATA_SHADOW_BIT)
#define TOSYA_IDATA_DIR_MASK                                 \
	((TOSYA_IDATA_SLOT_MASK << TOSYA_IDATA_SLOT_SHIFT) | \
	 TOSYA_IDATA_READDIR)
#define TOSYA_IDATA_ALL_MASK \
	(TOSYA_IDATA_DIR_MASK | TOSYA_IDATA_STAT | TOSYA_IDATA_SHADOW)

// Max tracked APK and extracted native-library shadow records.
#define TOSYA_APK_MAX 65536

#define TOSYA_DIR_MAX 1024u
#define TOSYA_DIR_REL_MAX 131072u
#define TOSYA_DIR_NAME_MAX 65535u
#define TOSYA_DIR_INDEX_BUDGET (64u * 1024u * 1024u)
#define TOSYA_NAME_MAX 255u
int tosya_dir_init(void);
void tosya_dir_exit(void);
void tosya_dir_refresh(void);
void tosya_dir_names_reset(void);
int tosya_dir_name_add_flags(u32 caller, const u8 *name, u32 len, u16 flags);
int tosya_dir_name_add(u32 caller, const u8 *name, u32 len);
struct dir_transaction;
int tosya_dir_rules_prepare(const u32 *pairs, u32 npairs,
			    struct dir_transaction **out);
void tosya_dir_rules_commit(struct dir_transaction *tx);
void tosya_dir_rules_abort(struct dir_transaction *tx);
void tosya_dir_rules_counts(const struct dir_transaction *tx,
			    u32 *package_names, u32 *package_pairs,
			    u32 *uid_pairs, u32 *dir_pairs, u32 *index_bytes);
u32 tosya_dir_staged_pairs(void);
u32 tosya_dir_staged_names(void);
struct qstr;
struct dir_guard;
struct dentry;
struct inode;
struct file;
struct wait_queue_head;
#ifndef __KERNEL__
/* Look up (parent, last) in the per-parent perfect table; sets mask_bytes/mask_hash on hit. */
bool tosya_dir_walk_last(struct dentry *parent, const struct qstr *last,
			 const u8 **mask_bytes, u32 *mask_hash);
#endif
bool tosya_dir_rename_forbidden(struct dentry *old_dentry,
				struct dentry *new_dentry);
bool tosya_dir_ext_create_forbidden(const struct dentry *parent,
				    const struct dentry *dentry);
bool tosya_dir_ext_open_perm_denied(struct inode *dir, int mask);
void tosya_dir_set_ext_open_perm(bool active);
struct dentry *
tosya_dir_lookup_fast(void *nd, void *a1, void *a2, struct dir_guard *g,
		      u32 app, u32 dentry_off, u32 last_off, u32 flags_off,
		      struct dentry *(*orig_fn)(void *, void *, void *));
struct dentry *tosya_dir_d_lookup_rcu(
	const struct dentry *parent, const struct qstr *name,
	unsigned int *seqp, struct dir_guard *g, u32 app,
	struct dentry *(*orig_fn)(const struct dentry *, const struct qstr *,
				  unsigned int *));
struct dentry *tosya_dir_d_lookup(
	const struct dentry *parent, const struct qstr *name,
	struct dir_guard *g, u32 app,
	struct dentry *(*orig_fn)(const struct dentry *, const struct qstr *));
struct dentry *tosya_dir_d_alloc_parallel(
	struct dentry *parent, const struct qstr *name,
	struct wait_queue_head *wq, struct dir_guard *g, u32 app,
	struct dentry *(*orig_fn)(struct dentry *, const struct qstr *,
				  struct wait_queue_head *));
struct dir_context;
int tosya_dir_iterate_file(struct file *file, struct dir_context *ctx,
			   struct dir_guard *g, u32 app,
			   int (*orig_fn)(struct file *, struct dir_context *));
bool tosya_iterate_dir_ready(void);
void tosya_dir_evict_inode(struct inode *inode);
struct super_block;
void tosya_dir_forget_super(struct super_block *sb);
bool tosya_dir_rebind_dentry(struct inode *inode, const struct dentry *dentry);
void tosya_dir_rebind_inode(struct inode *inode);
void tosya_dir_resolve_syms(void);
void tosya_dir_set_evict_ready(bool ready);
bool tosya_dir_evict_ready(void);
bool tosya_lookup_fast_partial(void);
extern u32 g_dir_dormant_n;
extern u32 g_stat_dormant_n;
extern unsigned long g_stat_pool_bytes;
u32 tosya_dir_name_count(void);
u32 tosya_dir_guard_count(void);
void tosya_dir_guard_counts(u32 *live, u32 *dormant);

u32 tosya_encode_dev(dev_t s_dev);

#define TOSYA_SHADOW_DEV_MAX 4u
extern u32 g_shadow_n;
extern dev_t g_shadow_devs[TOSYA_SHADOW_DEV_MAX];
extern u32 g_shadow_dev_n;
int tosya_shadow_open(struct inode *inode, struct file *file);

static __always_inline bool tosya_shadow_dev_match(dev_t s_dev)
{
	const u32 n = smp_load_acquire(&g_shadow_dev_n);
	u32 i;

	if (likely(n == 0u))
		return false;
	if (likely(n <= TOSYA_SHADOW_DEV_MAX)) {
		for (i = 0; i < n; i++)
			if (READ_ONCE(g_shadow_devs[i]) == s_dev)
				return true;
		return false;
	}
	return true;
}
bool tosya_apk_shadow_apply(struct inode *inode);
void tosya_apk_shadow_reclaim(struct inode *inode);
void tosya_apk_shadow_sweep(void);
void tosya_apk_stream_lock(void);
void tosya_apk_stream_unlock(void);
int tosya_apk_stream_locked(u32 op, u32 uid, u32 dev, u64 ino);
u32 tosya_apk_stream_finish(void);

void tosya_tag_name(u32 app);
void tosya_tag_close(void);
bool tosya_tag_readdir_enter(void);
void tosya_tag_readdir_exit(bool prev);
#ifdef TOSYA_SHADOW_TEST
bool tosya_tag_pending(void);
#else
static __always_inline bool tosya_tag_pending(void)
{
	return (READ_ONCE(task_thread_info(current)->flags) &
		TOSYA_TAG_PENDING) != 0;
}

static __always_inline bool tosya_tag_in_readdir(void)
{
	return (READ_ONCE(task_thread_info(current)->flags) &
		TOSYA_TAG_IN_READDIR) != 0;
}
#endif

struct pt_regs;

#include <linux/rcupdate.h>

/* First member of struct policy so the inlined fast path reads one cache line from g_pol. */
struct policy_hot {
	const u16 *cid;
	const struct uid_pair64 *tgt64; // non-NULL when nmask_words == 1
	const struct uid_pair *tgt;
	const u64 *mask_pool;
	const u64 *caller_bm;
	u32 wild;
	u32 ngroups;
	u32 nlines_mask;
	u32 nprobe;
	u32 nmask_words;
};

struct policy;

extern struct policy *g_pol __rcu;
extern u64 g_uid_callers[TOSYA_CALLER_LONGS];
extern u64 g_dir_callers[TOSYA_CALLER_LONGS];

static __always_inline bool tosya_caller_active(const u64 *bm, u32 app)
{
	return ((READ_ONCE(bm[app >> 6]) >> (app & 63u)) & 1ull) != 0ull;
}

/* Requires an RCU-pinned policy snapshot; cid must be read from that same snapshot. */
u32 policy_lookup_slow(uid_t target, const struct policy_hot *hot, u32 cid);
void policy_tagless_note(void);

static __always_inline u32 policy_cid_hot(const struct policy_hot *hot, u32 app)
{
	const u32 id = (app < TOSYA_APP_SPAN) ? hot->cid[app] : 0xffffu;

	return (id != 0xffffu) ? id : POLICY_ID_NONE;
}

static __always_inline u32 tosya_tag_app(void)
{
	return (u32)((task_thread_info(current)->flags >> TOSYA_TAG_SHIFT) &
		     TOSYA_TAG_MASK);
}

static __always_inline u64 tosya_select(u64 when_true, u64 when_false,
					u32 nonzero)
{
#if defined(__aarch64__)
	u64 out;

	asm("cmp\t%w3, #0\n\tcsel\t%0, %1, %2, ne"
	    : "=r"(out)
	    : "r"(when_true), "r"(when_false), "r"(nonzero)
	    : "cc");
	return out;
#else
	/* The host test and the userspace model compile this file too. A real branch is fine
	 * there: nothing is timed, and x86 is not the target. */
	return nonzero ? when_true : when_false;
#endif
}

static __always_inline u32 tosya_barrier_u32(u32 val)
{
#if defined(__aarch64__)
	asm("" : "+r"(val));
#endif
	return val;
}

/*
 * Ruled-caller UID hiding check; caller has already verified either tag != 0
 * with active g_uid_callers[app] or pending isolated child (app ==
 * TOSYA_APP_SPAN for caller-0 wildcard rules). Target eligibility (target >=
 * POLICY_APP_ID_MIN and target != self) is folded branchlessly after the
 * lookup so every target UID takes the same path.
 */
static __always_inline u32 policy_query_ruled(u32 target, u32 app)
{
	const struct policy_hot *hot;
	const u32 target_app = target % 100000u;
	const u32 is_self = (u32)(app < POLICY_APP_ID_SPAN) &
			    (u32)(target_app == app + POLICY_APP_ID_MIN);
	const u32 eligible = tosya_barrier_u32(
		(u32)(target >= POLICY_APP_ID_MIN) & (is_self ^ 1u));
	u32 cid, res;

	rcu_read_lock();
	// struct policy_hot is the first member of the snapshot, so this is the same object.
	hot = (const struct policy_hot *)rcu_dereference(g_pol);
	if (unlikely(app >= POLICY_APP_ID_SPAN)) {
		if (!hot->wild) {
			rcu_read_unlock();
			return 0;
		}
		cid = POLICY_ID_NONE;
	} else if (likely(hot->ngroups == 1u && !hot->wild)) {
		if (unlikely(!tosya_caller_active(hot->caller_bm, app))) {
			rcu_read_unlock();
			return 0;
		}
		cid = 0u;
	} else if (hot->ngroups == 0u) {
		if (!hot->wild) {
			rcu_read_unlock();
			return 0;
		}
		cid = POLICY_ID_NONE;
	} else {
		cid = policy_cid_hot(hot, app);
		if (likely(cid == POLICY_ID_NONE && !hot->wild)) {
			rcu_read_unlock();
			return 0;
		}
	}
	if (likely(hot->nprobe == 1u && hot->tgt64 != NULL)) {
		const u32 h = target ^ (target >> 15);
		const u32 sub = h & (POLICY_WAY - 1);
		const u32 unit = (h >> 3) & hot->nlines_mask;
		const struct uid_pair64 *sl =
			&hot->tgt64[(size_t)unit * POLICY_WAY + sub];
		const u32 eq = (sl->target == target);
		const u32 bit = (u32)((sl->mask >> (cid & 63)) & 1u);
		const u32 hit = eq & bit & (cid != POLICY_ID_NONE);
		const u32 wild = eq & (sl->flags >> 15);

		res = (u32)tosya_select((u64)(target | POLICY_UID_MASK_BIT),
					(u64)0, (hit | wild) & eligible);
	} else {
		const u32 slow = policy_lookup_slow((uid_t)target, hot, cid);

		res = (u32)tosya_select((u64)slow, (u64)0, eligible);
	}
	rcu_read_unlock();
	return res;
}

/* Full UID hiding check (used by host tests and direct callers). */
static __always_inline u32 policy_query(uid_t target)
{
	const u32 tag_app = tosya_tag_app();
	const u32 app = tag_app - 1u;

	if (unlikely(tag_app == 0)) {
		if (tosya_tag_pending())
			return policy_query_ruled((u32)target, TOSYA_APP_SPAN);
		policy_tagless_note();
		return 0;
	}
	if (likely(app < POLICY_APP_ID_SPAN &&
		   !tosya_caller_active(g_uid_callers, app)))
		return 0;
	return policy_query_ruled((u32)target, app);
}

void tosya_apk_remove(void); // put every inode back (module exit)
void tosya_tag_adopt(u32 old_uid, u32 new_uid);
void tosya_tag_prime(void);
void tosya_tag_note(u32 old_uid, u32 new_uid);

/*
 * The status the userspace half reads over netlink (include/kaux.h). hooks.c
 * fills it in as the callsite hooks install.
 */
struct kaux_status;
void tosya_status_get(struct kaux_status *out);
void tosya_status_add_flags(unsigned int flags);
void tosya_status_set_apks(unsigned int inodes, unsigned int expected,
			   unsigned int failed);
void tosya_status_set_hidden(unsigned int names, unsigned int guards);
void tosya_status_set_hidden_failed(unsigned int failed);
void tosya_status_inc_policy_updates(void);
void tosya_status_inc_names_updates(void);
void tosya_status_note(int error);
void tosya_status_rules_begin(void);
void tosya_status_rules_error(int error, u32 stage);
void tosya_status_rules_commit(u32 names, u32 packages, u32 uids, u32 pairs,
			       u32 bytes);

int policy_init(void);
void policy_free(void);

#ifdef __KERNEL__
struct tosya_fast {
	unsigned long orig[6];
	unsigned long dir_pool_bytes;
	u32 nd_dentry_off;
	u32 dir_has_wild;
} __aligned(64);
extern struct tosya_fast tosya_fast;
#endif

int hooks_install(void);
void hooks_remove(void);

struct tosya_insn_patch {
	void *addr;
	u32 expected;
	u32 replacement;
};

/* Compare and publish aligned kernel instructions atomically while CPUs are
 * stopped. A nonzero return means no instruction was modified. */
struct tosya_text_span;
int tosya_patch_insns(const struct tosya_insn_patch *patches, size_t count);
bool tosya_text_spans(const struct tosya_text_span **spans, size_t *count);

// Read kernel text through the nofault copy for caller inspection and diagnostics.
bool tosya_read(const void *src, void *dst, size_t len);
int tosya_patch_init(void);
unsigned long tosya_sym(const char *name);
bool tosya_is_native_vfs_table(const struct super_block *sb,
			       const void *ops_table);
bool tosya_is_native_vfs_code(const struct super_block *sb,
			      unsigned long fn_addr);
struct inode_operations;
const struct inode_operations *
tosya_ext_iop_original(const struct inode *inode);
int tosya_ext_iop_replace(struct inode *inode,
			  const struct inode_operations *expected,
			  const struct inode_operations *replacement);

/*
 * Resolve a complete, aligned function range inside core kernel text.
 * Returns 0 on success or a negative errno with both outputs cleared.
 */
int tosya_symbol_range(const char *name, unsigned long *addr,
		       unsigned long *size);

/*
 * Raw symbol entry address, without preferring a CFI jump-table entry.
 * Returns zero when the name cannot be resolved.
 */
unsigned long tosya_lookup_raw(const char *name);

/*
 * Verified non-kCFI `.cfi_jt` jump-table stub inside core kernel text that
 * branches directly to @orig, or zero when absent / not applicable.
 */
unsigned long tosya_lookup_cfi_jt(const char *name, unsigned long orig);

/*
 * aarch64 branch helpers, kept inline so the host test can check the encoder: a
 * direct branch is 26 bits of word offset, i.e. +/-128 MB, which is exactly the
 * reach that decides whether a module can call into the kernel image.
 */
#define ARM64_B 0x14000000u
#define ARM64_BL 0x94000000u

static inline bool arm64_is_bl(u32 insn)
{
	return (insn & 0xFC000000u) == ARM64_BL;
}

static inline u32 arm64_branch(u32 op, unsigned long from, unsigned long to)
{
	long off = (long)(to - from);

	if ((off & 3) || off < -(1L << 27) || off >= (1L << 27))
		return 0;
	return op | (((u32)(off >> 2)) & 0x03FFFFFFu);
}

static inline unsigned long arm64_bl_target(unsigned long pc, u32 insn)
{
	long off = (long)(insn & 0x03FFFFFFu) << 2;

	return pc + (unsigned long)((off ^ (1L << 27)) - (1L << 27));
}

int netlink_init(void);
void netlink_exit(void);
void tosya_netlink_clear_rules(void);

#endif
