// SPDX-License-Identifier: GPL-2.0
/*
 * hooks.c - unified callsite BL hooks for all kernel interception points.
 *
 * The direct backend (callsite.c) rewrites BL instructions in core kernel text
 * targeting the symbol, leaving the original function body untouched. When VFS
 * inlining removes those paths, verified REF-walk hooks and VFS callbacks provide
 * directory coverage; a vendor tracepoint can also supply general eviction.
 *
 *   find_user         UID existence queries (getpriority/setpriority/ioprio)
 *   commit_creds      identity birth tracking on credential commit
 *   lookup_fast       fast dcache walk masking for hidden data directories
 *   d_lookup          create/unlink/mkdir/O_CREAT dcache lookup interception
 *   d_alloc_parallel       lookup_open/__lookup_slow in-lookup masking
 *   security_inode_rename  cross-directory rename write guard (vfs_rename fallback)
 *   unlock_new_inode       shadow newly instantiated APK/lib and dormant dir inodes
 *   evict             reclaim shadow and directory guard records on inode evict
 */
#include <linux/cred.h>
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/namei.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/tracepoint.h>
#include <linux/uidgid.h>
#include <linux/user.h>
#include <linux/version.h>
#include <linux/wait.h>

#include "tosya.h"
#include "callsite.h"
#include "a64_scan.h"
#include "dir_compat.h"
#include "kaux.h"

extern char g_dir_pool[];
extern unsigned long g_dir_pool_bytes;

enum {
	HOOK_FIND_USER = 0,
	HOOK_COMMIT_CREDS,
	HOOK_LOOKUP_FAST,
	HOOK_D_LOOKUP,
	HOOK_UNLOCK_NEW_INODE,
	HOOK_EVICT,
	HOOK_D_ALLOC_PARALLEL,
	HOOK_SECURITY_RENAME,
	HOOK_D_LOOKUP_RAW,
	HOOK_REF_LOOKUP,
	HOOK_SPLICE_ALIAS,
	HOOK_SHUTDOWN_SUPER,
	HOOK_KERNFS_EVICT,
	HOOK_COUNT,
};

extern struct user_struct *tosya_find_user_asm(kuid_t uid);
extern int tosya_commit_creds_asm(struct cred *new);
extern struct dentry *tosya_lookup_fast_asm(void *nd, void *a1, void *a2);
extern struct dentry *tosya_d_lookup_rcu_asm(const struct dentry *parent,
					     const struct qstr *name,
					     unsigned int *seqp);
extern struct dentry *tosya_d_lookup_asm(const struct dentry *parent,
					 const struct qstr *name);
extern struct dentry *tosya_d_lookup_raw_asm(const struct dentry *parent,
					     const struct qstr *name);
extern struct dentry *tosya_d_alloc_parallel_asm(struct dentry *parent,
						 const struct qstr *name,
						 wait_queue_head_t *wq);
extern int tosya_security_rename_asm(struct inode *old_dir,
				     struct dentry *old_dentry,
				     struct inode *new_dir,
				     struct dentry *new_dentry,
				     unsigned int flags);
extern void tosya_unlock_inode_asm(struct inode *inode);
extern void tosya_evict_asm(struct inode *inode);

struct user_struct *tosya_find_user_untagged(kuid_t uid);
struct user_struct *tosya_find_user_ruled(kuid_t uid, u32 app);
int tosya_commit_creds_slow(struct cred *new);
struct dentry *tosya_lookup_fast_slow(void *nd, void *a1, void *a2,
				      struct dir_guard *g, u32 app);
struct dentry *tosya_d_lookup_rcu_slow(const struct dentry *parent,
				       const struct qstr *name,
				       unsigned int *seqp, struct dir_guard *g,
				       u32 app);
struct dentry *tosya_d_lookup_slow(const struct dentry *parent,
				   const struct qstr *name, struct dir_guard *g,
				   u32 app);
struct dentry *tosya_d_lookup_raw_slow(const struct dentry *parent,
				       const struct qstr *name,
				       struct dir_guard *g, u32 app);
static struct dentry *tosya_ref_lookup(const struct dentry *parent,
				       const struct qstr *name);
static struct dentry *tosya_splice_alias(struct inode *inode,
					 struct dentry *dentry);
static void tosya_shutdown_super(struct super_block *sb);
static void tosya_kernfs_clear_inode(struct inode *inode);
struct dentry *tosya_d_alloc_parallel_slow(struct dentry *parent,
					   const struct qstr *name,
					   wait_queue_head_t *wq,
					   struct dir_guard *g, u32 app);
int tosya_security_rename_slow(struct inode *old_dir, struct dentry *old_dentry,
			       struct inode *new_dir, struct dentry *new_dentry,
			       unsigned int flags);
void tosya_unlock_inode_slow(struct inode *inode);
void tosya_evict_slow(struct inode *inode);

static const char *const g_commit_creds_callers[] = {
	"__sys_setuid",
	"__sys_setreuid",
	"__sys_setresuid",
	"__sys_setfsuid",
	"__arm64_sys_setuid",
	"__arm64_sys_setreuid",
	"__arm64_sys_setresuid",
	"__arm64_sys_setfsuid",
	"__arm64_sys_setuid16",
	"__arm64_sys_setreuid16",
	"__arm64_sys_setresuid16",
	"__arm64_sys_setfsuid16",
	NULL,
};

/* All three REF-walk entry paths must retain a verified call. */
static const char *const g_ref_lookup_callers[] = {
	"walk_component",
	"path_lookupat",
	"path_openat",
	NULL,
};

static const char *const g_kernfs_evict_callers[] = {
	"kernfs_evict_inode",
	NULL,
};

struct tosya_fast tosya_fast __aligned(64);
unsigned long tosya_orig_d_alloc_parallel __aligned(8);
unsigned long tosya_orig_security_rename __aligned(8);
unsigned long tosya_orig_d_lookup_raw __aligned(8);

struct tosya_callsite_hook tosya_hooks_table[HOOK_COUNT] = {
	[HOOK_FIND_USER] = {
		.name = "find_user",
		.hook = (unsigned long)tosya_find_user_asm,
	},
	[HOOK_COMMIT_CREDS] = {
		.name = "commit_creds",
		.callers = g_commit_creds_callers,
		.hook = (unsigned long)tosya_commit_creds_asm,
	},
	[HOOK_LOOKUP_FAST] = {
		.name = "lookup_fast",
		.hook = (unsigned long)tosya_lookup_fast_asm,
	},
	[HOOK_D_LOOKUP] = {
		.name = "d_lookup",
		.hook = (unsigned long)tosya_d_lookup_asm,
	},
	[HOOK_UNLOCK_NEW_INODE] = {
		.name = "unlock_new_inode",
		.hook = (unsigned long)tosya_unlock_inode_asm,
	},
	[HOOK_EVICT] = {
		.name = "evict",
		.hook = (unsigned long)tosya_evict_asm,
	},
	[HOOK_D_ALLOC_PARALLEL] = {
		.name = "d_alloc_parallel",
		.hook = (unsigned long)tosya_d_alloc_parallel_asm,
	},
	[HOOK_SECURITY_RENAME] = {
		.name = "security_inode_rename",
		.hook = (unsigned long)tosya_security_rename_asm,
	},
	[HOOK_D_LOOKUP_RAW] = {
		.name = "__d_lookup",
	},
	[HOOK_REF_LOOKUP] = {
		.name = "__d_lookup",
		.callers = g_ref_lookup_callers,
	},
	[HOOK_SPLICE_ALIAS] = {
		.name = "d_splice_alias",
	},
	[HOOK_SHUTDOWN_SUPER] = {
		.name = "generic_shutdown_super",
	},
	[HOOK_KERNFS_EVICT] = {
		.name = "clear_inode",
		.callers = g_kernfs_evict_callers,
	},
};

typedef struct user_struct *(*find_user_fn)(kuid_t);
typedef int (*commit_creds_fn)(struct cred *);
typedef struct dentry *(*lookup_fast_fn)(void *, void *, void *);
typedef struct dentry *(*d_lookup_rcu_fn)(const struct dentry *,
					  const struct qstr *, unsigned int *);
typedef struct dentry *(*d_lookup_fn)(const struct dentry *,
				      const struct qstr *);
typedef struct dentry *(*d_alloc_parallel_fn)(struct dentry *,
					      const struct qstr *,
					      wait_queue_head_t *);
typedef int (*security_rename_fn)(struct inode *, struct dentry *,
				  struct inode *, struct dentry *,
				  unsigned int);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
typedef struct mnt_idmap *tosya_ns_t;
typedef int (*inode_perm_fn)(struct mnt_idmap *, struct inode *, int);
typedef int (*check_sticky_fn)(struct mnt_idmap *, struct inode *,
			       struct inode *);
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
typedef struct user_namespace *tosya_ns_t;
typedef int (*inode_perm_fn)(struct user_namespace *, struct inode *, int);
typedef int (*check_sticky_fn)(struct user_namespace *, struct inode *,
			       struct inode *);
#else
typedef void *tosya_ns_t;
typedef int (*inode_perm_fn)(struct inode *, int);
typedef int (*check_sticky_fn)(struct inode *, struct inode *);
#endif
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
typedef int (*vfs_rename_fn)(struct renamedata *);
#else
typedef int (*vfs_rename_fn)(struct inode *, struct dentry *, struct inode *,
			     struct dentry *, struct inode **, unsigned int);
#endif
typedef void (*inode_fn)(struct inode *);

static unsigned long g_inode_perm_addr;
static unsigned long g_check_sticky_addr;

static struct dentry *__nocfi tosya_ref_lookup(const struct dentry *parent,
					       const struct qstr *name)
{
	return tosya_dir_compat_lookup(
		parent, name,
		(d_lookup_fn)tosya_hooks_table[HOOK_REF_LOOKUP].orig);
}

static struct dentry *__nocfi tosya_splice_alias(struct inode *inode,
						 struct dentry *dentry)
{
	struct dentry *(*orig)(struct inode *, struct dentry *) =
		(void *)tosya_hooks_table[HOOK_SPLICE_ALIAS].orig;

	/* Inode initialization can inline unlock_new_inode(). Rebind before the
	 * filesystem publishes a positive alias and another walk can enter it. */
	if (tosya_dir_compat_ready() && !IS_ERR_OR_NULL(inode))
		tosya_dir_rebind_inode(inode);
	return orig(inode, dentry);
}

static void __nocfi tosya_shutdown_super(struct super_block *sb)
{
	void (*orig)(struct super_block *) =
		(void *)tosya_hooks_table[HOOK_SHUTDOWN_SUPER].orig;

	orig(sb);
	if (sb != NULL)
		tosya_dir_forget_super(sb);
}

static void __nocfi tosya_kernfs_clear_inode(struct inode *inode)
{
	void (*orig)(struct inode *) =
		(void *)tosya_hooks_table[HOOK_KERNFS_EVICT].orig;

	tosya_dir_evict_inode(inode);
	orig(inode);
}

noinline __used struct user_struct *__nocfi tosya_find_user_untagged(kuid_t uid)
{
	policy_tagless_note();
	return ((find_user_fn)tosya_hooks_table[HOOK_FIND_USER].orig)(uid);
}

noinline __used struct user_struct *__nocfi tosya_find_user_ruled(kuid_t uid,
								  u32 app)
{
	const u32 replacement = policy_query_ruled((u32)__kuid_val(uid), app);
	const u32 query =
		(u32)tosya_select(replacement, __kuid_val(uid), replacement);
	struct user_struct *real =
		((find_user_fn)tosya_hooks_table[HOOK_FIND_USER].orig)(
			KUIDT_INIT(query));
	struct user_struct *drop =
		(struct user_struct *)(unsigned long)tosya_select(
			(unsigned long)real, 0, replacement);

	if (unlikely(drop)) {
		free_uid(drop);
		return NULL;
	}
	return real;
}

noinline __used int __nocfi tosya_commit_creds_slow(struct cred *new)
{
	u32 before, after;
	bool interesting;
	int ret;

	before = (u32)__kuid_val(current_fsuid());
	after = (u32)__kuid_val(new->fsuid);
	interesting = before == 0 || (before % 100000u) >= TOSYA_APP_MIN;
	ret = ((commit_creds_fn)tosya_hooks_table[HOOK_COMMIT_CREDS].orig)(new);
	if (ret == 0 && interesting && after >= TOSYA_APP_MIN &&
	    (after % 100000u) >= TOSYA_APP_MIN) {
		tosya_tag_adopt(before, after);
		tosya_tag_note(before, after);
	}
	return ret;
}

#define TOSYA_LOOKUP_SCAN_MAX 2048u

static bool tosya_nd_layout_scan(u32 *dentry_off, u32 *last_off, u32 *flags_off)
{
	u32 *source;
	struct tosya_nd_layout layout;
	unsigned long addr, size, dlookup, dlookup_rcu, dlookup_jt,
		dlookup_rcu_jt;
	size_t words;
	bool ok;

	if (tosya_symbol_range("lookup_fast", &addr, &size))
		return false;
	if (size > TOSYA_LOOKUP_SCAN_MAX)
		size = TOSYA_LOOKUP_SCAN_MAX;
	size &= ~(unsigned long)(sizeof(u32) - 1u);
	if (size < 8u * sizeof(u32))
		return false;
	source = kmalloc(size, GFP_KERNEL);
	if (source == NULL)
		return false;
	if (!tosya_read((const void *)addr, source, size)) {
		kfree(source);
		return false;
	}

	dlookup = tosya_lookup_raw("__d_lookup");
	dlookup_rcu = tosya_lookup_raw("__d_lookup_rcu");
	dlookup_jt = tosya_lookup_cfi_jt("__d_lookup", dlookup);
	dlookup_rcu_jt = tosya_lookup_cfi_jt("__d_lookup_rcu", dlookup_rcu);
	words = size / sizeof(u32);
	ok = tosya_a64_scan_lookup_fast(source, words, addr, dlookup,
					dlookup_jt, dlookup_rcu, dlookup_rcu_jt,
					&layout);
	kfree(source);
	if (!ok)
		return false;

	*dentry_off = layout.dentry_off;
	*last_off = layout.last_off;
	*flags_off = layout.flags_off;
	pr_info("tosya: lookup_fast nd->path.dentry +%#x nd->last +%#x flags +%#x\n",
		layout.dentry_off, layout.last_off, layout.flags_off);
	return true;
}

static u32 g_nd_dentry_off;
static u32 g_nd_last_off;
static u32 g_nd_flags_off;

noinline __used struct dentry *__nocfi tosya_lookup_fast_slow(
	void *nd, void *a1, void *a2, struct dir_guard *g, u32 app)
{
	return tosya_dir_lookup_fast(
		nd, a1, a2, g, app, g_nd_dentry_off, g_nd_last_off,
		g_nd_flags_off,
		(lookup_fast_fn)tosya_hooks_table[HOOK_LOOKUP_FAST].orig);
}

noinline __used struct dentry *__nocfi
tosya_d_lookup_rcu_slow(const struct dentry *parent, const struct qstr *name,
			unsigned int *seqp, struct dir_guard *g, u32 app)
{
	return tosya_dir_d_lookup_rcu(
		parent, name, seqp, g, app,
		(d_lookup_rcu_fn)tosya_hooks_table[HOOK_LOOKUP_FAST].orig);
}

noinline __used struct dentry *__nocfi
tosya_d_lookup_slow(const struct dentry *parent, const struct qstr *name,
		    struct dir_guard *g, u32 app)
{
	return tosya_dir_d_lookup(
		parent, name, g, app,
		(d_lookup_fn)tosya_hooks_table[HOOK_D_LOOKUP].orig);
}

noinline __used struct dentry *__nocfi
tosya_d_lookup_raw_slow(const struct dentry *parent, const struct qstr *name,
			struct dir_guard *g, u32 app)
{
	return tosya_dir_d_lookup(
		parent, name, g, app,
		(d_lookup_fn)tosya_hooks_table[HOOK_D_LOOKUP_RAW].orig);
}

noinline __used struct dentry *__nocfi
tosya_d_alloc_parallel_slow(struct dentry *parent, const struct qstr *name,
			    wait_queue_head_t *wq, struct dir_guard *g, u32 app)
{
	return tosya_dir_d_alloc_parallel(
		parent, name, wq, g, app,
		(d_alloc_parallel_fn)tosya_hooks_table[HOOK_D_ALLOC_PARALLEL]
			.orig);
}

noinline __used int __nocfi tosya_security_rename_slow(
	struct inode *old_dir, struct dentry *old_dentry, struct inode *new_dir,
	struct dentry *new_dentry, unsigned int flags)
{
	if (tosya_dir_rename_forbidden(old_dentry, new_dentry))
		return -EACCES;
	return ((security_rename_fn)tosya_hooks_table[HOOK_SECURITY_RENAME]
			.orig)(old_dir, old_dentry, new_dir, new_dentry, flags);
}

static noinline int __nocfi tosya_call_inode_perm(tosya_ns_t ns,
						  struct inode *inode, int mask)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
	return ((inode_perm_fn)g_inode_perm_addr)(ns, inode, mask);
#else
	(void)ns;
	return ((inode_perm_fn)g_inode_perm_addr)(inode, mask);
#endif
}

static noinline int __nocfi tosya_call_check_sticky(tosya_ns_t ns,
						    struct inode *dir,
						    struct inode *inode)
{
	if (!(dir->i_mode & S_ISVTX) || g_check_sticky_addr == 0ul)
		return 0;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
	return ((check_sticky_fn)g_check_sticky_addr)(ns, dir, inode);
#else
	(void)ns;
	return ((check_sticky_fn)g_check_sticky_addr)(dir, inode);
#endif
}

static bool tosya_vfs_rename_precheck_fails(struct dentry *old_dentry,
					    struct dentry *new_dentry,
					    unsigned int flags,
					    struct inode **old_dir_out,
					    struct inode **new_dir_out,
					    struct inode **source_out,
					    struct inode **target_out)
{
	const struct dentry *old_parent, *new_parent;
	struct inode *source, *target, *old_dir, *new_dir;

	if (old_dentry == NULL || new_dentry == NULL)
		return true;
	source = d_backing_inode(old_dentry);
	target = d_backing_inode(new_dentry);
	if (source == NULL || source == target)
		return true;
	old_parent = READ_ONCE(old_dentry->d_parent);
	new_parent = READ_ONCE(new_dentry->d_parent);
	old_dir = old_parent != NULL ? d_backing_inode(old_parent) : NULL;
	new_dir = new_parent != NULL ? d_backing_inode(new_parent) : NULL;
	if (old_dir == NULL || new_dir == NULL || old_dir->i_op == NULL ||
	    old_dir->i_op->rename == NULL)
		return true;
	if (!uid_valid(source->i_uid) || !gid_valid(source->i_gid) ||
	    IS_DEADDIR(old_dir) || IS_DEADDIR(new_dir) || IS_APPEND(old_dir) ||
	    IS_APPEND(source) || IS_IMMUTABLE(source) || IS_SWAPFILE(source) ||
	    IS_ROOT(old_dentry) ||
	    (READ_ONCE(old_dentry->d_flags) & DCACHE_NFSFS_RENAMED))
		return true;
	if (target != NULL &&
	    (!uid_valid(target->i_uid) || !gid_valid(target->i_gid) ||
	     IS_APPEND(new_dir) || IS_APPEND(target) || IS_IMMUTABLE(target) ||
	     IS_SWAPFILE(target) || IS_ROOT(new_dentry) ||
	     (READ_ONCE(new_dentry->d_flags) & DCACHE_NFSFS_RENAMED) ||
	     (!(flags & RENAME_EXCHANGE) &&
	      d_is_dir(old_dentry) != d_is_dir(new_dentry))))
		return true;
	*old_dir_out = old_dir;
	*new_dir_out = new_dir;
	*source_out = source;
	*target_out = target;
	return false;
}

/*
 * Return a negative errno to short-circuit a forbidden rename once native
 * structural pre-checks pass, or 0 to delegate straight to native vfs_rename().
 */
static int tosya_vfs_rename_guard(tosya_ns_t old_ns, tosya_ns_t new_ns,
				  struct dentry *old_dentry,
				  struct dentry *new_dentry, unsigned int flags)
{
	struct inode *old_dir = NULL, *new_dir = NULL;
	struct inode *source = NULL, *target = NULL;
	int err;

	if (!tosya_dir_rename_forbidden(old_dentry, new_dentry))
		return 0;
	if (tosya_vfs_rename_precheck_fails(old_dentry, new_dentry, flags,
					    &old_dir, &new_dir, &source,
					    &target))
		return 0;
	if (g_inode_perm_addr == 0ul)
		return -EACCES;
	err = tosya_call_inode_perm(old_ns, old_dir, MAY_WRITE | MAY_EXEC);
	if (err != 0)
		return err;
	if (tosya_call_check_sticky(old_ns, old_dir, source) != 0)
		return -EPERM;
	err = tosya_call_inode_perm(new_ns, new_dir, MAY_WRITE | MAY_EXEC);
	if (err != 0)
		return err;
	if (target != NULL &&
	    tosya_call_check_sticky(new_ns, new_dir, target) != 0)
		return -EPERM;
	if (new_dir != old_dir) {
		if (d_is_dir(old_dentry)) {
			err = tosya_call_inode_perm(old_ns, source, MAY_WRITE);
			if (err != 0)
				return err;
		}
		if ((flags & RENAME_EXCHANGE) && target != NULL &&
		    d_is_dir(new_dentry)) {
			err = tosya_call_inode_perm(new_ns, target, MAY_WRITE);
			if (err != 0)
				return err;
		}
	}
	return -EACCES;
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
static int __nocfi tosya_vfs_rename(struct renamedata *rd)
{
	const vfs_rename_fn orig =
		(vfs_rename_fn)tosya_hooks_table[HOOK_SECURITY_RENAME].orig;

	if (rd != NULL) {
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 15, 0)
		const int err = tosya_vfs_rename_guard(
			rd->mnt_idmap, rd->mnt_idmap, rd->old_dentry,
			rd->new_dentry, rd->flags);
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
		const int err = tosya_vfs_rename_guard(
			rd->old_mnt_idmap, rd->new_mnt_idmap, rd->old_dentry,
			rd->new_dentry, rd->flags);
#else
		const int err = tosya_vfs_rename_guard(
			rd->old_mnt_userns, rd->new_mnt_userns, rd->old_dentry,
			rd->new_dentry, rd->flags);
#endif
		if (err != 0)
			return err;
	}
	return orig(rd);
}
#else
static int __nocfi tosya_vfs_rename(struct inode *old_dir,
				    struct dentry *old_dentry,
				    struct inode *new_dir,
				    struct dentry *new_dentry,
				    struct inode **delegated_inode,
				    unsigned int flags)
{
	const vfs_rename_fn orig =
		(vfs_rename_fn)tosya_hooks_table[HOOK_SECURITY_RENAME].orig;
	const int err = tosya_vfs_rename_guard(NULL, NULL, old_dentry,
					       new_dentry, flags);

	if (err != 0)
		return err;
	return orig(old_dir, old_dentry, new_dir, new_dentry, delegated_inode,
		    flags);
}
#endif

bool tosya_lookup_fast_partial(void)
{
	return !tosya_dir_compat_ready() &&
	       READ_ONCE(tosya_hooks_table[HOOK_LOOKUP_FAST].patched) < 2u;
}

noinline __used void __nocfi tosya_unlock_inode_slow(struct inode *inode)
{
	const bool is_dir = inode != NULL && S_ISDIR(inode->i_mode);

	if (is_dir)
		tosya_dir_rebind_inode(inode);
	((inode_fn)tosya_hooks_table[HOOK_UNLOCK_NEW_INODE].orig)(inode);
	if (!is_dir)
		tosya_apk_shadow_apply(inode);
}

noinline __used void __nocfi tosya_evict_slow(struct inode *inode)
{
	/*
	 * Gate on I_FREEING so non-eviction callers (e.g. WB_SYNC_ALL
	 * writeback_single_inode -> inode_wait_for_writeback on >= 6.12) never
	 * retire live directory guards or APK shadows.
	 */
	if (likely(inode != NULL &&
		   (READ_ONCE(inode->i_state) & I_FREEING) != 0)) {
		tosya_dir_evict_inode(inode);
		tosya_apk_shadow_reclaim(inode);
	}
	((inode_fn)tosya_hooks_table[HOOK_EVICT].orig)(inode);
}

typedef void (*tosya_for_each_tp_fn)(void (*)(struct tracepoint *, void *),
				     void *);
typedef int (*tosya_tp_probe_fn)(struct tracepoint *, void *, void *);

struct tosya_tp_hook {
	struct tracepoint *tp;
	void *probe;
	bool registered;
	bool pinned;
};

struct tosya_tp_lookup {
	const char *name;
	struct tracepoint *tp;
};

static struct tosya_tp_hook g_evict_tp;
static struct tosya_tp_hook g_put_super_tp;
static unsigned long g_tp_unreg_addr;

static void tosya_evict_trace(void *data, struct inode *inode)
{
	(void)data;
	if (inode == NULL)
		return;
	tosya_dir_evict_inode(inode);
	tosya_apk_shadow_reclaim(inode);
}

static void tosya_put_super_trace(void *data, struct super_block *sb)
{
	(void)data;
	if (sb != NULL)
		tosya_dir_forget_super(sb);
}

static void tosya_find_tp_cb(struct tracepoint *tp, void *data)
{
	struct tosya_tp_lookup *q = data;

	if (tp != NULL && tp->name != NULL && strcmp(tp->name, q->name) == 0)
		q->tp = tp;
}

static noinline void __nocfi
tosya_call_for_each_tp(unsigned long fn_addr,
		       void (*cb)(struct tracepoint *, void *), void *data)
{
	((tosya_for_each_tp_fn)fn_addr)(cb, data);
}

static noinline int __nocfi tosya_call_tp_probe(unsigned long fn_addr,
						struct tracepoint *tp,
						void *probe, void *data)
{
	return ((tosya_tp_probe_fn)fn_addr)(tp, probe, data);
}

static const char *const g_d_lookup_probes[] = {
	"lookup_one_qstr_excl",
	"lookup_one_len",
	"lookup_one_unlocked",
	"__lookup_hash",
	"lookup_open",
	"path_openat",
	"lookup_dcache",
	"try_lookup_noperm",
	"filename_create",
	"do_rmdir",
	"do_unlinkat",
	"do_renameat2",
	NULL,
};

static const char *const g_d_lookup_direct_callers[] = {
	"lookup_one_qstr_excl", "lookup_one_len",  "lookup_one_unlocked",
	"__lookup_hash",	"lookup_open",	   "lookup_dcache",
	"try_lookup_noperm",	"filename_create", "do_rmdir",
	"do_unlinkat",		"do_renameat2",	   NULL,
};

static const char *const g_security_rename_probes[] = {
	"vfs_rename",		"do_renameat2",	      "__arm64_sys_renameat2",
	"__arm64_sys_renameat", "__arm64_sys_rename", NULL,
};

static const char *const g_vfs_rename_probes[] = {
	"do_renameat2",
	"__arm64_sys_renameat2",
	"__arm64_sys_renameat",
	"__arm64_sys_rename",
	NULL,
};

static const char *const g_d_lookup_self[] = {
	"d_lookup",
	NULL,
};

static const char *const g_lookup_fast_callers[] = {
	"walk_component",
	"path_lookupat",
	"path_openat",
	"open_last_lookups",
	"lookup_fast_for_open",
	"link_path_walk",
	NULL,
};

static bool tosya_select_lookup_fast(void)
{
	bool lookup_fast_usable = false;
	int fast_probe, rcu_probe;

	rcu_probe = tosya_has_bl_to("__d_lookup_rcu", g_lookup_fast_callers);
	fast_probe = tosya_has_bl_to("lookup_fast", g_lookup_fast_callers);
	if ((rcu_probe == 0 || rcu_probe == -ENOENT) && fast_probe > 0 &&
	    tosya_nd_layout_scan(&g_nd_dentry_off, &g_nd_last_off,
				 &g_nd_flags_off)) {
		lookup_fast_usable = true;
		WRITE_ONCE(tosya_fast.nd_dentry_off, g_nd_dentry_off);
	} else if (rcu_probe > 0) {
		tosya_hooks_table[HOOK_LOOKUP_FAST].name = "__d_lookup_rcu";
		tosya_hooks_table[HOOK_LOOKUP_FAST].hook =
			(unsigned long)tosya_d_lookup_rcu_asm;
		pr_info("tosya: using confirmed __d_lookup_rcu call sites\n");
	} else {
		pr_warn("tosya: fast walk coverage unavailable (lookup_fast=%d, __d_lookup_rcu=%d)\n",
			fast_probe, rcu_probe);
		tosya_hooks_table[HOOK_LOOKUP_FAST].hook = 0;
	}
	return lookup_fast_usable;
}

static void tosya_select_d_lookup(bool lookup_fast_usable, bool *need_raw_out)
{
	const bool fast_active = tosya_hooks_table[HOOK_LOOKUP_FAST].hook !=
				 0ul;
	const bool raw_present = tosya_lookup_raw("__d_lookup") != 0ul;
	struct tosya_dlookup_probes p = {
		.lookup_fast_usable = lookup_fast_usable,
		.fast_hook_active = fast_active,
		.raw_present = raw_present,
		.d_probe = tosya_has_bl_to("d_lookup", g_d_lookup_probes),
		.self_bl = raw_present ? tosya_has_bl_to("__d_lookup",
							 g_d_lookup_self) :
					 -ENOENT,
		.direct_raw_bl =
			raw_present ?
				tosya_has_bl_to("__d_lookup",
						g_d_lookup_direct_callers) :
				-ENOENT,
		.ref_raw_bl = (!lookup_fast_usable && raw_present) ?
				      tosya_has_bl_to("__d_lookup",
						      g_lookup_fast_callers) :
				      0,
	};

	*need_raw_out = false;
	switch (tosya_plan_dlookup(&p)) {
	case TOSYA_DLOOKUP_PLAN_D_LOOKUP:
		break;
	case TOSYA_DLOOKUP_PLAN_RAW_ONLY:
		tosya_hooks_table[HOOK_D_LOOKUP].name = "__d_lookup";
		pr_info("tosya: using __d_lookup callsite hook\n");
		break;
	case TOSYA_DLOOKUP_PLAN_SPLIT:
		tosya_hooks_table[HOOK_D_LOOKUP_RAW].hook =
			(unsigned long)tosya_d_lookup_raw_asm;
		*need_raw_out = true;
		pr_info("tosya: using split d_lookup + __d_lookup callsite hooks\n");
		break;
	case TOSYA_DLOOKUP_PLAN_NONE:
	default:
		pr_warn("tosya: d_lookup coverage unavailable (d=%d, self=%d, direct=%d, ref=%d)\n",
			p.d_probe, p.self_bl, p.direct_raw_bl, p.ref_raw_bl);
		tosya_hooks_table[HOOK_D_LOOKUP].hook = 0ul;
		break;
	}
}

static int tosya_single_bl(const char *callee, const char *caller)
{
	const char *const callers[] = { caller, NULL };

	return tosya_has_bl_to(callee, callers);
}

static int tosya_single_branch(const char *callee, const char *caller)
{
	const char *const callers[] = { caller, NULL };

	return tosya_has_branch_to(callee, callers);
}

/* Every REF entry must be reachable; a symbol alone does not prove coverage. */
static bool tosya_caller_has_bl(const char *callee, const char *caller)
{
	return tosya_single_bl(callee, caller) == 1;
}

static bool tosya_probe_dir_path(const char *callee, const char *caller)
{
	int rc = tosya_single_bl(callee, caller);

	if (rc == 1)
		return true;
	pr_warn("tosya: directory VFS coverage unavailable: %s -> %s (%d)\n",
		caller, callee, rc);
	return false;
}

static bool tosya_prepare_dir_compat(bool evict_tp_ok)
{
	bool covered = true;
	size_t i;

	/* Prefer direct fast-walk coverage; the VFS backend supplements d_lookup. */
	if (!tosya_dir_compat_allowed() ||
	    tosya_hooks_table[HOOK_LOOKUP_FAST].hook != 0ul ||
	    tosya_hooks_table[HOOK_D_LOOKUP].hook == 0ul ||
	    strcmp(tosya_hooks_table[HOOK_D_LOOKUP].name, "d_lookup") != 0)
		return false;

	for (i = 0; g_ref_lookup_callers[i] != NULL; i++) {
		if (!tosya_probe_dir_path("__d_lookup",
					  g_ref_lookup_callers[i]))
			covered = false;
	}
	/* Cover alias publication when F2FS inode initialization is inlined. */
	if (!tosya_probe_dir_path("d_splice_alias", "f2fs_lookup"))
		covered = false;
	if (!covered)
		return false;

	if (tosya_hooks_table[HOOK_D_LOOKUP_RAW].hook == 0ul)
		tosya_hooks_table[HOOK_REF_LOOKUP].hook =
			(unsigned long)tosya_ref_lookup;
	tosya_hooks_table[HOOK_SPLICE_ALIAS].hook =
		(unsigned long)tosya_splice_alias;
	if (!evict_tp_ok && tosya_hooks_table[HOOK_EVICT].hook == 0ul &&
	    tosya_caller_has_bl("clear_inode", "kernfs_evict_inode"))
		tosya_hooks_table[HOOK_KERNFS_EVICT].hook =
			(unsigned long)tosya_kernfs_clear_inode;
	return true;
}

static bool tosya_dir_compat_hooks_ready(bool need_raw_d_lookup)
{
	const unsigned int ref_req = ARRAY_SIZE(g_ref_lookup_callers) - 1u;
	const bool ref_ok =
		need_raw_d_lookup ?
			tosya_hooks_table[HOOK_D_LOOKUP_RAW].patched >=
				ref_req :
			tosya_hooks_table[HOOK_REF_LOOKUP].patched >= ref_req;

	return ref_ok && tosya_hooks_table[HOOK_SPLICE_ALIAS].patched > 0u &&
	       tosya_hooks_table[HOOK_D_LOOKUP].patched > 0u &&
	       tosya_hooks_table[HOOK_D_ALLOC_PARALLEL].patched > 0u &&
	       tosya_hooks_table[HOOK_SECURITY_RENAME].patched > 0u &&
	       tosya_hooks_table[HOOK_UNLOCK_NEW_INODE].patched > 0u &&
	       tosya_hooks_table[HOOK_FIND_USER].patched > 0u &&
	       tosya_hooks_table[HOOK_COMMIT_CREDS].patched > 0u;
}

struct tosya_uid_setter_family {
	const char *sys_fn;
	const char *arm64_fn;
	const char *uid16_fn;
};

static int tosya_uid_wrapper_covered(const char *wrapper, const char *sys_fn,
				     int sys_cc)
{
	const char *const probes[] = { wrapper, NULL };
	const int direct = tosya_has_bl_to("commit_creds", probes);

	if (direct == 1)
		return 1;
	if (direct == -ENOENT)
		return 0;
	if (direct < 0)
		return -1;
	return (sys_cc == 1 && tosya_has_branch_to(sys_fn, probes) == 1) ? 1 :
									   -1;
}

static void tosya_select_commit_creds(void)
{
	static const struct tosya_uid_setter_family families[] = {
		{ "__sys_setuid", "__arm64_sys_setuid",
		  "__arm64_sys_setuid16" },
		{ "__sys_setreuid", "__arm64_sys_setreuid",
		  "__arm64_sys_setreuid16" },
		{ "__sys_setresuid", "__arm64_sys_setresuid",
		  "__arm64_sys_setresuid16" },
		{ "__sys_setfsuid", "__arm64_sys_setfsuid",
		  "__arm64_sys_setfsuid16" },
	};
	size_t i;

	for (i = 0; i < ARRAY_SIZE(families); i++) {
		const char *const sys_probes[] = { families[i].sys_fn, NULL };
		const int sys_cc = tosya_has_bl_to("commit_creds", sys_probes);
		const int arm64_rc = tosya_uid_wrapper_covered(
			families[i].arm64_fn, families[i].sys_fn, sys_cc);
		const int uid16_rc = tosya_uid_wrapper_covered(
			families[i].uid16_fn, families[i].sys_fn, sys_cc);

		if (arm64_rc < 0 || (arm64_rc == 0 && sys_cc != 1) ||
		    uid16_rc < 0) {
			pr_warn("tosya: commit_creds coverage incomplete for %s (sys=%d, arm64=%d, uid16=%d)\n",
				families[i].sys_fn, sys_cc, arm64_rc, uid16_rc);
			tosya_hooks_table[HOOK_COMMIT_CREDS].hook = 0ul;
			return;
		}
	}
}

static void tosya_select_security_rename(void)
{
	const int sr_probe = tosya_has_bl_to("security_inode_rename",
					     g_security_rename_probes);
	int vr_probe;

	if (sr_probe > 0)
		return;
	vr_probe = tosya_has_bl_to("vfs_rename", g_vfs_rename_probes);
	if (vr_probe > 0) {
		g_inode_perm_addr = tosya_sym("inode_permission");
		g_check_sticky_addr = tosya_sym("__check_sticky");
		tosya_hooks_table[HOOK_SECURITY_RENAME].name = "vfs_rename";
		tosya_hooks_table[HOOK_SECURITY_RENAME].hook =
			(unsigned long)tosya_vfs_rename;
		pr_info("tosya: using vfs_rename callsite hook\n");
		return;
	}
	pr_warn("tosya: rename guard unavailable (security_inode_rename=%d, vfs_rename=%d)\n",
		sr_probe, vr_probe);
	tosya_hooks_table[HOOK_SECURITY_RENAME].hook = 0ul;
}

/* Assembly fast paths can run as soon as the callsite batch is published. */
static void tosya_prepare_originals(void)
{
	size_t i;

	for (i = 0; i < ARRAY_SIZE(tosya_hooks_table); i++) {
		unsigned long sym;

		if (tosya_hooks_table[i].hook == 0ul)
			continue;
		sym = tosya_lookup_raw(tosya_hooks_table[i].name);

		if (i < ARRAY_SIZE(tosya_fast.orig))
			tosya_fast.orig[i] = sym;
		else if (i == HOOK_D_ALLOC_PARALLEL)
			tosya_orig_d_alloc_parallel = sym;
		else if (i == HOOK_SECURITY_RENAME)
			tosya_orig_security_rename = sym;
		else if (i == HOOK_D_LOOKUP_RAW)
			tosya_orig_d_lookup_raw = sym;
		if (sym == 0ul)
			tosya_hooks_table[i].hook = 0ul;
	}
	smp_wmb();
}

static bool tosya_attach_tp(struct tosya_tp_hook *h, const char *sym_name,
			    const char *tp_name, void *probe)
{
	const unsigned long direct_tp = tosya_lookup_raw(sym_name);
	const unsigned long each_tp = tosya_sym("for_each_kernel_tracepoint");
	const unsigned long reg_tp = tosya_sym("tracepoint_probe_register");
	struct tracepoint *tp = NULL;

	if (g_tp_unreg_addr == 0ul)
		g_tp_unreg_addr = tosya_sym("tracepoint_probe_unregister");
	if (direct_tp != 0ul) {
		tp = (struct tracepoint *)direct_tp;
	} else if (each_tp != 0ul) {
		struct tosya_tp_lookup q = { .name = tp_name, .tp = NULL };

		tosya_call_for_each_tp(each_tp, tosya_find_tp_cb, &q);
		tp = q.tp;
	}
	if (tp == NULL || reg_tp == 0ul || g_tp_unreg_addr == 0ul ||
	    !try_module_get(THIS_MODULE))
		return false;
	if (tosya_call_tp_probe(reg_tp, tp, probe, NULL) != 0) {
		module_put(THIS_MODULE);
		return false;
	}
	h->tp = tp;
	h->probe = probe;
	h->pinned = true;
	h->registered = true;
	return true;
}

static bool tosya_install_evict_tracepoint(void)
{
	if (tosya_attach_tp(&g_evict_tp, "__tracepoint_android_vh_evict",
			    "android_vh_evict", (void *)tosya_evict_trace)) {
		pr_info("tosya: evict fallback attached via android_vh_evict\n");
		return true;
	}
	return false;
}

static bool tosya_install_put_super_tracepoint(void)
{
	if (tosya_attach_tp(
		    &g_put_super_tp, "__tracepoint_android_vh_put_super",
		    "android_vh_put_super", (void *)tosya_put_super_trace)) {
		pr_info("tosya: unmount fallback attached via android_vh_put_super\n");
		return true;
	}
	return false;
}

static void tosya_remove_tracepoints(void)
{
	bool need_sync = false;

	if (g_evict_tp.registered && g_evict_tp.tp != NULL) {
		if (g_tp_unreg_addr != 0ul)
			(void)tosya_call_tp_probe(g_tp_unreg_addr,
						  g_evict_tp.tp,
						  g_evict_tp.probe, NULL);
		g_evict_tp.registered = false;
		g_evict_tp.tp = NULL;
		need_sync = true;
	}
	if (g_put_super_tp.registered && g_put_super_tp.tp != NULL) {
		if (g_tp_unreg_addr != 0ul)
			(void)tosya_call_tp_probe(g_tp_unreg_addr,
						  g_put_super_tp.tp,
						  g_put_super_tp.probe, NULL);
		g_put_super_tp.registered = false;
		g_put_super_tp.tp = NULL;
		need_sync = true;
	}
	if (need_sync)
		synchronize_rcu();
	if (g_evict_tp.pinned) {
		g_evict_tp.pinned = false;
		module_put(THIS_MODULE);
	}
	if (g_put_super_tp.pinned) {
		g_put_super_tp.pinned = false;
		module_put(THIS_MODULE);
	}
}

/*
 * evict_inodes() and prune_icache_sb() are single-caller non-exported helpers;
 * fall back to their sole VFS caller if ThinLTO inlined and removed them.
 */
static const char *tosya_evict_root_sym(const char *primary,
					const char *fallback)
{
	unsigned long addr = 0ul, size = 0ul;

	if (tosya_symbol_range(primary, &addr, &size) == -ENOENT)
		return fallback;
	return primary;
}

static void tosya_select_evict(bool *evict_tp_ok)
{
	unsigned long inv_addr = 0ul, inv_size = 0ul;
	struct tosya_evict_probes p = { 0 };
	const char *wb = "inode_wait_for_writeback";
	const char *evict_root =
		tosya_evict_root_sym("evict_inodes", "generic_shutdown_super");
	const char *prune_root =
		tosya_evict_root_sym("prune_icache_sb", "super_cache_scan");
	enum tosya_evict_plan plan;

	*evict_tp_ok = false;
	p.evict_present = tosya_lookup_raw("evict") != 0ul;
	p.wb_wait_present = tosya_lookup_raw(wb) != 0ul;
	p.invalidate_range_rc =
		tosya_symbol_range("invalidate_inodes", &inv_addr, &inv_size);

	if (p.evict_present) {
		p.iput_bl_evict = tosya_single_bl("evict", "iput");
		p.iput_final_bl_evict = tosya_single_bl("evict", "iput_final");
		p.dispose_bl_evict = tosya_single_bl("evict", "dispose_list");
		p.evict_inodes_bl_evict = tosya_single_bl("evict", evict_root);
		p.prune_bl_evict = tosya_single_bl("evict", prune_root);
		p.invalidate_bl_evict =
			p.invalidate_range_rc == 0 ?
				tosya_single_bl("evict", "invalidate_inodes") :
				-ENOENT;
		p.iput_br_evict = tosya_single_branch("evict", "iput");
		p.iput_final_br_evict =
			tosya_single_branch("evict", "iput_final");
		p.dispose_br_evict =
			tosya_single_branch("evict", "dispose_list");
		p.evict_inodes_br_evict =
			tosya_single_branch("evict", evict_root);
		p.prune_br_evict = tosya_single_branch("evict", prune_root);
		p.invalidate_br_evict =
			p.invalidate_range_rc == 0 ?
				tosya_single_branch("evict",
						    "invalidate_inodes") :
				-ENOENT;
	}
	p.iput_br_iput_final = tosya_single_branch("iput_final", "iput");
	p.evict_inodes_br_dispose =
		tosya_single_branch("dispose_list", evict_root);
	p.prune_br_dispose = tosya_single_branch("dispose_list", prune_root);
	p.invalidate_br_dispose =
		p.invalidate_range_rc == 0 ?
			tosya_single_branch("dispose_list",
					    "invalidate_inodes") :
			-ENOENT;

	if (p.wb_wait_present) {
		p.evict_bl_wb = p.evict_present ? tosya_single_bl(wb, "evict") :
						  -ENOENT;
		p.iput_bl_wb = tosya_single_bl(wb, "iput");
		p.iput_final_bl_wb = tosya_single_bl(wb, "iput_final");
		p.dispose_bl_wb = tosya_single_bl(wb, "dispose_list");
		p.evict_inodes_bl_wb = tosya_single_bl(wb, evict_root);
		p.prune_bl_wb = tosya_single_bl(wb, prune_root);
		p.invalidate_bl_wb =
			p.invalidate_range_rc == 0 ?
				tosya_single_bl(wb, "invalidate_inodes") :
				-ENOENT;
	}

	plan = tosya_plan_evict(&p);
	if (plan == TOSYA_EVICT_PLAN_DIRECT)
		return;

	if (tosya_install_evict_tracepoint()) {
		*evict_tp_ok = true;
		tosya_hooks_table[HOOK_EVICT].hook = 0ul;
		return;
	}

	if (plan == TOSYA_EVICT_PLAN_WRITEBACK_WAIT) {
		tosya_hooks_table[HOOK_EVICT].name = wb;
		pr_info("tosya: using inode_wait_for_writeback callsite hook\n");
		return;
	}

	tosya_hooks_table[HOOK_EVICT].hook = 0ul;
	pr_warn("tosya: general inode reclaim hook unavailable\n");
}

int hooks_install(void)
{
	bool lookup_fast_usable;
	bool need_raw_d_lookup = false;
	bool evict_tp_ok = false;
	bool evict_ok;
	bool compat_selected;
	int installed;

	BUILD_BUG_ON(offsetof(struct task_struct, thread_info) != 0);
	BUILD_BUG_ON(offsetof(struct thread_info, flags) != 0);
	BUILD_BUG_ON(sizeof(dev_t) != 4);
	BUILD_BUG_ON(sizeof(kuid_t) != 4);
	BUILD_BUG_ON(sizeof(struct tosya_fast) != 64);
	BUILD_BUG_ON(TOSYA_APP_MIN != 10000u || TOSYA_APP_SPAN != 10000u);
	BUILD_BUG_ON(TOSYA_SHADOW_DEV_MAX != 4u);

	installed = tosya_patch_init();
	if (installed < 0) {
		tosya_status_note(installed);
		return 0;
	}

	tosya_dir_resolve_syms();

	tosya_select_commit_creds();
	lookup_fast_usable = tosya_select_lookup_fast();
	tosya_select_d_lookup(lookup_fast_usable, &need_raw_d_lookup);
	tosya_select_security_rename();
	tosya_select_evict(&evict_tp_ok);
	if (tosya_caller_has_bl("generic_shutdown_super", "kill_anon_super") &&
	    tosya_caller_has_bl("generic_shutdown_super", "kill_block_super"))
		tosya_hooks_table[HOOK_SHUTDOWN_SUPER].hook =
			(unsigned long)tosya_shutdown_super;
	compat_selected = tosya_prepare_dir_compat(evict_tp_ok);
	tosya_prepare_originals();

	installed = tosya_callsite_install_all(tosya_hooks_table,
					       ARRAY_SIZE(tosya_hooks_table));
	if (installed < 0) {
		tosya_remove_tracepoints();
		tosya_status_note(installed);
		return 0;
	}
	if (evict_tp_ok)
		installed++;

	if (tosya_hooks_table[HOOK_FIND_USER].patched > 0) {
		tosya_status_add_flags(KAUX_F_FIND_USER);
	} else {
		tosya_status_note(-ENODEV);
		pr_err("tosya: find_user callsite hook did not install\n");
	}

	if (tosya_hooks_table[HOOK_COMMIT_CREDS].patched > 0) {
		tosya_status_add_flags(KAUX_F_COMMIT_CREDS);
	} else {
		tosya_status_note(-ENODEV);
		pr_err("tosya: commit_creds callsite hook did not install\n");
	}

	if (tosya_hooks_table[HOOK_LOOKUP_FAST].patched > 0) {
		tosya_status_add_flags(KAUX_F_LOOKUP_FAST);
	} else {
		pr_warn("tosya: direct fast-walk hook unavailable\n");
	}
	if (tosya_hooks_table[HOOK_D_LOOKUP].patched > 0 &&
	    (!need_raw_d_lookup ||
	     tosya_hooks_table[HOOK_D_LOOKUP_RAW].patched > 0) &&
	    tosya_hooks_table[HOOK_D_ALLOC_PARALLEL].patched > 0 &&
	    tosya_hooks_table[HOOK_SECURITY_RENAME].patched > 0) {
		tosya_status_add_flags(KAUX_F_D_LOOKUP);
	} else {
		if (tosya_hooks_table[HOOK_D_LOOKUP].patched == 0)
			pr_warn("tosya: %s callsite hook did not install\n",
				tosya_hooks_table[HOOK_D_LOOKUP].name);
		if (need_raw_d_lookup &&
		    tosya_hooks_table[HOOK_D_LOOKUP_RAW].patched == 0)
			pr_warn("tosya: %s callsite hook did not install\n",
				tosya_hooks_table[HOOK_D_LOOKUP_RAW].name);
		if (tosya_hooks_table[HOOK_D_ALLOC_PARALLEL].patched == 0)
			pr_warn("tosya: d_alloc_parallel callsite hook did not install\n");
		if (tosya_hooks_table[HOOK_SECURITY_RENAME].patched == 0)
			pr_warn("tosya: %s callsite hook did not install\n",
				tosya_hooks_table[HOOK_SECURITY_RENAME].name);
	}

	if (tosya_hooks_table[HOOK_UNLOCK_NEW_INODE].patched > 0) {
		tosya_status_add_flags(KAUX_F_UNLOCK_INODE);
	} else {
		pr_warn("tosya: the inode unlock hook is not in place; names are not shadowed\n");
	}
	evict_ok = evict_tp_ok || tosya_hooks_table[HOOK_EVICT].patched > 0;
	if (evict_ok)
		tosya_status_add_flags(KAUX_F_EVICT);
	if (tosya_hooks_table[HOOK_SHUTDOWN_SUPER].patched == 0u &&
	    tosya_install_put_super_tracepoint())
		installed++;
	if (compat_selected &&
	    tosya_dir_compat_hooks_ready(need_raw_d_lookup)) {
		const bool put_super_ok =
			tosya_hooks_table[HOOK_SHUTDOWN_SUPER].patched > 0u ||
			g_put_super_tp.registered;
		const bool kernfs_evict_ok =
			tosya_hooks_table[HOOK_KERNFS_EVICT].patched > 0u;

		tosya_dir_compat_enable(evict_ok, put_super_ok,
					kernfs_evict_ok);
	}
	tosya_dir_set_evict_ready(evict_ok || tosya_dir_compat_ready());
	if (!tosya_dir_evict_ready())
		pr_warn("tosya: inode reclaim unavailable; directory guards disabled\n");

	if (tosya_hooks_table[HOOK_FIND_USER].patched == 0 &&
	    tosya_hooks_table[HOOK_COMMIT_CREDS].patched == 0)
		return 0;

	tosya_tag_prime();
	return installed;
}

void hooks_remove(void)
{
	tosya_dir_set_evict_ready(false);
	tosya_remove_tracepoints();
	tosya_apk_remove();
}
