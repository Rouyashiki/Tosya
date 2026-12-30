// SPDX-License-Identifier: GPL-2.0
/* VFS directory callbacks for kernels without complete direct callsite coverage. */
#include <linux/atomic.h>
#include <linux/dcache.h>
#include <linux/fs.h>
#include <linux/magic.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/namei.h>
#include <linux/pagemap.h>
#include <linux/rcupdate.h>
#include <linux/spinlock.h>
#include <linux/string.h>

#include "tosya.h"
#include "dir_compat.h"
#include "kaux.h"

static bool dir_compat = true;
module_param(dir_compat, bool, 0444);
MODULE_PARM_DESC(dir_compat,
		 "allow automatic directory VFS fallback (default: true)");

static bool g_compat_ready;
static bool g_global_evict;
static bool g_global_put_super;
static bool g_kernfs_evict;
static unsigned long g_tasks_sync;
static unsigned long g_find_alias;
static unsigned long g_kernfs_sops;
static unsigned long g_kernfs_evict_fn;
static unsigned long g_kernfs_evict_raw;

/*
 * An inode may have fetched an operation before publication; asynchronous inode
 * destruction may also outlive put_super. Never free or rewrite a published
 * callback's snapshot. Share snapshots across superblocks instead of retaining
 * superblock/inode/dentry references. The fixed bound prevents mount churn
 * from consuming unbounded storage. Each callback carries its slot in code,
 * so another module can copy/chain our operations without losing the native
 * callback, and a recycled superblock address cannot select an old record.
 */
#define COMPAT_CALLBACK_SLOTS 32u
struct compat_sop {
	struct super_operations ops;
	struct super_operations native;
	const struct super_operations *address;
};
static struct compat_sop g_sops[COMPAT_CALLBACK_SLOTS];
static unsigned int g_sops_used;
static bool g_sops_pinned;
static DEFINE_MUTEX(g_sops_lock);

#define COMPAT_COVERED_SB_MAX 64u
struct compat_covered_sb {
	const struct super_block *sb;
	dev_t dev;
	unsigned long magic;
};
static struct compat_covered_sb g_covered_sbs[COMPAT_COVERED_SB_MAX];
static DEFINE_SPINLOCK(g_covered_sbs_lock);

static bool compat_sb_is_covered(const struct super_block *sb)
{
	unsigned long flags;
	unsigned int i;
	bool found = false;

	if (sb == NULL)
		return false;
	spin_lock_irqsave(&g_covered_sbs_lock, flags);
	for (i = 0; i < COMPAT_COVERED_SB_MAX; i++) {
		if (g_covered_sbs[i].sb == sb &&
		    g_covered_sbs[i].dev == sb->s_dev &&
		    g_covered_sbs[i].magic == sb->s_magic) {
			found = true;
			break;
		}
	}
	spin_unlock_irqrestore(&g_covered_sbs_lock, flags);
	return found;
}

static void compat_sb_record(const struct super_block *sb)
{
	unsigned long flags;
	unsigned int i;
	int free_idx = -1;

	if (sb == NULL)
		return;
	spin_lock_irqsave(&g_covered_sbs_lock, flags);
	for (i = 0; i < COMPAT_COVERED_SB_MAX; i++) {
		if (g_covered_sbs[i].sb == sb) {
			g_covered_sbs[i].dev = sb->s_dev;
			g_covered_sbs[i].magic = sb->s_magic;
			free_idx = -2;
			break;
		}
		if (free_idx == -1 && g_covered_sbs[i].sb == NULL)
			free_idx = (int)i;
	}
	if (free_idx >= 0) {
		g_covered_sbs[free_idx].sb = sb;
		g_covered_sbs[free_idx].dev = sb->s_dev;
		g_covered_sbs[free_idx].magic = sb->s_magic;
	}
	spin_unlock_irqrestore(&g_covered_sbs_lock, flags);
}

void tosya_dir_compat_forget_super(struct super_block *sb)
{
	unsigned long flags;
	unsigned int i;

	if (sb == NULL)
		return;
	spin_lock_irqsave(&g_covered_sbs_lock, flags);
	for (i = 0; i < COMPAT_COVERED_SB_MAX; i++) {
		if (g_covered_sbs[i].sb == sb) {
			g_covered_sbs[i].sb = NULL;
			g_covered_sbs[i].dev = 0;
			g_covered_sbs[i].magic = 0ul;
		}
	}
	spin_unlock_irqrestore(&g_covered_sbs_lock, flags);
}

struct compat_dop {
	struct dentry_operations ops;
	struct dentry_operations native;
};
static struct compat_dop g_dops[COMPAT_CALLBACK_SLOTS];
static unsigned int g_dops_used;
static DEFINE_MUTEX(g_dops_lock);

static int __nocfi compat_compare(const struct dentry *dentry, unsigned int len,
				  const char *str, const struct qstr *name,
				  unsigned int slot)
{
	const struct dentry_operations *native = &g_dops[slot].native;
	int rc;

	rc = native->d_compare != NULL ?
		     native->d_compare(dentry, len, str, name) :
		     (len != name->len || memcmp(str, name->name, len));
	if (rc != 0)
		return rc;
	return tosya_dir_compat_reject(dentry, name) ? 1 : 0;
}
static void __nocfi compat_evict(struct inode *inode, unsigned int slot)
{
	void (*evict)(struct inode *) = g_sops[slot].native.evict_inode;

	tosya_dir_evict_inode(inode);
	if (evict != NULL)
		evict(inode);
	else {
		/* Match the native VFS evict() fallback exactly. */
		truncate_inode_pages_final(&inode->i_data);
		clear_inode(inode);
	}
}

static void __nocfi compat_put_super(struct super_block *sb, unsigned int slot)
{
	void (*put)(struct super_block *) = g_sops[slot].native.put_super;

	if (put != NULL)
		put(sb);
	/* generic_shutdown_super() has already evicted the unpinned inodes. */
	tosya_dir_forget_super(sb);
}

#define COMPAT_CALLBACKS(n)                                              \
	static int compat_compare_##n(const struct dentry *dentry,       \
				      unsigned int len, const char *str, \
				      const struct qstr *name)           \
	{                                                                \
		return compat_compare(dentry, len, str, name, n);        \
	}                                                                \
	static void compat_evict_##n(struct inode *inode)                \
	{                                                                \
		compat_evict(inode, n);                                  \
	}                                                                \
	static void compat_put_super_##n(struct super_block *sb)         \
	{                                                                \
		compat_put_super(sb, n);                                 \
	}
// clang-format off
#define COMPAT_SLOTS(X)                                                  \
	X(0)  X(1)  X(2)  X(3)  X(4)  X(5)  X(6)  X(7)                  \
	X(8)  X(9)  X(10) X(11) X(12) X(13) X(14) X(15)                 \
	X(16) X(17) X(18) X(19) X(20) X(21) X(22) X(23)                 \
	X(24) X(25) X(26) X(27) X(28) X(29) X(30) X(31)
// clang-format on
COMPAT_SLOTS(COMPAT_CALLBACKS)
#undef COMPAT_CALLBACKS

#define COMPAT_EVICT_ENTRY(n) compat_evict_##n,
static void (*const g_evict[COMPAT_CALLBACK_SLOTS])(struct inode *) = {
	COMPAT_SLOTS(COMPAT_EVICT_ENTRY)
};
#undef COMPAT_EVICT_ENTRY

#define COMPAT_PUT_SUPER_ENTRY(n) compat_put_super_##n,
static void (*const g_put_super[COMPAT_CALLBACK_SLOTS])(
	struct super_block *) = { COMPAT_SLOTS(COMPAT_PUT_SUPER_ENTRY) };
#undef COMPAT_PUT_SUPER_ENTRY

#define COMPAT_COMPARE_ENTRY(n) compat_compare_##n,
static int (*const g_compare[COMPAT_CALLBACK_SLOTS])(
	const struct dentry *, unsigned int, const char *,
	const struct qstr *) = { COMPAT_SLOTS(COMPAT_COMPARE_ENTRY) };
#undef COMPAT_COMPARE_ENTRY
#undef COMPAT_SLOTS

static bool compat_native_dop_ok(const struct super_block *sb,
				 const struct dentry_operations *dop)
{
	if (dop == NULL)
		return true;
	return tosya_is_native_vfs_table(sb, dop) &&
	       tosya_is_native_vfs_code(sb, (unsigned long)dop->d_revalidate) &&
	       tosya_is_native_vfs_code(
		       sb, (unsigned long)dop->d_weak_revalidate) &&
	       tosya_is_native_vfs_code(sb, (unsigned long)dop->d_hash) &&
	       tosya_is_native_vfs_code(sb, (unsigned long)dop->d_compare) &&
	       tosya_is_native_vfs_code(sb, (unsigned long)dop->d_delete) &&
	       tosya_is_native_vfs_code(sb, (unsigned long)dop->d_init) &&
	       tosya_is_native_vfs_code(sb, (unsigned long)dop->d_release) &&
	       tosya_is_native_vfs_code(sb, (unsigned long)dop->d_prune) &&
	       tosya_is_native_vfs_code(sb, (unsigned long)dop->d_iput) &&
	       tosya_is_native_vfs_code(sb, (unsigned long)dop->d_dname) &&
	       tosya_is_native_vfs_code(sb, (unsigned long)dop->d_automount) &&
	       tosya_is_native_vfs_code(sb, (unsigned long)dop->d_manage) &&
	       tosya_is_native_vfs_code(sb, (unsigned long)dop->d_real);
}

static bool compat_native_sop_ok(const struct super_block *sb,
				 const struct super_operations *sop)
{
	if (sop == NULL)
		return false;
	return tosya_is_native_vfs_table(sb, sop) &&
	       tosya_is_native_vfs_code(sb,
					(unsigned long)sop->destroy_inode) &&
	       tosya_is_native_vfs_code(sb, (unsigned long)sop->free_inode) &&
	       tosya_is_native_vfs_code(sb, (unsigned long)sop->drop_inode) &&
	       tosya_is_native_vfs_code(sb, (unsigned long)sop->evict_inode) &&
	       tosya_is_native_vfs_code(sb, (unsigned long)sop->put_super);
}

/* Published copies keep native d_hash/revalidate/release/fsdata semantics. */
int tosya_dir_compat_attach_dentry(struct dentry *dentry)
{
	static const struct dentry_operations empty;
	const struct dentry_operations *native, *snapshot;
	unsigned int i;
	int rc = 0;

	if (!tosya_dir_compat_ready())
		return 0;
	mutex_lock(&g_dops_lock);
	spin_lock(&dentry->d_lock);
	native = READ_ONCE(dentry->d_op);
	snapshot = native != NULL ? native : &empty;
	for (i = 0; i < g_dops_used; i++) {
		if (native == &g_dops[i].ops)
			goto out;
		if (compat_native_dop_ok(dentry->d_sb, native) &&
		    memcmp(snapshot, &g_dops[i].native, sizeof(*snapshot)) == 0)
			break;
	}
	if (!compat_native_dop_ok(dentry->d_sb, native)) {
		rc = -EBUSY;
		goto out;
	}
	if (i == COMPAT_CALLBACK_SLOTS) {
		rc = -ENOSPC;
		goto out;
	}
	if (i == g_dops_used) {
		memcpy(&g_dops[i].native, snapshot, sizeof(*snapshot));
		memcpy(&g_dops[i].ops, snapshot, sizeof(*snapshot));
		g_dops[i].ops.d_compare = g_compare[i];
		g_dops_used++;
	}
	raw_write_seqcount_begin(&dentry->d_seq);
	smp_store_release(&dentry->d_op, &g_dops[i].ops);
	WRITE_ONCE(dentry->d_flags, dentry->d_flags | DCACHE_OP_COMPARE);
	raw_write_seqcount_end(&dentry->d_seq);
out:
	spin_unlock(&dentry->d_lock);
	mutex_unlock(&g_dops_lock);
	return rc;
}

int __nocfi tosya_dir_compat_attach_alias(struct inode *inode)
{
	struct dentry *(*find)(struct inode *) = (void *)g_find_alias;
	struct dentry *alias;
	int rc;

	if (find == NULL)
		return -EOPNOTSUPP;
	alias = find(inode);
	if (alias == NULL)
		return -ESTALE;
	rc = tosya_dir_compat_attach_dentry(alias);
	dput(alias);
	return rc;
}

bool tosya_dir_compat_allowed(void)
{
	return dir_compat;
}

bool tosya_dir_compat_ready(void)
{
	return READ_ONCE(g_compat_ready);
}

void tosya_dir_compat_enable(bool global_evict, bool global_put_super,
			     bool kernfs_evict)
{
	g_tasks_sync = tosya_sym("synchronize_rcu_tasks");
	g_find_alias = tosya_sym("d_find_alias");
	if (g_find_alias == 0ul) {
		pr_info("tosya: directory compatibility requires d_find_alias\n");
		return;
	}
	g_kernfs_sops = tosya_lookup_raw("kernfs_sops");
	g_kernfs_evict_fn = tosya_sym("kernfs_evict_inode");
	g_kernfs_evict_raw = tosya_lookup_raw("kernfs_evict_inode");
	if (g_kernfs_sops == 0ul) {
		struct path sys_path;

		if (kern_path("/sys", LOOKUP_FOLLOW, &sys_path) == 0) {
			if (sys_path.dentry != NULL &&
			    sys_path.dentry->d_sb != NULL &&
			    sys_path.dentry->d_sb->s_magic == SYSFS_MAGIC)
				g_kernfs_sops = (unsigned long)READ_ONCE(
					sys_path.dentry->d_sb->s_op);
			path_put(&sys_path);
		}
	}
	g_global_evict = global_evict;
	g_global_put_super = global_put_super;
	g_kernfs_evict = kernfs_evict;
	WRITE_ONCE(g_compat_ready, true);
	tosya_status_add_flags(KAUX_F_DIR_COMPAT);
	pr_info("tosya: directory VFS compatibility enabled (REF walk, %s reclaim)\n",
		(global_evict && global_put_super) ? "global" :
						     "per-superblock");
}

static bool compat_is_kernfs(const struct super_block *sb,
			     const struct super_operations *native)
{
	const unsigned long evict = (unsigned long)native->evict_inode;

	if (g_kernfs_sops != 0ul && (unsigned long)native == g_kernfs_sops)
		return true;
	if (evict != 0ul &&
	    (evict == g_kernfs_evict_fn || evict == g_kernfs_evict_raw))
		return true;
	return sb->s_magic == SYSFS_MAGIC ||
	       sb->s_magic == CGROUP_SUPER_MAGIC ||
	       sb->s_magic == CGROUP2_SUPER_MAGIC;
}

/* Caller owns a live path and serializes parent registration. */
int tosya_dir_compat_prepare_reclaim(struct inode *inode, bool wrap_perm)
{
	const struct super_operations *native;
	struct super_block *sb = inode->i_sb;
	unsigned int i;
	int rc = 0;

	if (!tosya_dir_compat_ready())
		return 0;
#if IS_ENABLED(CONFIG_TASKS_RCU)
	if (wrap_perm && inode->i_op->permission == NULL && g_tasks_sync == 0ul)
		return -EOPNOTSUPP;
#else
	(void)wrap_perm;
#endif
	if (g_global_evict && g_global_put_super)
		return 0;

	mutex_lock(&g_sops_lock);
	native = READ_ONCE(sb->s_op);
	if (native == NULL ||
	    (g_kernfs_sops == 0ul && g_kernfs_evict_fn == 0ul &&
	     g_kernfs_evict_raw == 0ul)) {
		rc = -EOPNOTSUPP;
		goto out;
	}
	/* kernfs compares sb->s_op with &kernfs_sops by address; never replace
	 * kernfs s_op and never write .rodata, relying on verified code hooks. */
	if (compat_is_kernfs(sb, native)) {
		rc = ((g_global_evict || g_kernfs_evict) &&
		      g_global_put_super) ?
			     0 :
			     -EOPNOTSUPP;
		goto out;
	}
	for (i = 0; i < g_sops_used; i++) {
		if (native == &g_sops[i].ops) {
			compat_sb_record(sb);
			goto out;
		}
		if (native == g_sops[i].address &&
		    compat_native_sop_ok(sb, native) &&
		    memcmp(native, &g_sops[i].native, sizeof(*native)) == 0)
			break;
	}
	if (compat_sb_is_covered(sb))
		goto out;
	if (!compat_native_sop_ok(sb, native)) {
		rc = -EBUSY;
		goto out;
	}
	if (i == COMPAT_CALLBACK_SLOTS) {
		rc = -ENOSPC;
		goto out;
	}
	if (i == g_sops_used) {
		if (!g_sops_pinned) {
			if (!try_module_get(THIS_MODULE)) {
				rc = -ENODEV;
				goto out;
			}
			g_sops_pinned = true;
		}
		memcpy(&g_sops[i].native, native, sizeof(*native));
		memcpy(&g_sops[i].ops, native, sizeof(*native));
		g_sops[i].address = native;
		if (!g_global_evict)
			g_sops[i].ops.evict_inode = g_evict[i];
		if (!g_global_put_super)
			g_sops[i].ops.put_super = g_put_super[i];
	}
	/* Atomically swap s_op on the writable heap super_block so evict_inode
	 * and put_super publish together without touching .rodata. */
	if (cmpxchg(&sb->s_op, native, &g_sops[i].ops) != native) {
		if (g_sops_used == 0u && g_sops_pinned) {
			module_put(THIS_MODULE);
			g_sops_pinned = false;
		}
		rc = -EBUSY;
		goto out;
	}
	if (i == g_sops_used)
		g_sops_used++;
	compat_sb_record(sb);
out:
	mutex_unlock(&g_sops_lock);
	return rc;
}

void __nocfi tosya_dir_compat_drain_readers(void)
{
	if (!tosya_dir_compat_ready())
		return;
	if (g_tasks_sync != 0ul)
		((void (*)(void))g_tasks_sync)();
	synchronize_rcu();
}

void __nocfi tosya_dir_compat_publish_inode(struct inode *inode, bool drain)
{
	if (!tosya_dir_compat_ready())
		return;
	/*
	 * An old do_inode_permission() can have observed permission == NULL and
	 * set IOP_FASTPERM after i_op was replaced. REF readers need Tasks RCU,
	 * not just ordinary RCU; this no-sleep region ends before their next
	 * voluntary context switch. Fresh I_NEW inodes have no such readers.
	 * Registration does not complete until both kinds of old reader drain.
	 */
	if (drain)
		tosya_dir_compat_drain_readers();
	spin_lock(&inode->i_lock);
	inode->i_opflags &= ~IOP_FASTPERM;
	spin_unlock(&inode->i_lock);
}
