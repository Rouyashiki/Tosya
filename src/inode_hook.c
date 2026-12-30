// SPDX-License-Identifier: GPL-2.0
/*
 * inode_hook.c - name isolated children from the first shadowed APK/lib opened.
 *
 * Each tracked (dev, ino) gets a per-file file_operations copy whose ->open
 * calls tosya_tag_name() when the current task is pending. The cuckoo index
 * lives in inode_index.c.
 */
#include <linux/vmalloc.h>
#include <linux/dcache.h>
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/preempt.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/version.h>

#include "tosya.h"
#include "inode_internal.h"

// the host test has no inodes to shadow
#ifndef TOSYA_HOST_TEST
/* TOSYA_SHADOW_BEGIN: scripts/extract_shadow.py lifts this block into the host test */

// cp_new_stat() hands userspace this encoding of s_dev; match it by hand.
u32 tosya_encode_dev(dev_t s_dev)
{
	const u32 major = (u32)(s_dev >> 20) & 0xfffu;
	const u32 minor = (u32)s_dev & 0xfffffu;

	return (minor & 0xffu) | (major << 8) | ((minor & ~0xffu) << 12);
}

struct tosya_shadow *g_shadow[TOSYA_APK_MAX]; // installed, in use
u32 g_shadow_n;
static u32 g_shadow_stream_base;
static struct tosya_shadow *g_shadow_pinned_head;
#ifdef __KERNEL__
static bool g_shadow_pinned;
#endif
dev_t g_shadow_devs[TOSYA_SHADOW_DEV_MAX];
static int (*g_shadow_dev_open[TOSYA_SHADOW_DEV_MAX])(struct inode *,
						      struct file *);
u32 g_shadow_dev_n;
DEFINE_MUTEX(g_shadow_lock);

#ifdef __KERNEL__
#define shadow_fop_cmpxchg(ptr, old, new) cmpxchg((ptr), (old), (new))

static inline void shadow_idata_set(struct inode *inode)
{
	unsigned long old_f, new_f;

	old_f = READ_ONCE(inode->i_data.flags);
	for (;;) {
		new_f = old_f | TOSYA_IDATA_SHADOW;
		if (new_f == old_f)
			break;
		if (cmpxchg(&inode->i_data.flags, old_f, new_f) == old_f)
			break;
		old_f = READ_ONCE(inode->i_data.flags);
	}
}

static inline void shadow_idata_clear(struct inode *inode)
{
	unsigned long old_f, new_f;

	old_f = READ_ONCE(inode->i_data.flags);
	for (;;) {
		if ((old_f & TOSYA_IDATA_SHADOW) == 0ul)
			break;
		new_f = old_f & ~TOSYA_IDATA_SHADOW;
		if (cmpxchg(&inode->i_data.flags, old_f, new_f) == old_f)
			break;
		old_f = READ_ONCE(inode->i_data.flags);
	}
}
#else
static inline const struct file_operations *
shadow_fop_cmpxchg(const struct file_operations **ptr,
		   const struct file_operations *expected,
		   const struct file_operations *desired)
{
	__atomic_compare_exchange_n(ptr, &expected, desired, false,
				    __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
	return expected;
}
#endif

static void shadow_dev_add(u32 enc_dev)
{
	const dev_t kdev = new_decode_dev(enc_dev);
	u32 i, n = g_shadow_dev_n;

	if (n > TOSYA_SHADOW_DEV_MAX)
		return;
	for (i = 0; i < n; i++)
		if (g_shadow_devs[i] == kdev)
			return;
	if (n < TOSYA_SHADOW_DEV_MAX) {
		WRITE_ONCE(g_shadow_dev_open[n], NULL);
		WRITE_ONCE(g_shadow_devs[n], kdev);
	}
	smp_store_release(&g_shadow_dev_n, n + 1u);
}

int tosya_shadow_open(struct inode *inode, struct file *file);

static void shadow_dev_record_open(u32 enc_dev, int (*open_fn)(struct inode *,
							       struct file *))
{
	const dev_t kdev = new_decode_dev(enc_dev);
	const u32 n = READ_ONCE(g_shadow_dev_n);
	u32 i;

	if (open_fn == NULL || open_fn == tosya_shadow_open)
		return;
	for (i = 0; i < n && i < TOSYA_SHADOW_DEV_MAX; i++) {
		if (READ_ONCE(g_shadow_devs[i]) == kdev) {
			if (READ_ONCE(g_shadow_dev_open[i]) == NULL)
				WRITE_ONCE(g_shadow_dev_open[i], open_fn);
			return;
		}
	}
}

int tosya_shadow_open(struct inode *inode, struct file *file)
{
	const struct file_operations *op;
	struct tosya_shadow *s = NULL;
	u32 dev, i, n;

	op = file != NULL ? READ_ONCE(file->f_op) : NULL;
	if (op != NULL && op->open == tosya_shadow_open) {
		s = container_of(op, struct tosya_shadow, fops);
	} else {
		op = READ_ONCE(inode->i_fop);
		if (op != NULL && op->open == tosya_shadow_open)
			s = container_of(op, struct tosya_shadow, fops);
	}

	dev = tosya_encode_dev(inode->i_sb->s_dev);
	if (s == NULL)
		s = tosya_index_get(dev, inode->i_ino);
	if (s != NULL) {
		if (tosya_tag_pending()) {
			// Verify (dev, ino) in case an inode reused a shadowed table.
			if (s->dev == dev && s->ino == inode->i_ino)
				tosya_tag_name(s->app);
		}
		return s->orig_open ? s->orig_open(inode, file) : 0;
	}

	/*
	 * External wrapper (e.g. Kasumi) chained down to a parked shadow table
	 * whose record left the active cuckoo index; never call inode->i_fop->open
	 * here or execution will recurse back through the outer wrapper.
	 */
	n = smp_load_acquire(&g_shadow_dev_n);
	for (i = 0; i < n && i < TOSYA_SHADOW_DEV_MAX; i++) {
		if (READ_ONCE(g_shadow_devs[i]) == inode->i_sb->s_dev) {
			int (*fn)(struct inode *, struct file *) =
				READ_ONCE(g_shadow_dev_open[i]);

			return fn != NULL ? fn(inode, file) : 0;
		}
	}
	return 0;
}

static struct tosya_shadow *shadow_find(u32 dev, u64 ino)
{
	return tosya_index_get(dev, ino);
}

static struct tosya_shadow *shadow_find_locked(u32 dev, u64 ino)
{
	struct tosya_shadow *s = shadow_find(dev, ino);
	u32 i;

	if (s != NULL)
		return s;
	for (i = g_shadow_stream_base; i < g_shadow_n; i++) {
		s = g_shadow[i];
		if (!READ_ONCE(s->parked) && s->dev == dev && s->ino == ino)
			return s;
	}
	return NULL;
}

/* A cached inode can still reference a parked table after DEL. Only
 * unwrap a table we own for this exact inode, under g_shadow_lock.
 */
static const struct file_operations *
shadow_original_locked(const struct tosya_shadow *s,
		       const struct file_operations *cur)
{
	u32 i;

	for (i = 0; i < g_shadow_n; i++) {
		struct tosya_shadow *old = g_shadow[i];

		if (cur != &old->fops)
			continue;
		if (old->dev != s->dev || old->ino != s->ino ||
		    !READ_ONCE(old->parked) || READ_ONCE(old->reclaimed))
			return NULL;
		return READ_ONCE(old->orig_fops);
	}
	return NULL;
}

/* Populate s->fops from the first matching inode; caller holds g_shadow_lock. */
static bool shadow_build(struct tosya_shadow *s,
			 const struct file_operations *cur)
{
	struct file_operations copy;

	if (cur->open == tosya_shadow_open) {
		cur = shadow_original_locked(s, cur);
		if (cur == NULL || cur->open == tosya_shadow_open)
			return false;
	}
	copy = *cur;
	copy.open = tosya_shadow_open;
	copy.owner = THIS_MODULE;
	WRITE_ONCE(s->orig_open, cur->open);
	shadow_dev_record_open(s->dev, cur->open);
	s->fops = copy;
	smp_wmb();
	WRITE_ONCE(s->orig_fops, cur);
	return true;
}

static int shadow_arm(u32 dev, u64 ino, u32 uid)
{
	const u32 app = uid % 100000u;
	struct tosya_shadow *s;

	if (!ino || app < TOSYA_APP_MIN ||
	    app >= TOSYA_APP_MIN + TOSYA_APP_SPAN)
		return -EINVAL;
	if (shadow_find_locked(dev, ino) != NULL)
		return 0;
	if (g_shadow_n >= TOSYA_APK_MAX) {
		pr_warn_once(
			"tosya: %u app apk(s) are named and the rest cannot be\n",
			g_shadow_n);
		return -ENOSPC;
	}
	s = kzalloc(sizeof(*s), GFP_KERNEL);
	if (s == NULL)
		return -ENOMEM;
#ifdef __KERNEL__
	if (!g_shadow_pinned) {
		if (!try_module_get(THIS_MODULE)) {
			kfree(s);
			return -ENODEV;
		}
		g_shadow_pinned = true;
	}
#endif
	s->app = app - TOSYA_APP_MIN;
	s->dev = dev;
	s->ino = ino;
	shadow_dev_add(dev);
	WRITE_ONCE(g_shadow[g_shadow_n], s);
	smp_store_release(&g_shadow_n, g_shadow_n + 1u);
	return 0;
}

__maybe_unused static void shadow_drop_id(u32 dev, u64 ino)
{
	struct tosya_shadow *s = NULL;
	u32 i;

	for (i = 0; i < g_shadow_n; i++)
		if (g_shadow[i]->dev == dev && g_shadow[i]->ino == ino)
			s = g_shadow[i];
	if (s == NULL)
		return;
	// Park the record; freed after eviction or unload, dropped from index at stream END.
	WRITE_ONCE(s->parked, true);
}

/*
 * Mark a shadowed record for RCU reclamation when its inode is evicted.
 * Must remain lock-free: android_vh_evict runs inside tracepoint
 * preempt_disable_notrace() context where sleeping on g_shadow_lock is illegal.
 */
void tosya_apk_shadow_reclaim(struct inode *inode)
{
	const struct file_operations *op;
	struct tosya_shadow *s = NULL;

	if (inode == NULL)
		return;
	rcu_read_lock();
	op = READ_ONCE(inode->i_fop);
	if (op != NULL && op->open == tosya_shadow_open) {
		s = container_of(op, struct tosya_shadow, fops);
		WRITE_ONCE(s->parked, true);
		smp_wmb();
		WRITE_ONCE(s->reclaimed, true);
	}
#ifdef __KERNEL__
	else if ((READ_ONCE(inode->i_data.flags) & TOSYA_IDATA_SHADOW) != 0ul &&
		 inode->i_sb != NULL) {
		const u32 dev = tosya_encode_dev(inode->i_sb->s_dev);
		u32 i = smp_load_acquire(&g_shadow_n);

		while (i-- > 0) {
			struct tosya_shadow *cand = READ_ONCE(g_shadow[i]);

			if (cand == NULL || cand->dev != dev ||
			    cand->ino != inode->i_ino)
				continue;
			WRITE_ONCE(cand->parked, true);
			smp_wmb();
			WRITE_ONCE(cand->reclaimed, true);
		}
	}
	shadow_idata_clear(inode);
#endif
	rcu_read_unlock();
}

/* Attach our fops copy to @inode if tracked; @locked indicates g_shadow_lock is held. */
static bool shadow_apply(struct inode *inode, bool locked)
{
	const struct file_operations *cur;
	struct tosya_shadow *s;
	u32 dev;

	if (inode == NULL || g_shadow_n == 0)
		return false;
	if (!S_ISREG(inode->i_mode))
		return false;
	dev = tosya_encode_dev(inode->i_sb->s_dev);
	s = tosya_index_get(dev, inode->i_ino);
	if (s == NULL)
		return false;
	cur = READ_ONCE(inode->i_fop);
	if (cur == NULL || cur == &s->fops)
		return false;
#ifdef __KERNEL__
	if (cur->open != tosya_shadow_open &&
	    (!tosya_is_native_vfs_table(inode->i_sb, cur) ||
	     !tosya_is_native_vfs_code(inode->i_sb, (unsigned long)cur->open)))
		return false;
#endif
	if (READ_ONCE(s->orig_fops) == NULL) {
		bool ready;

		if (!locked) {
#ifdef __KERNEL__
			if (in_atomic() || irqs_disabled())
				return false;
#endif
			mutex_lock(&g_shadow_lock);
		}
		if (READ_ONCE(s->orig_fops) == NULL)
			ready = shadow_build(s, cur);
		else
			ready = cur == READ_ONCE(s->orig_fops);
		if (!locked)
			mutex_unlock(&g_shadow_lock);
		if (!ready)
			return false;
	} else if (cur != READ_ONCE(s->orig_fops)) {
		return false;
	}
	if (shadow_fop_cmpxchg(&inode->i_fop, cur, &s->fops) != cur)
		return false;
#ifdef __KERNEL__
	shadow_idata_set(inode);
#endif
	return true;
}

bool tosya_apk_shadow_apply(struct inode *inode)
{
	return shadow_apply(inode, false);
}

typedef struct super_block *(*tosya_user_get_super_t)(dev_t, bool);
typedef void (*tosya_drop_super_t)(struct super_block *);
static tosya_user_get_super_t g_user_get_super;
static tosya_drop_super_t g_drop_super;

static bool shadow_super_symbols_ready(void)
{
	if (g_user_get_super == NULL)
		g_user_get_super = (void *)tosya_sym("user_get_super");
	if (g_drop_super == NULL)
		g_drop_super = (void *)tosya_sym("drop_super");
	return g_user_get_super != NULL && g_drop_super != NULL;
}

struct tosya_shadow_key {
	u32 dev;
	u64 ino;
};

static u32 shadow_snapshot(struct tosya_shadow_key *keys, u32 max)
{
	u32 i, n = 0;

	for (i = 0; i < g_shadow_n && n < max; i++) {
		struct tosya_shadow *s = g_shadow[i];

		if (READ_ONCE(s->parked) || READ_ONCE(s->orig_fops) != NULL)
			continue;
		keys[n].dev = s->dev;
		keys[n].ino = s->ino;
		n++;
	}
	return n;
}

/*
 * Check the inode cache for @key without instantiating from disk.
 * Normally called with g_shadow_lock dropped so iput() -> evict() ->
 * tosya_apk_shadow_reclaim() cannot deadlock on g_shadow_lock.
 */
static void __nocfi shadow_sweep_one(const struct tosya_shadow_key *key,
				     bool locked)
{
	const struct file_operations *cur;
	struct super_block *sb;
	struct inode *inode;

	sb = g_user_get_super(new_decode_dev(key->dev), false);
	if (sb == NULL)
		return;
	inode = ilookup(sb, key->ino);
	if (inode != NULL) {
		if (!shadow_apply(inode, locked)) {
			cur = READ_ONCE(inode->i_fop);
			if (cur == NULL || cur->open != tosya_shadow_open)
				pr_info_once(
					"tosya: sweep could not arm ino %llu: mode %o, fop %s\n",
					(unsigned long long)key->ino,
					inode->i_mode,
					cur == NULL ? "none" : "set");
		}
		iput(inode);
	}
	g_drop_super(sb);
}

void tosya_apk_shadow_sweep(void)
{
	struct tosya_shadow_key *keys;
	u32 i, n;

	if (!shadow_super_symbols_ready())
		return;
	mutex_lock(&g_shadow_lock);
	if (g_shadow_n == 0) {
		mutex_unlock(&g_shadow_lock);
		return;
	}
	keys = kmalloc_array(g_shadow_n, sizeof(*keys), GFP_KERNEL);
	if (keys != NULL) {
		n = shadow_snapshot(keys, g_shadow_n);
		mutex_unlock(&g_shadow_lock);
		for (i = 0; i < n; i++)
			shadow_sweep_one(&keys[i], false);
		kfree(keys);
		return;
	}
	// Fallback when snapshot allocation fails: sweep under g_shadow_lock.
	for (i = 0; i < g_shadow_n; i++) {
		struct tosya_shadow_key key;

		if (READ_ONCE(g_shadow[i]->parked) ||
		    READ_ONCE(g_shadow[i]->orig_fops) != NULL)
			continue;
		key.dev = g_shadow[i]->dev;
		key.ino = g_shadow[i]->ino;
		shadow_sweep_one(&key, true);
	}
	mutex_unlock(&g_shadow_lock);
}

void tosya_apk_stream_lock(void)
{
	mutex_lock(&g_shadow_lock);
}

void tosya_apk_stream_unlock(void)
{
	mutex_unlock(&g_shadow_lock);
}

int tosya_apk_stream_locked(u32 op, u32 uid, u32 dev, u64 ino)
{
	if (op == KAUX_OP_DEL) {
		shadow_drop_id(dev, ino);
		return 0;
	}
	return shadow_arm(dev, ino, uid);
}

static u32 shadow_detach_reclaimed_locked(struct tosya_shadow **reap)
{
	u32 i, detached = 0;

	for (i = 0; i < g_shadow_n;) {
		struct tosya_shadow *s = g_shadow[i];
		u32 last;

		if (!READ_ONCE(s->reclaimed)) {
			i++;
			continue;
		}
		WRITE_ONCE(s->parked, true);
		s->reap_next = *reap;
		*reap = s;
		last = g_shadow_n - 1u;
		WRITE_ONCE(g_shadow[i], g_shadow[last]);
		smp_store_release(&g_shadow_n, last);
		detached++;
	}
	return detached;
}

static void shadow_restore_reclaimed_locked(struct tosya_shadow **reap)
{
	while (*reap != NULL) {
		struct tosya_shadow *s = *reap;

		*reap = s->reap_next;
		s->reap_next = NULL;
		if (g_shadow_n < TOSYA_APK_MAX)
			g_shadow[g_shadow_n++] = s;
	}
}

static void shadow_free_reclaimed(struct tosya_shadow *reap)
{
	while (reap != NULL) {
		struct tosya_shadow *s = reap;

		reap = s->reap_next;
		s->reap_next = NULL;
		kvfree_rcu(s, rcu);
	}
}

/* Publish rebuilt cuckoo index, sweep cached inodes, and RCU-free reclaimed records. */
u32 tosya_apk_stream_finish(void)
{
	struct tosya_shadow *reap = NULL;
	u32 i, left = 0, attached = 0;

	mutex_lock(&g_shadow_lock);
	(void)shadow_detach_reclaimed_locked(&reap);
	if (!tosya_index_rebuild_locked())
		shadow_restore_reclaimed_locked(&reap);
	g_shadow_stream_base = g_shadow_n;
	mutex_unlock(&g_shadow_lock);
	shadow_free_reclaimed(reap);
	reap = NULL;

	tosya_apk_shadow_sweep();

	mutex_lock(&g_shadow_lock);
	if (shadow_detach_reclaimed_locked(&reap) != 0) {
		if (!tosya_index_rebuild_locked())
			shadow_restore_reclaimed_locked(&reap);
	}
	g_shadow_stream_base = g_shadow_n;
	for (i = 0; i < g_shadow_n; i++)
		if (!READ_ONCE(g_shadow[i]->parked)) {
			left++;
			if (READ_ONCE(g_shadow[i]->orig_fops) != NULL)
				attached++;
		}
	mutex_unlock(&g_shadow_lock);
	shadow_free_reclaimed(reap);
	pr_info("tosya: apk records: %u active, %u have encountered an inode\n",
		left, attached);
	return left;
}

/* Restore cached inodes' original i_fop and release all records on module unload. */
void __nocfi tosya_apk_remove(void)
{
	bool have_super = shadow_super_symbols_ready();
	bool keep_pinned = false;
	u32 i, unresolved = 0;

	mutex_lock(&g_shadow_lock);
	for (i = 0; i < g_shadow_n; i++) {
		const struct file_operations *orig;
		struct tosya_shadow *s = g_shadow[i];
		struct super_block *sb;
		struct inode *inode;
		bool still_wrapped = false;

		orig = READ_ONCE(s->orig_fops);
		if (orig == NULL) {
			unresolved++;
			continue;
		}
		if (!have_super) {
			unresolved++;
			keep_pinned = true;
			continue;
		}
		sb = g_user_get_super(new_decode_dev(s->dev), false);
		if (sb == NULL) {
			unresolved++;
			continue;
		}
		inode = ilookup(sb, s->ino);
		if (inode != NULL) {
			const struct file_operations *prev;

#ifdef __KERNEL__
			shadow_idata_clear(inode);
#endif
			prev = shadow_fop_cmpxchg(&inode->i_fop, &s->fops,
						  orig);
			if (prev != &s->fops && prev != orig)
				still_wrapped = true;
			iput(inode);
		}
		g_drop_super(sb);
		if (still_wrapped) {
			WRITE_ONCE(s->parked, true);
			WRITE_ONCE(s->ino, 0ull);
			s->reap_next = g_shadow_pinned_head;
			g_shadow_pinned_head = s;
			g_shadow[i] = NULL;
			keep_pinned = true;
		}
	}
	if (unresolved != 0)
		pr_info("tosya: %u apk record(s) had no inode to put back at unload\n",
			unresolved);
	if (!keep_pinned && g_shadow_pinned_head == NULL) {
		WRITE_ONCE(g_shadow_dev_n, 0);
		memset(g_shadow_dev_open, 0, sizeof(g_shadow_dev_open));
#ifdef __KERNEL__
		if (g_shadow_pinned) {
			module_put(THIS_MODULE);
			g_shadow_pinned = false;
		}
#endif
	}
	tosya_index_free_locked();
	for (i = 0; i < g_shadow_n; i++) {
		kfree(g_shadow[i]);
		g_shadow[i] = NULL;
	}
	g_shadow_n = 0;
	g_shadow_stream_base = 0;
	mutex_unlock(&g_shadow_lock);
}

#ifndef __KERNEL__
void tosya_apk_release_pinned_for_test(void)
{
	mutex_lock(&g_shadow_lock);
	while (g_shadow_pinned_head != NULL) {
		struct tosya_shadow *s = g_shadow_pinned_head;

		g_shadow_pinned_head = s->reap_next;
		s->reap_next = NULL;
		kfree(s);
	}
	WRITE_ONCE(g_shadow_dev_n, 0);
	memset(g_shadow_dev_open, 0, sizeof(g_shadow_dev_open));
	mutex_unlock(&g_shadow_lock);
}
#endif
/* TOSYA_SHADOW_END */
#endif
