// SPDX-License-Identifier: GPL-2.0
/*
 * dir_guard.c - VFS i_op guards, RCU-pinned / stack-buffered lookup handlers,
 * no-pin parent lifecycle (evict / unlock_new_inode), and staging/publication.
 */
#include <linux/dcache.h>
#include <linux/err.h>
#include <linux/errno.h>
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/namei.h>
#include <linux/preempt.h>
#include <linux/rcupdate.h>
#include <linux/rwsem.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/stat.h>
#include <linux/string.h>
#include <linux/stringhash.h>
#include <linux/version.h>
#include <linux/vmalloc.h>
#include <linux/wait.h>
#include <linux/workqueue.h>

#include "tosya.h"
#include "dir_compat.h"
#include "dir_internal.h"

/* TOSYA_DIR_BEGIN: lifted by scripts/extract_dir.py */
struct dir_names __rcu *g_dir_names;
u64 g_dir_callers[(TOSYA_APP_SPAN + 63u) / 64u];

/*
 * Per-parent guard pool: each entry embeds its own inode_operations copy at
 * offset 0 so lookup_fast() and d_lookup() identify protected parents in one
 * range check without acquiring locks or hash tables. Guards hold no long-term
 * igrab/dget references and reclaim/rebind automatically via evict/unlock_new_inode.
 */
struct dir_guard g_dir_pool[TOSYA_DIR_MAX];
unsigned long g_dir_pool_bytes;
u32 g_dir_pool_hwm;
u32 g_dir_live_count;
u32 g_dir_dormant_n;
struct stat_guard g_stat_pool[TOSYA_STAT_MAX];
unsigned long g_stat_pool_bytes;
u32 g_stat_pool_hwm;
static u32 g_stat_live_count;
u32 g_stat_dormant_n;
bool g_dir_pinned;
static DEFINE_SPINLOCK(g_dir_pool_lock);
DEFINE_MUTEX(g_dir_lock);
DECLARE_RWSEM(g_dir_sem);
static u64 g_mask_next_gen = 2ull;

struct dir_stage *g_dir_stage;
u32 g_dir_stage_n, g_dir_stage_cap;
u8 *g_dir_stage_names;
u32 g_dir_stage_names_n, g_dir_stage_names_cap;

u32 g_dir_stage_unique;
static u32 g_dir_stage_pkg_n;
static u32 g_dir_stage_uid_n;
static u32 *g_stage_names_index, *g_stage_pairs_index;
static u32 g_stage_slots;
static struct dir_stage_name *g_stage_meta;
static u32 g_stage_meta_cap;
static int g_dir_build_error;

#ifdef __KERNEL__
struct dir_mask_retire_batch {
	struct dir_mask_retire_batch *next;
	u8 **ptrs;
	u32 n;
};

static DEFINE_SPINLOCK(g_dir_retire_lock);
static struct dir_mask_retire_batch *g_dir_retire_head;
static bool g_dir_exiting;
static bool g_dir_evict_ready;

typedef int (*dir_finish_no_open_fn)(struct file *, struct dentry *);
typedef struct dentry *(*dir_d_find_alias_fn)(struct inode *);
typedef void (*dir_d_drop_fn)(struct dentry *);
typedef struct dentry *(*dir_d_hash_and_lookup_fn)(struct dentry *,
						   struct qstr *);

static dir_finish_no_open_fn g_finish_no_open;
static dir_d_find_alias_fn g_d_find_alias;
static dir_d_drop_fn g_d_drop;
static dir_d_hash_and_lookup_fn g_d_hash_and_lookup;

static void dir_rebuild_workfn(struct work_struct *work);
static DECLARE_WORK(g_dir_rebuild_work, dir_rebuild_workfn);

static void dir_mask_reap_workfn(struct work_struct *work);
static DECLARE_WORK(g_dir_mask_reap_work, dir_mask_reap_workfn);
#endif

static inline struct dir_guard *dir_guard_of(struct inode *dir)
{
	const struct inode_operations *iop;
	unsigned long off;

	if (dir == NULL)
		return NULL;
	iop = READ_ONCE(dir->i_op);
	off = (unsigned long)iop - (unsigned long)g_dir_pool;
	if (off >= READ_ONCE(g_dir_pool_bytes))
		return NULL;
	return (struct dir_guard *)iop;
}

static inline struct dir_guard *dir_guard_of_chain(struct inode *dir)
{
	struct dir_guard *g = dir_guard_of(dir);
	u32 hwm, i;

	if (g != NULL || dir == NULL)
		return g;
	/* Fallback when another module wrapped inode->i_op after Tosya. */
	hwm = READ_ONCE(g_dir_pool_hwm);
	for (i = 0u; i < hwm && i < TOSYA_DIR_MAX; i++) {
		if (READ_ONCE(g_dir_pool[i].state) == DIR_GUARD_LIVE &&
		    READ_ONCE(g_dir_pool[i].inode) == dir)
			return &g_dir_pool[i];
	}
	return NULL;
}

static inline struct stat_guard *stat_guard_of_fast(struct inode *dir)
{
	const struct inode_operations *iop;
	unsigned long off;

	if (dir == NULL)
		return NULL;
	iop = READ_ONCE(dir->i_op);
	off = (unsigned long)iop - (unsigned long)g_stat_pool;
	if (off >= READ_ONCE(g_stat_pool_bytes))
		return NULL;
	return (struct stat_guard *)iop;
}

static inline struct stat_guard *stat_guard_of(struct inode *dir)
{
	struct stat_guard *sg = stat_guard_of_fast(dir);
	u32 hwm, i;

	if (sg != NULL || dir == NULL)
		return sg;
	/* Fallback when another module wrapped inode->i_op after Tosya. */
	hwm = READ_ONCE(g_stat_pool_hwm);
	for (i = 0u; i < hwm && i < TOSYA_STAT_MAX; i++) {
		if (READ_ONCE(g_stat_pool[i].state) == DIR_GUARD_LIVE &&
		    READ_ONCE(g_stat_pool[i].inode) == dir)
			return &g_stat_pool[i];
	}
	return NULL;
}

static inline void dir_schedule_rebuild(struct dir_guard *g,
					const struct dentry *parent)
{
	if (parent == NULL)
		return;
	if (READ_ONCE(g->pending_salt) != (unsigned long)parent) {
		WRITE_ONCE(g->pending_salt, (unsigned long)parent);
#ifdef __KERNEL__
		if (!READ_ONCE(g_dir_exiting))
			schedule_work(&g_dir_rebuild_work);
#endif
	}
}

static const struct dir_ent *
dir_names_find_in_table(const struct dir_names *set, const u32 *pair_tab,
			u32 pair_bits, u32 app, u64 hash, const u8 *name,
			u32 len)
{
	const u32 mask = (1u << pair_bits) - 1u;
	u32 pos = dir_pair_hash(app, hash, len) & mask;
	u32 probe;

	for (probe = 0u; probe <= mask; probe++) {
		const u32 slot = pair_tab[pos];
		const struct dir_ent *e;

		if (slot == 0u)
			return NULL;
		if (DIR_PAIR_APP(slot) == app) {
			const u32 idx = DIR_PAIR_ENT(slot) - 1u;

			if (idx < set->nent) {
				e = &set->ent[idx];
				if (e->hash == hash && e->len == len &&
				    memcmp(set->arena + e->name_off, name,
					   len) == 0)
					return e;
			}
		}
		pos = (pos + 1u) & mask;
	}
	return NULL;
}

static const struct dir_ent *
dir_names_find_ci_in_table(const struct dir_names *set, const u32 *pair_tab,
			   u32 pair_bits, u32 app, u64 ci_hash, const u8 *name,
			   u32 len)
{
	const u32 mask = (1u << pair_bits) - 1u;
	u32 pos = dir_pair_hash(app, ci_hash, len) & mask;
	u32 probe;

	for (probe = 0u; probe <= mask; probe++) {
		const u32 slot = pair_tab[pos];
		const struct dir_ent *e;

		if (slot == 0u)
			return NULL;
		if (DIR_PAIR_APP(slot) == app) {
			const u32 idx = DIR_PAIR_ENT(slot) - 1u;

			if (idx < set->nent) {
				e = &set->ent[idx];
				if (e->len == len &&
				    dir_memeq_ci(set->arena + e->name_off, name,
						 len))
					return e;
			}
		}
		pos = (pos + 1u) & mask;
	}
	return NULL;
}

#ifndef __KERNEL__
static const struct dir_ent *dir_names_find_pair(const struct dir_names *set,
						 u32 app, u64 hash,
						 const u8 *name, u32 len)
{
	return dir_names_find_in_table(set, set->pair, set->pair_bits, app,
				       hash, name, len);
}
#endif

/*
 * Exact fallback when @g has no per-parent index yet (fresh dormant rebind),
 * when its dentry salt has drifted after dentry reclaim/remount, or when @g
 * protects a casefolded / external-storage directory.
 */
static noinline bool dir_walk_fallback(struct dir_guard *g,
				       const struct dentry *parent, u32 app,
				       const struct qstr *last,
				       const u8 **mask_bytes, u32 *mask_hash)
{
	const struct dir_names *set = rcu_dereference(g_dir_names);
	const struct dir_ent *e = NULL;
	const u32 scope = READ_ONCE(g->scope);
	const bool ci = READ_ONCE(g->casefold) != 0u;
	const u32 *pair_tab;
	u32 pair_bits;
	u64 h;

	if (set == NULL || parent == NULL || last == NULL ||
	    last->name == NULL || last->len == 0u || last->len > TOSYA_NAME_MAX)
		return false;

	if (likely(!ci))
		dir_schedule_rebuild(g, parent);
	if (set->nent == 0u)
		return false;

	if (scope == DIR_SCOPE_PACKAGE) {
		if (!set->has_pkg)
			return false;
		if (set->has_derived) {
			if ((app < TOSYA_APP_SPAN ?
				     set->pkg.group_map[app] :
				     set->pkg.wild_group) == DIR_GROUP_NONE)
				return false;
			pair_tab = set->pkg_pair;
			pair_bits = set->pkg_pair_bits;
		} else {
			if ((app < TOSYA_APP_SPAN ?
				     set->group_map[app] :
				     set->wild_group) == DIR_GROUP_NONE)
				return false;
			pair_tab = set->pair;
			pair_bits = set->pair_bits;
		}
	} else if (scope == DIR_SCOPE_UID) {
		if (!set->has_derived)
			return false;
		if (set->has_pkg) {
			if ((app < TOSYA_APP_SPAN ?
				     set->uid.group_map[app] :
				     set->uid.wild_group) == DIR_GROUP_NONE)
				return false;
			pair_tab = set->uid_pair;
			pair_bits = set->uid_pair_bits;
		} else {
			if ((app < TOSYA_APP_SPAN ?
				     set->group_map[app] :
				     set->wild_group) == DIR_GROUP_NONE)
				return false;
			pair_tab = set->pair;
			pair_bits = set->pair_bits;
		}
	} else {
		if ((app < TOSYA_APP_SPAN ? set->group_map[app] :
					    set->wild_group) == DIR_GROUP_NONE)
			return false;
		pair_tab = set->pair;
		pair_bits = set->pair_bits;
	}

	if (ci) {
		h = dir_hash_ci(last->name, last->len);
		if (scope == DIR_SCOPE_PACKAGE) {
			if (app < TOSYA_APP_SPAN)
				e = dir_names_find_ci_in_table(
					set, set->pkg_ci_pair,
					set->pkg_ci_pair_bits, app, h,
					last->name, last->len);
			if (e == NULL)
				e = dir_names_find_ci_in_table(
					set, set->pkg_ci_pair,
					set->pkg_ci_pair_bits, TOSYA_APP_SPAN,
					h, last->name, last->len);
		} else if (scope == DIR_SCOPE_UID) {
			/* Derived uid_<digits> entries are always lowercase. */
			if (app < TOSYA_APP_SPAN)
				e = dir_names_find_ci_in_table(set, pair_tab,
							       pair_bits, app,
							       h, last->name,
							       last->len);
			if (e == NULL)
				e = dir_names_find_ci_in_table(set, pair_tab,
							       pair_bits,
							       TOSYA_APP_SPAN,
							       h, last->name,
							       last->len);
		} else {
			if (set->has_pkg) {
				if (app < TOSYA_APP_SPAN)
					e = dir_names_find_ci_in_table(
						set, set->pkg_ci_pair,
						set->pkg_ci_pair_bits, app, h,
						last->name, last->len);
				if (e == NULL)
					e = dir_names_find_ci_in_table(
						set, set->pkg_ci_pair,
						set->pkg_ci_pair_bits,
						TOSYA_APP_SPAN, h, last->name,
						last->len);
			}
			if (e == NULL && set->has_derived) {
				const u32 *utab = set->has_pkg ? set->uid_pair :
								 set->pair;
				const u32 ubits = set->has_pkg ?
							  set->uid_pair_bits :
							  set->pair_bits;

				if (app < TOSYA_APP_SPAN)
					e = dir_names_find_ci_in_table(
						set, utab, ubits, app, h,
						last->name, last->len);
				if (e == NULL)
					e = dir_names_find_ci_in_table(
						set, utab, ubits,
						TOSYA_APP_SPAN, h, last->name,
						last->len);
			}
		}
	} else {
		h = dir_hash(last->name, last->len);
		if (app < TOSYA_APP_SPAN)
			e = dir_names_find_in_table(set, pair_tab, pair_bits,
						    app, h, last->name,
						    last->len);
		if (e == NULL)
			e = dir_names_find_in_table(set, pair_tab, pair_bits,
						    TOSYA_APP_SPAN, h,
						    last->name, last->len);
	}
	if (e == NULL || e->mask_ptr == NULL)
		return false;

	if (mask_bytes != NULL)
		*mask_bytes = e->mask_ptr;
	if (mask_hash != NULL)
		*mask_hash = dir_vfs_hash_live(parent, e->mask_ptr, last->len);
	if (mask_bytes != NULL && unlikely(READ_ONCE(g_mask_handed) == 0u))
		WRITE_ONCE(g_mask_handed, 1u);
	return true;
}

static __attribute__((always_inline)) inline bool
dir_walk_guarded(struct dir_guard *g, const struct dentry *parent, u32 app,
		 const struct qstr *last, const u8 **mask_bytes, u32 *mask_hash)
{
	const struct dir_index *ix;
	u16 grp;
	u32 hit;

	ix = rcu_dereference(g->idx);
	if (unlikely(ix == NULL || ix->salt != (unsigned long)parent))
		return dir_walk_fallback(g, parent, app, last, mask_bytes,
					 mask_hash);
	if (likely(ix->ngroups == 1u)) {
		if (ix->wild_group == DIR_GROUP_NONE &&
		    (app >= TOSYA_APP_SPAN ||
		     !((READ_ONCE(ix->caller_bm[app >> 6]) >> (app & 63u)) &
		       1ull)))
			return false;
		grp = 0u;
	} else {
		grp = (app < TOSYA_APP_SPAN) ? ix->group[app] : ix->wild_group;
		if (grp == DIR_GROUP_NONE)
			return false;
	}
	{
		const u64 head8 = dir_head8(last->name, last->len);
		const u64 tail8 = last->len > 8u ?
					  dir_tail8(last->name, last->len) :
					  head8;
		const u64 mid = dir_mid_fold(last->name, last->len,
					     ix->key0 ^ ix->key1);

		hit = dir_index_lookup_mask(ix, grp, last->hash, last->len,
					    head8, tail8, mid, last->name,
					    last->hash, mask_bytes, mask_hash);
	}
	if (unlikely(READ_ONCE(g_mask_handed) == 0u) && hit)
		WRITE_ONCE(g_mask_handed, 1u);
	return hit != 0u;
}

/*
 * Adjust live directory metadata (nlink, size, blocks) by subtracting @hidden
 * hidden subdirectories while keeping st_size block-aligned and st_blocks
 * consistent with st_size. Inline directories (size < blk) keep their fixed
 * inline footprint untouched.
 */
void tosya_stat_adjust(u32 hidden, u32 *nlink, u64 *size, u64 *blocks,
		       u32 blksize)
{
	u32 real_apps, vis_apps;

	if (hidden == 0u || nlink == NULL || *nlink <= 2u)
		return;
	real_apps = *nlink - 2u;
	vis_apps = (hidden >= real_apps) ? 0u : (real_apps - hidden);
	*nlink = vis_apps + 2u;

	if (size != NULL && *size > 0ull) {
		const u64 real_size = *size;
		const u64 blk = (blksize >= 512u && blksize <= 65536u &&
				 (blksize & (blksize - 1u)) == 0u) ?
					(u64)blksize :
					4096ull;

		if (real_size >= blk) {
			u64 target, lo, hi, new_size;

			if (vis_apps == 0u) {
				target = blk;
			} else if (real_size <= (~0ull / (u64)vis_apps)) {
				target = (real_size * (u64)vis_apps) /
					 (u64)real_apps;
			} else {
				target = (real_size / (u64)real_apps) *
					 (u64)vis_apps;
			}
			lo = target & ~(blk - 1ull);
			if (lo < blk)
				lo = blk;
			hi = (target + blk - 1ull) & ~(blk - 1ull);
			if (hi < blk)
				hi = blk;
			if (hi > (real_size & ~(blk - 1ull)))
				hi = real_size & ~(blk - 1ull);
			if (hi < lo)
				hi = lo;

			if (target <= lo)
				new_size = lo;
			else
				new_size = (target - lo < hi - target) ? lo :
									 hi;
			if (vis_apps > 0u && hi > lo) {
				if (new_size == hi &&
				    (hi / (u64)vis_apps) > 220ull &&
				    (lo / (u64)vis_apps) >= 80ull)
					new_size = lo;
				else if (new_size == lo &&
					 (lo / (u64)vis_apps) < 80ull &&
					 (hi / (u64)vis_apps) <= 220ull)
					new_size = hi;
			}
			if (new_size < blk)
				new_size = blk;
			if (new_size > real_size)
				new_size = real_size;
			*size = new_size;

			if (blocks != NULL && *blocks > 0ull) {
				const u64 real_blocks = *blocks;
				const u64 blk_sec = blk >> 9;
				const u64 real_size_sec =
					(real_size + 511ull) >> 9;
				const u64 min_blocks =
					real_blocks >= real_size_sec ?
						((new_size + 511ull) >> 9) :
						(blk_sec > 0ull ? blk_sec :
								  1ull);
				u64 new_blocks;

				if (real_blocks <=
				    ((~0ull - (real_size >> 1)) / new_size))
					new_blocks = (real_blocks * new_size +
						      (real_size >> 1)) /
						     real_size;
				else
					new_blocks = (real_blocks /
						      (real_size >> 9)) *
						     (new_size >> 9);
				if (blk_sec > 1ull)
					new_blocks =
						((new_blocks + (blk_sec >> 1)) /
						 blk_sec) *
						blk_sec;
				if (new_blocks < min_blocks)
					new_blocks = min_blocks;
				if (new_blocks > real_blocks)
					new_blocks = real_blocks;
				*blocks = new_blocks;
			}
		}
	}
}

u32 dir_caller_hidden_count(u32 app, bool data_app)
{
	const struct dir_names *set;
	const struct dir_stat_table *st;
	const u16 *gmap;
	u16 grp;
	u32 count = 0u;

	if (app == POLICY_ID_NONE)
		return 0u;
	rcu_read_lock();
	set = rcu_dereference(g_dir_names);
	if (set != NULL) {
		st = READ_ONCE(set->stat_tab);
		if (st != NULL) {
			gmap = set->has_derived ? set->pkg.group_map :
						  set->group_map;
			grp = (app < TOSYA_APP_SPAN) ? gmap[app] :
						       st->wild_group;
			if (grp != DIR_GROUP_NONE && grp < st->ngroups)
				count = data_app ?
						st->counts[st->ngroups + grp] :
						st->counts[grp];
		}
	}
	rcu_read_unlock();
	return count;
}

#ifndef __KERNEL__
/*
 * Host/direct walk entrypoint: resolves caller identity and probes @parent.
 */
bool tosya_dir_walk_last(struct dentry *parent, const struct qstr *last,
			 const u8 **mask_bytes, u32 *mask_hash)
{
	const u32 app = dir_caller_app();
	struct dir_guard *g;
	bool hit;

	if (app == POLICY_ID_NONE)
		return false;
	rcu_read_lock();
	g = dir_guard_of(d_backing_inode(parent));
	hit = g != NULL &&
	      dir_walk_guarded(g, parent, app, last, mask_bytes, mask_hash);
	rcu_read_unlock();
	return hit;
}
#endif

/*
 * Return true if creating/modifying @name inside @dir/@parent must be blocked
 * (any syntactic mask name, or any name currently hidden from the caller).
 */
static bool tosya_dir_write_forbidden(struct inode *dir,
				      const struct dentry *parent,
				      const struct qstr *name)
{
	struct dir_guard *g;
	const u8 *mask_bytes;
	u32 app, mask_hash;
	bool hit = false;

	if (name == NULL || name->len == 0u)
		return false;
	g = dir_guard_of(dir);
	if (g == NULL)
		return false;
	if (dir_name_is_mask_syntax(name->name, name->len))
		return true;
	app = dir_caller_app();
	if (app == POLICY_ID_NONE)
		return false;
	rcu_read_lock();
	mask_bytes = name->name;
	mask_hash = name->hash;
	if (parent != NULL)
		hit = dir_walk_guarded(g, parent, app, name, &mask_bytes,
				       &mask_hash);
	rcu_read_unlock();
	return hit;
}

static bool tosya_dir_dentry_write_forbidden(const struct dentry *dentry)
{
	const struct dentry *parent;

	if (dentry == NULL)
		return false;
	parent = READ_ONCE(dentry->d_parent);
	if (parent == NULL)
		return false;
	return tosya_dir_write_forbidden(d_backing_inode(parent), parent,
					 &dentry->d_name);
}

bool tosya_dir_rename_forbidden(struct dentry *old_dentry,
				struct dentry *new_dentry)
{
	return tosya_dir_dentry_write_forbidden(old_dentry) ||
	       tosya_dir_dentry_write_forbidden(new_dentry);
}

#ifdef __KERNEL__
static noinline struct dentry *
tosya_dir_materialize_mask_locked(struct dentry *parent, struct inode *dir,
				  const struct inode_operations *orig,
				  const struct qstr *masked, unsigned int flags)
{
	DECLARE_WAIT_QUEUE_HEAD_ONSTACK(wq);
	struct dentry *d, *res;

	if (orig == NULL || orig->lookup == NULL || parent == NULL ||
	    dir == NULL)
		return NULL;
	if (unlikely(IS_DEADDIR(dir)))
		return ERR_PTR(-ENOENT);
	d = d_alloc_parallel(parent, masked, &wq);
	if (!IS_ERR(d) && d_in_lookup(d)) {
		res = orig->lookup(dir, d, flags);
		d_lookup_done(d);
		if (res != NULL) {
			dput(d);
			d = res;
		}
	}
	return d;
}
#endif

/*
 * Fallback i_op->lookup guard: catches callers that bypassed lookup_fast/d_lookup
 * (e.g. kernfs d_revalidate returning 0 on negative, create/mkdir/unlink cold path,
 * or partial LTO inlining). Materializes negative dentry(M) under caller's i_rwsem
 * so subsequent probes hit dcache identically to an absent entry.
 */
static struct dentry *tosya_iop_lookup(struct inode *dir, struct dentry *dentry,
				       unsigned int flags)
{
	struct dir_guard *g = dir_guard_of(dir);
	const struct inode_operations *orig;
	const u32 app = dir_caller_app();

	if (g == NULL)
		return ERR_PTR(-ENOENT);
	orig = READ_ONCE(g->orig);
	if (app != POLICY_ID_NONE && dentry != NULL) {
#ifdef __KERNEL__
		u8 mask_buf[TOSYA_NAME_MAX + 1];
		bool can_buf = false;
#endif
		const u8 *mask_bytes = dentry->d_name.name;
		u32 mask_hash = dentry->d_name.hash;
		bool hit;

		rcu_read_lock();
		hit = dir_walk_guarded(g, dentry->d_parent, app,
				       &dentry->d_name, &mask_bytes,
				       &mask_hash);
#ifdef __KERNEL__
		if (hit && mask_bytes != NULL &&
		    dentry->d_name.len <= TOSYA_NAME_MAX) {
			memcpy(mask_buf, mask_bytes, dentry->d_name.len);
			mask_buf[dentry->d_name.len] = '\0';
			can_buf = true;
		}
#endif
		rcu_read_unlock();
		if (hit) {
#ifdef __KERNEL__
			if (likely(can_buf) && orig != NULL &&
			    orig->lookup != NULL && dentry->d_parent != NULL &&
			    !in_atomic() && !irqs_disabled()) {
				struct qstr masked = dentry->d_name;
				struct dentry *md;

				masked.name = mask_buf;
				masked.hash = mask_hash;
				md = tosya_dir_materialize_mask_locked(
					dentry->d_parent, dir, orig, &masked,
					flags);
				if (md != NULL)
					return md;
			}
#endif
			/* Leave negative and unhashed so unrestricted callers never inherit it. */
			dentry->d_inode = NULL;
			return NULL;
		}
	}
	if (orig == NULL || orig->lookup == NULL)
		return ERR_PTR(-EOPNOTSUPP);
	return orig->lookup(dir, dentry, flags);
}

#ifdef __KERNEL__
void tosya_dir_set_evict_ready(bool ready)
{
	WRITE_ONCE(g_dir_evict_ready, ready);
}

bool tosya_dir_evict_ready(void)
{
	return READ_ONCE(g_dir_evict_ready);
}

void tosya_dir_resolve_syms(void)
{
	WRITE_ONCE(g_finish_no_open,
		   (dir_finish_no_open_fn)tosya_sym("finish_no_open"));
	WRITE_ONCE(g_d_find_alias,
		   (dir_d_find_alias_fn)tosya_sym("d_find_alias"));
	WRITE_ONCE(g_d_drop, (dir_d_drop_fn)tosya_sym("d_drop"));
	WRITE_ONCE(g_d_hash_and_lookup,
		   (dir_d_hash_and_lookup_fn)tosya_sym("d_hash_and_lookup"));
}

static noinline struct dentry *
tosya_dir_materialize_mask(struct dentry *parent, struct inode *dir,
			   struct dir_guard *g, const struct qstr *masked)
{
	const struct inode_operations *orig = READ_ONCE(g->orig);
	struct dentry *d;

	if (orig == NULL || orig->lookup == NULL || parent == NULL ||
	    dir == NULL)
		return NULL;
	inode_lock_shared(dir);
	d = tosya_dir_materialize_mask_locked(parent, dir, orig, masked, 0u);
	inode_unlock_shared(dir);
	return d;
}

/*
 * Guarded lookup_fast() slow path: copies mask bytes into a stack buffer under
 * RCU so no pool pointer outlives RCU, runs original lookup_fast(), materializes
 * negative dentry(M) on cold REF-walk miss, and restores nd->last before return.
 */
noinline struct dentry *__nocfi
tosya_dir_lookup_fast(void *nd, void *a1, void *a2, struct dir_guard *g,
		      u32 app, u32 dentry_off, u32 last_off, u32 flags_off,
		      struct dentry *(*orig_fn)(void *, void *, void *))
{
	struct qstr *last = (struct qstr *)((u8 *)nd + last_off);
	u8 mask_buf[TOSYA_NAME_MAX + 1];
	struct dentry *parent;
	struct dentry *d;
	const u8 *orig_name;
	u32 orig_hash;
	const u8 *mask_bytes;
	u32 mask_hash;
	bool hit, can_buf;

	rcu_read_lock();
	parent = READ_ONCE(*(struct dentry **)((u8 *)nd + dentry_off));
	orig_name = last->name;
	orig_hash = last->hash;
	mask_bytes = orig_name;
	mask_hash = orig_hash;
	hit = parent != NULL &&
	      dir_walk_guarded(g, parent, app, last, &mask_bytes, &mask_hash);
	can_buf = mask_bytes != NULL && last->len <= TOSYA_NAME_MAX;
	if (likely(can_buf)) {
		memcpy(mask_buf, mask_bytes, last->len);
		mask_buf[last->len] = '\0';
	} else {
		hit = false;
	}
	rcu_read_unlock();

	if (likely(can_buf)) {
		last->name = mask_buf;
		last->hash = mask_hash;
	}
	d = orig_fn(nd, a1, a2);
	if (unlikely(hit && d == NULL)) {
		const bool in_rcu =
			flags_off == 0u ||
			(READ_ONCE(*(unsigned int *)((u8 *)nd +
						     (flags_off & ~3u))) &
			 LOOKUP_RCU) != 0u;
		struct qstr masked;
		struct inode *dir;

		parent = READ_ONCE(*(struct dentry **)((u8 *)nd + dentry_off));
		dir = parent != NULL ? d_backing_inode(parent) : NULL;
		if (likely(can_buf) && !in_rcu && parent != NULL &&
		    dir != NULL && !in_atomic() && !irqs_disabled()) {
			masked.name = mask_buf;
			masked.len = last->len;
			masked.hash = mask_hash;
			{
				struct dentry *cold =
					tosya_dir_materialize_mask(parent, dir,
								   g, &masked);

				if (!IS_ERR_OR_NULL(cold)) {
					d = cold;
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 0, 0)
					if (a1 != NULL)
						*(struct inode **)a1 =
							d_backing_inode(d);
#endif
				} else if (IS_ERR(cold)) {
					d = cold;
				}
			}
		}
	}
	last->name = orig_name;
	last->hash = orig_hash;
	return d;
}

/*
 * Guarded __d_lookup_rcu() slow path when lookup_fast() is inlined: __d_lookup_rcu
 * never sleeps, so keeping RCU across orig_fn pins any mask pool pointer with zero
 * stack copy while remaining symmetric across hit and miss.
 */
noinline struct dentry *__nocfi tosya_dir_d_lookup_rcu(
	const struct dentry *parent, const struct qstr *name,
	unsigned int *seqp, struct dir_guard *g, u32 app,
	struct dentry *(*orig_fn)(const struct dentry *, const struct qstr *,
				  unsigned int *))
{
	struct qstr masked;
	const u8 *mask_bytes;
	u32 mask_hash;
	struct dentry *d;

	if (parent == NULL || name == NULL || name->name == NULL ||
	    name->len > TOSYA_NAME_MAX)
		return orig_fn(parent, name, seqp);

	masked = *name;
	rcu_read_lock();
	mask_bytes = masked.name;
	mask_hash = masked.hash;
	(void)dir_walk_guarded(g, parent, app, &masked, &mask_bytes,
			       &mask_hash);
	if (likely(mask_bytes != NULL)) {
		masked.name = mask_bytes;
		masked.hash = mask_hash;
	}
	d = orig_fn(parent, &masked, seqp);
	rcu_read_unlock();
	return d;
}

/*
 * Guarded d_lookup() / __d_lookup() slow path: neither target sleeps or escapes
 * @name->name (d_lookup wraps __d_lookup in a rename_lock seqlock loop, and
 * __d_lookup takes only RCU and d_lock), so keeping RCU across orig_fn pins any
 * mask pool pointer with zero stack copy while keeping hit/miss paths symmetric.
 */
noinline struct dentry *__nocfi tosya_dir_d_lookup(
	const struct dentry *parent, const struct qstr *name,
	struct dir_guard *g, u32 app,
	struct dentry *(*orig_fn)(const struct dentry *, const struct qstr *))
{
	struct qstr masked;
	const u8 *mask_bytes;
	u32 mask_hash;
	struct dentry *d;

	if (parent == NULL || name == NULL || name->name == NULL ||
	    name->len > TOSYA_NAME_MAX)
		return orig_fn(parent, name);

	masked = *name;
	rcu_read_lock();
	mask_bytes = masked.name;
	mask_hash = masked.hash;
	(void)dir_walk_guarded(g, parent, app, &masked, &mask_bytes,
			       &mask_hash);
	if (likely(mask_bytes != NULL)) {
		masked.name = mask_bytes;
		masked.hash = mask_hash;
	}
	d = orig_fn(parent, &masked);
	rcu_read_unlock();
	return d;
}

/*
 * Guarded d_alloc_parallel() slow path: replaces @name with stack-copied mask
 * bytes when protected so warm positive target dentries never bypass a cold
 * mask miss in lookup_open() or __lookup_slow().
 */
noinline struct dentry *__nocfi tosya_dir_d_alloc_parallel(
	struct dentry *parent, const struct qstr *name,
	struct wait_queue_head *wq, struct dir_guard *g, u32 app,
	struct dentry *(*orig_fn)(struct dentry *, const struct qstr *,
				  struct wait_queue_head *))
{
	u8 mask_buf[TOSYA_NAME_MAX + 1];
	struct qstr masked;
	const u8 *mask_bytes;
	u32 mask_hash;
	bool can_buf;

	if (parent == NULL || name == NULL || name->name == NULL ||
	    name->len > TOSYA_NAME_MAX)
		return orig_fn(parent, name, wq);

	masked = *name;
	rcu_read_lock();
	mask_bytes = masked.name;
	mask_hash = masked.hash;
	(void)dir_walk_guarded(g, parent, app, &masked, &mask_bytes,
			       &mask_hash);
	can_buf = mask_bytes != NULL;
	if (likely(can_buf)) {
		memcpy(mask_buf, mask_bytes, masked.len);
		mask_buf[masked.len] = '\0';
	}
	rcu_read_unlock();

	if (unlikely(!can_buf))
		return orig_fn(parent, name, wq);

	masked.name = mask_buf;
	masked.hash = mask_hash;
	return orig_fn(parent, &masked, wq);
}

static noinline int __nocfi dir_finish_no_open(struct file *file)
{
	const dir_finish_no_open_fn fn = READ_ONCE(g_finish_no_open);

	if (fn == NULL)
		return -ENOENT;
	return fn(file, NULL);
}

static int tosya_iop_atomic_open(struct inode *dir, struct dentry *dentry,
				 struct file *file, unsigned int flags,
				 umode_t mode)
{
	struct dir_guard *g = dir_guard_of(dir);
	const struct inode_operations *orig;

	if (g == NULL)
		return -ENOENT;
	orig = READ_ONCE(g->orig);
	if (dentry != NULL) {
		if ((flags & O_CREAT) &&
		    tosya_dir_write_forbidden(dir, dentry->d_parent,
					      &dentry->d_name))
			return -EACCES;
		if (!(flags & O_CREAT)) {
			const u32 app = dir_caller_app();

			if (app != POLICY_ID_NONE) {
				const u8 *mb = dentry->d_name.name;
				u32 mh = dentry->d_name.hash;
				bool hit;

				rcu_read_lock();
				hit = dir_walk_guarded(g, dentry->d_parent, app,
						       &dentry->d_name, &mb,
						       &mh);
				rcu_read_unlock();
				if (hit)
					return dir_finish_no_open(file);
			}
		}
	}
	if (orig == NULL || orig->atomic_open == NULL)
		return -EOPNOTSUPP;
	return orig->atomic_open(dir, dentry, file, flags, mode);
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
static int tosya_iop_create(struct mnt_idmap *idmap, struct inode *dir,
			    struct dentry *dentry, umode_t mode, bool excl)
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
static int tosya_iop_create(struct user_namespace *mnt_userns,
			    struct inode *dir, struct dentry *dentry,
			    umode_t mode, bool excl)
#else
static int tosya_iop_create(struct inode *dir, struct dentry *dentry,
			    umode_t mode, bool excl)
#endif
{
	struct dir_guard *g = dir_guard_of(dir);
	const struct inode_operations *orig;

	if (g == NULL)
		return -ENOENT;
	orig = READ_ONCE(g->orig);
	if (dentry != NULL &&
	    tosya_dir_write_forbidden(dir, dentry->d_parent, &dentry->d_name))
		return -EACCES;
	if (orig == NULL || orig->create == NULL)
		return -EOPNOTSUPP;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
	return orig->create(idmap, dir, dentry, mode, excl);
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
	return orig->create(mnt_userns, dir, dentry, mode, excl);
#else
	return orig->create(dir, dentry, mode, excl);
#endif
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 15, 0)
static struct dentry *tosya_iop_mkdir(struct mnt_idmap *idmap,
				      struct inode *dir, struct dentry *dentry,
				      umode_t mode)
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
static int tosya_iop_mkdir(struct mnt_idmap *idmap, struct inode *dir,
			   struct dentry *dentry, umode_t mode)
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
static int tosya_iop_mkdir(struct user_namespace *mnt_userns, struct inode *dir,
			   struct dentry *dentry, umode_t mode)
#else
static int tosya_iop_mkdir(struct inode *dir, struct dentry *dentry,
			   umode_t mode)
#endif
{
	struct dir_guard *g = dir_guard_of(dir);
	const struct inode_operations *orig;

	if (g == NULL)
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 15, 0)
		return ERR_PTR(-ENOENT);
#else
		return -ENOENT;
#endif
	orig = READ_ONCE(g->orig);
	if (dentry != NULL &&
	    tosya_dir_write_forbidden(dir, dentry->d_parent, &dentry->d_name))
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 15, 0)
		return ERR_PTR(-EACCES);
#else
		return -EACCES;
#endif
	if (orig == NULL || orig->mkdir == NULL)
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 15, 0)
		return ERR_PTR(-EOPNOTSUPP);
#else
		return -EOPNOTSUPP;
#endif
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
	return orig->mkdir(idmap, dir, dentry, mode);
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
	return orig->mkdir(mnt_userns, dir, dentry, mode);
#else
			return orig->mkdir(dir, dentry, mode);
#endif
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
static int tosya_iop_mknod(struct mnt_idmap *idmap, struct inode *dir,
			   struct dentry *dentry, umode_t mode, dev_t rdev)
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
static int tosya_iop_mknod(struct user_namespace *mnt_userns, struct inode *dir,
			   struct dentry *dentry, umode_t mode, dev_t rdev)
#else
static int tosya_iop_mknod(struct inode *dir, struct dentry *dentry,
			   umode_t mode, dev_t rdev)
#endif
{
	struct dir_guard *g = dir_guard_of(dir);
	const struct inode_operations *orig;

	if (g == NULL)
		return -ENOENT;
	orig = READ_ONCE(g->orig);
	if (dentry != NULL &&
	    tosya_dir_write_forbidden(dir, dentry->d_parent, &dentry->d_name))
		return -EACCES;
	if (orig == NULL || orig->mknod == NULL)
		return -EOPNOTSUPP;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
	return orig->mknod(idmap, dir, dentry, mode, rdev);
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
	return orig->mknod(mnt_userns, dir, dentry, mode, rdev);
#else
	return orig->mknod(dir, dentry, mode, rdev);
#endif
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
static int tosya_iop_symlink(struct mnt_idmap *idmap, struct inode *dir,
			     struct dentry *dentry, const char *symname)
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
static int tosya_iop_symlink(struct user_namespace *mnt_userns,
			     struct inode *dir, struct dentry *dentry,
			     const char *symname)
#else
static int tosya_iop_symlink(struct inode *dir, struct dentry *dentry,
			     const char *symname)
#endif
{
	struct dir_guard *g = dir_guard_of(dir);
	const struct inode_operations *orig;

	if (g == NULL)
		return -ENOENT;
	orig = READ_ONCE(g->orig);
	if (dentry != NULL &&
	    tosya_dir_write_forbidden(dir, dentry->d_parent, &dentry->d_name))
		return -EACCES;
	if (orig == NULL || orig->symlink == NULL)
		return -EOPNOTSUPP;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
	return orig->symlink(idmap, dir, dentry, symname);
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
	return orig->symlink(mnt_userns, dir, dentry, symname);
#else
	return orig->symlink(dir, dentry, symname);
#endif
}

static int tosya_iop_link(struct dentry *old_dentry, struct inode *dir,
			  struct dentry *dentry)
{
	struct dir_guard *g = dir_guard_of(dir);
	const struct inode_operations *orig;

	if (g == NULL)
		return -ENOENT;
	orig = READ_ONCE(g->orig);
	if (dentry != NULL &&
	    tosya_dir_write_forbidden(dir, dentry->d_parent, &dentry->d_name))
		return -EACCES;
	if (orig == NULL || orig->link == NULL)
		return -EOPNOTSUPP;
	return orig->link(old_dentry, dir, dentry);
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
static int tosya_iop_rename(struct mnt_idmap *idmap, struct inode *old_dir,
			    struct dentry *old_dentry, struct inode *new_dir,
			    struct dentry *new_dentry, unsigned int flags)
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
static int tosya_iop_rename(struct user_namespace *mnt_userns,
			    struct inode *old_dir, struct dentry *old_dentry,
			    struct inode *new_dir, struct dentry *new_dentry,
			    unsigned int flags)
#else
static int tosya_iop_rename(struct inode *old_dir, struct dentry *old_dentry,
			    struct inode *new_dir, struct dentry *new_dentry,
			    unsigned int flags)
#endif
{
	struct dir_guard *g = dir_guard_of(old_dir);
	const struct inode_operations *orig;

	if (g == NULL)
		return -ENOENT;
	orig = READ_ONCE(g->orig);
	if (tosya_dir_rename_forbidden(old_dentry, new_dentry))
		return -EACCES;
	if (orig == NULL || orig->rename == NULL)
		return -EOPNOTSUPP;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
	return orig->rename(idmap, old_dir, old_dentry, new_dir, new_dentry,
			    flags);
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
	return orig->rename(mnt_userns, old_dir, old_dentry, new_dir,
			    new_dentry, flags);
#else
	return orig->rename(old_dir, old_dentry, new_dir, new_dentry, flags);
#endif
}

static inline void tosya_kstat_apply(struct kstat *stat, u32 hidden)
{
	u32 nlink;
	u64 size, blocks;

	if (hidden == 0u || stat == NULL || stat->nlink <= 2u)
		return;
	nlink = stat->nlink;
	size = stat->size > 0 ? (u64)stat->size : 0ull;
	blocks = stat->blocks;
	tosya_stat_adjust(hidden, &nlink, stat->size > 0 ? &size : NULL,
			  &blocks, stat->blksize);
	stat->nlink = nlink;
	if (stat->size > 0)
		stat->size = (loff_t)size;
	stat->blocks = blocks;
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
static int __nocfi tosya_call_orig_getattr(struct mnt_idmap *idmap,
					   const struct path *path,
					   struct kstat *stat, u32 request_mask,
					   unsigned int query_flags,
					   const struct inode_operations *orig)
{
	struct inode *inode = d_backing_inode(path->dentry);

	if (orig != NULL && orig->getattr != NULL)
		return orig->getattr(idmap, path, stat, request_mask,
				     query_flags);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 6, 0)
	generic_fillattr(idmap, request_mask, inode, stat);
#else
	generic_fillattr(idmap, inode, stat);
#endif
	return 0;
}

static int __nocfi tosya_iop_getattr(struct mnt_idmap *idmap,
				     const struct path *path,
				     struct kstat *stat, u32 request_mask,
				     unsigned int query_flags)
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
static int __nocfi tosya_call_orig_getattr(struct user_namespace *mnt_userns,
					   const struct path *path,
					   struct kstat *stat, u32 request_mask,
					   unsigned int query_flags,
					   const struct inode_operations *orig)
{
	struct inode *inode = d_backing_inode(path->dentry);

	if (orig != NULL && orig->getattr != NULL)
		return orig->getattr(mnt_userns, path, stat, request_mask,
				     query_flags);
	generic_fillattr(mnt_userns, inode, stat);
	return 0;
}

static int __nocfi tosya_iop_getattr(struct user_namespace *mnt_userns,
				     const struct path *path,
				     struct kstat *stat, u32 request_mask,
				     unsigned int query_flags)
#else
static int __nocfi tosya_call_orig_getattr(const struct path *path,
					   struct kstat *stat, u32 request_mask,
					   unsigned int query_flags,
					   const struct inode_operations *orig)
{
	struct inode *inode = d_backing_inode(path->dentry);

	if (orig != NULL && orig->getattr != NULL)
		return orig->getattr(path, stat, request_mask, query_flags);
	generic_fillattr(inode, stat);
	return 0;
}

static int __nocfi tosya_iop_getattr(const struct path *path,
				     struct kstat *stat, u32 request_mask,
				     unsigned int query_flags)
#endif
{
	struct inode *inode = d_backing_inode(path->dentry);
	struct dir_guard *g = dir_guard_of_chain(inode);
	const struct inode_operations *orig = g != NULL ? READ_ONCE(g->orig) :
							  NULL;
	int rc;

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
	rc = tosya_call_orig_getattr(idmap, path, stat, request_mask,
				     query_flags, orig);
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
	rc = tosya_call_orig_getattr(mnt_userns, path, stat, request_mask,
				     query_flags, orig);
#else
	rc = tosya_call_orig_getattr(path, stat, request_mask, query_flags,
				     orig);
#endif
	if (rc == 0 && g != NULL &&
	    READ_ONCE(g->stat_kind) == DIR_STAT_USER_DATA) {
		const u32 app = dir_caller_app();

		if (app != POLICY_ID_NONE)
			tosya_kstat_apply(stat,
					  dir_caller_hidden_count(app, false));
	}
	return rc;
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
static int __nocfi tosya_stat_getattr(struct mnt_idmap *idmap,
				      const struct path *path,
				      struct kstat *stat, u32 request_mask,
				      unsigned int query_flags)
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
static int __nocfi tosya_stat_getattr(struct user_namespace *mnt_userns,
				      const struct path *path,
				      struct kstat *stat, u32 request_mask,
				      unsigned int query_flags)
#else
static int __nocfi tosya_stat_getattr(const struct path *path,
				      struct kstat *stat, u32 request_mask,
				      unsigned int query_flags)
#endif
{
	struct inode *inode = d_backing_inode(path->dentry);
	struct stat_guard *sg = stat_guard_of(inode);
	const struct inode_operations *orig = sg != NULL ? READ_ONCE(sg->orig) :
							   NULL;
	int rc;

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
	rc = tosya_call_orig_getattr(idmap, path, stat, request_mask,
				     query_flags, orig);
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
	rc = tosya_call_orig_getattr(mnt_userns, path, stat, request_mask,
				     query_flags, orig);
#else
	rc = tosya_call_orig_getattr(path, stat, request_mask, query_flags,
				     orig);
#endif
	if (rc == 0 && sg != NULL) {
		const u32 app = dir_caller_app();

		if (app != POLICY_ID_NONE)
			tosya_kstat_apply(stat,
					  dir_caller_hidden_count(app, true));
	}
	return rc;
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
typedef bool tosya_filldir_ret_t;
#define TOSYA_FILLDIR_CONT true
#else
typedef int tosya_filldir_ret_t;
#define TOSYA_FILLDIR_CONT 0
#endif

struct tosya_readdir_ctx {
	struct dir_context ctx;
	struct dir_context *orig_ctx;
	struct dir_guard *guard;
	struct dentry *parent;
	u32 app;
};

static tosya_filldir_ret_t __nocfi tosya_readdir_actor(struct dir_context *ctx,
						       const char *name,
						       int namlen,
						       loff_t offset, u64 ino,
						       unsigned int d_type)
{
	struct tosya_readdir_ctx *rctx =
		container_of(ctx, struct tosya_readdir_ctx, ctx);

	if (namlen > 0 && namlen <= (int)TOSYA_NAME_MAX &&
	    !(namlen == 1 && name[0] == '.') &&
	    !(namlen == 2 && name[0] == '.' && name[1] == '.')) {
		struct qstr q;
		bool hidden;

		q.name = (const unsigned char *)name;
		q.len = (u32)namlen;
		rcu_read_lock();
		if (READ_ONCE(rctx->guard->casefold) != 0u) {
			q.hash = 0u;
			hidden = dir_walk_fallback(rctx->guard, rctx->parent,
						   rctx->app, &q, NULL, NULL);
		} else {
			const u8 *mask_bytes = (const u8 *)name;
			u32 mask_hash = 0u;

			q.hash = full_name_hash(rctx->parent, name,
						(unsigned int)namlen);
			hidden = dir_walk_guarded(rctx->guard, rctx->parent,
						  rctx->app, &q, &mask_bytes,
						  &mask_hash);
		}
		rcu_read_unlock();
		if (hidden)
			return TOSYA_FILLDIR_CONT;
	}
	rctx->orig_ctx->pos = rctx->ctx.pos;
	return rctx->orig_ctx->actor(rctx->orig_ctx, name, namlen, offset, ino,
				     d_type);
}

static inline struct dir_guard *dir_guard_of_file(struct file *file)
{
	const struct file_operations *fop;
	unsigned long base, off;

	if (file == NULL)
		return NULL;
	fop = READ_ONCE(file->f_op);
	base = (unsigned long)g_dir_pool;
	off = (unsigned long)fop - base;
	if (off >= offsetof(struct dir_guard, fop) &&
	    off < READ_ONCE(g_dir_pool_bytes))
		return container_of(fop, struct dir_guard, fop);
	return dir_guard_of_chain(file_inode(file));
}

static int __nocfi tosya_dir_iterate_common(struct file *file,
					    struct dir_context *ctx,
					    bool shared)
{
	struct dir_guard *g = dir_guard_of_file(file);
	const struct file_operations *orig_fop;
	u32 app;
	bool ruled;
	struct tosya_readdir_ctx rctx;
	int rc;

	if (g == NULL)
		return -ENOENT;
	orig_fop = READ_ONCE(g->orig_fop);
	if (orig_fop == NULL)
		return -EOPNOTSUPP;
	app = dir_caller_app();
	ruled = app != POLICY_ID_NONE &&
		(app < TOSYA_APP_SPAN ?
			 tosya_caller_active(g_dir_callers, app) :
			 READ_ONCE(tosya_fast.dir_has_wild) != 0u);
	if (!ruled || file->f_path.dentry == NULL || ctx == NULL ||
	    ctx->actor == NULL) {
		if (shared) {
			if (orig_fop->iterate_shared == NULL)
				return -EOPNOTSUPP;
			return orig_fop->iterate_shared(file, ctx);
		}
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 5, 0)
		if (orig_fop->iterate == NULL)
			return -EOPNOTSUPP;
		return orig_fop->iterate(file, ctx);
#else
		return -EOPNOTSUPP;
#endif
	}

	rctx.ctx.actor = tosya_readdir_actor;
	rctx.ctx.pos = ctx->pos;
	rctx.orig_ctx = ctx;
	rctx.guard = g;
	rctx.parent = file->f_path.dentry;
	rctx.app = app;

	/*
	 * Suppress dcache masking on current while orig_fop iterates: FUSE
	 * READDIRPLUS (fuse_direntplus_link) calls d_lookup() in the caller's
	 * context to instantiate child dentries, and redirecting that internal
	 * lookup onto a mask dentry would bind a real inode to the mask.
	 */
	{
		const bool prev_rd = tosya_tag_readdir_enter();

		if (shared) {
			if (orig_fop->iterate_shared == NULL) {
				tosya_tag_readdir_exit(prev_rd);
				return -EOPNOTSUPP;
			}
			rc = orig_fop->iterate_shared(file, &rctx.ctx);
		} else {
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 5, 0)
			if (orig_fop->iterate == NULL) {
				tosya_tag_readdir_exit(prev_rd);
				return -EOPNOTSUPP;
			}
			rc = orig_fop->iterate(file, &rctx.ctx);
#else
			tosya_tag_readdir_exit(prev_rd);
			return -EOPNOTSUPP;
#endif
		}
		tosya_tag_readdir_exit(prev_rd);
	}
	ctx->pos = rctx.ctx.pos;
	return rc;
}

static int __nocfi tosya_dir_iterate_shared(struct file *file,
					    struct dir_context *ctx)
{
	return tosya_dir_iterate_common(file, ctx, true);
}

#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 5, 0)
static int __nocfi tosya_dir_iterate(struct file *file, struct dir_context *ctx)
{
	return tosya_dir_iterate_common(file, ctx, false);
}
#endif

static void dir_guard_attach_fop_locked(struct dir_guard *g,
					struct inode *inode)
{
	const struct file_operations *orig_fop;

	if (g->filter_readdir == 0u || inode == NULL)
		return;
	orig_fop = READ_ONCE(inode->i_fop);
	if (orig_fop == NULL || orig_fop == &g->fop)
		return;
	if (orig_fop->iterate_shared == NULL
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 5, 0)
	    && orig_fop->iterate == NULL
#endif
	)
		return;
	if (g->orig_fop != orig_fop) {
		g->orig_fop = orig_fop;
		g->fop = *orig_fop;
		if (orig_fop->iterate_shared != NULL)
			g->fop.iterate_shared = tosya_dir_iterate_shared;
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 5, 0)
		else
			g->fop.iterate = tosya_dir_iterate;
#endif
	}
	smp_wmb();
	WRITE_ONCE(inode->i_fop, &g->fop);
}
#endif /* __KERNEL__ */

#ifdef __KERNEL__
bool tosya_dir_compat_reject(const struct dentry *dentry,
			     const struct qstr *name)
{
	const u32 app = dir_caller_app();
	const struct dentry *parent;
	struct dir_guard *g;
	const u8 *bytes;
	u32 hash;
	bool hit = false;

	if (app == POLICY_ID_NONE)
		return false;
	rcu_read_lock();
	parent = READ_ONCE(dentry->d_parent);
	g = dir_guard_of(d_backing_inode(parent));
	bytes = name->name;
	hash = name->hash;
	if (g != NULL)
		hit = dir_walk_guarded(g, parent, app, name, &bytes, &hash);
	rcu_read_unlock();
	return hit;
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
static int __nocfi tosya_iop_permission(struct mnt_idmap *idmap,
					struct inode *inode, int mask)
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
static int __nocfi tosya_iop_permission(struct user_namespace *mnt_userns,
					struct inode *inode, int mask)
#else
static int __nocfi tosya_iop_permission(struct inode *inode, int mask)
#endif
{
	struct dir_guard *g = dir_guard_of(inode);
	const struct inode_operations *orig;
	u32 app;
	bool ruled;
	int rc;

	if (g == NULL)
		return -ESTALE;
	orig = READ_ONCE(g->orig);
	app = dir_caller_app();
	ruled = app < TOSYA_APP_SPAN ?
			tosya_caller_active(g_dir_callers, app) :
			app == TOSYA_APP_SPAN &&
				READ_ONCE(tosya_fast.dir_has_wild);
	/* may_lookup() retries with references before consulting the dcache. */
	if ((mask & MAY_NOT_BLOCK) && (mask & MAY_EXEC) && ruled)
		return -ECHILD;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
	rc = orig->permission != NULL ? orig->permission(idmap, inode, mask) :
					generic_permission(idmap, inode, mask);
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
	rc = orig->permission != NULL ?
		     orig->permission(mnt_userns, inode, mask) :
		     generic_permission(mnt_userns, inode, mask);
#else
	rc = orig->permission != NULL ? orig->permission(inode, mask) :
					generic_permission(inode, mask);
#endif
	if (rc != 0 || (mask & MAY_NOT_BLOCK) || !(mask & MAY_EXEC) || !ruled)
		return rc;
	/* A reclaimed parent may have a new dentry even while its inode survived.
	 * Establish comparison before any REF cache lookup, including inline ones. */
	return tosya_dir_compat_attach_alias(inode);
}

struct dentry *__nocfi tosya_dir_compat_lookup(
	const struct dentry *parent, const struct qstr *name,
	struct dentry *(*orig_fn)(const struct dentry *, const struct qstr *))
{
	const u32 app = dir_caller_app();
	struct dir_guard *g;

	if (app == POLICY_ID_NONE || parent == NULL)
		return orig_fn(parent, name);
	g = dir_guard_of(d_backing_inode(parent));
	if (g == NULL)
		return orig_fn(parent, name);
	return tosya_dir_d_lookup(parent, name, g, app, orig_fn);
}
#endif

static void dir_guard_init_iop(struct dir_guard *g,
			       const struct inode_operations *orig)
{
	g->iop = *orig;
	g->iop.lookup = tosya_iop_lookup;
#ifdef __KERNEL__
	if (g->stat_kind == DIR_STAT_USER_DATA)
		g->iop.getattr = tosya_iop_getattr;
	if (tosya_dir_compat_ready())
		g->iop.permission = tosya_iop_permission;
	if (orig->atomic_open != NULL)
		g->iop.atomic_open = tosya_iop_atomic_open;
	if (orig->create != NULL)
		g->iop.create = tosya_iop_create;
	if (orig->mkdir != NULL)
		g->iop.mkdir = tosya_iop_mkdir;
	if (orig->mknod != NULL)
		g->iop.mknod = tosya_iop_mknod;
	if (orig->symlink != NULL)
		g->iop.symlink = tosya_iop_symlink;
	if (orig->link != NULL)
		g->iop.link = tosya_iop_link;
	if (orig->rename != NULL)
		g->iop.rename = tosya_iop_rename;
#endif
}

static void stat_guard_init_iop(struct stat_guard *sg,
				const struct inode_operations *orig)
{
	sg->iop = *orig;
#ifdef __KERNEL__
	sg->iop.getattr = tosya_stat_getattr;
#endif
}

/*
 * Unbind protected parent on VFS inode eviction. Never takes g_dir_lock or
 * g_dir_sem so direct reclaim evict() cannot deadlock.
 */
void tosya_dir_evict_inode(struct inode *inode)
{
	struct dir_guard *g;
	struct stat_guard *sg;
	struct dir_index *old_idx = NULL;

	if (inode == NULL)
		return;
	g = dir_guard_of(inode);
	if (g != NULL) {
		spin_lock(&g_dir_pool_lock);
		if (g->state != DIR_GUARD_LIVE || g->inode != inode) {
			spin_unlock(&g_dir_pool_lock);
			return;
		}
		if (READ_ONCE(inode->i_op) == &g->iop && g->orig != NULL)
			WRITE_ONCE(inode->i_op, g->orig);
#ifdef __KERNEL__
		if (g->orig_fop != NULL && READ_ONCE(inode->i_fop) == &g->fop)
			WRITE_ONCE(inode->i_fop, g->orig_fop);
#endif
		old_idx = rcu_dereference_protected(g->idx, 1);
		rcu_assign_pointer(g->idx, NULL);
		g->inode = NULL;
		g->salt = 0ul;
		WRITE_ONCE(g->pending_salt, 0ul);
		if (READ_ONCE(inode->i_nlink) == 0u) {
			g->state = DIR_GUARD_RETIRING;
			g->sb = NULL;
			g->dev = 0;
			g->ino = 0ull;
#ifdef __KERNEL__
			g->orig_fop = NULL;
#endif
			g->filter_readdir = 0u;
			g->stat_kind = DIR_STAT_NONE;
			g->casefold = 0u;
			if (g_dir_live_count > 0u)
				WRITE_ONCE(g_dir_live_count,
					   g_dir_live_count - 1u);
		} else {
			g->state = DIR_GUARD_DORMANT;
			WRITE_ONCE(g_dir_dormant_n, g_dir_dormant_n + 1u);
			if (g_dir_live_count > 0u)
				WRITE_ONCE(g_dir_live_count,
					   g_dir_live_count - 1u);
		}
		spin_unlock(&g_dir_pool_lock);

		if (old_idx != NULL)
			dir_index_free(old_idx);
		return;
	}

	sg = stat_guard_of_fast(inode);
	if (sg == NULL)
		return;
	spin_lock(&g_dir_pool_lock);
	if (sg->state == DIR_GUARD_LIVE && sg->inode == inode) {
		if (READ_ONCE(inode->i_op) == &sg->iop && sg->orig != NULL)
			WRITE_ONCE(inode->i_op, sg->orig);
		sg->inode = NULL;
		if (READ_ONCE(inode->i_nlink) == 0u) {
			sg->state = DIR_GUARD_RETIRING;
			sg->sb = NULL;
			sg->dev = 0;
			sg->ino = 0ull;
		} else {
			sg->state = DIR_GUARD_DORMANT;
			WRITE_ONCE(g_stat_dormant_n, g_stat_dormant_n + 1u);
		}
		if (g_stat_live_count > 0u)
			WRITE_ONCE(g_stat_live_count, g_stat_live_count - 1u);
	}
	spin_unlock(&g_dir_pool_lock);
}

/* Superblock teardown retires dormant guards so recycled anon devs never alias. */
void tosya_dir_forget_super(struct super_block *sb)
{
	u32 i;

	spin_lock(&g_dir_pool_lock);
	for (i = 0; i < g_dir_pool_hwm; i++) {
		struct dir_guard *g = &g_dir_pool[i];

		if (g->sb != sb || g->state != DIR_GUARD_DORMANT)
			continue;
		g->state = DIR_GUARD_RETIRING;
		g->sb = NULL;
		g->dev = 0;
		g->ino = 0;
#ifdef __KERNEL__
		g->orig_fop = NULL;
#endif
		g->filter_readdir = 0u;
		g->stat_kind = DIR_STAT_NONE;
		g->casefold = 0u;
		if (g_dir_dormant_n != 0u)
			WRITE_ONCE(g_dir_dormant_n, g_dir_dormant_n - 1u);
	}
	for (i = 0; i < g_stat_pool_hwm && i < TOSYA_STAT_MAX; i++) {
		struct stat_guard *sg = &g_stat_pool[i];

		if (sg->sb != sb || sg->state != DIR_GUARD_DORMANT)
			continue;
		sg->state = DIR_GUARD_RETIRING;
		sg->sb = NULL;
		sg->dev = 0;
		sg->ino = 0;
		if (g_stat_dormant_n != 0u)
			WRITE_ONCE(g_stat_dormant_n, g_stat_dormant_n - 1u);
	}
	spin_unlock(&g_dir_pool_lock);
}

/*
 * Rebind a dormant protected parent or stat-only guard when its directory inode
 * is reloaded into icache (unlock_new_inode / d_splice_alias).
 * Lock-order safe: takes only g_dir_pool_lock.
 */
void tosya_dir_rebind_inode(struct inode *inode)
{
	const struct inode_operations *orig;
	u32 hwm, i;
	dev_t dev;
	u64 ino;
#ifdef __KERNEL__
	bool rebound = false;
#endif
	bool matched = false;

	if (inode == NULL || !S_ISDIR(inode->i_mode) ||
	    (READ_ONCE(g_dir_dormant_n) == 0u &&
	     READ_ONCE(g_stat_dormant_n) == 0u))
		return;
	if (inode->i_sb == NULL)
		return;
	orig = READ_ONCE(inode->i_op);
	if (orig == NULL)
		return;
	dev = inode->i_sb->s_dev;
	ino = inode->i_ino;

	spin_lock(&g_dir_pool_lock);
	if (orig->lookup != NULL && READ_ONCE(g_dir_dormant_n) != 0u) {
		hwm = g_dir_pool_hwm;
		for (i = 0u; i < hwm; i++) {
			struct dir_guard *g = &g_dir_pool[i];

			if (g->state != DIR_GUARD_DORMANT || g->dev != dev ||
			    g->ino != ino || g->sb != inode->i_sb)
				continue;
			if (orig == &g->iop) {
				matched = true;
				break;
			}
			if (g->orig != orig) {
				g->orig = orig;
				dir_guard_init_iop(g, orig);
			}
			g->inode = inode;
			g->salt = 0ul;
			WRITE_ONCE(g->pending_salt, 0ul);
			g->state = DIR_GUARD_LIVE;
			WRITE_ONCE(g_dir_live_count, g_dir_live_count + 1u);
			if (g_dir_dormant_n > 0u)
				WRITE_ONCE(g_dir_dormant_n,
					   g_dir_dormant_n - 1u);
#ifdef __KERNEL__
			dir_guard_attach_fop_locked(g, inode);
#endif
			smp_wmb();
			WRITE_ONCE(inode->i_op, &g->iop);
#ifdef __KERNEL__
			rebound = true;
#endif
			matched = true;
			break;
		}
	}
	if (!matched && READ_ONCE(g_stat_dormant_n) != 0u) {
		hwm = g_stat_pool_hwm;
		for (i = 0u; i < hwm && i < TOSYA_STAT_MAX; i++) {
			struct stat_guard *sg = &g_stat_pool[i];

			if (sg->state != DIR_GUARD_DORMANT || sg->dev != dev ||
			    sg->ino != ino || sg->sb != inode->i_sb)
				continue;
			if (orig == &sg->iop)
				break;
			if (sg->orig != orig) {
				sg->orig = orig;
				stat_guard_init_iop(sg, orig);
			}
			sg->inode = inode;
			sg->state = DIR_GUARD_LIVE;
			WRITE_ONCE(g_stat_live_count, g_stat_live_count + 1u);
			if (g_stat_dormant_n > 0u)
				WRITE_ONCE(g_stat_dormant_n,
					   g_stat_dormant_n - 1u);
			smp_wmb();
			WRITE_ONCE(inode->i_op, &sg->iop);
			break;
		}
	}
	spin_unlock(&g_dir_pool_lock);
#ifdef __KERNEL__
	if (rebound)
		tosya_dir_compat_publish_inode(inode, false);
#endif
}

void dir_rebuild_pending(void)
{
	struct dir_names *cur;
	u32 hwm, i;

	mutex_lock(&g_dir_lock);
#ifdef __KERNEL__
	if (READ_ONCE(g_dir_exiting)) {
		mutex_unlock(&g_dir_lock);
		return;
	}
#endif
	cur = rcu_dereference_protected(g_dir_names,
					lockdep_is_held(&g_dir_lock));
	if (cur == NULL) {
		mutex_unlock(&g_dir_lock);
		return;
	}
	hwm = READ_ONCE(g_dir_pool_hwm);
	for (i = 0u; i < hwm; i++) {
		struct dir_guard *g = &g_dir_pool[i];
		struct dir_index *new_ix, *old_ix;
		unsigned long target_salt = 0ul;

		spin_lock(&g_dir_pool_lock);
		if (g->state == DIR_GUARD_LIVE && g->casefold == 0u) {
			const unsigned long ps = READ_ONCE(g->pending_salt);
			const bool no_idx =
				rcu_dereference_protected(g->idx, 1) == NULL;

			if (ps != 0ul && (ps != g->salt || no_idx))
				target_salt = ps;
		}
		spin_unlock(&g_dir_pool_lock);

		if (target_salt == 0ul)
			continue;
		new_ix = dir_index_build(cur,
					 (const struct dentry *)target_salt, g);
		if (new_ix == NULL) {
			spin_lock(&g_dir_pool_lock);
			if (g->state == DIR_GUARD_LIVE &&
			    READ_ONCE(g->pending_salt) == target_salt)
				WRITE_ONCE(g->pending_salt, 0ul);
			spin_unlock(&g_dir_pool_lock);
			continue;
		}

		spin_lock(&g_dir_pool_lock);
		if (g->state == DIR_GUARD_LIVE && g->casefold == 0u &&
		    READ_ONCE(g->pending_salt) == target_salt) {
			old_ix = rcu_dereference_protected(g->idx, 1);
			rcu_assign_pointer(g->idx, new_ix);
			g->salt = target_salt;
			WRITE_ONCE(g->pending_salt, 0ul);
			new_ix = NULL;
		} else {
			old_ix = NULL;
		}
		spin_unlock(&g_dir_pool_lock);

		if (old_ix != NULL)
			dir_index_free(old_ix);
		if (new_ix != NULL)
			kvfree(new_ix);
	}
	mutex_unlock(&g_dir_lock);
}

#ifdef __KERNEL__
static void dir_rebuild_workfn(struct work_struct *work)
{
	(void)work;
	dir_rebuild_pending();
}

static void dir_mask_reap_workfn(struct work_struct *work)
{
	struct dir_mask_retire_batch *head;

	(void)work;
	spin_lock(&g_dir_retire_lock);
	head = g_dir_retire_head;
	g_dir_retire_head = NULL;
	spin_unlock(&g_dir_retire_lock);

	if (head == NULL)
		return;
	synchronize_rcu();

	while (head != NULL) {
		struct dir_mask_retire_batch *next = head->next;
		u32 i;

		for (i = 0u; i < head->n; i++)
			kvfree(head->ptrs[i]);
		kvfree(head->ptrs);
		kfree(head);
		head = next;
	}
}
#endif /* __KERNEL__ */

/*
 * Register a protected parent inode without long-term igrab/dget pins.
 * Caller holds g_dir_sem (write) and g_dir_lock.
 */
int dir_guard_add_inode_ex(struct inode *inode, struct dentry *dentry,
			   u32 scope, u8 stat_kind, bool filter_readdir)
{
	const struct inode_operations *orig;
	struct dir_names *cur;
	struct dir_index *ix = NULL;
	struct dir_guard *g = NULL;
	dev_t dev;
	u64 ino;
	u32 i, hwm;
	u32 use_scope = scope;
	u8 use_stat = stat_kind;
	bool use_fop = filter_readdir;
	bool use_casefold = filter_readdir ||
			    (dentry != NULL && (READ_ONCE(dentry->d_flags) &
						DCACHE_OP_HASH) != 0u);
	struct dir_index *free_ix = NULL;
	int slot = -1;
	int live_slot = -1;
	bool already_live = false;
	bool need_idx = false;
	bool has_room = false;
	u64 retiring_bm[(TOSYA_DIR_MAX + 63u) / 64u];
	bool retiring_any = false;
	bool was_dormant;

#ifdef __KERNEL__
	if (!READ_ONCE(g_dir_evict_ready))
		return -EOPNOTSUPP;
#endif
	if (inode == NULL || dentry == NULL || inode->i_sb == NULL)
		return -EINVAL;
	orig = READ_ONCE(inode->i_op);
	if (orig == NULL || orig->lookup == NULL)
		return -EOPNOTSUPP;
	dev = inode->i_sb->s_dev;
	ino = inode->i_ino;
	memset(retiring_bm, 0, sizeof(retiring_bm));

	spin_lock(&g_dir_pool_lock);
	hwm = g_dir_pool_hwm;
	for (i = 0u; i < hwm; i++) {
		if (g_dir_pool[i].state == DIR_GUARD_LIVE &&
		    g_dir_pool[i].inode == inode) {
			already_live = true;
			live_slot = (int)i;
			use_scope = dir_scope_merge(g_dir_pool[i].scope, scope);
			use_stat = stat_kind != DIR_STAT_NONE ?
					   stat_kind :
					   g_dir_pool[i].stat_kind;
			use_fop = filter_readdir ||
				  g_dir_pool[i].filter_readdir != 0u;
			use_casefold = use_casefold ||
				       g_dir_pool[i].casefold != 0u;
			need_idx =
				!use_casefold &&
				(rcu_dereference_protected(g_dir_pool[i].idx,
							   1) == NULL ||
				 g_dir_pool[i].salt != (unsigned long)dentry ||
				 g_dir_pool[i].scope != use_scope);
			break;
		}
		if (g_dir_pool[i].state == DIR_GUARD_FREE ||
		    (g_dir_pool[i].state == DIR_GUARD_DORMANT &&
		     g_dir_pool[i].dev == dev && g_dir_pool[i].ino == ino &&
		     g_dir_pool[i].sb == inode->i_sb))
			has_room = true;
		if (g_dir_pool[i].state == DIR_GUARD_RETIRING) {
			has_room = true;
			retiring_bm[i >> 6] |= 1ull << (i & 63u);
			retiring_any = true;
		}
	}
	if (!already_live && !has_room && hwm < TOSYA_DIR_MAX)
		has_room = true;
	spin_unlock(&g_dir_pool_lock);

	if (already_live) {
#ifdef __KERNEL__
		/* Reuse the installed reclaim path. A later VFS owner can chain it
		 * through its own copied s_op table.
		 * A new alias still needs its own comparison coverage. */
		int rc = tosya_dir_compat_attach_dentry(dentry);

		if (rc != 0)
			return rc;
#endif
		{
			struct dir_index *drop_ix = NULL;

			spin_lock(&g_dir_pool_lock);
			g = &g_dir_pool[live_slot];
			if (g->state == DIR_GUARD_LIVE && g->inode == inode) {
				if (use_stat != g->stat_kind) {
					WRITE_ONCE(g->stat_kind, use_stat);
					smp_wmb();
#ifdef __KERNEL__
					if (use_stat == DIR_STAT_USER_DATA)
						WRITE_ONCE(g->iop.getattr,
							   tosya_iop_getattr);
#endif
				}
				if (use_casefold && g->casefold == 0u) {
					drop_ix = rcu_dereference_protected(
						g->idx, 1);
					WRITE_ONCE(g->casefold, 1u);
					rcu_assign_pointer(g->idx, NULL);
					WRITE_ONCE(g->pending_salt, 0ul);
				}
				if (use_fop && g->filter_readdir == 0u) {
					g->filter_readdir = 1u;
#ifdef __KERNEL__
					dir_guard_attach_fop_locked(g, inode);
#endif
				}
			}
			spin_unlock(&g_dir_pool_lock);
			if (drop_ix != NULL)
				dir_index_free(drop_ix);
		}
		if (need_idx) {
			cur = rcu_dereference_protected(
				g_dir_names, lockdep_is_held(&g_dir_lock));
			if (cur != NULL)
				ix = dir_index_build_for(
					cur, dentry, use_scope,
					&g_dir_pool[live_slot]);
			if (ix != NULL) {
				struct dir_index *old_ix = NULL;

				spin_lock(&g_dir_pool_lock);
				g = &g_dir_pool[live_slot];
				if (g->state == DIR_GUARD_LIVE &&
				    g->inode == inode && g->casefold == 0u) {
					old_ix = rcu_dereference_protected(
						g->idx, 1);
					rcu_assign_pointer(g->idx, ix);
					g->salt = (unsigned long)dentry;
					WRITE_ONCE(g->scope, use_scope);
					if (READ_ONCE(g->pending_salt) ==
					    (unsigned long)dentry)
						WRITE_ONCE(g->pending_salt,
							   0ul);
					ix = NULL;
				}
				spin_unlock(&g_dir_pool_lock);
				if (old_ix != NULL)
					dir_index_free(old_ix);
				if (ix != NULL)
					kvfree(ix);
			} else if (cur != NULL) {
				spin_lock(&g_dir_pool_lock);
				g = &g_dir_pool[live_slot];
				if (g->state == DIR_GUARD_LIVE &&
				    g->inode == inode &&
				    READ_ONCE(g->pending_salt) ==
					    (unsigned long)dentry)
					WRITE_ONCE(g->pending_salt, 0ul);
				spin_unlock(&g_dir_pool_lock);
			} else {
				spin_lock(&g_dir_pool_lock);
				g = &g_dir_pool[live_slot];
				if (g->state == DIR_GUARD_LIVE &&
				    g->inode == inode)
					WRITE_ONCE(g->scope, use_scope);
				spin_unlock(&g_dir_pool_lock);
			}
		}
		return 0;
	}
	if (!has_room) {
		pr_warn_once("tosya: no room for more protected directories\n");
		return -ENOSPC;
	}
#ifdef __KERNEL__
	{
		int rc = tosya_dir_compat_prepare_reclaim(inode);

		if (rc == 0)
			rc = tosya_dir_compat_attach_dentry(dentry);
		if (rc != 0)
			return rc;
	}
#endif
	if (retiring_any)
		synchronize_rcu();

	cur = rcu_dereference_protected(g_dir_names,
					lockdep_is_held(&g_dir_lock));
	if (cur != NULL && !use_casefold) {
		ix = dir_index_build_for(cur, dentry, scope, NULL);
		if (ix == NULL) {
			pr_warn_once(
				"tosya: inode %llu has no name index; not registered\n",
				(unsigned long long)ino);
			return -ENOMEM;
		}
	}

	if (!g_dir_pinned) {
		if (!try_module_get(THIS_MODULE)) {
			kvfree(ix);
			return -ENODEV;
		}
		g_dir_pinned = true;
	}

	spin_lock(&g_dir_pool_lock);
	hwm = g_dir_pool_hwm;
	if (retiring_any) {
		for (i = 0u; i < hwm; i++) {
			if ((retiring_bm[i >> 6] & (1ull << (i & 63u))) !=
				    0ull &&
			    g_dir_pool[i].state == DIR_GUARD_RETIRING)
				g_dir_pool[i].state = DIR_GUARD_FREE;
		}
	}
	for (i = 0u; i < hwm; i++) {
		if (g_dir_pool[i].state == DIR_GUARD_LIVE &&
		    g_dir_pool[i].inode == inode) {
			struct dir_index *old_ix = NULL;

			g = &g_dir_pool[i];
			use_scope = dir_scope_merge(g->scope, scope);
			if (stat_kind != DIR_STAT_NONE &&
			    g->stat_kind != stat_kind) {
				WRITE_ONCE(g->stat_kind, stat_kind);
				smp_wmb();
#ifdef __KERNEL__
				if (stat_kind == DIR_STAT_USER_DATA)
					WRITE_ONCE(g->iop.getattr,
						   tosya_iop_getattr);
#endif
			}
			if (use_casefold && g->casefold == 0u) {
				old_ix = rcu_dereference_protected(g->idx, 1);
				WRITE_ONCE(g->casefold, 1u);
				rcu_assign_pointer(g->idx, NULL);
				WRITE_ONCE(g->pending_salt, 0ul);
			} else if (g->casefold == 0u && ix != NULL &&
				   use_scope == scope &&
				   (rcu_dereference_protected(g->idx, 1) ==
					    NULL ||
				    g->salt != (unsigned long)dentry ||
				    g->scope != use_scope)) {
				old_ix = rcu_dereference_protected(g->idx, 1);
				rcu_assign_pointer(g->idx, ix);
				g->salt = (unsigned long)dentry;
				WRITE_ONCE(g->scope, use_scope);
				if (READ_ONCE(g->pending_salt) ==
				    (unsigned long)dentry)
					WRITE_ONCE(g->pending_salt, 0ul);
				ix = NULL;
			}
			if (filter_readdir && g->filter_readdir == 0u) {
				g->filter_readdir = 1u;
#ifdef __KERNEL__
				dir_guard_attach_fop_locked(g, inode);
#endif
			}
			spin_unlock(&g_dir_pool_lock);
			if (old_ix != NULL)
				dir_index_free(old_ix);
			kvfree(ix);
			return 0;
		}
		if (g_dir_pool[i].state == DIR_GUARD_DORMANT &&
		    g_dir_pool[i].dev == dev && g_dir_pool[i].ino == ino &&
		    g_dir_pool[i].sb == inode->i_sb) {
			slot = (int)i;
			break;
		}
		if (slot < 0 && g_dir_pool[i].state == DIR_GUARD_FREE)
			slot = (int)i;
	}
	orig = READ_ONCE(inode->i_op);
	if (orig == NULL || orig->lookup == NULL ||
	    stat_guard_of_fast(inode) != NULL) {
		spin_unlock(&g_dir_pool_lock);
		kvfree(ix);
		return -EOPNOTSUPP;
	}
	if (slot < 0) {
		if (hwm >= TOSYA_DIR_MAX) {
			spin_unlock(&g_dir_pool_lock);
			kvfree(ix);
			pr_warn_once(
				"tosya: no room for more protected directories\n");
			return -ENOSPC;
		}
		slot = (int)g_dir_pool_hwm++;
	}

	g = &g_dir_pool[slot];
	was_dormant = (g->state == DIR_GUARD_DORMANT);
	use_stat = was_dormant && stat_kind == DIR_STAT_NONE ? g->stat_kind :
							       stat_kind;
	use_fop = filter_readdir || (was_dormant && g->filter_readdir != 0u);
	use_casefold = use_casefold || (was_dormant && g->casefold != 0u);
	WRITE_ONCE(g->stat_kind, use_stat);
	g->filter_readdir = use_fop ? 1u : 0u;
	WRITE_ONCE(g->casefold, use_casefold ? 1u : 0u);
	if (was_dormant) {
		if (g->orig != orig || (use_stat == DIR_STAT_USER_DATA &&
					g->iop.lookup != tosya_iop_lookup)) {
			g->orig = orig;
			dir_guard_init_iop(g, orig);
		}
#ifdef __KERNEL__
		if (use_stat == DIR_STAT_USER_DATA)
			WRITE_ONCE(g->iop.getattr, tosya_iop_getattr);
#endif
	} else {
#ifdef __KERNEL__
		g->orig_fop = NULL;
#endif
		g->orig = orig;
		dir_guard_init_iop(g, orig);
	}
	if (use_casefold && ix != NULL) {
		free_ix = ix;
		ix = NULL;
	}
	g->inode = inode;
	g->sb = inode->i_sb;
	g->dev = dev;
	g->ino = ino;
	g->salt = (unsigned long)dentry;
	WRITE_ONCE(g->scope,
		   was_dormant ? dir_scope_merge(g->scope, scope) : scope);
	WRITE_ONCE(g->pending_salt, 0ul);
	g->state = DIR_GUARD_LIVE;
	rcu_assign_pointer(g->idx, ix);
	WRITE_ONCE(g_dir_live_count, g_dir_live_count + 1u);
	if (was_dormant && g_dir_dormant_n > 0u)
		WRITE_ONCE(g_dir_dormant_n, g_dir_dormant_n - 1u);
	smp_store_release(&g_dir_pool_bytes, (unsigned long)g_dir_pool_hwm *
						     sizeof(struct dir_guard));
#ifdef __KERNEL__
	smp_store_release(&tosya_fast.dir_pool_bytes,
			  (unsigned long)g_dir_pool_hwm *
				  sizeof(struct dir_guard));
	dir_guard_attach_fop_locked(g, inode);
#endif
	smp_wmb();
	WRITE_ONCE(inode->i_op, &g->iop);
	spin_unlock(&g_dir_pool_lock);
	kvfree(free_ix);
#ifdef __KERNEL__
	tosya_dir_compat_publish_inode(inode, orig->permission == NULL);
#endif
	return 0;
}

int dir_guard_add_inode_scoped(struct inode *inode, struct dentry *dentry,
			       u32 scope)
{
	return dir_guard_add_inode_ex(inode, dentry, scope, DIR_STAT_NONE,
				      false);
}

int dir_guard_add_inode(struct inode *inode, struct dentry *dentry)
{
	return dir_guard_add_inode_ex(inode, dentry, DIR_SCOPE_ALL,
				      DIR_STAT_NONE, false);
}

/*
 * Register a lightweight stat-only guard (for /data/app) outside g_dir_pool.
 * Caller holds g_dir_sem (write) and g_dir_lock.
 */
int stat_guard_add_inode(struct inode *inode)
{
	const struct inode_operations *orig;
	struct stat_guard *sg;
	dev_t dev;
	u64 ino;
	u32 i, hwm;
	int slot = -1;
	bool already_live = false;
	bool has_room = false;
	bool retiring_any = false;
	bool was_dormant;

#ifdef __KERNEL__
	if (!READ_ONCE(g_dir_evict_ready))
		return -EOPNOTSUPP;
#endif
	if (inode == NULL || inode->i_sb == NULL)
		return -EINVAL;
	orig = READ_ONCE(inode->i_op);
	if (orig == NULL)
		return -EOPNOTSUPP;
	dev = inode->i_sb->s_dev;
	ino = inode->i_ino;

	spin_lock(&g_dir_pool_lock);
	hwm = g_stat_pool_hwm;
	for (i = 0u; i < hwm && i < TOSYA_STAT_MAX; i++) {
		if (g_stat_pool[i].state == DIR_GUARD_LIVE &&
		    g_stat_pool[i].inode == inode) {
			already_live = true;
			break;
		}
		if (g_stat_pool[i].state == DIR_GUARD_FREE ||
		    (g_stat_pool[i].state == DIR_GUARD_DORMANT &&
		     g_stat_pool[i].dev == dev && g_stat_pool[i].ino == ino &&
		     g_stat_pool[i].sb == inode->i_sb))
			has_room = true;
		if (g_stat_pool[i].state == DIR_GUARD_RETIRING) {
			has_room = true;
			retiring_any = true;
		}
	}
	if (!already_live && !has_room && hwm < TOSYA_STAT_MAX)
		has_room = true;
	spin_unlock(&g_dir_pool_lock);

	if (already_live)
		return 0;
	if (!has_room)
		return -ENOSPC;
#ifdef __KERNEL__
	{
		int rc = tosya_dir_compat_prepare_reclaim(inode);

		if (rc != 0)
			return rc;
	}
#endif
	if (retiring_any)
		synchronize_rcu();
	if (!g_dir_pinned) {
		if (!try_module_get(THIS_MODULE))
			return -ENODEV;
		g_dir_pinned = true;
	}

	spin_lock(&g_dir_pool_lock);
	hwm = g_stat_pool_hwm;
	if (retiring_any) {
		for (i = 0u; i < hwm && i < TOSYA_STAT_MAX; i++) {
			if (g_stat_pool[i].state == DIR_GUARD_RETIRING)
				g_stat_pool[i].state = DIR_GUARD_FREE;
		}
	}
	for (i = 0u; i < hwm && i < TOSYA_STAT_MAX; i++) {
		if (g_stat_pool[i].state == DIR_GUARD_LIVE &&
		    g_stat_pool[i].inode == inode) {
			spin_unlock(&g_dir_pool_lock);
			return 0;
		}
		if (g_stat_pool[i].state == DIR_GUARD_DORMANT &&
		    g_stat_pool[i].dev == dev && g_stat_pool[i].ino == ino &&
		    g_stat_pool[i].sb == inode->i_sb) {
			slot = (int)i;
			break;
		}
		if (slot < 0 && g_stat_pool[i].state == DIR_GUARD_FREE)
			slot = (int)i;
	}
	{
		const bool has_stat = stat_guard_of_fast(inode) != NULL;

		orig = READ_ONCE(inode->i_op);
		if (orig == NULL || has_stat || dir_guard_of(inode) != NULL) {
			spin_unlock(&g_dir_pool_lock);
			return has_stat ? 0 : -EOPNOTSUPP;
		}
	}
	if (slot < 0) {
		if (hwm >= TOSYA_STAT_MAX) {
			spin_unlock(&g_dir_pool_lock);
			return -ENOSPC;
		}
		slot = (int)g_stat_pool_hwm++;
	}
	sg = &g_stat_pool[slot];
	was_dormant = (sg->state == DIR_GUARD_DORMANT);
	if (!was_dormant || sg->orig != orig) {
		sg->orig = orig;
		stat_guard_init_iop(sg, orig);
	}
	sg->inode = inode;
	sg->sb = inode->i_sb;
	sg->dev = dev;
	sg->ino = ino;
	sg->state = DIR_GUARD_LIVE;
	WRITE_ONCE(g_stat_live_count, g_stat_live_count + 1u);
	if (was_dormant && g_stat_dormant_n > 0u)
		WRITE_ONCE(g_stat_dormant_n, g_stat_dormant_n - 1u);
	smp_store_release(&g_stat_pool_bytes,
			  (unsigned long)g_stat_pool_hwm *
				  sizeof(struct stat_guard));
	smp_wmb();
	WRITE_ONCE(inode->i_op, &sg->iop);
	spin_unlock(&g_dir_pool_lock);
	return 0;
}

// One allocation, one grace period: the arrays are laid out behind the header.
static struct dir_names *dir_names_alloc(u32 pair_bits, u32 pkg_pair_bits,
					 u32 pkg_ci_pair_bits,
					 u32 uid_pair_bits, bool has_derived,
					 bool has_pkg)
{
	const u32 ent_n =
		g_dir_stage_unique + 1u; // entry 0 is readable even when n == 0
	struct dir_names *s;
	size_t total;
	u8 *p;

	/* The names, a zeroed TOSYA_NAME_MAX tail, shared group_maps, and pair tables. */
	total = sizeof(*s) + 8u;
	total += (size_t)ent_n * sizeof(struct dir_ent) + 8u;
	total += (size_t)(1u << pair_bits) * sizeof(u32) + 8u;
	total += DIR_GROUPS_BYTES + 8u;
	if (has_derived) {
		total += (size_t)(1u << pkg_pair_bits) * sizeof(u32) + 8u;
		total += DIR_GROUPS_BYTES + 8u;
	}
	if (has_pkg) {
		total += (size_t)(1u << pkg_ci_pair_bits) * sizeof(u32) + 8u;
		total += (size_t)(1u << uid_pair_bits) * sizeof(u32) + 8u;
		total += DIR_GROUPS_BYTES + 8u;
	}
	total += (size_t)g_dir_stage_names_n + TOSYA_NAME_MAX + 8u;
	s = kvzalloc(total, GFP_KERNEL);
	if (s == NULL)
		return NULL;
	p = DIR_ALIGN((u8 *)s + sizeof(*s));
	s->ent = (struct dir_ent *)p;
	p = DIR_ALIGN(p + (size_t)ent_n * sizeof(struct dir_ent));
	s->pair = (u32 *)p;
	p = DIR_ALIGN(p + (size_t)(1u << pair_bits) * sizeof(u32));
	s->group_map = (u16 *)p;
	p = DIR_ALIGN(p + DIR_GROUPS_BYTES);
	if (has_derived) {
		s->pkg_pair = (u32 *)p;
		p = DIR_ALIGN(p + (size_t)(1u << pkg_pair_bits) * sizeof(u32));
		s->pkg.group_map = (u16 *)p;
		p = DIR_ALIGN(p + DIR_GROUPS_BYTES);
	}
	if (has_pkg) {
		s->pkg_ci_pair = (u32 *)p;
		p = DIR_ALIGN(p +
			      (size_t)(1u << pkg_ci_pair_bits) * sizeof(u32));
		s->uid_pair = (u32 *)p;
		p = DIR_ALIGN(p + (size_t)(1u << uid_pair_bits) * sizeof(u32));
		s->uid.group_map = (u16 *)p;
		p = DIR_ALIGN(p + DIR_GROUPS_BYTES);
	}
	s->arena = p;
	s->pair_bits = pair_bits;
	s->pkg_pair_bits = pkg_pair_bits;
	s->pkg_ci_pair_bits = pkg_ci_pair_bits;
	s->uid_pair_bits = uid_pair_bits;
	s->has_derived = has_derived;
	s->has_pkg = has_pkg;
	s->arena_bytes = g_dir_stage_names_n;
	if (g_dir_stage_names_n != 0)
		memcpy(s->arena, g_dir_stage_names, g_dir_stage_names_n);
	return s;
}

static int dir_pair_insert(u32 *pair_tab, u32 pair_mask, u32 app, u64 hash,
			   u32 len, u32 ent_id)
{
	const u32 pair = DIR_PAIR_MAKE(app, ent_id);
	u32 pos = dir_pair_hash(app, hash, len) & pair_mask;
	u32 probe;

	for (probe = 0; probe <= pair_mask; probe++) {
		const u32 cur = pair_tab[pos];

		if (cur == 0) {
			pair_tab[pos] = pair;
			return 0;
		}
		if (cur == pair)
			return 0;
		pos = (pos + 1u) & pair_mask;
	}
	return -ENOMEM;
}

/* Reuse stage-assigned unique name IDs, populate masks, and fill pair table(s). */
static int dir_names_fill(struct dir_names *s, u64 gen)
{
	const u32 n = g_dir_stage_n;
	const u32 unique = g_dir_stage_unique;
	const u32 pair_mask = (1u << s->pair_bits) - 1u;
	const u32 pkg_mask = s->has_derived ? (1u << s->pkg_pair_bits) - 1u :
					      0u;
	const u32 pkg_ci_mask = s->has_pkg ? (1u << s->pkg_ci_pair_bits) - 1u :
					     0u;
	const u32 uid_mask = s->has_pkg ? (1u << s->uid_pair_bits) - 1u : 0u;
	const u32 names_bytes = g_dir_stage_names_n;
	u32 i;
	u32 key[4];

	tosya_dir_key_get(key);
	s->key_words[0] = key[0];
	s->key_words[1] = key[1];
	s->key_words[2] = key[2];
	s->key_words[3] = key[3];
	s->key0 = ((u64)key[0] << 32) | key[1];
	s->key1 = ((u64)key[2] << 32) | key[3];

	for (i = 0; i < unique; i++) {
		const struct dir_stage_name *st = &g_stage_meta[i];
		struct dir_ent *ent = &s->ent[i];
		const u8 *mask;

		ent->hash = st->hash;
		ent->len = st->len;
		ent->name_off = st->off;
		ent->flags = st->flags;
		if (dir_mask_pool_get(s, st->hash, g_dir_stage_names + st->off,
				      st->len, gen, &mask) != 0)
			return -ENOMEM;
		ent->mask_ptr = mask;
	}
	s->nent = unique;
	s->arena_bytes = names_bytes;

	for (i = 0; i < n; i++) {
		const struct dir_stage *relation = &g_dir_stage[i];
		const struct dir_stage_name *st =
			&g_stage_meta[relation->name_id];
		const u32 e = relation->name_id + 1u;

		if (dir_pair_insert(s->pair, pair_mask, relation->app, st->hash,
				    st->len, e) != 0)
			return -ENOMEM;
		if (s->has_derived && (relation->kind & DIR_STAGE_PKG) != 0u &&
		    dir_pair_insert(s->pkg_pair, pkg_mask, relation->app,
				    st->hash, st->len, e) != 0)
			return -ENOMEM;
		if (s->has_pkg && (relation->kind & DIR_STAGE_PKG) != 0u) {
			const u64 ci_h = dir_hash_ci(
				g_dir_stage_names + st->off, st->len);

			if (dir_pair_insert(s->pkg_ci_pair, pkg_ci_mask,
					    relation->app, ci_h, st->len,
					    e) != 0)
				return -ENOMEM;
		}
		if (s->has_pkg && (relation->kind & DIR_STAGE_UID) != 0u &&
		    dir_pair_insert(s->uid_pair, uid_mask, relation->app,
				    st->hash, st->len, e) != 0)
			return -ENOMEM;
	}
	return dir_names_group_build(s);
}

static struct dir_names *dir_names_build(u64 gen)
{
	const bool has_derived = (g_dir_stage_uid_n > 0u);
	const bool has_pkg = (g_dir_stage_pkg_n > 0u);
	u32 pair_bits = 4;
	u32 pkg_pair_bits = 4;
	u32 pkg_ci_pair_bits = 4;
	u32 uid_pair_bits = 4;
	struct dir_names *s;

	while ((1u << pair_bits) < (g_dir_stage_n ? g_dir_stage_n * 2u : 1u))
		pair_bits++;
	if (has_derived) {
		while ((1u << pkg_pair_bits) <
		       (g_dir_stage_pkg_n ? g_dir_stage_pkg_n * 2u : 1u))
			pkg_pair_bits++;
	}
	if (has_pkg) {
		while ((1u << pkg_ci_pair_bits) <
		       (g_dir_stage_pkg_n ? g_dir_stage_pkg_n * 2u : 1u))
			pkg_ci_pair_bits++;
		while ((1u << uid_pair_bits) <
		       (g_dir_stage_uid_n ? g_dir_stage_uid_n * 2u : 1u))
			uid_pair_bits++;
	}
	s = dir_names_alloc(pair_bits, pkg_pair_bits, pkg_ci_pair_bits,
			    uid_pair_bits, has_derived, has_pkg);
	g_dir_build_error = -ENOMEM;
	if (s == NULL)
		return NULL;
	g_dir_build_error = dir_names_fill(s, gen);
	if (g_dir_build_error == 0)
		return s;
	kvfree(s->stat_tab);
	kvfree(s->uid.gpairs);
	kvfree(s->pkg.gpairs);
	kvfree(s->gpairs);
	kvfree(s);
	return NULL;
}

void dir_stage_reset(void)
{
	kvfree(g_dir_stage);
	kvfree(g_dir_stage_names);
	kvfree(g_stage_names_index);
	kvfree(g_stage_pairs_index);
	kvfree(g_stage_meta);
	g_stage_meta = NULL;
	g_stage_meta_cap = 0;
	g_dir_stage = NULL;
	g_dir_stage_n = 0;
	g_dir_stage_pkg_n = 0;
	g_dir_stage_uid_n = 0;
	g_dir_stage_cap = 0;
	g_dir_stage_names = NULL;
	g_dir_stage_names_n = 0;
	g_dir_stage_names_cap = 0;
	g_dir_stage_unique = 0;
	g_stage_names_index = NULL;
	g_stage_pairs_index = NULL;
	g_stage_slots = 0;
}

static u32 dir_stage_name_slot(u64 hash, u32 len, u32 slots)
{
	return (u32)(hash ^ ((u64)len * 0x9e3779b97f4a7c15ull)) & (slots - 1u);
}

static int dir_stage_rehash(u32 slots)
{
	u32 *names = kvzalloc((size_t)slots * sizeof(u32), GFP_KERNEL);
	u32 *pairs = kvzalloc((size_t)slots * sizeof(u32), GFP_KERNEL);
	u32 i;
	if (names == NULL || pairs == NULL) {
		kvfree(names);
		kvfree(pairs);
		return -ENOMEM;
	}
	for (i = 0; i < g_dir_stage_unique; i++) {
		const struct dir_stage_name *st = &g_stage_meta[i];
		u32 n = dir_stage_name_slot(st->hash, st->len, slots);
		while (names[n])
			n = (n + 1u) & (slots - 1u);
		names[n] = i + 1u;
	}
	for (i = 0; i < g_dir_stage_n; i++) {
		const struct dir_stage *r = &g_dir_stage[i];
		const struct dir_stage_name *st = &g_stage_meta[r->name_id];
		u32 q = dir_pair_hash(r->app, st->hash, st->len) & (slots - 1u);
		while (pairs[q])
			q = (q + 1u) & (slots - 1u);
		pairs[q] = i + 1u;
	}
	kvfree(g_stage_names_index);
	kvfree(g_stage_pairs_index);
	g_stage_names_index = names;
	g_stage_pairs_index = pairs;
	g_stage_slots = slots;
	return 0;
}

// Store each name once and reject duplicate relations before consuming capacity.
int dir_stage_add_ex(u32 app, const u8 *name, u32 len, u8 kind, u16 name_flags)
{
	u64 hash;
	u32 ns, ps, id = 0;
	bool known = false;
	int rc;
	if (app > TOSYA_APP_SPAN || name == NULL || len == 0 ||
	    len > TOSYA_NAME_MAX || (name_flags & ~DIR_NAME_F_VALID) != 0u ||
	    (kind & (DIR_STAGE_PKG | DIR_STAGE_UID)) == 0u)
		return -EINVAL;
	hash = dir_hash(name, len);
	if (g_stage_slots == 0) {
		rc = dir_stage_rehash(128u);
		if (rc)
			return rc;
	}
	ns = dir_stage_name_slot(hash, len, g_stage_slots);
	while (g_stage_names_index[ns]) {
		const u32 candidate = g_stage_names_index[ns] - 1u;
		struct dir_stage_name *st = &g_stage_meta[candidate];
		if (st->hash == hash && st->len == len &&
		    memcmp(g_dir_stage_names + st->off, name, len) == 0) {
			id = candidate;
			st->flags |= name_flags;
			known = true;
			break;
		}
		ns = (ns + 1u) & (g_stage_slots - 1u);
	}
	ps = dir_pair_hash(app, hash, len) & (g_stage_slots - 1u);
	while (g_stage_pairs_index[ps]) {
		struct dir_stage *st =
			&g_dir_stage[g_stage_pairs_index[ps] - 1u];
		if (known && st->app == app && st->name_id == id) {
			if ((kind & DIR_STAGE_PKG) != 0u &&
			    (st->kind & DIR_STAGE_PKG) == 0u) {
				st->kind |= DIR_STAGE_PKG;
				g_dir_stage_pkg_n++;
			}
			if ((kind & DIR_STAGE_UID) != 0u &&
			    (st->kind & DIR_STAGE_UID) == 0u) {
				st->kind |= DIR_STAGE_UID;
				g_dir_stage_uid_n++;
			}
			return 0;
		}
		ps = (ps + 1u) & (g_stage_slots - 1u);
	}
	if (g_dir_stage_n >= TOSYA_DIR_REL_MAX ||
	    (!known && g_dir_stage_unique >= TOSYA_DIR_NAME_MAX))
		return -E2BIG;
	if ((g_dir_stage_n + 1u) * 2u > g_stage_slots) {
		rc = dir_stage_rehash(g_stage_slots * 2u);
		if (rc)
			return rc;
		ns = dir_stage_name_slot(hash, len, g_stage_slots);
		while (g_stage_names_index[ns])
			ns = (ns + 1u) & (g_stage_slots - 1u);
		ps = dir_pair_hash(app, hash, len) & (g_stage_slots - 1u);
		while (g_stage_pairs_index[ps])
			ps = (ps + 1u) & (g_stage_slots - 1u);
	}
	if (g_dir_stage_n == g_dir_stage_cap) {
		u32 cap = g_dir_stage_cap ? g_dir_stage_cap * 2u : 64u;
		struct dir_stage *grown =
			kvzalloc((size_t)cap * sizeof(*grown), GFP_KERNEL);
		if (!grown)
			return -ENOMEM;
		if (g_dir_stage_n)
			memcpy(grown, g_dir_stage,
			       (size_t)g_dir_stage_n * sizeof(*grown));
		kvfree(g_dir_stage);
		g_dir_stage = grown;
		g_dir_stage_cap = cap;
	}
	if (!known) {
		const u32 need = g_dir_stage_names_n + len;
		if (g_dir_stage_unique == g_stage_meta_cap) {
			u32 cap = g_stage_meta_cap ? g_stage_meta_cap * 2u :
						     64u;
			struct dir_stage_name *grown;
			if (cap > TOSYA_DIR_NAME_MAX)
				cap = TOSYA_DIR_NAME_MAX;
			grown = kvzalloc((size_t)cap * sizeof(*grown),
					 GFP_KERNEL);
			if (!grown)
				return -ENOMEM;
			if (g_dir_stage_unique)
				memcpy(grown, g_stage_meta,
				       (size_t)g_dir_stage_unique *
					       sizeof(*grown));
			kvfree(g_stage_meta);
			g_stage_meta = grown;
			g_stage_meta_cap = cap;
		}
		if (need > g_dir_stage_names_cap) {
			u32 cap = g_dir_stage_names_cap ?
					  g_dir_stage_names_cap :
					  4096u;
			u8 *grown;
			while (cap < need)
				cap *= 2u;
			grown = kvzalloc(cap, GFP_KERNEL);
			if (!grown)
				return -ENOMEM;
			if (g_dir_stage_names_n)
				memcpy(grown, g_dir_stage_names,
				       g_dir_stage_names_n);
			kvfree(g_dir_stage_names);
			g_dir_stage_names = grown;
			g_dir_stage_names_cap = cap;
		}
		id = g_dir_stage_unique++;
		g_stage_meta[id].hash = hash;
		g_stage_meta[id].len = len;
		g_stage_meta[id].off = g_dir_stage_names_n;
		g_stage_meta[id].flags = name_flags;
		memcpy(g_dir_stage_names + g_dir_stage_names_n, name, len);
		g_dir_stage_names_n = need;
		g_stage_names_index[ns] = id + 1u;
	}
	g_dir_stage[g_dir_stage_n].app = app;
	g_dir_stage[g_dir_stage_n].name_id = id;
	g_dir_stage[g_dir_stage_n].kind = kind;
	if ((kind & DIR_STAGE_PKG) != 0u)
		g_dir_stage_pkg_n++;
	if ((kind & DIR_STAGE_UID) != 0u)
		g_dir_stage_uid_n++;
	g_stage_pairs_index[ps] = ++g_dir_stage_n;
	return 0;
}

int dir_stage_add_kind(u32 app, const u8 *name, u32 len, bool is_pkg)
{
	return dir_stage_add_ex(app, name, len,
				is_pkg ? DIR_STAGE_PKG : DIR_STAGE_UID, 0u);
}

int dir_stage_add(u32 app, const u8 *name, u32 len)
{
	return dir_stage_add_ex(app, name, len, DIR_STAGE_PKG, 0u);
}

struct dir_apply_plan {
	unsigned long salt;
	struct dir_index *ix;
	struct dir_index *old;
	struct inode *inode;
	struct inode *observed_inode;
	const struct inode_operations *orig;
	u32 scope;
	u8 stat_kind;
	u8 filter_readdir;
	u8 casefold;
};

#ifdef __KERNEL__
/*
 * Drop cached positive dentries for hidden names when lookup_fast() only has
 * partial hooks. Caller must hold g_dir_lock so @s stays pinned across
 * sleepable dput()/iput() calls.
 */
static void __nocfi dir_drop_partial_dentries(const struct dir_names *s)
{
	const dir_d_hash_and_lookup_fn lookup_fn =
		READ_ONCE(g_d_hash_and_lookup);
	const dir_d_find_alias_fn find_alias_fn = READ_ONCE(g_d_find_alias);
	const dir_d_drop_fn drop_fn = READ_ONCE(g_d_drop);
	u32 hwm, i, k;

	if (!tosya_lookup_fast_partial() || s == NULL || s->nent == 0u ||
	    lookup_fn == NULL || find_alias_fn == NULL || drop_fn == NULL)
		return;

	hwm = READ_ONCE(g_dir_pool_hwm);
	for (i = 0u; i < hwm; i++) {
		struct dir_guard *g = &g_dir_pool[i];
		struct inode *dir = NULL;
		struct dentry *parent;

		/*
		 * Never nest inode->i_lock (via igrab) inside g_dir_pool_lock:
		 * on >= 6.12, evict() holds inode->i_lock across
		 * inode_wait_for_writeback(), where tosya_dir_evict_inode()
		 * takes g_dir_pool_lock. Hold RCU across the handoff so
		 * call_rcu()-deferred inode freeing cannot reclaim @dir before
		 * igrab() checks I_FREEING.
		 */
		rcu_read_lock();
		spin_lock(&g_dir_pool_lock);
		if (g->state == DIR_GUARD_LIVE)
			dir = g->inode;
		spin_unlock(&g_dir_pool_lock);
		if (dir != NULL)
			dir = igrab(dir);
		rcu_read_unlock();

		if (dir == NULL)
			continue;
		parent = find_alias_fn(dir);
		if (parent != NULL) {
			for (k = 0u; k < s->nent; k++) {
				const struct dir_ent *e = &s->ent[k];
				struct qstr q;
				struct dentry *child;

				q.name = s->arena + e->name_off;
				q.len = e->len;
				q.hash = full_name_hash(
					parent, (const char *)q.name, q.len);
				child = lookup_fn(parent, &q);
				if (!IS_ERR_OR_NULL(child)) {
					drop_fn(child);
					dput(child);
				}
			}
			dput(parent);
		}
		iput(dir);
	}
}
#endif /* __KERNEL__ */

struct dir_transaction {
	struct dir_names *set;
	struct dir_apply_plan *plan;
	struct dir_mask_blob *old_masks;
	u32 old_mask_slots, old_mask_n, old_mask_bytes;
	u32 hwm, index_bytes;
	u32 plan_capacity;
	struct dir_parent *parents;
	u32 nparents;
	bool pin_acquired;
	u32 package_names, package_pairs, uid_pairs, dir_pairs;
	u64 next_gen;
	u8 **retired;
	u32 nret;
#ifdef __KERNEL__
	struct dir_mask_retire_batch *retire_batch;
	struct path stat_path;
	bool has_stat_path;
	struct inode *stat_inode;
	const struct inode_operations *stat_orig;
	int stat_slot;
	u32 stat_hwm;
#endif
};

static void dir_parents_free(struct dir_parent *parents, u32 nparents)
{
#ifdef __KERNEL__
	u32 i;
	for (i = 0; i < nparents; i++)
		path_put(&parents[i].path);
#else
	(void)nparents;
#endif
	kvfree(parents);
}

static int dir_plan_parent(struct dir_transaction *tx,
			   const struct dir_parent *parent)
{
	struct inode *inode = parent->inode;
	const struct inode_operations *orig;
	u32 i, use_scope = parent->scope;
	u8 use_stat = parent->stat_kind;
	u8 use_fop = parent->filter_readdir;
	u8 use_casefold = (parent->filter_readdir != 0u ||
			   (parent->dentry != NULL &&
			    (READ_ONCE(parent->dentry->d_flags) &
			     DCACHE_OP_HASH) != 0u)) ?
				  1u :
				  0u;
	int slot = -1;
	bool live = false, need_rcu = false;
	if (!inode || !parent->dentry || !inode->i_sb) {
#ifdef __KERNEL__
		pr_info_ratelimited(
			"tosya: skipping invalid parent candidate\n");
#endif
		return 0;
	}
	orig = READ_ONCE(inode->i_op);
	if (!orig || !orig->lookup) {
#ifdef __KERNEL__
		pr_info_ratelimited(
			"tosya: skipping parent inode %lu without lookup\n",
			(unsigned long)inode->i_ino);
#endif
		return 0;
	}
	spin_lock(&g_dir_pool_lock);
	if (stat_guard_of_fast(inode) != NULL) {
		spin_unlock(&g_dir_pool_lock);
		return 0;
	}
	for (i = 0; i < tx->hwm; i++) {
		struct dir_guard *g = &g_dir_pool[i];
		if (tx->plan[i].inode == inode ||
		    (g->state == DIR_GUARD_LIVE && g->inode == inode)) {
			const bool has_plan = tx->plan[i].salt != 0ul ||
					      tx->plan[i].inode != NULL;
			const u32 prev_scope = has_plan ? tx->plan[i].scope :
							  g->scope;

			slot = (int)i;
			live = true;
			use_scope = dir_scope_merge(prev_scope, parent->scope);
			if (g->state == DIR_GUARD_LIVE && g->inode == inode) {
				if (g->stat_kind != DIR_STAT_NONE)
					use_stat = g->stat_kind;
				if (g->filter_readdir != 0u)
					use_fop = 1u;
				if (g->casefold != 0u)
					use_casefold = 1u;
			}
			if (tx->plan[i].stat_kind != DIR_STAT_NONE)
				use_stat = tx->plan[i].stat_kind;
			if (tx->plan[i].filter_readdir != 0u)
				use_fop = 1u;
			if (tx->plan[i].casefold != 0u)
				use_casefold = 1u;
			break;
		}
		if (tx->plan[i].inode)
			continue;
		if (g->state == DIR_GUARD_DORMANT &&
		    g->dev == inode->i_sb->s_dev && g->ino == inode->i_ino &&
		    g->sb == inode->i_sb) {
			slot = (int)i;
			use_scope = dir_scope_merge(g->scope, parent->scope);
			if (use_stat == DIR_STAT_NONE)
				use_stat = g->stat_kind;
			if (g->filter_readdir != 0u)
				use_fop = 1u;
			if (g->casefold != 0u)
				use_casefold = 1u;
			break;
		}
		if (slot < 0 && (g->state == DIR_GUARD_FREE ||
				 g->state == DIR_GUARD_RETIRING))
			slot = (int)i;
	}
	if (slot >= 0) {
		const struct dir_guard *g = &g_dir_pool[slot];

		need_rcu = g->state == DIR_GUARD_RETIRING ||
			   (g->state == DIR_GUARD_DORMANT && g->orig != orig);
	}
	spin_unlock(&g_dir_pool_lock);
	if (slot < 0 && tx->hwm >= tx->plan_capacity)
		return -ENOSPC;
#ifdef __KERNEL__
	{
		int rc = live ? 0 : tosya_dir_compat_prepare_reclaim(inode);
		if (!rc)
			rc = tosya_dir_compat_attach_dentry(parent->dentry);
		if (rc) {
			if (rc == -ENOMEM || rc == -ENODEV)
				return rc;
			pr_info_ratelimited(
				"tosya: skipping parent inode %lu: %d\n",
				(unsigned long)inode->i_ino, rc);
			return 0;
		}
	}
#endif
	if (need_rcu)
		synchronize_rcu();
	if (!live) {
		if (!g_dir_pinned && !tx->pin_acquired) {
			if (!try_module_get(THIS_MODULE))
				return -ENODEV;
			tx->pin_acquired = true;
		}
	}
	if (slot < 0)
		slot = (int)tx->hwm++;
	if (!live) {
		tx->plan[slot].inode = inode;
		tx->plan[slot].orig = orig;
	}
	tx->plan[slot].scope = use_scope;
	tx->plan[slot].stat_kind = use_stat;
	tx->plan[slot].filter_readdir = use_fop;
	tx->plan[slot].casefold = use_casefold;
	tx->plan[slot].salt = (unsigned long)parent->dentry;
	tx->plan[slot].observed_inode = inode;
	return 0;
}

#ifdef __KERNEL__
static int dir_plan_stat(struct dir_transaction *tx)
{
	struct inode *inode;
	const struct inode_operations *orig;
	u32 i, hwm;
	int slot = -1;
	bool live = false, need_rcu = false;

	if (!tx->has_stat_path || tx->stat_path.dentry == NULL)
		return 0;
	inode = d_backing_inode(tx->stat_path.dentry);
	if (inode == NULL || inode->i_sb == NULL || !S_ISDIR(inode->i_mode))
		return 0;

	spin_lock(&g_dir_pool_lock);
	orig = READ_ONCE(inode->i_op);
	if (orig == NULL || stat_guard_of_fast(inode) != NULL ||
	    dir_guard_of(inode) != NULL) {
		spin_unlock(&g_dir_pool_lock);
		return 0;
	}
	hwm = g_stat_pool_hwm;
	for (i = 0u; i < hwm && i < TOSYA_STAT_MAX; i++) {
		struct stat_guard *sg = &g_stat_pool[i];

		if (sg->state == DIR_GUARD_LIVE && sg->inode == inode) {
			live = true;
			break;
		}
		if (sg->state == DIR_GUARD_DORMANT &&
		    sg->dev == inode->i_sb->s_dev && sg->ino == inode->i_ino &&
		    sg->sb == inode->i_sb) {
			slot = (int)i;
			break;
		}
		if (slot < 0 && (sg->state == DIR_GUARD_FREE ||
				 sg->state == DIR_GUARD_RETIRING))
			slot = (int)i;
	}
	if (!live && slot >= 0) {
		const struct stat_guard *sg = &g_stat_pool[slot];

		need_rcu = sg->state == DIR_GUARD_RETIRING ||
			   (sg->state == DIR_GUARD_DORMANT && sg->orig != orig);
	}
	spin_unlock(&g_dir_pool_lock);

	if (live)
		return 0;
	if (slot < 0 && hwm >= TOSYA_STAT_MAX)
		return 0;
	{
		int rc = tosya_dir_compat_prepare_reclaim(inode);

		if (rc != 0)
			return (rc == -ENOMEM || rc == -ENODEV) ? rc : 0;
	}
	if (need_rcu)
		synchronize_rcu();
	if (!g_dir_pinned && !tx->pin_acquired) {
		if (!try_module_get(THIS_MODULE))
			return -ENODEV;
		tx->pin_acquired = true;
	}
	tx->stat_inode = inode;
	tx->stat_orig = orig;
	tx->stat_slot = slot >= 0 ? slot : (int)hwm;
	tx->stat_hwm = slot >= 0 ? hwm : hwm + 1u;
	return 0;
}
#endif

void tosya_dir_rules_abort(struct dir_transaction *tx)
{
	u32 i;
	if (tx == NULL)
		return;
	for (i = 0; i < tx->hwm; i++)
		kvfree(tx->plan[i].ix);
	kvfree(tx->plan);
	kvfree(tx->retired);
#ifdef __KERNEL__
	kvfree(tx->retire_batch);
#endif
	if (tx->set) {
		kvfree(tx->set->stat_tab);
		kvfree(tx->set->uid.gpairs);
		kvfree(tx->set->pkg.gpairs);
		kvfree(tx->set->gpairs);
		kvfree(tx->set);
	}
	for (i = 0; i < g_mask_tab_slots; i++)
		if (g_mask_tab[i].live &&
		    g_mask_tab[i].created_gen == tx->next_gen)
			kvfree(g_mask_tab[i].bytes);
	kvfree(g_mask_tab);
	g_mask_tab = tx->old_masks;
	g_mask_tab_slots = tx->old_mask_slots;
	g_mask_tab_n = tx->old_mask_n;
	g_mask_bytes = tx->old_mask_bytes;
	mutex_unlock(&g_dir_lock);
	up_write(&g_dir_sem);
	dir_parents_free(tx->parents, tx->nparents);
#ifdef __KERNEL__
	if (tx->has_stat_path)
		path_put(&tx->stat_path);
	if (tx->pin_acquired)
		module_put(THIS_MODULE);
#endif
	kvfree(tx);
	dir_stage_reset();
}

int dir_names_prepare(struct dir_transaction **out)
{
	return dir_names_prepare_parents(out, NULL, 0);
}

static int dir_names_prepare_common(struct dir_transaction **out,
				    struct dir_parent *parents, u32 nparents,
				    const void *stat_path_ptr)
{
	struct dir_transaction *tx;
	struct dir_mask_blob *copy = NULL;
	u32 i;
	int rc = -ENOMEM;
	*out = NULL;
	if (nparents > TOSYA_DIR_MAX) {
		dir_parents_free(parents, nparents);
#ifdef __KERNEL__
		if (stat_path_ptr != NULL)
			path_put((const struct path *)stat_path_ptr);
#else
		(void)stat_path_ptr;
#endif
		return -E2BIG;
	}
	tx = kvzalloc(sizeof(*tx), GFP_KERNEL);
	if (!tx) {
		dir_parents_free(parents, nparents);
#ifdef __KERNEL__
		if (stat_path_ptr != NULL)
			path_put((const struct path *)stat_path_ptr);
#endif
		return -ENOMEM;
	}
	tx->parents = parents;
	tx->nparents = nparents;
#ifdef __KERNEL__
	tx->stat_slot = -1;
	if (stat_path_ptr != NULL) {
		tx->stat_path = *(const struct path *)stat_path_ptr;
		tx->has_stat_path = true;
	}
#endif
	down_write(&g_dir_sem);
	mutex_lock(&g_dir_lock);
	if (g_mask_tab_slots) {
		copy = kvzalloc((size_t)g_mask_tab_slots * sizeof(*copy),
				GFP_KERNEL);
		if (!copy) {
			mutex_unlock(&g_dir_lock);
			up_write(&g_dir_sem);
			dir_parents_free(parents, nparents);
#ifdef __KERNEL__
			if (tx->has_stat_path)
				path_put(&tx->stat_path);
#endif
			kvfree(tx);
			return -ENOMEM;
		}
		memcpy(copy, g_mask_tab,
		       (size_t)g_mask_tab_slots * sizeof(*copy));
	}
	tx->old_masks = g_mask_tab;
	tx->old_mask_slots = g_mask_tab_slots;
	tx->old_mask_n = g_mask_tab_n;
	tx->old_mask_bytes = g_mask_bytes;
	tx->next_gen = g_mask_next_gen++;
	g_mask_tab = copy;
	tx->dir_pairs = g_dir_stage_n;
	/* Staging hash tables are no longer needed once deduplication finishes. */
	kvfree(g_stage_names_index);
	kvfree(g_stage_pairs_index);
	g_stage_names_index = NULL;
	g_stage_pairs_index = NULL;
	g_stage_slots = 0;
	tx->set = dir_names_build(tx->next_gen);
	if (!tx->set) {
		rc = g_dir_build_error;
		goto fail;
	}
	/* Release staging buffers before allocating per-parent indexes. */
	dir_stage_reset();
	tx->hwm = READ_ONCE(g_dir_pool_hwm);
	tx->plan_capacity = tx->hwm + nparents;
	if (tx->plan_capacity > TOSYA_DIR_MAX)
		tx->plan_capacity = TOSYA_DIR_MAX;
	if (tx->plan_capacity) {
		tx->plan =
			kvzalloc((size_t)tx->plan_capacity * sizeof(*tx->plan),
				 GFP_KERNEL);
		if (!tx->plan) {
			tx->hwm = 0;
			goto fail;
		}
		spin_lock(&g_dir_pool_lock);
		for (i = 0; i < tx->hwm; i++) {
			struct dir_guard *g = &g_dir_pool[i];
			unsigned long ps;
			if (g->state != DIR_GUARD_LIVE)
				continue;
			ps = READ_ONCE(g->pending_salt);
			tx->plan[i].salt = ps ? ps : g->salt;
			tx->plan[i].scope = g->scope;
			tx->plan[i].stat_kind = g->stat_kind;
			tx->plan[i].filter_readdir = g->filter_readdir;
			tx->plan[i].casefold = g->casefold;
		}
		spin_unlock(&g_dir_pool_lock);
		for (i = 0; i < nparents; i++) {
			rc = dir_plan_parent(tx, &parents[i]);
			if (rc)
				goto fail;
		}
		for (i = 0; i < tx->hwm; i++) {
			if (!tx->plan[i].salt || tx->plan[i].casefold != 0u)
				continue;
			tx->plan[i].ix = dir_index_build_scoped(
				tx->set,
				(const struct dentry *)tx->plan[i].salt,
				tx->plan[i].scope,
				TOSYA_DIR_INDEX_BUDGET - tx->index_bytes, &rc);
			if (!tx->plan[i].ix)
				goto fail;
			tx->index_bytes += tx->plan[i].ix->bytes;
		}
	}
#ifdef __KERNEL__
	rc = dir_plan_stat(tx);
	if (rc)
		goto fail;
#endif
	{
		u32 expected_retire = 0;
		for (i = 0; i < g_mask_tab_slots; i++)
			if (g_mask_tab[i].live &&
			    g_mask_tab[i].last_gen < tx->next_gen)
				expected_retire++;
		if (expected_retire) {
#ifdef __KERNEL__
			tx->retire_batch =
				kmalloc(sizeof(*tx->retire_batch), GFP_KERNEL);
			if (!tx->retire_batch) {
				rc = -ENOMEM;
				goto fail;
			}
#endif
			dir_mask_pool_retire_old(tx->next_gen, &tx->retired,
						 &tx->nret);
			if (tx->nret != expected_retire) {
				rc = -ENOMEM;
				goto fail;
			}
		}
	}
	*out = tx;
	return 0;
fail:
	tosya_dir_rules_abort(tx);
	return rc;
}

/* Takes ownership of parents on both success and failure. */
int dir_names_prepare_parents(struct dir_transaction **out,
			      struct dir_parent *parents, u32 nparents)
{
	return dir_names_prepare_common(out, parents, nparents, NULL);
}

#ifdef __KERNEL__
int dir_names_prepare_parents_ex(struct dir_transaction **out,
				 struct dir_parent *parents, u32 nparents,
				 const struct path *stat_path)
{
	return dir_names_prepare_common(out, parents, nparents, stat_path);
}
#endif

void tosya_dir_rules_counts(const struct dir_transaction *tx,
			    u32 *package_names, u32 *package_pairs,
			    u32 *uid_pairs, u32 *dir_pairs, u32 *index_bytes)
{
	*package_names = tx->package_names;
	*package_pairs = tx->package_pairs;
	*uid_pairs = tx->uid_pairs;
	*dir_pairs = tx->dir_pairs;
	*index_bytes = tx->index_bytes;
}

void dir_rules_set_source_counts(struct dir_transaction *tx, u32 names,
				 u32 packages, u32 uids)
{
	tx->package_names = names;
	tx->package_pairs = packages;
	tx->uid_pairs = uids;
}

void tosya_dir_rules_commit(struct dir_transaction *tx)
{
	struct dir_names *s = tx->set, *old;
	struct dir_apply_plan *plan = tx->plan;
	static u64 next_bm[(TOSYA_APP_SPAN + 63u) / 64u];
	u8 **retired = tx->retired;
	u32 nret = tx->nret, hwm = tx->hwm;
	const u64 next_gen = tx->next_gen;
	u32 i, slots;
	bool need_rebuild = false;
	memset(next_bm, 0, sizeof(next_bm));
	slots = 1u << s->pair_bits;
	for (i = 0; i < slots; i++) {
		const u32 pair = s->pair[i];
		u32 app;

		if (pair == 0u)
			continue;
		app = DIR_PAIR_APP(pair);
		if (app == TOSYA_APP_SPAN) {
			memset(next_bm, 0xff, sizeof(next_bm));
			break;
		}
		if (app < TOSYA_APP_SPAN)
			next_bm[app >> 6] |= 1ull << (app & 63u);
	}
	for (i = 0; i < (TOSYA_APP_SPAN + 63u) / 64u; i++)
		WRITE_ONCE(g_dir_callers[i],
			   READ_ONCE(g_dir_callers[i]) | next_bm[i]);

	old = rcu_dereference_protected(g_dir_names,
					lockdep_is_held(&g_dir_lock));
	rcu_assign_pointer(g_dir_names, s);
#ifdef __KERNEL__
	smp_store_release(&tosya_fast.dir_has_wild,
			  s->wild_group != DIR_GROUP_NONE ? 1u : 0u);
#endif

	if (hwm > 0u) {
		spin_lock(&g_dir_pool_lock);
		if (tx->pin_acquired)
			g_dir_pinned = true;
		for (i = 0; i < hwm; i++) {
			struct dir_guard *g = &g_dir_pool[i];
			struct inode *inode = plan[i].inode;
			bool was_dormant;

			if (!inode)
				continue;
			if (g->state == DIR_GUARD_LIVE) {
				/* Concurrent rebind already activated @g. */
				plan[i].inode = NULL;
				continue;
			}
			was_dormant = (g->state == DIR_GUARD_DORMANT);
			if (was_dormant && g_dir_dormant_n > 0u)
				WRITE_ONCE(g_dir_dormant_n,
					   g_dir_dormant_n - 1u);
			WRITE_ONCE(g->stat_kind, plan[i].stat_kind);
			g->filter_readdir = plan[i].filter_readdir;
			WRITE_ONCE(g->casefold, plan[i].casefold);
			if (!was_dormant) {
#ifdef __KERNEL__
				g->orig_fop = NULL;
#endif
				g->orig = plan[i].orig;
				dir_guard_init_iop(g, g->orig);
			} else if (g->orig != plan[i].orig) {
				g->orig = plan[i].orig;
				dir_guard_init_iop(g, g->orig);
			}
#ifdef __KERNEL__
			if (plan[i].stat_kind == DIR_STAT_USER_DATA)
				WRITE_ONCE(g->iop.getattr, tosya_iop_getattr);
#endif
			g->inode = inode;
			g->sb = inode->i_sb;
			g->dev = inode->i_sb->s_dev;
			g->ino = inode->i_ino;
			g->salt = plan[i].salt;
			WRITE_ONCE(g->scope, plan[i].scope);
			WRITE_ONCE(g->pending_salt, 0ul);
			rcu_assign_pointer(g->idx, NULL);
			g->state = DIR_GUARD_LIVE;
			WRITE_ONCE(g_dir_live_count, g_dir_live_count + 1u);
#ifdef __KERNEL__
			dir_guard_attach_fop_locked(g, inode);
#endif
		}
		g_dir_pool_hwm = hwm;
		smp_store_release(&g_dir_pool_bytes,
				  (unsigned long)hwm *
					  sizeof(struct dir_guard));
#ifdef __KERNEL__
		smp_store_release(&tosya_fast.dir_pool_bytes,
				  (unsigned long)hwm *
					  sizeof(struct dir_guard));
#endif
		for (i = 0u; i < hwm; i++) {
			struct dir_guard *g = &g_dir_pool[i];
			unsigned long ps, cur_salt;

			if (g->state != DIR_GUARD_LIVE)
				continue;
			if (plan[i].stat_kind != DIR_STAT_NONE &&
			    g->stat_kind != plan[i].stat_kind) {
				WRITE_ONCE(g->stat_kind, plan[i].stat_kind);
				smp_wmb();
#ifdef __KERNEL__
				if (plan[i].stat_kind == DIR_STAT_USER_DATA)
					WRITE_ONCE(g->iop.getattr,
						   tosya_iop_getattr);
#endif
			}
			if (plan[i].casefold != 0u)
				WRITE_ONCE(g->casefold, 1u);
			if (plan[i].filter_readdir != 0u &&
			    g->filter_readdir == 0u) {
				g->filter_readdir = 1u;
#ifdef __KERNEL__
				dir_guard_attach_fop_locked(g, g->inode);
#endif
			}
			ps = READ_ONCE(g->pending_salt);
			cur_salt = ps != 0ul ? ps : g->salt;
			if (plan[i].ix != NULL &&
			    READ_ONCE(g->casefold) == 0u &&
			    (cur_salt == plan[i].salt ||
			     plan[i].observed_inode == g->inode)) {
				plan[i].old =
					rcu_dereference_protected(g->idx, 1);
				rcu_assign_pointer(g->idx, plan[i].ix);
				g->salt = plan[i].salt;
				if (plan[i].inode != NULL ||
				    plan[i].observed_inode == g->inode)
					WRITE_ONCE(g->scope, plan[i].scope);
				if (ps == plan[i].salt)
					WRITE_ONCE(g->pending_salt, 0ul);
				else if (ps != 0ul)
					need_rebuild = true;
				plan[i].ix = NULL;
			} else {
				/* Detach any stale idx referencing @old before RCU free. */
				plan[i].old =
					rcu_dereference_protected(g->idx, 1);
				if (plan[i].old != NULL)
					rcu_assign_pointer(g->idx, NULL);
				g->salt = 0ul;
				if (plan[i].inode != NULL ||
				    plan[i].observed_inode == g->inode)
					WRITE_ONCE(g->scope, plan[i].scope);
				if (cur_salt != 0ul &&
				    READ_ONCE(g->casefold) == 0u) {
					WRITE_ONCE(g->pending_salt, cur_salt);
					need_rebuild = true;
				} else if (READ_ONCE(g->casefold) != 0u) {
					WRITE_ONCE(g->pending_salt, 0ul);
				}
			}
		}
		smp_wmb();
		for (i = 0; i < hwm; i++)
			if (plan[i].inode)
				WRITE_ONCE(plan[i].inode->i_op,
					   &g_dir_pool[i].iop);
		spin_unlock(&g_dir_pool_lock);
#ifdef __KERNEL__
		{
			bool need_drain = false;

			for (i = 0; i < hwm; i++) {
				if (plan[i].inode &&
				    plan[i].orig->permission == NULL) {
					need_drain = true;
					break;
				}
			}
			if (need_drain)
				tosya_dir_compat_drain_readers();
			for (i = 0; i < hwm; i++) {
				if (plan[i].inode)
					tosya_dir_compat_publish_inode(
						plan[i].inode, false);
			}
		}
#endif
	}

#ifdef __KERNEL__
	if (tx->stat_inode != NULL && tx->stat_slot >= 0 &&
	    tx->stat_slot < (int)TOSYA_STAT_MAX) {
		spin_lock(&g_dir_pool_lock);
		if (tx->pin_acquired)
			g_dir_pinned = true;
		{
			struct stat_guard *sg = &g_stat_pool[tx->stat_slot];

			if (sg->state != DIR_GUARD_LIVE &&
			    tx->stat_orig != NULL &&
			    tx->stat_orig != &sg->iop) {
				const bool was_dormant =
					(sg->state == DIR_GUARD_DORMANT);

				if (was_dormant && g_stat_dormant_n > 0u)
					WRITE_ONCE(g_stat_dormant_n,
						   g_stat_dormant_n - 1u);
				if (!was_dormant || sg->orig != tx->stat_orig) {
					sg->orig = tx->stat_orig;
					stat_guard_init_iop(sg, sg->orig);
				}
				sg->inode = tx->stat_inode;
				sg->sb = tx->stat_inode->i_sb;
				sg->dev = tx->stat_inode->i_sb->s_dev;
				sg->ino = tx->stat_inode->i_ino;
				sg->state = DIR_GUARD_LIVE;
				WRITE_ONCE(g_stat_live_count,
					   g_stat_live_count + 1u);
				if (tx->stat_hwm > g_stat_pool_hwm)
					g_stat_pool_hwm = tx->stat_hwm;
				smp_store_release(
					&g_stat_pool_bytes,
					(unsigned long)g_stat_pool_hwm *
						sizeof(struct stat_guard));
				smp_wmb();
				WRITE_ONCE(tx->stat_inode->i_op, &sg->iop);
			}
		}
		spin_unlock(&g_dir_pool_lock);
	}
#endif

	for (i = 0; i < (TOSYA_APP_SPAN + 63u) / 64u; i++)
		WRITE_ONCE(g_dir_callers[i], next_bm[i]);

	for (i = 0u; i < hwm; i++) {
		if (plan[i].old != NULL)
			dir_index_free(plan[i].old);
		if (plan[i].ix != NULL)
			kvfree(plan[i].ix);
	}
	kvfree(plan);

	if (old != NULL) {
		if (old->stat_tab != NULL)
			kvfree_rcu(old->stat_tab, rcu);
		kvfree(old->uid.gpairs);
		old->uid.gpairs = NULL;
		kvfree(old->pkg.gpairs);
		old->pkg.gpairs = NULL;
		kvfree(old->gpairs);
		old->gpairs = NULL;
		kvfree_rcu(old, rcu);
	}

	g_mask_gen = next_gen;
	if (nret > 0u) {
#ifdef __KERNEL__
		struct dir_mask_retire_batch *batch = tx->retire_batch;

		if (batch != NULL && !READ_ONCE(g_dir_exiting)) {
			batch->ptrs = retired;
			batch->n = nret;
			spin_lock(&g_dir_retire_lock);
			batch->next = g_dir_retire_head;
			g_dir_retire_head = batch;
			spin_unlock(&g_dir_retire_lock);
			schedule_work(&g_dir_mask_reap_work);
		} else {
			kfree(batch);
			synchronize_rcu();
			for (i = 0u; i < nret; i++)
				kvfree(retired[i]);
			kvfree(retired);
		}
#else
		synchronize_rcu();
		for (i = 0u; i < nret; i++)
			kvfree(retired[i]);
		kvfree(retired);
#endif
	}

#ifdef __KERNEL__
	if (need_rebuild && !READ_ONCE(g_dir_exiting))
		schedule_work(&g_dir_rebuild_work);
	dir_drop_partial_dentries(s);
#else
	(void)need_rebuild;
#endif

	kvfree(tx->old_masks);
	mutex_unlock(&g_dir_lock);
	up_write(&g_dir_sem);
	dir_parents_free(tx->parents, tx->nparents);
#ifdef __KERNEL__
	if (tx->has_stat_path)
		path_put(&tx->stat_path);
#endif
	kvfree(tx);
	dir_stage_reset();
}

/* Direct helper for production-source host tests. */
int dir_names_apply(void)
{
	struct dir_transaction *tx;
	int rc = dir_names_prepare(&tx);
	if (rc == 0)
		tosya_dir_rules_commit(tx);
	return rc;
}

void dir_guard_remove_all(void)
{
	struct dir_names *old;
	u32 i, hwm, shwm;

#ifdef __KERNEL__
	WRITE_ONCE(g_dir_exiting, true);
#endif

	down_write(&g_dir_sem);
	mutex_lock(&g_dir_lock);

	spin_lock(&g_dir_pool_lock);
	hwm = g_dir_pool_hwm;
	if (hwm > TOSYA_DIR_MAX)
		hwm = TOSYA_DIR_MAX;
	shwm = g_stat_pool_hwm;
	if (shwm > TOSYA_STAT_MAX)
		shwm = TOSYA_STAT_MAX;
	/* With the pool bounds at zero no new lookup can find a record. */
	smp_store_release(&g_dir_pool_bytes, 0);
	smp_store_release(&g_stat_pool_bytes, 0);
#ifdef __KERNEL__
	smp_store_release(&tosya_fast.dir_pool_bytes, 0);
	smp_store_release(&tosya_fast.dir_has_wild, 0);
#endif
	WRITE_ONCE(g_dir_live_count, 0u);
	WRITE_ONCE(g_dir_dormant_n, 0u);
	WRITE_ONCE(g_stat_live_count, 0u);
	WRITE_ONCE(g_stat_dormant_n, 0u);
	for (i = 0; i < hwm; i++) {
		struct dir_guard *g = &g_dir_pool[i];

		if (g->state == DIR_GUARD_LIVE && g->inode != NULL) {
			if (READ_ONCE(g->inode->i_op) == &g->iop)
				WRITE_ONCE(g->inode->i_op, g->orig);
#ifdef __KERNEL__
			if (g->orig_fop != NULL &&
			    READ_ONCE(g->inode->i_fop) == &g->fop)
				WRITE_ONCE(g->inode->i_fop, g->orig_fop);
#endif
		}
	}
	for (i = 0; i < shwm; i++) {
		struct stat_guard *sg = &g_stat_pool[i];

		if (sg->state == DIR_GUARD_LIVE && sg->inode != NULL &&
		    READ_ONCE(sg->inode->i_op) == &sg->iop)
			WRITE_ONCE(sg->inode->i_op, sg->orig);
	}
	spin_unlock(&g_dir_pool_lock);

	old = rcu_dereference_protected(g_dir_names,
					lockdep_is_held(&g_dir_lock));
	rcu_assign_pointer(g_dir_names, NULL);
	if (old != NULL) {
		if (old->stat_tab != NULL)
			kvfree_rcu(old->stat_tab, rcu);
		kvfree(old->uid.gpairs);
		old->uid.gpairs = NULL;
		kvfree(old->pkg.gpairs);
		old->pkg.gpairs = NULL;
		kvfree(old->gpairs);
		old->gpairs = NULL;
		kvfree_rcu(old, rcu);
	}

	for (i = 0; i < hwm; i++) {
		struct dir_guard *g = &g_dir_pool[i];
		struct dir_index *ix;

		spin_lock(&g_dir_pool_lock);
		ix = rcu_dereference_protected(g->idx, 1);
		rcu_assign_pointer(g->idx, NULL);
		g->inode = NULL;
		g->salt = 0ul;
		WRITE_ONCE(g->pending_salt, 0ul);
		g->state = DIR_GUARD_FREE;
		spin_unlock(&g_dir_pool_lock);

		if (ix != NULL)
			dir_index_free(ix);
	}
	for (i = 0; i < shwm; i++) {
		spin_lock(&g_dir_pool_lock);
		g_stat_pool[i].inode = NULL;
		g_stat_pool[i].state = DIR_GUARD_FREE;
		spin_unlock(&g_dir_pool_lock);
	}
	mutex_unlock(&g_dir_lock);
	up_write(&g_dir_sem);

	synchronize_rcu();

#ifdef __KERNEL__
	cancel_work_sync(&g_dir_rebuild_work);
	cancel_work_sync(&g_dir_mask_reap_work);
	{
		struct dir_mask_retire_batch *head;

		spin_lock(&g_dir_retire_lock);
		head = g_dir_retire_head;
		g_dir_retire_head = NULL;
		spin_unlock(&g_dir_retire_lock);
		while (head != NULL) {
			struct dir_mask_retire_batch *next = head->next;

			for (i = 0u; i < head->n; i++)
				kvfree(head->ptrs[i]);
			kvfree(head->ptrs);
			kfree(head);
			head = next;
		}
	}
#endif

	for (i = 0; i < (TOSYA_APP_SPAN + 63u) / 64u; i++)
		WRITE_ONCE(g_dir_callers[i], 0);

	spin_lock(&g_dir_pool_lock);
	for (i = 0; i < hwm; i++)
		memset(&g_dir_pool[i], 0, sizeof(g_dir_pool[i]));
	g_dir_pool_hwm = 0u;
	memset(g_stat_pool, 0, sizeof(g_stat_pool));
	g_stat_pool_hwm = 0u;
	spin_unlock(&g_dir_pool_lock);

	dir_stage_reset();
#ifdef __KERNEL__
	for (i = 0u; i < g_mask_tab_slots; i++)
		if (g_mask_tab[i].live != 0u)
			kvfree(g_mask_tab[i].bytes);
	kvfree(g_mask_tab);
	g_mask_tab = NULL;
	g_mask_tab_slots = 0u;
	g_mask_tab_n = 0u;
	g_mask_bytes = 0u;
	g_mask_gen = 1ull;
	g_mask_next_gen = 2ull;
#else
	if (g_mask_handed == 0u) {
		for (i = 0u; i < g_mask_tab_slots; i++)
			if (g_mask_tab[i].live != 0u)
				kvfree(g_mask_tab[i].bytes);
		kvfree(g_mask_tab);
		g_mask_tab = NULL;
		g_mask_tab_slots = 0u;
		g_mask_tab_n = 0u;
		g_mask_bytes = 0u;
		g_mask_gen = 1ull;
		g_mask_next_gen = 2ull;
	} else {
		pr_info("tosya: %u mask name(s), %u byte(s), kept: a walk may still read them\n",
			g_mask_tab_n, g_mask_bytes);
	}
#endif
	if (g_dir_pinned) {
		module_put(THIS_MODULE);
		g_dir_pinned = false;
	}
}

u32 dir_name_count(void)
{
	const struct dir_names *s;
	u32 n;

	rcu_read_lock();
	s = rcu_dereference(g_dir_names);
	n = s != NULL ? s->nent : 0;
	rcu_read_unlock();
	return n;
}

u32 dir_guard_count(void)
{
	return READ_ONCE(g_dir_live_count);
}

void dir_guard_counts(u32 *live, u32 *dormant)
{
	spin_lock(&g_dir_pool_lock);
	if (live != NULL)
		*live = g_dir_live_count;
	if (dormant != NULL)
		*dormant = g_dir_dormant_n;
	spin_unlock(&g_dir_pool_lock);
}
/* TOSYA_DIR_END */
