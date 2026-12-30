// SPDX-License-Identifier: GPL-2.0
/*
 * dir_index.c - per-parent two-level perfect hash index for hidden names and
 * stored masks.
 */
#include <linux/bitops.h>
#include <linux/dcache.h>
#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/rcupdate.h>
#include <linux/rwsem.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/vmalloc.h>

#include "tosya.h"
#include "dir_internal.h"

/* TOSYA_DIR_BEGIN: lifted by scripts/extract_dir.py */
// Single-allocation index; release after an RCU grace period.
void dir_index_free(struct dir_index *ix)
{
	if (ix != NULL)
		kvfree_rcu(ix, rcu);
}

// Odd 64-bit multiplier seeds tried before growing the bucket table.
static const u64 dir_ph_seeds[DIR_PH_SEEDS] = {
	0x9e3779b97f4a7c15ull, 0xbf58476d1ce4e5b9ull, 0x94d049bb133111ebull,
	0xd6e8feb86659fd93ull, 0xa0761d6478bd642full, 0xe7037ed1a0b428dbull,
	0x8ebc6af09c88c6e3ull, 0x589965cc75374cc3ull, 0xc2b2ae3d27d4eb4full,
	0x165667b19e3779f9ull, 0x27d4eb2f165667c5ull, 0x85ebca77c2b2ae63ull,
	0xff51afd7ed558ccdull, 0xc4ceb9fe1a85ec53ull, 0x9e3779b185ebca87ull,
	0x517cc1b727220a95ull,
};

static u32 dir_pair_count(const u32 *pair_tab, u32 pair_bits)
{
	const u32 slots = 1u << pair_bits;
	u32 i, n = 0;

	for (i = 0; i < slots; i++)
		n += pair_tab[i] != 0u;
	return n;
}

/* Smallest power-of-two bucket count that keeps average load <= 0.5 items/bucket. */
static u32 dir_index_bits(u32 items)
{
	u32 bits = DIR_BUCKET_BITS_MIN;

	while (bits < DIR_BUCKET_BITS_MAX &&
	       (u64)(1u << bits) < (u64)items * 2u)
		bits++;
	return bits;
}

struct dir_ent_meta {
	u64 head8;
	u64 tail8;
	u64 mid;
	u32 nh;
	u32 len;
};

/* Insert one (fp, mask_ptr, mask_hash, mask_len, ent) into its single 3-way bucket. */
static bool dir_bucket_insert(struct dir_index *ix, u64 fp, const u8 *mask_ptr,
			      u32 mask_hash, u32 mask_len, u32 ent)
{
	const u32 pos = dir_bucket_pos(ix, fp);
	struct dir_bucket *bk = &ix->bucket[pos];
	u32 k;

	for (k = 0; k < DIR_BUCKET_WAYS; k++) {
		if (bk->fp[k] == fp)
			return false;
		if (bk->fp[k] == 0ull) {
			bk->fp[k] = fp;
			bk->mask_ptr[k] = mask_ptr;
			bk->mask_hash[k] = mask_hash;
			bk->mask_len[k] = (u8)mask_len;
#ifndef __KERNEL__
			ix->bucket_ent[pos * DIR_BUCKET_WAYS + k] = ent + 1u;
#else
			(void)ent;
#endif
			return true;
		}
	}
	return false;
}

/* Fill's three answers: published, try another seed, or give up on allocation. */
#define DIR_FILL_OK 1
#define DIR_FILL_RETRY 0
#define DIR_FILL_FATAL (-1)

static void dir_sort_u32(u32 *a, u32 n)
{
	u32 gap, i, j;

	for (gap = n >> 1; gap > 0u; gap >>= 1) {
		for (i = gap; i < n; i++) {
			const u32 v = a[i];

			for (j = i; j >= gap && a[j - gap] > v; j -= gap)
				a[j] = a[j - gap];
			a[j] = v;
		}
	}
}

struct dir_group_meta {
	u64 hash;
	u32 off;
	u32 len;
};

static u64 dir_ent_list_hash(const u32 *ents, u32 n)
{
	u64 h = 0xcbf29ce484222325ull ^ ((u64)n << 32);
	u32 i;

	for (i = 0; i < n; i++) {
		h ^= ents[i];
		h *= 0x100000001b3ull;
	}
	return h;
}

/*
 * Fold callers with identical hidden-entry sets (with wildcard entries pre-merged)
 * into shared group_ids once per published dir_names view. Protected parent
 * directories share the selected view's group_map and gpairs.
 */
static int dir_group_build_table(const struct dir_names *set,
				 const u32 *pair_tab, u32 pair_bits,
				 u16 *group_map, u64 *caller_bm,
				 u32 **gpairs_out, u32 *ngpairs_out,
				 u16 *wild_group_out, u16 *ngroups_out,
				 struct dir_stat_table **stat_tab_out)
{
	const u32 slots = 1u << pair_bits;
	const u32 npairs = dir_pair_count(pair_tab, pair_bits);
	u32 *raw = NULL, *wild = NULL, *merged = NULL, *gents = NULL;
	struct dir_group_meta *metas = NULL;
	struct dir_stat_table *st = NULL;
	u32 nraw = 0, nwild = 0, nents_used = 0, nents_cap = 0;
	u32 ngpairs = 0;
	u16 wild_group = DIR_GROUP_NONE, ngroups = 0;
	u32 i, gcap = 0;
	int rc = -ENOMEM;

	*wild_group_out = DIR_GROUP_NONE;
	*ngroups_out = 0;
	*ngpairs_out = 0;
	*gpairs_out = NULL;
	if (stat_tab_out != NULL)
		*stat_tab_out = NULL;
	for (i = 0; i < TOSYA_APP_SPAN; i++)
		group_map[i] = DIR_GROUP_NONE;
	memset(caller_bm, 0,
	       ((TOSYA_APP_SPAN + 63u) / 64u) * sizeof(*caller_bm));
	if (npairs == 0u)
		return 0;

	raw = kvzalloc((size_t)npairs * sizeof(u32), GFP_KERNEL);
	wild = kvzalloc((size_t)npairs * sizeof(u32), GFP_KERNEL);
	merged = kvzalloc((size_t)npairs * sizeof(u32), GFP_KERNEL);
	if (raw == NULL || wild == NULL || merged == NULL)
		goto out;

	for (i = 0; i < slots; i++) {
		const u32 pair = pair_tab[i];
		u32 app, ent;

		if (pair == 0u)
			continue;
		app = DIR_PAIR_APP(pair);
		ent = DIR_PAIR_ENT(pair) - 1u;
		if (ent >= set->nent)
			goto out;
		if (app == TOSYA_APP_SPAN)
			wild[nwild++] = ent;
		else if (app < TOSYA_APP_SPAN)
			raw[nraw++] = DIR_PAIR_MAKE(app, ent);
	}
	if (nwild > 1u) {
		u32 w = 1u;

		dir_sort_u32(wild, nwild);
		for (i = 1u; i < nwild; i++)
			if (wild[i] != wild[w - 1u])
				wild[w++] = wild[i];
		nwild = w;
	}
	if (nraw > 1u)
		dir_sort_u32(raw, nraw);

	gcap = nraw + 1u;
	metas = kvzalloc((size_t)gcap * sizeof(*metas), GFP_KERNEL);
	nents_cap = npairs + nwild;
	if (nents_cap < 16u)
		nents_cap = 16u;
	gents = kvzalloc((size_t)nents_cap * sizeof(u32), GFP_KERNEL);
	if (metas == NULL || gents == NULL)
		goto out;

	if (nwild > 0u) {
		const u16 wg = ngroups++;

		metas[wg].hash = dir_ent_list_hash(wild, nwild);
		metas[wg].off = nents_used;
		metas[wg].len = nwild;
		memcpy(gents + nents_used, wild, (size_t)nwild * sizeof(u32));
		nents_used += nwild;
		wild_group = wg;
		for (i = 0; i < TOSYA_APP_SPAN; i++)
			group_map[i] = wg;
	}

	i = 0;
	while (i < nraw) {
		const u32 app = DIR_PAIR_APP(raw[i]);
		u32 j = i, a_end, nm = 0, ia, iw, g;
		u64 h;

		while (j < nraw && DIR_PAIR_APP(raw[j]) == app)
			j++;
		a_end = j;
		ia = i;
		iw = 0;
		while (ia < a_end || iw < nwild) {
			u32 v;

			if (iw >= nwild) {
				v = DIR_PAIR_ENT(raw[ia++]);
			} else if (ia >= a_end) {
				v = wild[iw++];
			} else {
				const u32 va = DIR_PAIR_ENT(raw[ia]);
				const u32 vw = wild[iw];

				if (va < vw) {
					v = va;
					ia++;
				} else if (vw < va) {
					v = vw;
					iw++;
				} else {
					v = va;
					ia++;
					iw++;
				}
			}
			if (nm == 0u || merged[nm - 1u] != v)
				merged[nm++] = v;
		}
		h = dir_ent_list_hash(merged, nm);
		for (g = 0; g < ngroups; g++) {
			if (metas[g].len == nm && metas[g].hash == h &&
			    memcmp(gents + metas[g].off, merged,
				   (size_t)nm * sizeof(u32)) == 0)
				break;
		}
		if (g == ngroups) {
			if (ngroups >= DIR_GROUP_NONE ||
			    nm > TOSYA_DIR_REL_MAX - nents_used) {
				rc = -E2BIG;
				goto out;
			}
			if (nents_used + nm > nents_cap) {
				u32 next_cap = nents_cap * 2u;
				u32 *grown;

				while (next_cap < nents_used + nm)
					next_cap *= 2u;
				grown = kvzalloc((size_t)next_cap * sizeof(u32),
						 GFP_KERNEL);
				if (grown == NULL)
					goto out;
				memcpy(grown, gents,
				       (size_t)nents_used * sizeof(u32));
				kvfree(gents);
				gents = grown;
				nents_cap = next_cap;
			}
			metas[g].hash = h;
			metas[g].off = nents_used;
			metas[g].len = nm;
			memcpy(gents + nents_used, merged,
			       (size_t)nm * sizeof(u32));
			nents_used += nm;
			ngroups++;
		}
		group_map[app] = (u16)g;
		i = a_end;
	}

	if (nents_used > 0u) {
		u32 g, k;

		*gpairs_out =
			kvzalloc((size_t)nents_used * sizeof(u32), GFP_KERNEL);
		if (*gpairs_out == NULL)
			goto out;
		if (stat_tab_out != NULL && ngroups > 0u) {
			const size_t st_bytes =
				sizeof(*st) +
				(size_t)ngroups * 2u * sizeof(u32);

			st = kvzalloc(st_bytes, GFP_KERNEL);
			if (st == NULL) {
				kvfree(*gpairs_out);
				*gpairs_out = NULL;
				goto out;
			}
			st->wild_group = wild_group;
			st->ngroups = ngroups;
		}
		for (g = 0; g < ngroups; g++) {
			u32 app_cnt = 0u;

			for (k = 0; k < metas[g].len; k++) {
				const u32 ent_id = gents[metas[g].off + k];

				(*gpairs_out)[ngpairs++] =
					DIR_PAIR_MAKE(g, ent_id + 1u);
				if (st != NULL && (set->ent[ent_id].flags &
						   DIR_NAME_F_DATA_APP) != 0u)
					app_cnt++;
			}
			if (st != NULL) {
				st->counts[g] = metas[g].len;
				st->counts[ngroups + g] = app_cnt;
			}
		}
	}
	if (wild_group != DIR_GROUP_NONE) {
		memset(caller_bm, 0xff,
		       ((TOSYA_APP_SPAN + 63u) / 64u) * sizeof(*caller_bm));
	} else {
		for (i = 0; i < TOSYA_APP_SPAN; i++) {
			if (group_map[i] != DIR_GROUP_NONE)
				caller_bm[i >> 6] |= 1ull << (i & 63u);
		}
	}
	*ngpairs_out = ngpairs;
	*wild_group_out = wild_group;
	*ngroups_out = ngroups;
	if (stat_tab_out != NULL)
		*stat_tab_out = st;
	rc = 0;
out:
	kvfree(gents);
	kvfree(metas);
	kvfree(merged);
	kvfree(wild);
	kvfree(raw);
	return rc;
}

int dir_names_group_build(struct dir_names *set)
{
	struct dir_stat_table **main_stat =
		(!set->has_derived && set->has_pkg) ? &set->stat_tab : NULL;
	int rc = dir_group_build_table(set, set->pair, set->pair_bits,
				       set->group_map, set->caller_bm,
				       &set->gpairs, &set->ngpairs,
				       &set->wild_group, &set->ngroups,
				       main_stat);
	if (rc != 0)
		return rc;
	if (set->has_derived) {
		rc = dir_group_build_table(set, set->pkg_pair,
					   set->pkg_pair_bits,
					   set->pkg.group_map,
					   set->pkg.caller_bm, &set->pkg.gpairs,
					   &set->pkg.ngpairs,
					   &set->pkg.wild_group,
					   &set->pkg.ngroups, &set->stat_tab);
		if (rc != 0) {
			kvfree(set->gpairs);
			set->gpairs = NULL;
			set->ngpairs = 0;
			return rc;
		}
	}
	if (set->has_pkg) {
		rc = dir_group_build_table(
			set, set->uid_pair, set->uid_pair_bits,
			set->uid.group_map, set->uid.caller_bm,
			&set->uid.gpairs, &set->uid.ngpairs,
			&set->uid.wild_group, &set->uid.ngroups, NULL);
		if (rc != 0) {
			kvfree(set->stat_tab);
			set->stat_tab = NULL;
			kvfree(set->pkg.gpairs);
			set->pkg.gpairs = NULL;
			set->pkg.ngpairs = 0;
			kvfree(set->gpairs);
			set->gpairs = NULL;
			set->ngpairs = 0;
			return rc;
		}
	}
	return 0;
}

/*
 * Precompute per-entry VFS hash, edge words, fixed-trip mid fold, and
 * parent-salted mask hash once before trying bucket seeds.
 */
static bool dir_index_prep_ents(const struct dir_names *set,
				struct dir_ent_meta *meta,
				struct dir_mask_val *masks,
				const struct dentry *parent)
{
	const u64 mid_seed = set->key0 ^ set->key1;
	u32 i;

	for (i = 0; i < set->nent; i++) {
		const struct dir_ent *e = &set->ent[i];
		const u8 *name = set->arena + e->name_off;
		const u8 *mask = e->mask_ptr;
		const u32 nh = dir_vfs_hash(parent, name, e->len);

		if (mask == NULL)
			return false;
		meta[i].head8 = dir_head8(name, e->len);
		meta[i].tail8 = e->len > 8u ? dir_tail8(name, e->len) :
					      meta[i].head8;
		meta[i].mid = dir_mid_fold(name, e->len, mid_seed);
		meta[i].nh = nh;
		meta[i].len = e->len;
		masks[i].hash = dir_vfs_hash(parent, mask, e->len);
		masks[i].ptr = mask;
	}
	return true;
}

/*
 * Lay the selected view out in @ix using single-cacheline 3-way buckets with
 * @ix->ph_a over the deduplicated rule-set groups already built on @set.
 */
static int dir_index_fill(struct dir_index *ix, const u16 *group_map,
			  const u64 *caller_bm, u16 wild_group, u16 ngroups,
			  const u32 *gpairs, u32 ngpairs,
			  const struct dir_ent_meta *meta,
			  const struct dir_mask_val *masks)
{
	u32 i;

	ix->group = group_map;
	ix->caller_bm = caller_bm;
	ix->wild_group = wild_group;
	ix->ngroups = ngroups;
	for (i = 0; i < ngpairs; i++) {
		const u32 pair = gpairs[i];
		const u32 grp = DIR_PAIR_APP(pair);
		const u32 ent = DIR_PAIR_ENT(pair) - 1u;
		const struct dir_ent_meta *m = &meta[ent];
		const u64 fp = dir_fp_make(ix->key0, ix->key1, ix->ph_a, grp,
					   m->nh, m->len, m->head8, m->tail8,
					   m->mid);

		if (!dir_bucket_insert(ix, fp, masks[ent].ptr, masks[ent].hash,
				       m->len, ent))
			return DIR_FILL_RETRY;
	}
	return DIR_FILL_OK;
}

/*
 * Build one parent's single-cacheline 3-way index of @set for @scope.
 */
struct dir_index *dir_index_build_scoped(const struct dir_names *set,
					 const struct dentry *parent, u32 scope,
					 u32 budget, int *error)
{
	const bool use_pkg = (scope == DIR_SCOPE_PACKAGE && set->has_derived);
	const bool use_uid = (scope == DIR_SCOPE_UID && set->has_pkg);
	const u16 *group_map = use_pkg ? set->pkg.group_map :
			       use_uid ? set->uid.group_map :
					 set->group_map;
	const u64 *caller_bm = use_pkg ? set->pkg.caller_bm :
			       use_uid ? set->uid.caller_bm :
					 set->caller_bm;
	const u16 wild_group = use_pkg ? set->pkg.wild_group :
			       use_uid ? set->uid.wild_group :
					 set->wild_group;
	const u16 ngroups = use_pkg ? set->pkg.ngroups :
			    use_uid ? set->uid.ngroups :
				      set->ngroups;
	const u32 *gpairs = use_pkg ? set->pkg.gpairs :
			    use_uid ? set->uid.gpairs :
				      set->gpairs;
	const u32 ngpairs = use_pkg ? set->pkg.ngpairs :
			    use_uid ? set->uid.ngpairs :
				      set->ngpairs;
	const u32 nent = set->nent;
	const u32 entries = nent != 0u ? nent : 1u;
	struct dir_ent_meta *meta =
		kvzalloc((size_t)entries * sizeof(*meta), GFP_KERNEL);
	struct dir_mask_val *tmp_masks =
		kvzalloc((size_t)entries * sizeof(*tmp_masks), GFP_KERNEL);
	u32 bits;

	*error = -ENOMEM;
#ifdef __KERNEL__
	BUILD_BUG_ON(sizeof(struct dir_bucket) != 64);
	BUILD_BUG_ON(TOSYA_NAME_MAX > 255u);
#endif

	if (meta == NULL || tmp_masks == NULL ||
	    !dir_index_prep_ents(set, meta, tmp_masks, parent)) {
		kvfree(meta);
		kvfree(tmp_masks);
		return NULL;
	}

	for (bits = dir_index_bits(ngpairs); bits <= DIR_BUCKET_BITS_MAX;
	     bits++) {
		const u32 nbuckets = 1u << bits;
		const size_t buckets_bytes =
			(size_t)nbuckets * sizeof(struct dir_bucket);
		struct dir_index *ix;
		u8 *p;
		size_t total;
		u32 seed;

		total = sizeof(*ix) + 64u;
		total += buckets_bytes + 8u;
#ifndef __KERNEL__
		total += (size_t)nbuckets * DIR_BUCKET_WAYS * sizeof(u32) + 8u;
		total += (size_t)entries * sizeof(struct dir_mask_val) + 8u;
		total += (size_t)entries * sizeof(u32) + 8u;
		total += (size_t)entries * sizeof(u32) + 8u;
#endif
		if (total > budget) {
			*error = -E2BIG;
			break;
		}
		*error = -ENOMEM;
		ix = kvzalloc(total, GFP_KERNEL);
		if (ix == NULL) {
			kvfree(meta);
			kvfree(tmp_masks);
			return NULL;
		}
		p = (u8 *)(((unsigned long)((u8 *)ix + sizeof(*ix)) + 63ul) &
			   ~63ul);
		ix->bucket = (struct dir_bucket *)p;
#ifndef __KERNEL__
		p = DIR_ALIGN(p + buckets_bytes);
		ix->bucket_ent = (u32 *)p;
		p = DIR_ALIGN(p +
			      (size_t)nbuckets * DIR_BUCKET_WAYS * sizeof(u32));
		ix->mask = (struct dir_mask_val *)p;
		p = DIR_ALIGN(p +
			      (size_t)entries * sizeof(struct dir_mask_val));
		ix->mask_len = (u32 *)p;
		p = DIR_ALIGN(p + (size_t)entries * sizeof(u32));
		ix->name_hash = (u32 *)p;
		{
			u32 i;

			for (i = 0; i < nent; i++) {
				ix->mask[i] = tmp_masks[i];
				ix->mask_len[i] = meta[i].len;
				ix->name_hash[i] = meta[i].nh;
			}
		}
#endif
		ix->key0 = set->key0;
		ix->key1 = set->key1;
		ix->salt = (unsigned long)parent;
		ix->nent = nent;
		ix->bits = bits;
		ix->shift = 64u - bits;
		ix->bytes = (u32)total;
		for (seed = 0; seed < DIR_PH_SEEDS; seed++) {
			ix->ph_a = dir_ph_seeds[seed];
			if (dir_index_fill(ix, group_map, caller_bm, wild_group,
					   ngroups, gpairs, ngpairs, meta,
					   tmp_masks) == DIR_FILL_OK) {
				kvfree(meta);
				kvfree(tmp_masks);
				*error = 0;
				return ix;
			}
			memset(ix->bucket, 0, buckets_bytes);
#ifndef __KERNEL__
			memset(ix->bucket_ent, 0,
			       (size_t)nbuckets * DIR_BUCKET_WAYS *
				       sizeof(u32));
#endif
		}
		kvfree(ix);
		*error = -ENOSPC;
	}
	kvfree(meta);
	kvfree(tmp_masks);
	return NULL;
}

struct dir_index *dir_index_build_budget(const struct dir_names *set,
					 const struct dentry *parent,
					 u32 budget, int *error)
{
	return dir_index_build_scoped(set, parent, DIR_SCOPE_ALL, budget,
				      error);
}

/*
 * Charge the resulting resident set. The caller holds g_dir_lock, so only
 * eviction can remove indices while we sum them under RCU. A replacement
 * excludes its stable guard slot even when the parent's dentry address changed.
 */
struct dir_index *dir_index_build_for(const struct dir_names *set,
				      const struct dentry *parent, u32 scope,
				      const struct dir_guard *replace)
{
	u32 i, used = 0;
	int error;
	bool over = false;
	rcu_read_lock();
	for (i = 0; i < READ_ONCE(g_dir_pool_hwm); i++) {
		const struct dir_index *ix = rcu_dereference(g_dir_pool[i].idx);
		if (ix == NULL || &g_dir_pool[i] == replace)
			continue;
		if (ix->bytes > TOSYA_DIR_INDEX_BUDGET - used) {
			over = true;
			break;
		}
		used += ix->bytes;
	}
	rcu_read_unlock();
	if (over)
		return NULL;
	return dir_index_build_scoped(set, parent, scope,
				      TOSYA_DIR_INDEX_BUDGET - used, &error);
}

struct dir_index *dir_index_build(const struct dir_names *set,
				  const struct dentry *parent,
				  const struct dir_guard *replace)
{
	return dir_index_build_for(
		set, parent, replace ? replace->scope : DIR_SCOPE_ALL, replace);
}
/* TOSYA_DIR_END */
