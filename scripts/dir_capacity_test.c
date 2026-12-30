/* Production directory staging, UID derivation, transaction and capacity tests. */
#define TOSYA_CAPACITY_TEST
#define main dir_functional_main
#include "dir_host_test.c"
#undef main
#include <time.h>

static struct dentry *new_parent;
static struct dir_parent *test_collect;
static u32 test_collect_n;

int tosya_dir_collect_parents(struct dir_parent **parents, u32 *nparents)
{
	*parents = NULL;
	*nparents = 0;
	if (test_collect && test_collect_n) {
		*parents = kvzalloc(test_collect_n * sizeof(**parents),
				    GFP_KERNEL);
		if (!*parents)
			return -ENOMEM;
		memcpy(*parents, test_collect,
		       test_collect_n * sizeof(**parents));
		*nparents = test_collect_n;
		return 0;
	}
	if (new_parent) {
		*parents = kvzalloc(sizeof(**parents), GFP_KERNEL);
		if (!*parents)
			return -ENOMEM;
		(*parents)[0].inode = new_parent->d_inode;
		(*parents)[0].dentry = new_parent;
		*nparents = 1;
	}
	return 0;
}
#include "dir_rules_block.inc"

static void put(u32 app, const char *name)
{
	CHECK(dir_stage_add(app, (const u8 *)name, (u32)strlen(name)) == 0,
	      "relation admitted");
}

static void report_fixture(void)
{
	u32 *pairs = calloc(24786u * 2u, sizeof(u32));
	const u32 users[] = { 0, 10, 999 };
	struct dir_transaction *tx;
	u32 i, j, u, n = 0, pn, pp, up, dp, bytes;
	struct timespec before, after;
	clock_gettime(CLOCK_MONOTONIC, &before);
	for (i = 0; i < 102u; i++) {
		for (j = 0; j < 84u; j++) {
			char name[32];
			if ((j + 84u - i % 24u) % 84u < 3u)
				continue;
			snprintf(name, sizeof(name), "com.target.p%u", j);
			CHECK(tosya_dir_name_add(10000u + i, (const u8 *)name,
						 (u32)strlen(name)) == 0,
			      "package pair");
			for (u = 0; u < 3u; u++) {
				pairs[2u * n] = 10000u + i;
				pairs[2u * n + 1u] =
					users[u] * 100000u + 11000u + j;
				n++;
			}
		}
		if (i < 101u)
			put(i, "com.target.system");
	}
	CHECK(g_dir_stage_n == 8363u && g_dir_stage_unique == 85u,
	      "report package counts");
	CHECK(g_dir_stage_names_n < 2048u, "names interned before applying");
	CHECK(n == 24786u, "report UID count");
	CHECK(tosya_dir_rules_prepare(pairs, n, &tx) == 0,
	      "report transaction prepares");
	tosya_dir_rules_counts(tx, &pn, &pp, &up, &dp, &bytes);
	CHECK(pn == 85u && pp == 8363u && up == 24786u && dp == 33149u,
	      "all package and derived records accounted");
	CHECK(tx->set->nent == 337u, "85 package and 252 UID names");
	CHECK(tx->set->has_derived,
	      "report fixture records derived UID entries");
	for (i = 0; i < 102u; i++) {
		for (j = 0; j < 84u; j++) {
			char name[32];
			if ((j + 84u - i % 24u) % 84u < 3u)
				continue;
			snprintf(name, sizeof(name), "com.target.p%u", j);
			CHECK(dir_names_find_pair(tx->set, i,
						  dir_hash((const u8 *)name,
							   (u32)strlen(name)),
						  (const u8 *)name,
						  (u32)strlen(name)) != NULL,
			      "every package relation exists in candidate");
			for (u = 0; u < 3u; u++) {
				char uname[32];
				snprintf(uname, sizeof(uname), "uid_%u",
					 users[u] * 100000u + 11000u + j);
				CHECK(dir_names_find_pair(
					      tx->set, i,
					      dir_hash((const u8 *)uname,
						       (u32)strlen(uname)),
					      (const u8 *)uname,
					      (u32)strlen(uname)) != NULL,
				      "every derived UID relation exists in candidate");
			}
		}
		if (i < 101u) {
			static const char sys[] = "com.target.system";
			CHECK(dir_names_find_pair(
				      tx->set, i,
				      dir_hash((const u8 *)sys,
					       (u32)sizeof(sys) - 1u),
				      (const u8 *)sys,
				      (u32)sizeof(sys) - 1u) != NULL,
			      "shared system package relation exists in candidate");
		}
	}
	tosya_dir_rules_commit(tx);
	clock_gettime(CLOCK_MONOTONIC, &after);
	printf("capacity report pairs=33149 names=337 index_bytes=%u live_bytes=%zu peak_bytes=%zu build_ms=%.3f\n",
	       bytes, capacity_live_bytes, capacity_peak_bytes,
	       (after.tv_sec - before.tv_sec) * 1000.0 +
		       (after.tv_nsec - before.tv_nsec) / 1e6);
	free(pairs);
}

static void boundaries(void)
{
	static const u32 counts[] = { 8192u,  8193u,  32768u,
				      33149u, 65536u, 131072u };
	u32 c, i;
	for (c = 0; c < sizeof(counts) / sizeof(counts[0]); c++) {
		dir_stage_reset();
		for (i = 0; i < counts[c]; i++) {
			char name[32];
			snprintf(name, sizeof(name), "com.limit.p%u", i % 32u);
			put(i / 32u, name);
		}
		CHECK(g_dir_stage_n == counts[c] && g_dir_stage_unique == 32u,
		      "relation boundary");
		put(0, "com.limit.p0");
		CHECK(g_dir_stage_n == counts[c],
		      "duplicate consumes no capacity");
	}
	CHECK(dir_stage_add(9000, (const u8 *)"com.new", 7) == -E2BIG,
	      "relation upper limit");
	dir_stage_reset();
	for (i = 0; i < TOSYA_DIR_NAME_MAX; i++) {
		char name[32];
		snprintf(name, sizeof(name), "com.unique.p%u", i);
		put(0, name);
	}
	CHECK(g_dir_stage_unique == TOSYA_DIR_NAME_MAX, "name boundary");
	put(1, "com.unique.p0");
	CHECK(g_dir_stage_n == TOSYA_DIR_NAME_MAX + 1u,
	      "extra caller with existing name allowed");
	CHECK(dir_stage_add(0, (const u8 *)"com.new", 7) == -E2BIG,
	      "name upper limit");
	{
		struct dir_transaction *tx;
		u32 hwm = g_dir_pool_hwm;
		g_dir_pool_hwm = 0;
		CHECK(dir_names_prepare(&tx) == 0, "65535-name table builds");
		CHECK(tx->set->nent == 65535u, "16-bit nonzero name IDs fit");
		tosya_dir_rules_abort(tx);
		g_dir_pool_hwm = hwm;
	}
	dir_stage_reset();
}

static void failures(void)
{
	const struct dir_names *old = g_dir_names;
	const size_t live = capacity_live_bytes;
	const u32 old_masks = g_mask_tab_n;
	long fail;
	bool reached_success = false;
	for (fail = 0; fail < 100; fail++) {
		struct dir_transaction *tx = NULL;
		int rc;
		put(7, "com.new.candidate");
		capacity_fail_after = fail;
		rc = tosya_dir_rules_prepare(NULL, 0, &tx);
		capacity_fail_after = -1;
		if (!rc) {
			tosya_dir_rules_abort(tx);
			reached_success = true;
		} else {
			CHECK(rc == -ENOMEM, "allocation error propagated");
		}
		CHECK(g_dir_names == old && g_mask_tab_n == old_masks,
		      "failure retains active snapshot");
		CHECK(capacity_live_bytes == live,
		      "candidate allocations fully reclaimed");
		if (reached_success)
			break;
	}
	CHECK(reached_success, "fault injection reaches successful prepare");
	printf("capacity failure_points=%ld rollback_live_bytes=%zu\n", fail,
	       live);
	{
		int error = 0;
		struct dir_index *ix = dir_index_build_budget(
			g_dir_names, &g_pdent[0], 1, &error);
		CHECK(ix == NULL && error == -E2BIG, "index budget refusal");
		CHECK(capacity_live_bytes == live,
		      "budget refusal fully reclaimed");
	}
}

static void group_limit(void)
{
	struct dir_transaction *tx = NULL;
	u32 app, i;
	const struct dir_names *old = g_dir_names;
	for (i = 0; i < 300u; i++) {
		char name[32];
		snprintf(name, sizeof(name), "com.wild.p%u", i);
		put(TOSYA_APP_SPAN, name);
	}
	for (app = 0; app < 500u; app++) {
		char name[32];
		snprintf(name, sizeof(name), "com.app.p%u", app);
		put(app, name);
	}
	CHECK(dir_names_prepare(&tx) == -E2BIG,
	      "wildcard group expansion bounded");
	CHECK(g_dir_names == old, "group failure retains active snapshot");
}

static u64 resident_index_bytes(void)
{
	u64 bytes = 0;
	u32 i;
	for (i = 0; i < g_dir_pool_hwm; i++)
		if (g_dir_pool[i].idx)
			bytes += g_dir_pool[i].idx->bytes;
	return bytes;
}

static int register_budget_parent(struct inode *inode, struct dentry *parent)
{
	int rc;
	down_write(&g_dir_sem);
	mutex_lock(&g_dir_lock);
	rc = dir_guard_add_inode(inode, parent);
	mutex_unlock(&g_dir_lock);
	up_write(&g_dir_sem);
	return rc;
}

static void new_parent_transaction(void)
{
	struct dir_transaction *tx = NULL;
	struct dentry newcomer = g_pdent[0];
	struct dir_index *filler = g_dir_pool[1].idx;
	u32 bytes = filler->bytes;
	const struct dir_names *old_names = g_dir_names;
	const size_t baseline = capacity_live_bytes;
	long fail;
	newcomer.d_inode = &g_parent[NPARENT];
	new_parent = &newcomer;
	filler->bytes += TOSYA_DIR_INDEX_BUDGET - (u32)resident_index_bytes();
	CHECK(register_budget_parent(newcomer.d_inode, &newcomer) != 0,
	      "old full generation cannot register the new parent");
	for (fail = 0; fail < 100; fail++) {
		int rc;
		put(123, "com.replacement");
		capacity_fail_after = fail;
		rc = tosya_dir_rules_prepare(NULL, 0, &tx);
		capacity_fail_after = -1;
		if (!rc)
			tosya_dir_rules_abort(tx);
		else
			CHECK(rc == -ENOMEM,
			      "new-parent allocation error propagated");
		CHECK(dir_guard_count() == NPARENT &&
			      g_dir_names == old_names &&
			      newcomer.d_inode->i_op == &g_orig[NPARENT],
		      "failed or aborted candidate leaves guards and rules unchanged");
		CHECK(capacity_live_bytes == baseline,
		      "new-parent candidate has no leaks");
		if (!rc)
			break;
	}
	CHECK(fail < 100,
	      "new-parent fault sweep reaches successful preparation");
	put(123, "com.replacement");
	CHECK(tosya_dir_rules_prepare(NULL, 0, &tx) == 0,
	      "smaller candidate includes the new parent");
	CHECK(dir_guard_count() == NPARENT,
	      "prepare does not publish new guards");
	filler->bytes = bytes;
	tosya_dir_rules_commit(tx);
	CHECK(dir_guard_count() == NPARENT + 1u,
	      "successful transaction protects every discovered parent");
	CHECK(g_dir_pool[NPARENT].idx && g_dir_pool[NPARENT].idx->nent == 1,
	      "new parent receives the candidate name index");
	newcomer.d_inode = &g_parent[0];
	put(123, "com.replacement");
	CHECK(tosya_dir_rules_prepare(NULL, 0, &tx) == 0,
	      "existing alias prepares");
	tosya_dir_rules_commit(tx);
	CHECK(g_dir_pool[0].idx &&
		      g_dir_pool[0].idx->salt == (unsigned long)&newcomer,
	      "discovered existing alias receives its prepared index");
	new_parent = NULL;
}

static void index_replacement_budget(void)
{
	struct dentry rebound = g_pdent[0], registered = g_pdent[0];
	struct dentry refused = g_pdent[0], newcomer = g_pdent[0];
	struct dir_index *old, *filler;
	u32 one, filler_bytes;
	size_t baseline;
	u64 used;

	/* Empty rules give a fixed index size independent of the parent's address. */
	dir_stage_reset();
	CHECK(dir_names_apply() == 0, "budget fixture publishes empty rules");
	old = g_dir_pool[0].idx;
	filler = g_dir_pool[1].idx;
	one = old->bytes;
	filler_bytes = filler->bytes;
	used = resident_index_bytes();
	CHECK(used < TOSYA_DIR_INDEX_BUDGET, "small fixture fits the budget");
	/*
	 * Model large unaffected parents through their charged bytes. This tests
	 * admission accounting at the production 64 MiB limit without allocating
	 * irrelevant padding. Restore the charge before reclaiming the fixture.
	 */
	filler->bytes += TOSYA_DIR_INDEX_BUDGET - (u32)used;
	CHECK(resident_index_bytes() == TOSYA_DIR_INDEX_BUDGET,
	      "fixture consumes the entire index budget");
	baseline = capacity_live_bytes;

	g_dir_pool[0].pending_salt = (unsigned long)&rebound;
	dir_rebuild_pending();
	CHECK(g_dir_pool[0].idx != old &&
		      g_dir_pool[0].idx->salt == (unsigned long)&rebound,
	      "background replacement with a changed parent fits at the budget limit");
	CHECK(resident_index_bytes() == TOSYA_DIR_INDEX_BUDGET &&
		      capacity_live_bytes == baseline,
	      "background replacement preserves the resident budget and allocation count");

	old = g_dir_pool[0].idx;
	CHECK(register_budget_parent(&g_parent[0], &registered) == 0,
	      "existing parent registration completes");
	CHECK(g_dir_pool[0].idx != old &&
		      g_dir_pool[0].idx->salt == (unsigned long)&registered,
	      "registered replacement with a changed parent fits at the budget limit");
	CHECK(resident_index_bytes() == TOSYA_DIR_INDEX_BUDGET &&
		      capacity_live_bytes == baseline,
	      "registered replacement preserves the resident budget and allocation count");

	/* Replacing one index still refuses a candidate that is one byte over. */
	old = g_dir_pool[0].idx;
	filler->bytes++;
	g_dir_pool[0].pending_salt = (unsigned long)&refused;
	dir_rebuild_pending();
	CHECK(g_dir_pool[0].idx == old && g_dir_pool[0].salt == old->salt &&
		      capacity_live_bytes == baseline,
	      "over-budget replacement keeps the previous index and frees its candidate");
	filler->bytes--;

	/* A genuinely new parent cannot subtract any existing index. */
	newcomer.d_inode = &g_parent[NPARENT];
	CHECK(register_budget_parent(&g_parent[NPARENT], &newcomer) != 0 &&
		      dir_guard_count() == NPARENT,
	      "new parent cannot consume an occupied replacement allowance");
	CHECK(capacity_live_bytes == baseline,
	      "refused new parent leaves no candidate allocations");
	filler->bytes -= one;
	CHECK(register_budget_parent(&g_parent[NPARENT], &newcomer) == 0 &&
		      dir_guard_count() == NPARENT + 1u,
	      "new parent is admitted when its full index fits exactly");
	CHECK(resident_index_bytes() == TOSYA_DIR_INDEX_BUDGET,
	      "new parent charges its complete index to the budget");
	filler->bytes = filler_bytes;
	puts("capacity index replacement and registration budget checked");
}

static void scoped_parent_index(void)
{
	const u32 users[] = { 0, 10, 999 };
	u32 *pairs = calloc(24786u * 2u, sizeof(u32));
	struct inode pkg_ino = { .i_op = &g_orig[0],
				 .i_sb = &g_sb,
				 .i_ino = 5001,
				 .i_mode = S_IFDIR,
				 .i_nlink = 2 };
	struct inode all_ino = { .i_op = &g_orig[0],
				 .i_sb = &g_sb,
				 .i_ino = 5002,
				 .i_mode = S_IFDIR,
				 .i_nlink = 2 };
	struct dentry pkg_d = { .d_inode = &pkg_ino };
	struct dentry all_d = { .d_inode = &all_ino };
	struct dir_parent parents[2] = {
		{ .inode = &pkg_ino,
		  .dentry = &pkg_d,
		  .scope = DIR_SCOPE_PACKAGE },
		{ .inode = &all_ino, .dentry = &all_d, .scope = DIR_SCOPE_ALL },
	};
	struct dir_transaction *tx = NULL;
	struct dir_index *saved_pkg_idx;
	struct qstr q_pkg = { .name = (const unsigned char *)"com.target.p3",
			      .len = 13u };
	struct qstr q_uid = { .name = (const unsigned char *)"uid_11003",
			      .len = 9u };
	const u8 *mb = NULL;
	u32 mh = 0, i, j, u, n = 0;

	dir_stage_reset();
	for (i = 0; i < 102u; i++) {
		for (j = 0; j < 84u; j++) {
			char name[32];
			if ((j + 84u - i % 24u) % 84u < 3u)
				continue;
			snprintf(name, sizeof(name), "com.target.p%u", j);
			CHECK(tosya_dir_name_add(10000u + i, (const u8 *)name,
						 (u32)strlen(name)) == 0,
			      "scoped package pair");
			for (u = 0; u < 3u; u++) {
				pairs[2u * n] = 10000u + i;
				pairs[2u * n + 1u] =
					users[u] * 100000u + 11000u + j;
				n++;
			}
		}
		if (i < 101u)
			put(i, "com.target.system");
	}
	test_collect = parents;
	test_collect_n = 2;
	CHECK(tosya_dir_rules_prepare(pairs, n, &tx) == 0,
	      "scoped report transaction prepares");
	test_collect = NULL;
	test_collect_n = 0;
	tosya_dir_rules_commit(tx);
	CHECK(dir_guard_count() == 2u, "both scoped parents guarded");
	CHECK(g_dir_pool[0].scope == DIR_SCOPE_PACKAGE &&
		      g_dir_pool[1].scope == DIR_SCOPE_ALL,
	      "parent scopes persisted");
	CHECK(g_dir_pool[0].idx != NULL && g_dir_pool[1].idx != NULL,
	      "scoped parent indexes built");
	CHECK(g_dir_pool[0].idx->bytes < g_dir_pool[1].idx->bytes,
	      "package-only index is strictly smaller than full index");
	printf("capacity scoped package_idx_bytes=%u all_idx_bytes=%u\n",
	       g_dir_pool[0].idx->bytes, g_dir_pool[1].idx->bytes);

	g_test_app = 1u; /* caller 10000 (app 0) */
	g_test_fsuid = 10000u;
	q_pkg.hash =
		full_name_hash(&pkg_d, (const char *)q_pkg.name, q_pkg.len);
	q_uid.hash =
		full_name_hash(&pkg_d, (const char *)q_uid.name, q_uid.len);
	CHECK(tosya_dir_walk_last(&pkg_d, &q_pkg, &mb, &mh),
	      "package scope hides package name on fast path");
	CHECK(!tosya_dir_walk_last(&pkg_d, &q_uid, &mb, &mh),
	      "package scope does not hide derived uid name on fast path");

	saved_pkg_idx = g_dir_pool[0].idx;
	g_dir_pool[0].idx = NULL;
	CHECK(tosya_dir_walk_last(&pkg_d, &q_pkg, &mb, &mh),
	      "package scope hides package name on fallback path");
	CHECK(!tosya_dir_walk_last(&pkg_d, &q_uid, &mb, &mh),
	      "package scope does not hide derived uid name on fallback path");
	g_dir_pool[0].idx = saved_pkg_idx;

	q_pkg.hash =
		full_name_hash(&all_d, (const char *)q_pkg.name, q_pkg.len);
	q_uid.hash =
		full_name_hash(&all_d, (const char *)q_uid.name, q_uid.len);
	CHECK(tosya_dir_walk_last(&all_d, &q_pkg, &mb, &mh),
	      "all scope hides package name");
	CHECK(tosya_dir_walk_last(&all_d, &q_uid, &mb, &mh),
	      "all scope hides derived uid name");
	/* Single-threaded test finished reading mask pointers; allow full teardown. */
	g_mask_handed = 0u;
	dir_guard_remove_all();
	free(pairs);
}

static void unprotectable_parent_skipped(void)
{
	struct inode_operations no_lookup = { 0 };
	struct inode bad_ino = { .i_op = &no_lookup,
				 .i_sb = &g_sb,
				 .i_ino = 6001,
				 .i_mode = S_IFDIR,
				 .i_nlink = 2 };
	struct inode good_ino = { .i_op = &g_orig[0],
				  .i_sb = &g_sb,
				  .i_ino = 6002,
				  .i_mode = S_IFDIR,
				  .i_nlink = 2 };
	struct dentry bad_d = { .d_inode = &bad_ino };
	struct dentry good_d = { .d_inode = &good_ino };
	struct dir_parent parents[2] = {
		{ .inode = &bad_ino,
		  .dentry = &bad_d,
		  .scope = DIR_SCOPE_PACKAGE },
		{ .inode = &good_ino,
		  .dentry = &good_d,
		  .scope = DIR_SCOPE_PACKAGE },
	};
	struct dir_transaction *tx = NULL;
	const u32 before = dir_guard_count();

	put(0, "com.skip.ok");
	test_collect = parents;
	test_collect_n = 2;
	CHECK(tosya_dir_rules_prepare(NULL, 0, &tx) == 0,
	      "unprotectable parent does not abort rule transaction");
	test_collect = NULL;
	test_collect_n = 0;
	tosya_dir_rules_commit(tx);
	CHECK(dir_guard_count() == before + 1u,
	      "valid sibling parent still gets protected");
	CHECK(bad_ino.i_op == &no_lookup && good_ino.i_op != &g_orig[0],
	      "unprotectable parent untouched while valid parent guarded");
	dir_guard_remove_all();
}

static void dormant_rebind_commit_race(void)
{
	struct inode race_ino = { .i_op = &g_orig[0],
				  .i_sb = &g_sb,
				  .i_ino = 7001,
				  .i_mode = S_IFDIR,
				  .i_nlink = 2 };
	struct inode calm_ino = { .i_op = &g_orig[1],
				  .i_sb = &g_sb,
				  .i_ino = 7002,
				  .i_mode = S_IFDIR,
				  .i_nlink = 2 };
	struct dentry race_d0 = { .d_inode = &race_ino };
	struct dentry race_d1 = { .d_inode = &race_ino };
	struct dentry calm_d0 = { .d_inode = &calm_ino };
	struct dentry calm_d1 = { .d_inode = &calm_ino };
	struct dir_parent parents[2] = {
		{ .inode = &race_ino,
		  .dentry = &race_d1,
		  .scope = DIR_SCOPE_PACKAGE },
		{ .inode = &calm_ino,
		  .dentry = &calm_d1,
		  .scope = DIR_SCOPE_PACKAGE },
	};
	const u32 pairs[2] = { 10100u, 10200u };
	struct dir_transaction *tx = NULL;
	const struct inode_operations *calm_iop_before;
	const u8 *mb = NULL;
	u32 mh = 0, live = 0, dormant = 0;
	struct qstr q_pkg = { .name = (const u8 *)"com.dormant.pkg",
			      .len = 15 };
	struct qstr q_uid = { .name = (const u8 *)"uid_10200", .len = 9 };

	CHECK(dir_guard_add_inode_scoped(&race_ino, &race_d0, DIR_SCOPE_ALL) ==
		      0,
	      "register race parent with ALL scope");
	CHECK(dir_guard_add_inode_scoped(&calm_ino, &calm_d0,
					 DIR_SCOPE_PACKAGE) == 0,
	      "register calm parent with PACKAGE scope");
	calm_iop_before = calm_ino.i_op;
	tosya_dir_evict_inode(&race_ino);
	tosya_dir_evict_inode(&calm_ino);
	dir_guard_counts(&live, &dormant);
	CHECK(live == 0u && dormant == 2u,
	      "both evicted parents enter DORMANT state");

	dir_stage_reset();
	CHECK(tosya_dir_name_add(10100u, q_pkg.name, q_pkg.len) == 0,
	      "stage package name for dormant rebind test");
	test_collect = parents;
	test_collect_n = 2;
	CHECK(tosya_dir_rules_prepare(pairs, 1, &tx) == 0,
	      "prepare rules while parents are DORMANT");
	test_collect = NULL;
	test_collect_n = 0;

	/* Simulate concurrent d_splice_alias/unlock_new_inode rebind before commit. */
	tosya_dir_rebind_inode(&race_ino);
	dir_guard_counts(&live, &dormant);
	CHECK(live == 1u && dormant == 1u,
	      "concurrent rebind activates one DORMANT guard before commit");

	tosya_dir_rules_commit(tx);
	dir_guard_counts(&live, &dormant);
	CHECK(live == 2u && dormant == 0u,
	      "commit does not double-increment live guard count after rebind race");
	CHECK(calm_ino.i_op == calm_iop_before,
	      "dormant reuse with unchanged orig preserves guard i_op slot");

	g_test_app = 101u; /* caller 10100 (app 100) */
	g_test_fsuid = 10100u;

	q_pkg.hash =
		full_name_hash(&race_d1, (const char *)q_pkg.name, q_pkg.len);
	q_uid.hash =
		full_name_hash(&race_d1, (const char *)q_uid.name, q_uid.len);
	CHECK(tosya_dir_walk_last(&race_d1, &q_pkg, &mb, &mh),
	      "rebound parent hides package name");
	CHECK(tosya_dir_walk_last(&race_d1, &q_uid, &mb, &mh),
	      "rebound parent retains wider ALL scope from dormant slot");

	g_mask_handed = 0u;
	dir_guard_remove_all();
}

static void uid_scope_and_stat_features(void)
{
	struct inode pkg_ino = { .i_op = &g_orig[0],
				 .i_sb = &g_sb,
				 .i_ino = 8001,
				 .i_mode = S_IFDIR,
				 .i_nlink = 2 };
	struct inode uid_ino = { .i_op = &g_orig[0],
				 .i_sb = &g_sb,
				 .i_ino = 8002,
				 .i_mode = S_IFDIR,
				 .i_nlink = 2 };
	struct inode app_ino = { .i_op = &g_orig[1],
				 .i_sb = &g_sb,
				 .i_ino = 8003,
				 .i_mode = S_IFDIR,
				 .i_nlink = 2 };
	struct dentry pkg_d = { .d_inode = &pkg_ino };
	struct dentry uid_d = { .d_inode = &uid_ino };
	struct dir_parent parents[2] = {
		{ .inode = &pkg_ino,
		  .dentry = &pkg_d,
		  .scope = DIR_SCOPE_PACKAGE,
		  .stat_kind = DIR_STAT_USER_DATA },
		{ .inode = &uid_ino,
		  .dentry = &uid_d,
		  .scope = DIR_SCOPE_UID,
		  .stat_kind = DIR_STAT_NONE },
	};
	const u32 pairs[4] = { 10100u, 10200u, 10101u, 10201u };
	struct dir_transaction *tx = NULL;
	struct dir_index *saved_uid_idx;
	struct qstr q_pkg = { .name = (const u8 *)"com.app.one", .len = 11u };
	struct qstr q_ctl = { .name = (const u8 *)"cgroup.procs", .len = 12u };
	struct qstr q_uid = { .name = (const u8 *)"uid_10200", .len = 9u };
	const u8 *mb = NULL;
	u32 mh = 0;

	/* 1. Mixed package + UID rules with DIR_NAME_F_DATA_APP flags. */
	dir_stage_reset();
	/* Caller 10100 (app 100): 2 /data/app + 3 /system (+ wildcard below = 3 app, 6 pkg). */
	CHECK(tosya_dir_name_add_flags(10100u, (const u8 *)"com.app.one", 11u,
				       DIR_NAME_F_DATA_APP) == 0,
	      "stage data_app 1");
	CHECK(tosya_dir_name_add_flags(10100u, (const u8 *)"com.app.two", 11u,
				       DIR_NAME_F_DATA_APP) == 0,
	      "stage data_app 2");
	CHECK(tosya_dir_name_add_flags(10100u, (const u8 *)"com.sys.one", 11u,
				       0u) == 0,
	      "stage sys 1");
	CHECK(tosya_dir_name_add_flags(10100u, (const u8 *)"com.sys.two", 11u,
				       0u) == 0,
	      "stage sys 2");
	CHECK(tosya_dir_name_add_flags(10100u, (const u8 *)"com.sys.three", 13u,
				       0u) == 0,
	      "stage sys 3");
	/* Wildcard (caller 0): 1 /data/app + 1 /system (overlapping com.sys.one). */
	CHECK(tosya_dir_name_add_flags(0u, (const u8 *)"com.app.wild", 12u,
				       DIR_NAME_F_DATA_APP) == 0,
	      "stage wild data_app");
	CHECK(tosya_dir_name_add_flags(0u, (const u8 *)"com.sys.one", 11u,
				       0u) == 0,
	      "stage wild sys overlap");
	/* Caller 10101 (app 101): 1 /data/app + wildcard -> 2 app, 3 pkg. */
	CHECK(tosya_dir_name_add_flags(10101u, (const u8 *)"com.app.other", 13u,
				       DIR_NAME_F_DATA_APP) == 0,
	      "stage caller2 data_app");
	/* Reject invalid flag bit cleanly. */
	CHECK(tosya_dir_name_add_flags(10100u, (const u8 *)"com.bad.flag", 12u,
				       0x2u) == -EINVAL,
	      "invalid name flag rejected");

	test_collect = parents;
	test_collect_n = 2;
	CHECK(tosya_dir_rules_prepare(pairs, 2u, &tx) == 0,
	      "uid-scope + stat transaction prepares");
	test_collect = NULL;
	test_collect_n = 0;
	tosya_dir_rules_commit(tx);

	CHECK(g_dir_pool[0].scope == DIR_SCOPE_PACKAGE &&
		      g_dir_pool[0].stat_kind == DIR_STAT_USER_DATA,
	      "package parent records DIR_STAT_USER_DATA");
	CHECK(g_dir_pool[1].scope == DIR_SCOPE_UID &&
		      g_dir_pool[1].stat_kind == DIR_STAT_NONE,
	      "cgroup parent records DIR_SCOPE_UID and DIR_STAT_NONE");

	/* Per-group O(1) hidden counts. */
	CHECK(dir_caller_hidden_count(100u, true) == 3u &&
		      dir_caller_hidden_count(100u, false) == 6u,
	      "caller 10100 hidden counts merge wildcard without double-counting");
	CHECK(dir_caller_hidden_count(101u, true) == 2u &&
		      dir_caller_hidden_count(101u, false) == 3u,
	      "caller 10101 gets distinct per-group counts");
	CHECK(dir_caller_hidden_count(102u, true) == 1u &&
		      dir_caller_hidden_count(102u, false) == 2u,
	      "unlisted caller inherits wildcard counts");
	CHECK(dir_caller_hidden_count(TOSYA_APP_SPAN, true) == 1u &&
		      dir_caller_hidden_count(TOSYA_APP_SPAN, false) == 2u,
	      "pending isolated caller gets wildcard counts");
	CHECK(dir_caller_hidden_count(POLICY_ID_NONE, true) == 0u &&
		      dir_caller_hidden_count(POLICY_ID_NONE, false) == 0u,
	      "root/untagged caller gets zero hidden counts");

	/* DIR_SCOPE_UID hides uid_10200 only, never package names or cgroup files. */
	g_test_app = 101u; /* caller 10100 (app 100) */
	g_test_fsuid = 10100u;
	q_pkg.hash =
		full_name_hash(&uid_d, (const char *)q_pkg.name, q_pkg.len);
	q_ctl.hash =
		full_name_hash(&uid_d, (const char *)q_ctl.name, q_ctl.len);
	q_uid.hash =
		full_name_hash(&uid_d, (const char *)q_uid.name, q_uid.len);
	CHECK(tosya_dir_walk_last(&uid_d, &q_uid, &mb, &mh),
	      "DIR_SCOPE_UID hides derived uid entry on fast path");
	CHECK(!tosya_dir_walk_last(&uid_d, &q_pkg, &mb, &mh),
	      "DIR_SCOPE_UID does not hide package name on fast path");
	CHECK(!tosya_dir_walk_last(&uid_d, &q_ctl, &mb, &mh),
	      "DIR_SCOPE_UID does not hide cgroup control file");

	saved_uid_idx = g_dir_pool[1].idx;
	g_dir_pool[1].idx = NULL;
	CHECK(tosya_dir_walk_last(&uid_d, &q_uid, &mb, &mh),
	      "DIR_SCOPE_UID hides derived uid entry on fallback path");
	CHECK(!tosya_dir_walk_last(&uid_d, &q_pkg, &mb, &mh),
	      "DIR_SCOPE_UID does not hide package name on fallback path");
	g_dir_pool[1].idx = saved_uid_idx;

	/* 2. Package-only rules (no UID rules): DIR_SCOPE_UID hides nothing. */
	dir_stage_reset();
	CHECK(tosya_dir_name_add_flags(10100u, (const u8 *)"com.app.one", 11u,
				       DIR_NAME_F_DATA_APP) == 0,
	      "stage pkg-only rule");
	CHECK(tosya_dir_rules_prepare(NULL, 0u, &tx) == 0,
	      "pkg-only transaction prepares");
	tosya_dir_rules_commit(tx);
	CHECK(!tosya_dir_walk_last(&uid_d, &q_pkg, &mb, &mh),
	      "DIR_SCOPE_UID hides nothing when only package rules exist");
	CHECK(dir_caller_hidden_count(100u, true) == 1u &&
		      dir_caller_hidden_count(100u, false) == 1u &&
		      dir_caller_hidden_count(101u, true) == 0u,
	      "pkg-only stat counts isolate ruled vs unruled callers");

	/* 3. tosya_stat_adjust() ratio, alignment, inline-dir, and clamp checks. */
	{
		static const u32 hide_cases[] = { 10u, 50u, 100u, 125u };
		size_t k;

		for (k = 0; k < sizeof(hide_cases) / sizeof(hide_cases[0]);
		     k++) {
			u32 nlink = 152u; /* 150 apps */
			u64 size = 24576ull; /* 163.8 B/app */
			u64 blocks = 48ull;
			const u32 vis = 150u - hide_cases[k];

			tosya_stat_adjust(hide_cases[k], &nlink, &size, &blocks,
					  4096u);
			CHECK(nlink == vis + 2u, "stat_adjust subtracts nlink");
			CHECK((size & 4095ull) == 0ull && size >= 4096ull &&
				      size <= 24576ull,
			      "stat_adjust keeps st_size block-aligned");
			CHECK(size / vis >= 80ull && size / vis <= 220ull,
			      "stat_adjust stays inside [80, 220] bytes/app");
			CHECK(blocks * 512ull >= size && blocks <= 48ull &&
				      (blocks & 7ull) == 0ull,
			      "stat_adjust keeps st_blocks consistent");
		}
		/* Rounding tiebreaker: real 100 apps / 20480B, hide 70 -> 30 apps. */
		{
			u32 nlink = 102u;
			u64 size = 20480ull;
			u64 blocks = 40ull;

			tosya_stat_adjust(70u, &nlink, &size, &blocks, 4096u);
			CHECK(nlink == 32u && size == 4096ull && blocks == 8ull,
			      "stat_adjust prefers block multiple inside [80, 220]");
		}
		/* F2FS inline directory (size < blksize): keep inline footprint. */
		{
			u32 nlink = 14u;
			u64 size = 3488ull;
			u64 blocks = 8ull;

			tosya_stat_adjust(5u, &nlink, &size, &blocks, 4096u);
			CHECK(nlink == 9u && size == 3488ull && blocks == 8ull,
			      "stat_adjust preserves F2FS inline dir size/blocks");
		}
		/* F2FS sparse directory (blocks < size/512, observed on real /data/app). */
		{
			u32 nlink = 128u; /* 126 apps */
			u64 size = 20480ull; /* 40 sectors */
			u64 blocks = 32ull; /* sparse: 32 < 40 */

			tosya_stat_adjust(26u, &nlink, &size, &blocks, 4096u);
			CHECK(nlink == 102u && size == 16384ull &&
				      blocks == 24ull,
			      "stat_adjust scales F2FS sparse st_blocks proportionally");
		}
		{
			u32 nlink = 128u;
			u64 size = 20480ull;
			u64 blocks = 32ull;

			tosya_stat_adjust(100u, &nlink, &size, &blocks, 4096u);
			CHECK(nlink == 28u && size == 4096ull && blocks == 8ull,
			      "stat_adjust clamps F2FS sparse dir to 1 block floor");
		}
		/* Hidden >= real_apps clamps to empty directory. */
		{
			u32 nlink = 12u;
			u64 size = 8192ull;
			u64 blocks = 16ull;

			tosya_stat_adjust(50u, &nlink, &size, &blocks, 4096u);
			CHECK(nlink == 2u && size == 4096ull && blocks == 8ull,
			      "stat_adjust clamps over-hide to nlink=2, 1 block");
		}
		/* No-op when hidden == 0 or nlink <= 2. */
		{
			u32 nlink = 2u;
			u64 size = 4096ull;
			u64 blocks = 8ull;

			tosya_stat_adjust(5u, &nlink, &size, &blocks, 4096u);
			CHECK(nlink == 2u && size == 4096ull && blocks == 8ull,
			      "stat_adjust leaves empty directory untouched");
		}
	}

	/* 4. stat_guard lifecycle (outside g_dir_pool, evict -> dormant -> rebind -> forget). */
	down_write(&g_dir_sem);
	mutex_lock(&g_dir_lock);
	CHECK(stat_guard_add_inode(&app_ino) == 0, "stat_guard installs");
	CHECK(stat_guard_add_inode(&app_ino) == 0,
	      "stat_guard registration is idempotent");
	mutex_unlock(&g_dir_lock);
	up_write(&g_dir_sem);
	CHECK(dir_guard_of(&app_ino) == NULL,
	      "stat_guard lives outside g_dir_pool");
	CHECK(stat_guard_of_fast(&app_ino) == &g_stat_pool[0] &&
		      app_ino.i_op == &g_stat_pool[0].iop,
	      "stat_guard installs dedicated i_op");
	tosya_dir_evict_inode(&app_ino);
	CHECK(app_ino.i_op == &g_orig[1] && g_stat_dormant_n == 1u &&
		      g_stat_pool[0].state == DIR_GUARD_DORMANT,
	      "stat_guard evicts to DORMANT and restores orig i_op");
	tosya_dir_rebind_inode(&app_ino);
	CHECK(app_ino.i_op == &g_stat_pool[0].iop && g_stat_dormant_n == 0u &&
		      g_stat_pool[0].state == DIR_GUARD_LIVE,
	      "stat_guard rebinds cleanly on inode reload");
	tosya_dir_evict_inode(&app_ino);
	tosya_dir_forget_super(&g_sb);
	CHECK(g_stat_dormant_n == 0u &&
		      g_stat_pool[0].state == DIR_GUARD_RETIRING,
	      "superblock teardown retires dormant stat_guard");

	g_mask_handed = 0u;
	dir_guard_remove_all();
	puts("capacity uid-scope, stat-counts, stat-adjust, and stat-guard checked");
}

static int test_ci_d_hash(const struct dentry *parent, struct qstr *q)
{
	u64 h = dir_hash_ci(q->name, q->len) ^ (unsigned long)parent;

	q->hash = (u32)(h ^ (h >> 32)) ^ 0x5a5aa5a5u;
	return 0;
}

static void casefold_and_custom_hash(void)
{
	static const struct dentry_operations ci_dops = {
		.d_hash = test_ci_d_hash,
	};
	struct inode fuse_ino = {
		.i_op = &g_orig[0],
		.i_sb = &g_sb,
		.i_ino = 9301u,
		.i_mode = S_IFDIR | 0755u,
		.i_nlink = 2u,
	};
	struct inode f2fs_ino = {
		.i_op = &g_orig[1],
		.i_sb = &g_sb,
		.i_ino = 9302u,
		.i_mode = S_IFDIR | 0755u,
		.i_nlink = 2u,
	};
	struct inode exact_ino = {
		.i_op = &g_orig[2],
		.i_sb = &g_sb,
		.i_ino = 9303u,
		.i_mode = S_IFDIR | 0755u,
		.i_nlink = 2u,
	};
	struct dentry fuse_d = { .d_inode = &fuse_ino };
	struct dentry f2fs_d = {
		.d_inode = &f2fs_ino,
		.d_flags = DCACHE_OP_HASH,
		.d_op = &ci_dops,
	};
	struct dentry exact_d = { .d_inode = &exact_ino };
	struct dir_parent parents[3] = {
		{ .inode = &fuse_ino,
		  .dentry = &fuse_d,
		  .scope = DIR_SCOPE_PACKAGE,
		  .stat_kind = DIR_STAT_NONE,
		  .filter_readdir = 1u },
		{ .inode = &f2fs_ino,
		  .dentry = &f2fs_d,
		  .scope = DIR_SCOPE_PACKAGE,
		  .stat_kind = DIR_STAT_NONE,
		  .filter_readdir = 1u },
		{ .inode = &exact_ino,
		  .dentry = &exact_d,
		  .scope = DIR_SCOPE_PACKAGE,
		  .stat_kind = DIR_STAT_USER_DATA,
		  .filter_readdir = 0u },
	};
	const u32 pairs[2] = { 10100u, 10200u };
	struct dir_transaction *tx = NULL;
	const u8 *mb = NULL;
	u32 mh = 0u;
	struct qstr q_lower = { (const unsigned char *)"com.mixed.app", 13u,
				0u };
	struct qstr q_upper = { (const unsigned char *)"COM.MIXED.APP", 13u,
				0u };
	struct qstr q_orig = { (const unsigned char *)"com.Mixed.App", 13u,
			       0u };
	struct qstr q_uid = { (const unsigned char *)"uid_10200", 9u, 0u };

	dir_guard_remove_all();
	dir_stage_reset();
	CHECK(tosya_dir_name_add_flags(10100u, (const u8 *)"com.Mixed.App", 13u,
				       DIR_NAME_F_DATA_APP) == 0,
	      "stage mixed-case hidden package");
	test_collect = parents;
	test_collect_n = 3;
	CHECK(tosya_dir_rules_prepare(pairs, 1u, &tx) == 0,
	      "casefold transaction prepares");
	test_collect = NULL;
	test_collect_n = 0;
	tosya_dir_rules_commit(tx);

	CHECK(g_dir_pool[0].casefold == 1u && g_dir_pool[0].idx == NULL,
	      "FUSE external storage guard enables casefold and skips idx");
	CHECK(g_dir_pool[1].casefold == 1u && g_dir_pool[1].idx == NULL,
	      "DCACHE_OP_HASH F2FS guard enables casefold and skips idx");
	CHECK(g_dir_pool[2].casefold == 0u && g_dir_pool[2].idx != NULL,
	      "case-sensitive /data/user guard keeps fast-path dir_index");

	/* Caller 10100 (app 100): hidden in all cases on FUSE & F2FS. */
	g_test_app = 101u;
	g_test_fsuid = 10100u;
	CHECK(tosya_dir_walk_last(&fuse_d, &q_lower, &mb, &mh) &&
		      mh == full_name_hash(&fuse_d, (const char *)mb, 13u),
	      "FUSE casefold hides lowercase query with full_name_hash mask");
	CHECK(tosya_dir_walk_last(&fuse_d, &q_upper, &mb, &mh) &&
		      mh == full_name_hash(&fuse_d, (const char *)mb, 13u),
	      "FUSE casefold hides UPPERCASE query");
	CHECK(!tosya_dir_walk_last(&fuse_d, &q_uid, &mb, &mh),
	      "FUSE casefold respects DIR_SCOPE_PACKAGE (ignores uid_10200)");

	{
		struct qstr expected;

		CHECK(tosya_dir_walk_last(&f2fs_d, &q_upper, &mb, &mh),
		      "DCACHE_OP_HASH F2FS hides UPPERCASE query");
		expected.name = mb;
		expected.len = 13u;
		expected.hash = 0u;
		test_ci_d_hash(&f2fs_d, &expected);
		CHECK(mh == expected.hash,
		      "DCACHE_OP_HASH mask_hash uses parent d_op->d_hash");
	}

	/* Case-sensitive /data/user/0 hides exact case only. */
	q_orig.hash = full_name_hash(&exact_d, (const char *)q_orig.name, 13u);
	q_upper.hash =
		full_name_hash(&exact_d, (const char *)q_upper.name, 13u);
	CHECK(tosya_dir_walk_last(&exact_d, &q_orig, &mb, &mh),
	      "case-sensitive parent hides exact package case");
	CHECK(!tosya_dir_walk_last(&exact_d, &q_upper, &mb, &mh),
	      "case-sensitive parent does not match mismatched case");

	/* Unruled caller 10101 sees everything on casefold parents. */
	g_test_app = 102u;
	g_test_fsuid = 10101u;
	CHECK(!tosya_dir_walk_last(&fuse_d, &q_lower, &mb, &mh),
	      "unruled caller bypasses casefold hiding");
	CHECK(!tosya_dir_walk_last(&f2fs_d, &q_upper, &mb, &mh),
	      "unruled caller bypasses DCACHE_OP_HASH hiding");

	g_mask_handed = 0u;
	dir_guard_remove_all();
	puts("capacity casefold and custom d_hash checked");
}

/* Simulate external stacked VFS module (e.g. Kasumi) chaining over Tosya's i_op. */
static const struct inode_operations *g_stacked_next_iop;
static int g_stacked_lookup_calls;

static struct dentry *
stacked_ext_lookup(struct inode *dir, struct dentry *dentry, unsigned int flags)
{
	g_stacked_lookup_calls++;
	if (g_stacked_lookup_calls > 4 || g_stacked_next_iop == NULL ||
	    g_stacked_next_iop->lookup == NULL)
		return ERR_PTR(-ELOOP);
	return g_stacked_next_iop->lookup(dir, dentry, flags);
}

static void fuse_dual_slot_and_splice_rebind(void)
{
	struct inode fuse_old = {
		.i_op = &g_orig[0],
		.i_sb = &g_sb,
		.i_ino = 10349u,
		.i_mode = S_IFDIR | 0755u,
		.i_nlink = 2u,
	};
	struct inode filler = {
		.i_op = &g_orig[1],
		.i_sb = &g_sb,
		.i_ino = 10399u,
		.i_mode = S_IFDIR | 0755u,
		.i_nlink = 2u,
	};
	struct inode fuse_new = {
		.i_op = &g_orig[0],
		.i_sb = &g_sb,
		.i_ino = 10349u,
		.i_mode = S_IFDIR | 0755u,
		.i_nlink = 2u,
	};
	struct inode fuse_splice = {
		.i_op = &g_orig[0],
		.i_sb = &g_sb,
		.i_ino = 0u,
		.i_mode = S_IFDIR | 0755u,
		.i_nlink = 2u,
	};
	struct inode dup_a = {
		.i_op = &g_orig[0],
		.i_sb = &g_sb,
		.i_ino = 10351u,
		.i_mode = S_IFDIR | 0755u,
		.i_nlink = 2u,
	};
	struct inode dup_b = {
		.i_op = &g_orig[0],
		.i_sb = &g_sb,
		.i_ino = 10351u,
		.i_mode = S_IFDIR | 0755u,
		.i_nlink = 2u,
	};
	struct inode dup_rebound = {
		.i_op = &g_orig[0],
		.i_sb = &g_sb,
		.i_ino = 10351u,
		.i_mode = S_IFDIR | 0755u,
		.i_nlink = 2u,
	};
	struct inode_operations foreign_tosya_iop = g_orig[0];
	struct inode rogue = {
		.i_op = &foreign_tosya_iop,
		.i_sb = &g_sb,
		.i_ino = 10401u,
		.i_mode = S_IFDIR | 0755u,
		.i_nlink = 2u,
	};
	struct dentry d_old = { .d_inode = &fuse_old };
	struct dentry d_filler = { .d_inode = &filler };
	struct dentry d_new = { .d_inode = &fuse_new };
	struct dentry d_splice = { .d_inode = &fuse_splice };
	struct dentry d_dup_a = { .d_inode = &dup_a };
	struct dentry d_dup_b = { .d_inode = &dup_b };
	struct dentry d_rogue = { .d_inode = &rogue };
	struct dir_parent parents[2] = {
		{ .inode = &fuse_new,
		  .dentry = &d_new,
		  .scope = DIR_SCOPE_PACKAGE,
		  .stat_kind = DIR_STAT_NONE,
		  .filter_readdir = 1u },
		{ .inode = &rogue,
		  .dentry = &d_rogue,
		  .scope = DIR_SCOPE_PACKAGE,
		  .stat_kind = DIR_STAT_NONE,
		  .filter_readdir = 1u },
	};
	const u32 pairs[2] = { 10391u, 10500u };
	struct dir_transaction *tx = NULL;
	u32 live = 0u, dormant = 0u;
	const u8 *mb = NULL;
	u32 mh = 0u;

	dir_guard_remove_all();
	dir_stage_reset();

	/*
	 * 1. Exact FUSE dual-slot (sb, dev, ino) race:
	 *    - fuse_old (nodeid_1, ino=10349) occupies slot 0 (DIR_SCOPE_ALL).
	 *    - filler occupies slot 1.
	 *    - fuse_new (nodeid_2, same ino=10349 before fuse_old evicts)
	 *      occupies slot 2 (LIVE, fuse_new.i_op == &g_dir_pool[2].iop).
	 *    - fuse_old evicts -> slot 0 becomes DORMANT (ino=10349) while
	 *      slot 2 > 0 remains LIVE on fuse_new.
	 */
	down_write(&g_dir_sem);
	mutex_lock(&g_dir_lock);
	CHECK(dir_guard_add_inode_ex(&fuse_old, &d_old, DIR_SCOPE_ALL,
				     DIR_STAT_NONE, true) == 0,
	      "register initial FUSE Android/data inode in slot 0");
	CHECK(dir_guard_add_inode_ex(&filler, &d_filler, DIR_SCOPE_PACKAGE,
				     DIR_STAT_NONE, false) == 0,
	      "register filler parent in slot 1");
	CHECK(dir_guard_add_inode_ex(&fuse_new, &d_new, DIR_SCOPE_PACKAGE,
				     DIR_STAT_NONE, true) == 0,
	      "register replacement FUSE nodeid inode in slot 2");
	mutex_unlock(&g_dir_lock);
	up_write(&g_dir_sem);

	CHECK(fuse_old.i_op == &g_dir_pool[0].iop &&
		      fuse_new.i_op == &g_dir_pool[2].iop,
	      "distinct FUSE nodeids occupy slots 0 and 2");
	tosya_dir_evict_inode(&fuse_old);
	dir_guard_counts(&live, &dormant);
	CHECK(live == 2u && dormant == 1u &&
		      g_dir_pool[0].state == DIR_GUARD_DORMANT &&
		      g_dir_pool[2].state == DIR_GUARD_LIVE,
	      "evicting older nodeid leaves DORMANT slot 0 < LIVE slot 2");

	/* Prepare + abort must leave both slots and counts untouched. */
	CHECK(tosya_dir_name_add(10391u, (const u8 *)"com.hidden.target",
				 17u) == 0,
	      "stage hidden package for abort check");
	test_collect = parents;
	test_collect_n = 1u;
	CHECK(tosya_dir_rules_prepare(pairs, 1u, &tx) == 0,
	      "prepare rules across DORMANT slot 0 + LIVE slot 2");
	test_collect = NULL;
	test_collect_n = 0u;
	CHECK(g_dir_pool[0].state == DIR_GUARD_DORMANT &&
		      g_dir_pool[2].state == DIR_GUARD_LIVE,
	      "prepare stays read-only on DORMANT and LIVE slots");
	tosya_dir_rules_abort(tx);
	dir_guard_counts(&live, &dormant);
	CHECK(live == 2u && dormant == 1u &&
		      fuse_new.i_op == &g_dir_pool[2].iop &&
		      g_dir_pool[2].orig == &g_orig[0],
	      "aborted transaction leaves dual-slot state unchanged");

	/* Prepare + commit must NOT wrap slot 0 around LIVE slot 2 (and must skip rogue). */
	foreign_tosya_iop.lookup = tosya_iop_lookup;
	CHECK(tosya_dir_name_add(10391u, (const u8 *)"com.hidden.target",
				 17u) == 0,
	      "stage hidden package for commit check");
	test_collect = parents;
	test_collect_n = 2u;
	CHECK(tosya_dir_rules_prepare(pairs, 1u, &tx) == 0,
	      "prepare rules with dual-slot parent and already-wrapped rogue");
	test_collect = NULL;
	test_collect_n = 0u;
	tosya_dir_rules_commit(tx);

	dir_guard_counts(&live, &dormant);
	CHECK(fuse_new.i_op == &g_dir_pool[2].iop &&
		      g_dir_pool[2].orig == &g_orig[0] &&
		      !dir_iop_is_tosya(g_dir_pool[2].orig),
	      "commit keeps LIVE slot 2 and never points orig into g_dir_pool");
	CHECK(g_dir_pool[0].state == DIR_GUARD_RETIRING && live == 2u &&
		      dormant == 0u,
	      "commit retires redundant DORMANT slot 0 sharing (sb, dev, ino)");
	CHECK(g_dir_pool[2].scope == DIR_SCOPE_ALL,
	      "commit preserves wider scope from retired DORMANT slot 0");
	CHECK(rogue.i_op == &foreign_tosya_iop,
	      "already-wrapped rogue inode is skipped without self-wrapping");

	/* Cold lookup of unhidden com.ss.android.ugc.aweme as UID 10391: 1 call, no recursion. */
	g_test_app = 392u; /* caller 10391 (app 391) */
	g_test_fsuid = 10391u;
	{
		static const unsigned char vis_name[] =
			"com.ss.android.ugc.aweme";
		static const unsigned char hid_name[] = "COM.HIDDEN.TARGET";
		struct dentry d_vis = {
			.d_parent = &d_new,
			.d_name = {
				.name = vis_name,
				.len = (u32)sizeof(vis_name) - 1u,
				.hash = full_name_hash(
					&d_new, (const char *)vis_name,
					(unsigned int)sizeof(vis_name) - 1u),
			},
		};
		struct dentry d_hid = {
			.d_parent = &d_new,
			.d_name = {
				.name = hid_name,
				.len = (u32)sizeof(hid_name) - 1u,
			},
		};

		g_orig_calls = 0;
		CHECK(fuse_new.i_op->lookup(&fuse_new, &d_vis, 0) == NULL &&
			      g_orig_calls == 1 && d_vis.d_inode == &g_child,
		      "unhidden lookup delegates once to native orig_lookup without recursion");

		CHECK(tosya_dir_walk_last(&d_new, &d_hid.d_name, &mb, &mh),
		      "casefold walk masks uppercase hidden target");
		d_hid.d_name.name = mb;
		d_hid.d_name.hash = mh;
		g_orig_calls = 0;
		g_d_add_calls = 0;
		CHECK(fuse_new.i_op->lookup(&fuse_new, &d_hid, 0) == NULL &&
			      g_orig_calls == 1 && g_d_add_calls == 1 &&
			      d_hid.d_inode == NULL,
		      "hidden lookup masks cleanly in one call without recursion");
	}

	/* 2. Refresh path (dir_guard_add_inode_ex) on dual-slot + self-wrap rejection. */
	down_write(&g_dir_sem);
	mutex_lock(&g_dir_lock);
	CHECK(dir_guard_add_inode_ex(&rogue, &d_rogue, DIR_SCOPE_PACKAGE,
				     DIR_STAT_NONE, false) == -EOPNOTSUPP,
	      "dir_guard_add_inode_ex rejects already-wrapped Tosya i_op");
	g_dir_pool[0].state = DIR_GUARD_FREE;
	CHECK(dir_guard_add_inode_ex(&fuse_old, &d_old, DIR_SCOPE_ALL,
				     DIR_STAT_NONE, true) == 0,
	      "re-populate slot 0 for refresh dual-slot check");
	tosya_dir_evict_inode(&fuse_old);
	dir_guard_counts(&live, &dormant);
	CHECK(dormant == 1u && g_dir_pool[0].state == DIR_GUARD_DORMANT,
	      "slot 0 DORMANT again alongside LIVE slot 2");
	CHECK(dir_guard_add_inode_ex(&fuse_new, &d_new, DIR_SCOPE_PACKAGE,
				     DIR_STAT_NONE, true) == 0,
	      "refresh on LIVE slot 2 succeeds with DORMANT slot 0 present");
	mutex_unlock(&g_dir_lock);
	up_write(&g_dir_sem);
	dir_guard_counts(&live, &dormant);
	CHECK(fuse_new.i_op == &g_dir_pool[2].iop &&
		      g_dir_pool[2].orig == &g_orig[0] &&
		      g_dir_pool[0].state == DIR_GUARD_RETIRING &&
		      dormant == 0u,
	      "refresh retires redundant DORMANT slot 0 without wrapping LIVE slot 2");

	/* 3. FUSE i_ino == 0 at unlock_new_inode -> i_ino = 10349 at d_splice_alias rebind. */
	tosya_dir_evict_inode(&fuse_new);
	dir_guard_counts(&live, &dormant);
	CHECK(live == 1u && dormant == 1u &&
		      g_dir_pool[2].state == DIR_GUARD_DORMANT,
	      "evicted FUSE guard enters DORMANT in slot 2");
	tosya_dir_rebind_inode(&fuse_splice);
	dir_guard_counts(&live, &dormant);
	CHECK(fuse_splice.i_op == &g_orig[0] && dormant == 1u,
	      "unlock_new_inode with FUSE i_ino==0 leaves DORMANT guard waiting");
	fuse_splice.i_ino = 10349u;
	tosya_dir_rebind_inode(&fuse_splice);
	dir_guard_counts(&live, &dormant);
	CHECK(fuse_splice.i_op == &g_dir_pool[2].iop &&
		      g_dir_pool[2].orig == &g_orig[0] && live == 2u &&
		      dormant == 0u,
	      "d_splice_alias after fuse_change_attributes rebinds DORMANT guard");
	/* Idempotent second rebind call must never self-wrap. */
	tosya_dir_rebind_inode(&fuse_splice);
	CHECK(fuse_splice.i_op == &g_dir_pool[2].iop &&
		      g_dir_pool[2].orig == &g_orig[0],
	      "repeated rebind on LIVE inode is a no-op");
	(void)d_splice;

	/* 4. Two DORMANT slots sharing (sb, dev, ino) collapse to one on rebind. */
	g_dir_pool[0].state = DIR_GUARD_FREE;
	down_write(&g_dir_sem);
	mutex_lock(&g_dir_lock);
	CHECK(dir_guard_add_inode_ex(&dup_a, &d_dup_a, DIR_SCOPE_ALL,
				     DIR_STAT_NONE, false) == 0 &&
		      dir_guard_add_inode_ex(&dup_b, &d_dup_b,
					     DIR_SCOPE_PACKAGE, DIR_STAT_NONE,
					     true) == 0,
	      "register two distinct FUSE nodeids sharing ino=10351");
	mutex_unlock(&g_dir_lock);
	up_write(&g_dir_sem);
	tosya_dir_evict_inode(&dup_a);
	tosya_dir_evict_inode(&dup_b);
	dir_guard_counts(&live, &dormant);
	CHECK(dormant == 2u, "both evicted nodeids enter DORMANT");
	tosya_dir_rebind_inode(&dup_rebound);
	dir_guard_counts(&live, &dormant);
	CHECK(dormant == 0u && dup_rebound.i_op == &g_dir_pool[0].iop &&
		      g_dir_pool[0].orig == &g_orig[0] &&
		      g_dir_pool[0].scope == DIR_SCOPE_ALL &&
		      g_dir_pool[0].filter_readdir == 1u &&
		      g_dir_pool[3].state == DIR_GUARD_RETIRING,
	      "rebind merges attributes and retires duplicate DORMANT slot");

	/* 5. Fail-closed recursion breaker if g->orig ever pointed to tosya_iop_lookup. */
	{
		static const unsigned char probe_name[] = "com.probe.breaker";
		struct dentry d_probe = {
			.d_parent = &d_new,
			.d_name = {
				.name = probe_name,
				.len = (u32)sizeof(probe_name) - 1u,
				.hash = full_name_hash(
					&d_new, (const char *)probe_name,
					(unsigned int)sizeof(probe_name) - 1u),
			},
		};
		const struct inode_operations *saved_orig = g_dir_pool[2].orig;
		struct dentry *res;

		g_dir_pool[2].orig = &g_dir_pool[0].iop;
		g_orig_calls = 0;
		res = fuse_splice.i_op->lookup(&fuse_splice, &d_probe, 0);
		g_dir_pool[2].orig = saved_orig;
		CHECK(IS_ERR(res) && PTR_ERR(res) == -EOPNOTSUPP &&
			      g_orig_calls == 0,
		      "tosya_iop_lookup breaks hypothetical self-call in 1 frame");
	}

	/*
	 * 6. Android FUSE-BPF behaviors & Kasumi coexistence / AID_MEDIA_RW:
	 *    (a) fuse_iget_backing() leaves i_ino == 0 at d_splice_alias() and
	 *        only assigns i_ino = 106503 later on stat(); dentry-path rebind
	 *        distinguishes 0/Android/media from 0/Android/obb without
	 *        aliasing i_ino == 0 or allocating a duplicate slot.
	 *    (b) fuse_iget_backing() calls fuse_init_dir() on cached LIVE inodes
	 *        when only the dentry missed, resetting inode->i_op back to
	 *        g->orig on FUSE_SUPER_MAGIC; d_splice_alias restores &g->iop.
	 *    (c) An external module (such as Kasumi) wrapping inode->i_op on top
	 *        of a LIVE Tosya guard is preserved across rebind, add_inode_ex,
	 *        rules_commit, and evict without creating an A <-> B cycle.
	 *    (d) AID_MEDIA_RW (1023) exempts storage daemons strictly on
	 *        external-storage parents (filter_readdir != 0) while preserving
	 *        hiding on internal /data/user parents (filter_readdir == 0).
	 */
	dir_guard_remove_all();
	{
		struct super_block fuse_sb = {
			.s_dev = 0x7700u,
			.s_magic = FUSE_SUPER_MAGIC,
		};
		struct dentry d_root = {
			.d_name = { (const u8 *)"/", 1u, 0u },
		};
		struct dentry d_u0 = {
			.d_name = { (const u8 *)"0", 1u, 0u },
			.d_parent = &d_root,
		};
		struct dentry d_android = {
			.d_name = { (const u8 *)"Android", 7u, 0u },
			.d_parent = &d_u0,
		};
		struct inode bpf_media_1 = {
			.i_op = &g_orig[0],
			.i_sb = &fuse_sb,
			.i_ino = 0u,
			.i_mode = S_IFDIR | 0755u,
			.i_nlink = 2u,
		};
		struct inode bpf_obb_1 = {
			.i_op = &g_orig[0],
			.i_sb = &fuse_sb,
			.i_ino = 0u,
			.i_mode = S_IFDIR | 0755u,
			.i_nlink = 2u,
		};
		struct inode bpf_media_2 = {
			.i_op = &g_orig[0],
			.i_sb = &fuse_sb,
			.i_ino = 0u,
			.i_mode = S_IFDIR | 0755u,
			.i_nlink = 2u,
		};
		struct inode internal_user0 = {
			.i_op = &g_orig[0],
			.i_sb = &g_sb,
			.i_ino = 9001u,
			.i_mode = S_IFDIR | 0755u,
			.i_nlink = 2u,
		};
		struct dentry d_media = {
			.d_name = { (const u8 *)"media", 5u, 0u },
			.d_inode = &bpf_media_1,
			.d_parent = &d_android,
		};
		struct dentry d_obb = {
			.d_name = { (const u8 *)"obb", 3u, 0u },
			.d_inode = &bpf_obb_1,
			.d_parent = &d_android,
		};
		struct dentry d_media_cold = {
			.d_name = { (const u8 *)"media", 5u, 0u },
			.d_inode = &bpf_media_2,
			.d_parent = &d_android,
		};
		struct dentry d_user0 = {
			.d_name = { (const u8 *)"0", 1u, 0u },
			.d_inode = &internal_user0,
			.d_parent = &d_root,
		};

		d_root.d_parent = &d_root;
		down_write(&g_dir_sem);
		mutex_lock(&g_dir_lock);
		CHECK(dir_guard_add_inode_ex(&bpf_obb_1, &d_obb,
					     DIR_SCOPE_PACKAGE, DIR_STAT_NONE,
					     true) == 0 &&
			      dir_guard_add_inode_ex(
				      &bpf_media_1, &d_media, DIR_SCOPE_ALL,
				      DIR_STAT_NONE, true) == 0 &&
			      dir_guard_add_inode_ex(&internal_user0, &d_user0,
						     DIR_SCOPE_PACKAGE,
						     DIR_STAT_USER_DATA,
						     false) == 0,
		      "register FUSE-BPF Android/{obb,media} and internal /data/user/0");
		mutex_unlock(&g_dir_lock);
		up_write(&g_dir_sem);

		/* stat() later populates media i_ino=106503; then both FUSE dirs evict. */
		bpf_media_1.i_ino = 106503u;
		tosya_dir_evict_inode(&bpf_obb_1);
		tosya_dir_evict_inode(&bpf_media_1);
		dir_guard_counts(&live, &dormant);
		CHECK(live == 1u && dormant == 2u &&
			      g_dir_pool[1].ino == 106503u,
		      "eviction refreshes FUSE-BPF media i_ino and retains both DORMANT guards");

		/* unlock_new_inode(i_ino==0) without dentry must NOT alias Android/obb (slot 0, ino==0). */
		tosya_dir_rebind_inode(&bpf_media_2);
		dir_guard_counts(&live, &dormant);
		CHECK(live == 1u && dormant == 2u &&
			      bpf_media_2.i_op == &g_orig[0],
		      "unlock_new_inode(i_ino==0) never cross-binds distinct FUSE-BPF directories");

		/* d_splice_alias(bpf_media_2, d_media_cold) matches 0/Android/media (slot 1) despite i_ino==0! */
		tosya_dir_rebind_dentry(&bpf_media_2, &d_media_cold);
		dir_guard_counts(&live, &dormant);
		CHECK(live == 2u && dormant == 1u &&
			      bpf_media_2.i_op == &g_dir_pool[1].iop &&
			      g_dir_pool[1].scope == DIR_SCOPE_ALL &&
			      g_dir_pool[0].state == DIR_GUARD_DORMANT,
		      "d_splice_alias dentry-path rebind selects Android/media slot 1 even when i_ino==0");

		/* Simulate fuse_iget_backing -> fuse_init_dir resetting i_op on cached LIVE bpf_media_2. */
		bpf_media_2.i_op = &g_orig[0];
		tosya_dir_rebind_dentry(&bpf_media_2, &d_media_cold);
		CHECK(bpf_media_2.i_op == &g_dir_pool[1].iop &&
			      g_dir_pool[1].orig == &g_orig[0],
		      "d_splice_alias restores LIVE FUSE-BPF guard i_op after fuse_init_dir reset");

		/* (c) External stacked VFS module (e.g. Kasumi) chaining over Tosya's LIVE i_op. */
		{
			struct inode_operations ext_iop = g_orig[0];
			static const unsigned char ext_name[] =
				"com.stacked.visible";
			struct dentry d_ext = {
				.d_parent = &d_media_cold,
				.d_name = {
					.name = ext_name,
					.len = (u32)sizeof(ext_name) - 1u,
					.hash = full_name_hash(
						&d_media_cold,
						(const char *)ext_name,
						(unsigned int)sizeof(ext_name) -
							1u),
				},
			};
			struct dir_transaction *tx = NULL;
			struct dentry *lres;

			g_stacked_next_iop = bpf_media_2.i_op;
			ext_iop.lookup = stacked_ext_lookup;
			bpf_media_2.i_op = &ext_iop;

			/* Rebind, add_inode_ex, and rules_commit must NOT wrap over ext_iop. */
			tosya_dir_rebind_dentry(&bpf_media_2, &d_media_cold);
			down_write(&g_dir_sem);
			mutex_lock(&g_dir_lock);
			CHECK(dir_guard_add_inode_ex(
				      &bpf_media_2, &d_media_cold,
				      DIR_SCOPE_ALL, DIR_STAT_NONE, true) == 0,
			      "add_inode_ex succeeds without stealing stacked external i_op");
			mutex_unlock(&g_dir_lock);
			up_write(&g_dir_sem);

			CHECK(tosya_dir_name_add(10007u,
						 (const u8 *)"com.hma.hidden",
						 14u) == 0 &&
				      tosya_dir_rules_prepare(NULL, 0u, &tx) ==
					      0,
			      "prepare rules while external i_op sits above LIVE guard");
			tosya_dir_rules_commit(tx);
			CHECK(bpf_media_2.i_op == &ext_iop &&
				      g_dir_pool[1].orig == &g_orig[0],
			      "rebind/add/commit preserve external stacked i_op without cycle");

			g_stacked_lookup_calls = 0;
			g_orig_calls = 0;
			lres = bpf_media_2.i_op->lookup(&bpf_media_2, &d_ext,
							0u);
			CHECK(!IS_ERR(lres) && g_stacked_lookup_calls == 1 &&
				      g_orig_calls == 1,
			      "stacked external lookup chains once through Tosya into native fs");

			/* (d) AID_MEDIA_RW (1023) exempts storage parent, NOT internal /data/user/0. */
			{
				static const unsigned char hname[] =
					"com.hma.hidden";
				static const unsigned char mname[] =
					"~syntacticmask";
				struct qstr qh = {
					.name = hname,
					.len = (u32)sizeof(hname) - 1u,
					.hash = full_name_hash(
						&d_user0, (const char *)hname,
						(unsigned int)sizeof(hname) -
							1u),
				};
				struct dentry d_wr_ext = {
					.d_parent = &d_media_cold,
					.d_name = {
						.name = hname,
						.len = (u32)sizeof(hname) - 1u,
					},
				};
				struct dentry d_wr_mask = {
					.d_parent = &d_media_cold,
					.d_name = {
						.name = mname,
						.len = (u32)sizeof(mname) - 1u,
					},
				};
				struct dentry d_wr_int = {
					.d_parent = &d_user0,
					.d_name = qh,
				};
				const u8 *mb = NULL;
				u32 mh = 0u;

				/* Restore Tosya i_op on bpf_media_2 to exercise fast walk & rename guard. */
				bpf_media_2.i_op = &g_dir_pool[1].iop;
				g_test_app = 7u + 1u; /* caller 10007 */
				g_test_media_rw = false;
				CHECK(tosya_dir_walk_last(&d_media_cold, &qh,
							  &mb, &mh) &&
					      tosya_dir_walk_last(&d_user0, &qh,
								  &mb, &mh),
				      "normal ruled app without GID 1023 is hidden on both storage and /data/user/0");

				g_test_media_rw = true;
				CHECK(!tosya_dir_walk_last(&d_media_cold, &qh,
							   &mb, &mh) &&
					      !tosya_dir_rename_forbidden(
						      &d_wr_ext, &d_wr_ext),
				      "AID_MEDIA_RW (1023) storage daemon sees and mutates real external storage dirs");
				CHECK(tosya_dir_rename_forbidden(&d_wr_mask,
								 &d_wr_mask),
				      "syntactic mask names (~...) stay write-blocked even for AID_MEDIA_RW");
				CHECK(tosya_dir_walk_last(&d_user0, &qh, &mb,
							  &mh) &&
					      tosya_dir_rename_forbidden(
						      &d_wr_int, &d_wr_int),
				      "AID_MEDIA_RW (1023) does NOT grant global exemption on internal /data/user/0");
				g_test_media_rw = false;
				g_test_app = 0u;
			}

			/* Evicting while stacked external i_op is still installed must not clobber &ext_iop. */
			bpf_media_2.i_op = &ext_iop;
			tosya_dir_evict_inode(&bpf_media_2);
			CHECK(bpf_media_2.i_op == &ext_iop,
			      "cmpxchg eviction leaves stacked external i_op intact");
			bpf_media_2.i_op = &g_orig[0];
			g_stacked_next_iop = NULL;
		}
		dir_guard_remove_all();
	}

	g_mask_handed = 0u;
	dir_guard_remove_all();
	puts("capacity FUSE dual-slot race, d_splice_alias rebind, and recursion breaker checked");
}

int main(void)
{
	setup_parents();
	CHECK(register_all() == 0, "parents registered");
	report_fixture();
	report_fixture();
	boundaries();
	failures();
	group_limit();
	new_parent_transaction();
	dir_guard_remove_all();
	setup_parents();
	CHECK(register_all() == 0, "parents registered for replacement tests");
	index_replacement_budget();
	dir_guard_remove_all();
	scoped_parent_index();
	unprotectable_parent_skipped();
	dormant_rebind_commit_race();
	uid_scope_and_stat_features();
	casefold_and_custom_hash();
	fuse_dual_slot_and_splice_rebind();
	dir_guard_remove_all();
	CHECK(capacity_live_bytes == 0, "all test allocations released");
	puts(g_fail ? "FAIL capacity" : "PASS capacity");
	return g_fail != 0;
}
