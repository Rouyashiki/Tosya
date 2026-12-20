/* Functional tests for unpublished policy ownership and allocation failures. */
#include <assert.h>
#include <stdlib.h>
#include <stdio.h>

static size_t allocation_count, live_allocations;
static size_t fail_allocation;
static void *test_calloc(size_t n, size_t size)
{
	void *p;
	if (++allocation_count == fail_allocation)
		return NULL;
	p = calloc(n, size);
	if (p)
		live_allocations++;
	return p;
}
static void *test_malloc(size_t size)
{
	void *p;
	if (++allocation_count == fail_allocation)
		return NULL;
	p = malloc(size);
	if (p)
		live_allocations++;
	return p;
}
static void test_free(void *p)
{
	if (p) {
		assert(live_allocations != 0);
		live_allocations--;
	}
	free(p);
}
#define calloc test_calloc
#define malloc test_malloc
#define free test_free
#include "policy.c"
#include "policy_build.c"
#include "tag.c"
#undef calloc
#undef malloc
#undef free

struct static_key_false tosya_debug_key;

static void check_failure_sites(const u32 *pairs, u32 n)
{
	const u32 baseline[] = { 10123, 10456 };
	struct policy *candidate;
	size_t sites, i, baseline_live;

	policy_init();
	assert(policy_apply(baseline, 1) == 0);
	policy_build_free();
	baseline_live = live_allocations;
	allocation_count = 0;
	assert(policy_prepare(pairs, n, &candidate) == 0);
	sites = allocation_count;
	assert(policy_lookup_as(10123, 10456));
	policy_abort(candidate);
	policy_build_free();
	assert(live_allocations == baseline_live);

	for (i = 1; i <= sites; i++) {
		allocation_count = 0;
		fail_allocation = i;
		candidate = NULL;
		assert(policy_prepare(pairs, n, &candidate) == -ENOMEM);
		assert(candidate == NULL);
		assert(policy_lookup_as(10123, 10456));
		fail_allocation = 0;
		policy_build_free();
		assert(live_allocations == baseline_live);
	}
	assert(policy_prepare(pairs, n, &candidate) == 0);
	assert(policy_lookup_as(10123, 10456));
	policy_commit(candidate);
	assert(!policy_lookup_as(10123, 10456));
	assert(policy_lookup_as(pairs[0], pairs[1]));
	policy_free();
	assert(live_allocations == 0);
	printf("PASS policy rollback at %zu allocation sites\n", sites);
}

static void check_system_uid_targets(void)
{
	const u32 mixed[] = { 10123u, 999u, 10123u, 10350u };
	const u32 system_only[] = { 10123u, 999u, 0u, 1000u };
	struct policy *candidate;

	assert(policy_prepare(mixed, 2u, &candidate) == 0);
	assert(candidate->npairs == 1u);
	assert(policy_lookup_snapshot(candidate, 10123u, 10350u));
	assert(!policy_lookup_snapshot(candidate, 10123u, 999u));
	policy_commit(candidate);
	assert(policy_prepare(system_only, 2u, &candidate) == 0);
	assert(candidate == &g_policy_empty);
	assert(policy_lookup_as(10123u, 10350u));
	policy_abort(candidate);
	assert(policy_lookup_as(10123u, 10350u));
	assert(policy_prepare(system_only, 2u, &candidate) == 0);
	policy_commit(candidate);
	assert(!policy_lookup_as(10123u, 10350u));
	policy_free();
	assert(live_allocations == 0);
	puts("PASS low UID targets remain available for directory derivation");
}

int main(void)
{
	u32 pairs[200];
	struct policy *candidate;
	const u32 invalid[] = { 1000, 10456 };
	const u32 wild[] = { 0, 10457 };
	u32 i;

	for (i = 0; i < 100; i++) {
		pairs[2 * i] = 11000 + i;
		pairs[2 * i + 1] = 12000 + i;
	}
	check_failure_sites(pairs, 1);
	check_failure_sites(pairs, 100);
	check_system_uid_targets();
	assert(policy_prepare(NULL, 0, &candidate) == 0);
	policy_abort(candidate);
	assert(policy_prepare(NULL, POLICY_MAX_PAIRS + 1u, &candidate) ==
	       -E2BIG);
	assert(candidate == NULL);
	assert(policy_prepare(NULL, 1, &candidate) == -EINVAL);
	assert(policy_prepare(invalid, 1, &candidate) == -EINVAL);
	assert(policy_prepare(wild, 1, &candidate) == 0);
	assert(policy_lookup_snapshot(candidate, 0, 10457));
	assert(!policy_lookup_as(10123, 10457));
	policy_commit(candidate);
	assert(policy_lookup_as(10123, 10457));
	assert(policy_prepare(NULL, 0, &candidate) == 0);
	policy_commit(candidate);
	assert(!policy_lookup_as(10123, 10457));
	policy_free();
	assert(live_allocations == 0);
	puts("PASS policy prepare, abort, commit, wildcard and empty candidate");
	return 0;
}
