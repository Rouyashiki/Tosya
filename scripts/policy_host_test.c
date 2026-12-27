/* Host test: compile the real policy.c against the scripts/hosttest shims and
 * check that the table reproduces its own policy exactly, at small and large
 * scale.
 */
#include "policy.c"
#include <stdlib.h>
#include <stdio.h>

/*
 * Simulate a fragmented page allocator: direct high-order allocations fail,
 * while kv* helpers stay available through their vmalloc fallback.
 */
#define kcalloc(n, sz, flags) \
	((n) && (sz) > (64u * 1024u) / (n) ? NULL : calloc((n), (sz)))
#define kmalloc_array(n, sz, flags) \
	((n) && (sz) > (64u * 1024u) / (n) ? NULL : calloc((n), (sz)))

#include "policy_build.c"
#include "tag.c" /* the tag record moved out of policy.c; this test covers both */

// the host never logs anything, but the key has to exist for the linker
struct static_key_false tosya_debug_key;

// the host has no isolated windows to close

static u32 g_fail;
static u32 t_pairs[400 * 200 * 2];
static u32 t_np;
static u32 t_callers[400];
static u32 t_nc;

static int is_cfg(u32 c, u32 t)
{
	u32 k;

	for (k = 0; k < t_np; k += 2)
		if (t_pairs[k] == c && t_pairs[k + 1] == t)
			return 1;
	return 0;
}

static void check_sweep(const char *tag, u32 *pairs, u32 np, u32 *callers,
			u32 nc, u32 tlo, u32 thi)
{
	u32 i, j, unhidden = 0, fp = 0, cells = 0;

	policy_init();
	policy_apply(pairs, np / 2);
	for (i = 0; i < np; i += 2)
		if (pairs[i] &&
		    !policy_lookup_as((uid_t)pairs[i], (uid_t)pairs[i + 1]))
			unhidden++;
	for (i = 0; i < nc; i++) {
		for (j = tlo; j <= thi; j++) {
			int cfg = 0;
			u32 k2;

			for (k2 = 0; k2 < np; k2 += 2)
				if (pairs[k2] == callers[i] &&
				    pairs[k2 + 1] == j)
					cfg = 1;
			cells++;
			if (!cfg &&
			    policy_lookup_as((uid_t)callers[i], (uid_t)j))
				fp++;
		}
	}
	printf("%-22s pairs=%-5u callers=%-4u cells=%-7u unhidden=%u "
	       "false_positive=%u\n",
	       tag, np / 2, nc, cells, unhidden, fp);
	if (unhidden || fp)
		g_fail = 1;
}

/*
 * The identity the hot path uses is the tag, and the tag is written from the app
 * id inside the uid: a user id is the high part of a uid, so an app of a secondary
 * user (100000 + app) must be named like any other -- read as a whole number it is
 * past TOSYA_ISOLATED_START and would never be tagged at all, which is a user whose
 * apps are hidden by nothing. A caller==0 pair hides the target from every caller,
 * including one that has no rules of its own.
 */
static void check_tag_path(void)
{
	static u32 pairs[] = { 10123, 10456, 110123, 110456 };
	static u32 wild[] = { 0, 10456 };
	u32 tag, hidden;

	policy_init();
	policy_apply(pairs, 2);

	fake_current.thread_info.flags = 0;
	tosya_tag_adopt(0, 10123);
	tag = tosya_tag_app();
	hidden = policy_query(10456);
	printf("%-22s tag=%-4u hidden=%u\n", "tag: owner", tag, hidden);
	if (tag != 124 || !hidden)
		g_fail = 1;

	fake_current.thread_info.flags = 0;
	tosya_tag_adopt(0, 110123);
	tag = tosya_tag_app();
	hidden = policy_query(110456);
	printf("%-22s tag=%-4u hidden=%u\n", "tag: secondary user", tag,
	       hidden);
	if (tag != 124 || !hidden)
		g_fail = 1;

	/* A system uid of a secondary user (100000 + 1000) is not an app, and an
	 * isolated uid is not one either. */
	fake_current.thread_info.flags = 0;
	tosya_tag_adopt(0, 101000);
	if (tosya_tag_app() != 0) {
		printf("%-22s tagged as an app\n", "tag: user system uid");
		g_fail = 1;
	}
	fake_current.thread_info.flags = 0;
	tosya_tag_adopt(0, 90042);
	if (tosya_tag_app() != 0) {
		printf("%-22s tagged as an app\n", "tag: isolated uid");
		g_fail = 1;
	}

	/* The two other ranges the framework derives from an app uid: an sdk
	 * sandbox process (20000..29999) and a private compute core process
	 * (30000..39999) belong to the app whose id sits one or two spans below. */
	fake_current.thread_info.flags = 0;
	tosya_tag_adopt(0, 20042);
	tag = tosya_tag_app();
	if (tag != 43) {
		printf("%-22s tag=%u want 43\n", "tag: sdk sandbox uid", tag);
		g_fail = 1;
	}
	fake_current.thread_info.flags = 0;
	tosya_tag_adopt(0, 30042);
	tag = tosya_tag_app();
	if (tag != 43) {
		printf("%-22s tag=%u want 43\n", "tag: pcc uid", tag);
		g_fail = 1;
	}
	/* 40000 is past every range that stands for an app. */
	fake_current.thread_info.flags = 0;
	tosya_tag_adopt(0, 40042);
	if (tosya_tag_app() != 0) {
		printf("%-22s tagged as an app\n",
		       "tag: replacement uid range");
		g_fail = 1;
	}

	policy_apply(wild, 1);
	fake_current.thread_info.flags = 0;
	tosya_tag_adopt(0, 10376);
	tag = tosya_tag_app();
	hidden = policy_query(10456);
	printf("%-22s tag=%-4u hidden=%u\n", "tag: wildcard caller", tag,
	       hidden);
	if (tag != 377 || !hidden || policy_query(10457))
		g_fail = 1;

	/* Targets below POLICY_APP_ID_MIN and caller's own app UID (across users)
	 * must always evaluate to 0 through the uniform ruled query path. */
	if (policy_query(0) || policy_query(1000) || policy_query(8998) ||
	    policy_query(9999)) {
		printf("%-22s low uid hidden\n", "query: low uids");
		g_fail = 1;
	}
	{
		static u32 self_wild[] = { 0, 10376, 0, 110376 };

		policy_apply(self_wild, 2);
		if (policy_query(10376) || policy_query(110376)) {
			printf("%-22s self uid hidden\n", "query: self uid");
			g_fail = 1;
		}
	}

	/* Pending isolated child applies wildcard rules only to >= 10000. */
	policy_apply(wild, 1);
	fake_current.thread_info.flags = TOSYA_TAG_PENDING;
	if (!policy_query(10456) || policy_query(0) || policy_query(9999) ||
	    policy_query(10457)) {
		printf("%-22s bad pending query\n", "query: pending");
		g_fail = 1;
	}

	fake_current.thread_info.flags = 0;
}

static void check_tag_prime(void)
{
	struct cred c_root = { .fsuid = 0 };
	struct cred c_sys = { .fsuid = 1000 };
	struct cred c_u1_sys = { .fsuid = 101000 };
	struct cred c_iso = { .fsuid = 90042 };
	struct cred c_high = { .fsuid = 40042 };
	struct cred c_app = { .fsuid = 10123 };
	struct cred c_u1_app = { .fsuid = 110123 };
	struct cred c_sdk = { .fsuid = 20042 };
	struct cred c_pcc = { .fsuid = 30042 };
	struct task_struct t_null = { 0 };
	struct task_struct t_root = { .thread_info.flags = 0x55UL,
				      .real_cred = &c_root };
	struct task_struct t_sys = { .real_cred = &c_sys };
	struct task_struct t_u1_sys = { .real_cred = &c_u1_sys };
	struct task_struct t_iso = { .real_cred = &c_iso };
	struct task_struct t_high = { .real_cred = &c_high };
	struct task_struct t_app = { .real_cred = &c_app };
	struct task_struct t_app_worker = { .thread_info.flags = 0x105UL,
					    .real_cred = &c_app };
	struct task_struct t_u1_app = { .real_cred = &c_u1_app };
	struct task_struct t_sdk = { .real_cred = &c_sdk };
	struct task_struct t_pcc = { .real_cred = &c_pcc };
	struct task_struct t_kept = {
		.thread_info.flags = TOSYA_TAG_SET(77u),
		.real_cred = &c_app,
	};
	bool ok;

	t_null.next_task = &t_root;
	t_root.next_task = &t_sys;
	t_sys.next_task = &t_u1_sys;
	t_u1_sys.next_task = &t_iso;
	t_iso.next_task = &t_high;
	t_high.next_task = &t_app;
	t_app.next_thread = &t_app_worker;
	t_app.next_task = &t_u1_app;
	t_u1_app.next_task = &t_sdk;
	t_sdk.next_task = &t_pcc;
	t_pcc.next_task = &t_kept;

	fake_tasks = &t_null;
	tosya_tag_prime();
	fake_tasks = nullptr;

	ok = tosya_ti_tag(&t_null) == 0 && tosya_ti_tag(&t_root) == 0 &&
	     t_root.thread_info.flags == 0x55UL && tosya_ti_tag(&t_sys) == 0 &&
	     tosya_ti_tag(&t_u1_sys) == 0 && tosya_ti_tag(&t_iso) == 0 &&
	     tosya_ti_tag(&t_high) == 0 && tosya_ti_tag(&t_app) == 124 &&
	     tosya_ti_tag(&t_app_worker) == 124 &&
	     (t_app_worker.thread_info.flags & 0xffffUL) == 0x105UL &&
	     tosya_ti_tag(&t_u1_app) == 124 && tosya_ti_tag(&t_sdk) == 43 &&
	     tosya_ti_tag(&t_pcc) == 43 && tosya_ti_tag(&t_kept) == 77;
	printf("%-22s %s\n", "tag: prime walk", ok ? "PASS" : "FAIL");
	if (!ok)
		g_fail = 1;
}

static void mask_bit_check(void)
{
	static const u32 widths[] = { 3, 7, 8, 12 };
	u32 i, t, bad = 0;

	for (t = 0; t < sizeof(widths) / sizeof(widths[0]); t++) {
		const u32 bits = widths[t];

		for (i = 0; i < 4096; i++) {
			const u32 target = POLICY_APP_ID_MIN + i;
			const u32 masked = target | POLICY_UID_MASK_BIT;

			if (masked == target || masked == 0xffffffffu)
				bad++;
			else if (policy_bucket(masked, bits) !=
				 policy_bucket(target, bits))
				bad++;
		}
	}

	if (bad) {
		fprintf(stderr, "mask_bit: %u bad entr(ies)\n", bad);
		g_fail = 1;
	}
	printf("%-22s %s\n", "mask_bit: all buckets", bad ? "FAIL" : "PASS");
}

int main(void)
{
	u32 callers[7] = { 10376, 10377, 10378, 10379, 10380, 10381, 10382 };
	u32 targets[19];
	static u32 pairs[7 * 19 * 2];
	u32 i, j, w = 0;
	static u32 big[4000 * 2];
	// A policy larger than the 4096-pair ceiling the layout is sized against.
	static u32 kHugePairs = 24000;
	static u32 huge[24000 * 2];
	static u32 hugec[600];
	static u32 bigc[400];
	u32 bw = 0, bc = 0, hw = 0;

	for (i = 0; i < 19; i++)
		targets[i] = 10400 + i;
	for (i = 0; i < 19; i++)
		for (j = 0; j < 7; j++) {
			pairs[2 * w] = callers[j];
			pairs[2 * w + 1] = targets[i];
			w++;
		}
	check_sweep("device-like", pairs, w * 2, callers, 7, 10000, 14000);

	for (i = 0; i < 400; i++)
		bigc[bc++] = 10000 + i * 3; /* app uids live in 10000..19999 */
	for (i = 0; i < 100 && bw < 4000; i++)
		for (j = 0; j < 400 && bw < 4000; j++)
			if (((i * 7 + j * 13) % 40) ==
			    0) { /* ~10 of 400 callers per target */
				big[2 * bw] = bigc[j];
				big[2 * bw + 1] = 30000 + i;
				bw++;
			}
	check_sweep("uid-scale callers", big, bw * 2, bigc, bc, 30000, 30010);

	// 24000 pairs over 600 callers: every one of them has to come back hidden.
	for (i = 0; i < 600; i++)
		hugec[i] = 10000 + i * 3;
	for (i = 0, hw = 0; i < kHugePairs; i++) {
		huge[2 * hw] = hugec[i % 600];
		huge[2 * hw + 1] = 30000 + (i * 7) % 20000;
		hw++;
	}
	check_sweep("field-sized", huge, hw * 2, hugec, 600, 30000, 30009);

	/* The same policy for two users, the way expand_users() hands it over: the
	 * hider table is keyed by app id, so both users' pairs have to be found. */
	for (i = 0, hw = 0; i < 200; i++) {
		huge[2 * hw] = 10452;
		huge[2 * hw + 1] = 10700 + i;
		hw++;
	}
	for (i = 0; i < 200; i++) {
		huge[2 * hw] = 110452;
		huge[2 * hw + 1] = 110700 + i;
		hw++;
	}
	check_sweep("two users", huge, hw * 2, hugec, 0, 30000, 30000);

	check_tag_path();
	check_tag_prime();
	mask_bit_check();

	printf("%s\n", g_fail ? "FAIL" : "PASS");
	return g_fail;
}
