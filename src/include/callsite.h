/* SPDX-License-Identifier: GPL-2.0 */
#ifndef TOSYA_CALLSITE_H
#define TOSYA_CALLSITE_H

#ifdef __KERNEL__
#include <linux/stddef.h>
#include <linux/types.h>
#else
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
typedef uint8_t u8;
typedef uint32_t u32;
typedef uint64_t u64;
#endif

/*
 * 16-byte range-extension veneer for BL call sites whose hook handler lies
 * outside ARM64's +/-128 MiB direct branch reach:
 *
 *   +0: ldr x16, #8    (0x58000050)
 *   +4: br  x16        (0xd61f0200)
 *   +8: .quad target
 *
 * Entered via direct BL (BTYPE=0). x16 (IP0) is ABI scratch at function call
 * boundaries; LR, SP, arguments, NZCV and SCS (x18) are preserved. BR x16 sets
 * BTYPE=01, matching the compiler's BTI c / PAC*SP function entry landing pad.
 */
#define TOSYA_CALLSITE_VENEER_SIZE 16u
#define TOSYA_TEXT_MAX_EXCLUSIONS 6u
#define TOSYA_TEXT_MAX_SPANS (TOSYA_TEXT_MAX_EXCLUSIONS + 1u)

struct tosya_text_span {
	unsigned long start;
	unsigned long end;
};

struct tosya_text_exclusion {
	unsigned long start;
	unsigned long end;
	bool page_align;
};

/* Write one 16-byte veneer into an 8-byte-aligned buffer. */
int tosya_callsite_veneer(void *out, size_t out_size, unsigned long target);

/*
 * Carve @excl[0..@excl_count) out of 4-byte-aligned [@text_start, @text_end),
 * expanding page_align entries to @page_size boundaries and 4-byte-aligning the
 * rest. Writes non-empty, sorted, disjoint spans to @out and returns the span
 * count (>= 1), or a negative errno on malformed bounds or exclusions.
 */
int tosya_build_text_spans(unsigned long text_start, unsigned long text_end,
			   unsigned long page_size,
			   const struct tosya_text_exclusion *excl,
			   size_t excl_count, struct tosya_text_span *out,
			   size_t out_cap);

/*
 * Return true iff the non-empty, 4-byte-aligned range [@addr, @addr + @size)
 * lies completely within a single span in @spans[0..@nspans).
 */
bool tosya_text_spans_contain(const struct tosya_text_span *spans,
			      size_t nspans, unsigned long addr, size_t size);

/*
 * Scan @words A64 instructions at @buf (virtual base @text_va) for direct BL
 * instructions targeting @target_va. Stores up to @max_sites matching PCs in
 * @sites and returns the total number of matches found.
 */
size_t tosya_callsite_scan(const u32 *buf, unsigned long text_va, size_t words,
			   unsigned long target_va, unsigned long *sites,
			   size_t max_sites);

/*
 * Verify that @insns (up to two 32-bit A64 words read at @jt_va) form a direct
 * CFI jump-table stub (`b orig` or `bti c / nop; b orig`) targeting @orig_va.
 */
bool tosya_is_cfi_jt_to(unsigned long jt_va, const u32 insns[2],
			unsigned long orig_va);

/*
 * Match promoted LTO symbol aliases of @base (length @base_len): `.llvm.<dec>`
 * and Clang CFI/ThinLTO `$<32-hex>` suffixes (plus `.cold` split sections),
 * while excluding `.cfi_jt` jump-table stubs.
 */
bool tosya_is_lto_alias(const char *sym, const char *base, size_t base_len);

/*
 * Match promoted LTO `.cfi_jt` jump-table symbol aliases of @base
 * (`<base>$<32-hex>.cfi_jt` and `<base>.llvm.<dec>.cfi_jt`).
 */
bool tosya_is_lto_cfi_jt_alias(const char *sym, const char *base,
			       size_t base_len);

enum tosya_evict_plan {
	TOSYA_EVICT_PLAN_NONE = 0,
	TOSYA_EVICT_PLAN_DIRECT,
	TOSYA_EVICT_PLAN_TRACEPOINT,
	TOSYA_EVICT_PLAN_WRITEBACK_WAIT,
};

/*
 * Probe outcomes follow tosya_has_bl_to / tosya_has_branch_to conventions:
 *   1 = match found, 0 = scanned negative, -ENOENT = symbol absent, < 0 = error.
 * @invalidate_range_rc is tosya_symbol_range("invalidate_inodes", ...) (0 when
 * present in core text, -ENOENT on >= 6.13 or LTO-eliminated builds).
 */
struct tosya_evict_probes {
	bool evict_present;
	bool wb_wait_present;
	bool tracepoint_ok;
	int invalidate_range_rc;
	int iput_bl_evict;
	int iput_final_bl_evict;
	int dispose_bl_evict;
	int evict_inodes_bl_evict;
	int prune_bl_evict;
	int invalidate_bl_evict;
	int iput_br_iput_final;
	int iput_br_evict;
	int iput_final_br_evict;
	int dispose_br_evict;
	int evict_inodes_br_dispose;
	int evict_inodes_br_evict;
	int prune_br_dispose;
	int prune_br_evict;
	int invalidate_br_dispose;
	int invalidate_br_evict;
	int evict_bl_wb;
	int iput_bl_wb;
	int iput_final_bl_wb;
	int dispose_bl_wb;
	int evict_inodes_bl_wb;
	int prune_bl_wb;
	int invalidate_bl_wb;
};

/*
 * Select an inode-reclaim strategy guaranteed to run before remove_inode_hash()
 * across every active eviction root (iput, evict_inodes, prune_icache_sb, and
 * invalidate_inodes when present).
 */
enum tosya_evict_plan tosya_plan_evict(const struct tosya_evict_probes *p);

enum tosya_dlookup_plan {
	TOSYA_DLOOKUP_PLAN_NONE = 0,
	TOSYA_DLOOKUP_PLAN_D_LOOKUP,
	TOSYA_DLOOKUP_PLAN_RAW_ONLY,
	TOSYA_DLOOKUP_PLAN_SPLIT,
};

struct tosya_dlookup_probes {
	bool lookup_fast_usable;
	bool fast_hook_active;
	bool raw_present;
	int d_probe;
	int self_bl;
	int direct_raw_bl;
	int ref_raw_bl;
};

/*
 * Select single d_lookup, single __d_lookup, or split non-nesting d_lookup +
 * __d_lookup callsite coverage from observed caller inlining topology.
 */
enum tosya_dlookup_plan
tosya_plan_dlookup(const struct tosya_dlookup_probes *p);

enum tosya_splice_plan {
	TOSYA_SPLICE_PLAN_NONE = 0,
	TOSYA_SPLICE_PLAN_SPLICE_ALIAS,
	TOSYA_SPLICE_PLAN_SPLICE_ALIAS_OPS,
};

/*
 * Select d_splice_alias (avoiding /proc d_splice_alias_ops hot paths when
 * filesystem lookups keep BL d_splice_alias) or fall back to 3-arg
 * d_splice_alias_ops when >= 6.18 LTO inlines the d_splice_alias wrapper.
 */
enum tosya_splice_plan tosya_plan_splice_alias(int dsa_fs_bl, int dsa_ops_fs_bl,
					       int dsa_self_ops_bl);

enum tosya_create_plan {
	TOSYA_CREATE_PLAN_NONE = 0,
	TOSYA_CREATE_PLAN_SECURITY_CREATE,
	TOSYA_CREATE_PLAN_MAY_O_CREATE,
	TOSYA_CREATE_PLAN_OPEN_PERM,
};

/*
 * Select security_inode_create when open(O_CREAT) paths reach a patchable
 * BL security_inode_create (directly or through may_o_create), fall back to
 * may_o_create when may_o_create tail-branches or omits security_inode_create,
 * or fall back to caller-scoped BL inode_permission when Full-LTO (e.g. 5.10)
 * inlines both may_o_create and security_inode_create into path_openat.
 */
enum tosya_create_plan tosya_plan_security_create(int sc_open_bl, int sc_moc_bl,
						  int moc_open_bl,
						  int perm_open_bl);

struct tosya_refwalk_probes {
	int lf_bl_dl;
	int wc_bl_dl;
	int wc_br_lf;
	int lfo_bl_dl;
	int lfo_br_lf;
	int oll_bl_dl;
	int oll_br_lf;
	int oll_br_lfo;
	int lpw_bl_dl;
	int lpw_br_lf;
	int lpw_br_wc;
	int pl_bl_dl;
	int pl_br_lpw;
	int pl_br_wc;
	int pl_br_lf;
	int po_bl_dl;
	int po_br_lpw;
	int po_br_oll;
	int po_br_lfo;
	int po_br_lf;
};

/*
 * Verify that all three fs/namei.c REF-walk roots (link_path_walk,
 * path_lookupat, path_openat) and every helper they branch to reach a patchable
 * BL __d_lookup call site.
 */
bool tosya_ref_walk_covered(const struct tosya_refwalk_probes *p);

struct tosya_iterate_probes {
	bool iterate_present;
	int gd64_bl;
	int gd64_br_do;
	int do_gd64_bl;
	int gd64_br_ksys;
	int ksys_gd64_bl;
	int gd_range_rc;
	int gd_bl;
	int gd_br_do;
	int do_gd_bl;
	int cgd_range_rc;
	int cgd_bl;
	int cgd_br_do;
	int do_cgd_bl;
	int cold_range_rc;
	int cold_bl;
	int cold_br_do;
	int do_cold_bl;
	int cgd64_range_rc;
	int cgd64_bl;
	int cgd64_br_do;
	int do_cgd64_bl;
	int cgd64_br_ksys;
};

/*
 * Verify that every present getdents/readdir syscall entrypoint reaches a
 * patchable BL iterate_dir call site.
 */
bool tosya_iterate_covered(const struct tosya_iterate_probes *p);

#ifdef __KERNEL__
/* Caller inspection returns 1 for a match, 0 for a completed negative scan,
 * or a negative errno when coverage cannot be established. */
int tosya_has_bl_to(const char *callee, const char *const *probes);
int tosya_has_branch_to(const char *callee, const char *const *probes);

struct tosya_callsite_hook {
	const char *name;
	const char *const
		*callers; /* optional NULL-terminated caller allowlist */
	unsigned long hook;
	unsigned long orig;
	unsigned int patched;
};

/*
 * Install a batch of callsite BL hooks in one kernel .text scan and one
 * stop_machine() publication pass. Each entry's ->orig is filled with the
 * resolved raw target address before any BL is rewritten.
 *
 * Returns the number of hooks that patched at least one BL site, or a negative
 * errno on fatal setup/publication failure.
 */
int tosya_callsite_install_all(struct tosya_callsite_hook *hooks, size_t count);
#endif

#endif
