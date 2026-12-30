// SPDX-License-Identifier: GPL-2.0
/*
 * callsite.c - unified ARM64 callsite BL hook engine.
 *
 * Instead of relocating function prologues or patching syscall/LSM tables,
 * every kernel hook rewrites direct BL instructions in host EL1 core kernel
 * text spans ([_stext, _etext) minus Stage-2-protected EL2 hypervisor text and
 * non-runtime transition sections) that target the hooked symbol. The original
 * function body remains untouched, so the hook handler calls the native
 * implementation directly. When a hook handler sits outside +/-128 MiB of a
 * call site, a single shared RO/X near-island page holds 16-byte LDR/BR x16
 * veneers.
 */
#ifdef __KERNEL__
#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/slab.h>
#include <linux/string.h>

#include "tosya.h"
#include "callsite.h"
#include "inline_alloc.h"
#else
#include <errno.h>
#include <string.h>

#include "callsite.h"

#define ARM64_B 0x14000000u
#define ARM64_BL 0x94000000u

static inline bool arm64_is_bl(u32 insn)
{
	return (insn & 0xFC000000u) == ARM64_BL;
}

static inline unsigned long arm64_bl_target(unsigned long pc, u32 insn)
{
	long off = (long)(insn & 0x03FFFFFFu) << 2;

	return pc + (unsigned long)((off ^ (1L << 27)) - (1L << 27));
}
#endif

#define A64_LDR_X16_LIT8 0x58000050u
#define A64_BR_X16 0xd61f0200u
#define A64_HINT_NOP 0xd503201fu
#define A64_HINT_BTI_C 0xd503245fu

static inline bool arm64_is_b(u32 insn)
{
	return (insn & 0xFC000000u) == ARM64_B;
}

bool tosya_is_cfi_jt_to(unsigned long jt_va, const u32 insns[2],
			unsigned long orig_va)
{
	if (!insns || !jt_va || !orig_va || jt_va == orig_va || (jt_va & 3UL) ||
	    (orig_va & 3UL))
		return false;
	if (arm64_is_b(insns[0]) && arm64_bl_target(jt_va, insns[0]) == orig_va)
		return true;
	if ((insns[0] == A64_HINT_BTI_C || insns[0] == A64_HINT_NOP) &&
	    jt_va <= ~(unsigned long)0 - sizeof(u32) && arm64_is_b(insns[1]) &&
	    arm64_bl_target(jt_va + sizeof(u32), insns[1]) == orig_va)
		return true;
	return false;
}

static bool is_lto_hash32(const char *p, const char **end)
{
	size_t i;

	if (*p != '$')
		return false;
	p++;
	for (i = 0; i < 32u; i++) {
		const char c = p[i];

		if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
			return false;
	}
	*end = p + 32u;
	return true;
}

static bool is_llvm_lto_suffix(const char *p, const char *tail)
{
	const char *after_hash = NULL;
	bool matched = false;

	if (is_lto_hash32(p, &after_hash)) {
		p = after_hash;
		matched = true;
	}
	if (strncmp(p, ".llvm.", 6) == 0) {
		p += 6;
		if (*p < '0' || *p > '9')
			return false;
		while (*p >= '0' && *p <= '9')
			p++;
		matched = true;
	}
	if (!matched)
		return false;
	return tail ? strcmp(p, tail) == 0 : *p == '\0';
}

bool tosya_is_lto_alias(const char *sym, const char *base, size_t base_len)
{
	static const char cold[] = ".cold";
	const size_t cold_len = sizeof(cold) - 1u;

	if (!sym || !base || base_len == 0)
		return false;
	if (strncmp(sym, base, base_len) == 0 &&
	    is_llvm_lto_suffix(sym + base_len, NULL))
		return true;
	if (base_len > cold_len &&
	    strcmp(base + base_len - cold_len, cold) == 0) {
		const size_t stem_len = base_len - cold_len;

		if (strncmp(sym, base, stem_len) == 0 &&
		    is_llvm_lto_suffix(sym + stem_len, cold))
			return true;
	}
	return false;
}

bool tosya_is_lto_cfi_jt_alias(const char *sym, const char *base,
			       size_t base_len)
{
	if (!sym || !base || base_len == 0)
		return false;
	return strncmp(sym, base, base_len) == 0 &&
	       is_llvm_lto_suffix(sym + base_len, ".cfi_jt");
}

int tosya_callsite_veneer(void *out, size_t out_size, unsigned long target)
{
	u32 code[2];
	u64 addr = (u64)target;

	if (!out || (((unsigned long)out) & 7UL) ||
	    out_size < TOSYA_CALLSITE_VENEER_SIZE || !target || (target & 3UL))
		return -EINVAL;

	code[0] = A64_LDR_X16_LIT8;
	code[1] = A64_BR_X16;
	memcpy(out, code, sizeof(code));
	memcpy((u8 *)out + sizeof(code), &addr, sizeof(addr));
	return (int)TOSYA_CALLSITE_VENEER_SIZE;
}

size_t tosya_callsite_scan(const u32 *buf, unsigned long text_va, size_t words,
			   unsigned long target_va, unsigned long *sites,
			   size_t max_sites)
{
	size_t i, found = 0;

	if (!buf || !words || (text_va & 3UL) || !target_va ||
	    (target_va & 3UL))
		return 0;

	for (i = 0; i < words; i++) {
		const u32 insn = buf[i];
		const unsigned long pc = text_va + i * sizeof(u32);

		if (!arm64_is_bl(insn))
			continue;
		if (arm64_bl_target(pc, insn) != target_va)
			continue;
		if (sites && found < max_sites)
			sites[found] = pc;
		found++;
	}
	return found;
}

int tosya_build_text_spans(unsigned long text_start, unsigned long text_end,
			   unsigned long page_size,
			   const struct tosya_text_exclusion *excl,
			   size_t excl_count, struct tosya_text_span *out,
			   size_t out_cap)
{
	struct tosya_text_span holes[TOSYA_TEXT_MAX_EXCLUSIONS] = { 0 };
	unsigned long cursor;
	size_t i, nholes = 0, merged = 0, nspans = 0;

	if (!out || out_cap == 0 || !text_start || text_end <= text_start ||
	    (text_start & 3UL) || (text_end & 3UL))
		return -EINVAL;
	if (page_size < sizeof(u32) || (page_size & (page_size - 1UL)) != 0)
		return -EINVAL;
	if (excl_count > TOSYA_TEXT_MAX_EXCLUSIONS || (excl_count && !excl))
		return -EINVAL;

	for (i = 0; i < excl_count; i++) {
		const unsigned long s = excl[i].start;
		const unsigned long e = excl[i].end;
		const unsigned long gran = excl[i].page_align ? page_size :
								sizeof(u32);
		const unsigned long mask = gran - 1UL;
		unsigned long lo, hi;
		size_t pos;

		if (s == 0 && e == 0)
			continue;
		if (s && !e && (s & ~mask) >= text_end)
			continue;
		if (!s && e && e <= ~(unsigned long)0 - mask &&
		    ((e + mask) & ~mask) <= text_start)
			continue;
		if (!s || !e || e < s)
			return -EINVAL;
		if (s == e)
			continue;
		if (e > ~(unsigned long)0 - mask)
			return -EINVAL;

		lo = s & ~mask;
		hi = (e + mask) & ~mask;
		if (hi <= text_start || lo >= text_end)
			continue;
		if (lo < text_start)
			lo = text_start;
		if (hi > text_end)
			hi = text_end;

		pos = nholes;
		while (pos > 0 && holes[pos - 1].start > lo) {
			holes[pos] = holes[pos - 1];
			pos--;
		}
		holes[pos].start = lo;
		holes[pos].end = hi;
		nholes++;
	}

	for (i = 0; i < nholes; i++) {
		if (merged > 0 && holes[i].start <= holes[merged - 1].end) {
			if (holes[i].end > holes[merged - 1].end)
				holes[merged - 1].end = holes[i].end;
		} else {
			holes[merged] = holes[i];
			merged++;
		}
	}

	cursor = text_start;
	for (i = 0; i < merged; i++) {
		if (holes[i].start > cursor) {
			if (nspans >= out_cap)
				return -ENOSPC;
			out[nspans].start = cursor;
			out[nspans].end = holes[i].start;
			nspans++;
		}
		cursor = holes[i].end;
	}
	if (cursor < text_end) {
		if (nspans >= out_cap)
			return -ENOSPC;
		out[nspans].start = cursor;
		out[nspans].end = text_end;
		nspans++;
	}
	if (nspans == 0)
		return -EINVAL;
	return (int)nspans;
}

bool tosya_text_spans_contain(const struct tosya_text_span *spans,
			      size_t nspans, unsigned long addr, size_t size)
{
	size_t i;

	if (!spans || !nspans || !addr || !size || (addr & 3UL) ||
	    (size & 3UL) || size > ~(unsigned long)0 - addr)
		return false;

	for (i = 0; i < nspans; i++) {
		if (spans[i].end <= spans[i].start || (spans[i].start & 3UL) ||
		    (spans[i].end & 3UL))
			return false;
		if (addr >= spans[i].start && addr < spans[i].end &&
		    size <= spans[i].end - addr)
			return true;
	}
	return false;
}

static inline bool probe_hit(int rc)
{
	return rc == 1;
}

static inline bool probe_err(int rc)
{
	return rc < 0 && rc != -ENOENT;
}

static bool evict_direct_probes_err(const struct tosya_evict_probes *p)
{
	return probe_err(p->iput_bl_evict) ||
	       probe_err(p->iput_final_bl_evict) ||
	       probe_err(p->dispose_bl_evict) ||
	       probe_err(p->evict_inodes_bl_evict) ||
	       probe_err(p->prune_bl_evict) ||
	       probe_err(p->invalidate_bl_evict) ||
	       probe_err(p->iput_br_iput_final) ||
	       probe_err(p->evict_inodes_br_dispose) ||
	       probe_err(p->prune_br_dispose) ||
	       probe_err(p->invalidate_br_dispose) ||
	       probe_err(p->iput_bl_wb) || probe_err(p->iput_final_bl_wb) ||
	       probe_err(p->dispose_bl_wb) ||
	       probe_err(p->evict_inodes_bl_wb) || probe_err(p->prune_bl_wb) ||
	       probe_err(p->invalidate_bl_wb);
}

static bool evict_wb_probes_err(const struct tosya_evict_probes *p)
{
	return probe_err(p->evict_bl_wb) || probe_err(p->iput_bl_wb) ||
	       probe_err(p->iput_final_bl_wb) || probe_err(p->dispose_bl_wb) ||
	       probe_err(p->evict_inodes_bl_wb) || probe_err(p->prune_bl_wb) ||
	       probe_err(p->invalidate_bl_wb) ||
	       probe_err(p->iput_br_iput_final) ||
	       probe_err(p->evict_inodes_br_dispose) ||
	       probe_err(p->prune_br_dispose) ||
	       probe_err(p->invalidate_br_dispose) ||
	       probe_err(p->iput_br_evict) ||
	       probe_err(p->iput_final_br_evict) ||
	       probe_err(p->dispose_br_evict) ||
	       probe_err(p->evict_inodes_br_evict) ||
	       probe_err(p->prune_br_evict) ||
	       probe_err(p->invalidate_br_evict);
}

static bool evict_direct_covered(const struct tosya_evict_probes *p)
{
	const bool dispose_ok = probe_hit(p->dispose_bl_evict);
	const bool iput_final_ok = probe_hit(p->iput_final_bl_evict);

	if (!p->evict_present ||
	    (p->invalidate_range_rc != 0 && p->invalidate_range_rc != -ENOENT))
		return false;
	if (evict_direct_probes_err(p))
		return false;

	/*
	 * Outside evict() itself, no fs/inode.c caller invokes
	 * inode_wait_for_writeback() directly. Any direct BL to it in an outer
	 * eviction function proves at least one evict() call site was inlined,
	 * making direct BL evict coverage incomplete even if cold BL evict
	 * sites remain in the same function.
	 */
	if (probe_hit(p->iput_bl_wb) || probe_hit(p->iput_final_bl_wb) ||
	    probe_hit(p->dispose_bl_wb) || probe_hit(p->evict_inodes_bl_wb) ||
	    probe_hit(p->prune_bl_wb) || probe_hit(p->invalidate_bl_wb))
		return false;

	/*
	 * Multi-site callers such as evict_inodes() can inline one helper site
	 * while still branching to dispose_list()/iput_final() at another; if
	 * any root still branches to a helper, that helper must also be covered.
	 */
	if (probe_hit(p->iput_br_iput_final) && !iput_final_ok)
		return false;
	if ((probe_hit(p->evict_inodes_br_dispose) ||
	     probe_hit(p->prune_br_dispose) ||
	     probe_hit(p->invalidate_br_dispose)) &&
	    !dispose_ok)
		return false;

	if (!(probe_hit(p->iput_bl_evict) ||
	      (iput_final_ok && probe_hit(p->iput_br_iput_final))))
		return false;
	if (!(probe_hit(p->evict_inodes_bl_evict) ||
	      (dispose_ok && probe_hit(p->evict_inodes_br_dispose))))
		return false;
	if (!(probe_hit(p->prune_bl_evict) ||
	      (dispose_ok && probe_hit(p->prune_br_dispose))))
		return false;

	return p->invalidate_range_rc == -ENOENT ||
	       probe_hit(p->invalidate_bl_evict) ||
	       (dispose_ok && probe_hit(p->invalidate_br_dispose));
}

static bool evict_wb_covered(const struct tosya_evict_probes *p)
{
	bool any_evict_ref, evict_ok, iput_final_ok, dispose_ok;

	if (!p->wb_wait_present ||
	    (p->invalidate_range_rc != 0 && p->invalidate_range_rc != -ENOENT))
		return false;
	if (evict_wb_probes_err(p))
		return false;

	evict_ok = p->evict_present && probe_hit(p->evict_bl_wb);
	any_evict_ref = probe_hit(p->iput_br_evict) ||
			probe_hit(p->iput_final_br_evict) ||
			probe_hit(p->dispose_br_evict) ||
			probe_hit(p->evict_inodes_br_evict) ||
			probe_hit(p->prune_br_evict) ||
			probe_hit(p->invalidate_br_evict);
	/*
	 * Mixed partial inlining inside a multi-site caller (such as
	 * evict_inodes) can leave one site inlined to BL
	 * inode_wait_for_writeback and another branching to evict(); require
	 * evict() itself to reach BL inode_wait_for_writeback whenever any
	 * caller still branches to evict().
	 */
	if (any_evict_ref && !evict_ok)
		return false;

	iput_final_ok = probe_hit(p->iput_final_bl_wb) ||
			(evict_ok && probe_hit(p->iput_final_br_evict));
	dispose_ok = probe_hit(p->dispose_bl_wb) ||
		     (evict_ok && probe_hit(p->dispose_br_evict));

	if (probe_hit(p->iput_br_iput_final) && !iput_final_ok)
		return false;
	if ((probe_hit(p->evict_inodes_br_dispose) ||
	     probe_hit(p->prune_br_dispose) ||
	     probe_hit(p->invalidate_br_dispose)) &&
	    !dispose_ok)
		return false;

	if (!(probe_hit(p->iput_bl_wb) ||
	      (iput_final_ok && probe_hit(p->iput_br_iput_final)) ||
	      (evict_ok && probe_hit(p->iput_br_evict))))
		return false;
	if (!(probe_hit(p->evict_inodes_bl_wb) ||
	      (dispose_ok && probe_hit(p->evict_inodes_br_dispose)) ||
	      (evict_ok && probe_hit(p->evict_inodes_br_evict))))
		return false;
	if (!(probe_hit(p->prune_bl_wb) ||
	      (dispose_ok && probe_hit(p->prune_br_dispose)) ||
	      (evict_ok && probe_hit(p->prune_br_evict))))
		return false;

	return p->invalidate_range_rc == -ENOENT ||
	       probe_hit(p->invalidate_bl_wb) ||
	       (dispose_ok && probe_hit(p->invalidate_br_dispose)) ||
	       (evict_ok && probe_hit(p->invalidate_br_evict));
}

enum tosya_evict_plan tosya_plan_evict(const struct tosya_evict_probes *p)
{
	if (!p)
		return TOSYA_EVICT_PLAN_NONE;
	if (evict_direct_covered(p))
		return TOSYA_EVICT_PLAN_DIRECT;
	if (p->tracepoint_ok)
		return TOSYA_EVICT_PLAN_TRACEPOINT;
	if (evict_wb_covered(p))
		return TOSYA_EVICT_PLAN_WRITEBACK_WAIT;
	return TOSYA_EVICT_PLAN_NONE;
}

enum tosya_dlookup_plan tosya_plan_dlookup(const struct tosya_dlookup_probes *p)
{
	bool need_raw;

	if (!p)
		return TOSYA_DLOOKUP_PLAN_NONE;
	if (probe_err(p->d_probe) || probe_err(p->direct_raw_bl))
		return TOSYA_DLOOKUP_PLAN_NONE;
	if (!p->lookup_fast_usable && probe_err(p->ref_raw_bl))
		return TOSYA_DLOOKUP_PLAN_NONE;

	/*
	 * Direct fast-walk via __d_lookup_rcu (lookup_fast inlined, DIR_COMPAT
	 * inactive) relies on BL __d_lookup to cover the inlined REF-walk arm
	 * of lookup_fast(). Fail closed if those REF-walk calls were also
	 * inlined away.
	 */
	if (!p->lookup_fast_usable && p->fast_hook_active &&
	    !probe_hit(p->ref_raw_bl))
		return TOSYA_DLOOKUP_PLAN_NONE;

	if (p->d_probe == 0 || p->d_probe == -ENOENT)
		return p->raw_present ? TOSYA_DLOOKUP_PLAN_RAW_ONLY :
					TOSYA_DLOOKUP_PLAN_NONE;
	if (!probe_hit(p->d_probe))
		return TOSYA_DLOOKUP_PLAN_NONE;

	need_raw = !p->lookup_fast_usable || probe_hit(p->direct_raw_bl);
	if (!need_raw)
		return TOSYA_DLOOKUP_PLAN_D_LOOKUP;
	if (!p->raw_present)
		return TOSYA_DLOOKUP_PLAN_NONE;
	if (probe_hit(p->self_bl))
		return TOSYA_DLOOKUP_PLAN_RAW_ONLY;
	if (p->self_bl != 0)
		return TOSYA_DLOOKUP_PLAN_NONE;

	/*
	 * d_lookup() has no BL to __d_lookup (inlined or tail-branched), so
	 * BL d_lookup and BL __d_lookup call sites never nest at runtime.
	 * When fast-walk is absent and no direct d_lookup caller inlined
	 * __d_lookup, keep single d_lookup so DIR_COMPAT can own REF-walk
	 * __d_lookup via HOOK_REF_LOOKUP.
	 */
	if (!p->fast_hook_active && !probe_hit(p->direct_raw_bl))
		return TOSYA_DLOOKUP_PLAN_D_LOOKUP;
	return TOSYA_DLOOKUP_PLAN_SPLIT;
}

enum tosya_splice_plan tosya_plan_splice_alias(int dsa_fs_bl, int dsa_ops_fs_bl,
					       int dsa_self_ops_bl)
{
	if (probe_err(dsa_fs_bl) || probe_err(dsa_ops_fs_bl))
		return TOSYA_SPLICE_PLAN_NONE;
	if (probe_hit(dsa_ops_fs_bl)) {
		if (!probe_hit(dsa_fs_bl) || probe_hit(dsa_self_ops_bl))
			return TOSYA_SPLICE_PLAN_SPLICE_ALIAS_OPS;
		return TOSYA_SPLICE_PLAN_NONE;
	}
	if (probe_hit(dsa_fs_bl))
		return TOSYA_SPLICE_PLAN_SPLICE_ALIAS;
	return TOSYA_SPLICE_PLAN_NONE;
}

enum tosya_create_plan tosya_plan_security_create(int sc_open_bl, int sc_moc_bl,
						  int moc_open_bl,
						  int perm_open_bl)
{
	if (probe_err(sc_open_bl) || probe_err(sc_moc_bl) ||
	    probe_err(moc_open_bl) || probe_err(perm_open_bl))
		return TOSYA_CREATE_PLAN_NONE;
	if (probe_hit(sc_open_bl) && !probe_hit(moc_open_bl))
		return TOSYA_CREATE_PLAN_SECURITY_CREATE;
	if (probe_hit(moc_open_bl) && probe_hit(sc_moc_bl))
		return TOSYA_CREATE_PLAN_SECURITY_CREATE;
	if (probe_hit(moc_open_bl) && !probe_hit(sc_open_bl))
		return TOSYA_CREATE_PLAN_MAY_O_CREATE;
	if (!probe_hit(sc_open_bl) && !probe_hit(moc_open_bl) &&
	    probe_hit(perm_open_bl))
		return TOSYA_CREATE_PLAN_OPEN_PERM;
	return TOSYA_CREATE_PLAN_NONE;
}

bool tosya_ref_walk_covered(const struct tosya_refwalk_probes *p)
{
	bool lf_ok, wc_ok, lfo_ok, oll_ok, lpw_ok, pl_ok, po_ok;

	if (!p)
		return false;
	if (probe_err(p->lf_bl_dl) || probe_err(p->wc_bl_dl) ||
	    probe_err(p->wc_br_lf) || probe_err(p->lfo_bl_dl) ||
	    probe_err(p->lfo_br_lf) || probe_err(p->oll_bl_dl) ||
	    probe_err(p->oll_br_lf) || probe_err(p->oll_br_lfo) ||
	    probe_err(p->lpw_bl_dl) || probe_err(p->lpw_br_lf) ||
	    probe_err(p->lpw_br_wc) || probe_err(p->pl_bl_dl) ||
	    probe_err(p->pl_br_lpw) || probe_err(p->pl_br_wc) ||
	    probe_err(p->pl_br_lf) || probe_err(p->po_bl_dl) ||
	    probe_err(p->po_br_lpw) || probe_err(p->po_br_oll) ||
	    probe_err(p->po_br_lfo) || probe_err(p->po_br_lf))
		return false;

	lf_ok = probe_hit(p->lf_bl_dl);
	wc_ok = (!probe_hit(p->wc_br_lf) || lf_ok) &&
		(probe_hit(p->wc_bl_dl) || (probe_hit(p->wc_br_lf) && lf_ok));
	lfo_ok =
		(!probe_hit(p->lfo_br_lf) || lf_ok) &&
		(probe_hit(p->lfo_bl_dl) || (probe_hit(p->lfo_br_lf) && lf_ok));
	oll_ok = (!probe_hit(p->oll_br_lf) || lf_ok) &&
		 (!probe_hit(p->oll_br_lfo) || lfo_ok) &&
		 (probe_hit(p->oll_bl_dl) ||
		  (probe_hit(p->oll_br_lf) && lf_ok) ||
		  (probe_hit(p->oll_br_lfo) && lfo_ok));

	lpw_ok = (!probe_hit(p->lpw_br_lf) || lf_ok) &&
		 (!probe_hit(p->lpw_br_wc) || wc_ok) &&
		 (probe_hit(p->lpw_bl_dl) ||
		  (probe_hit(p->lpw_br_lf) && lf_ok) ||
		  (probe_hit(p->lpw_br_wc) && wc_ok));
	if (!lpw_ok)
		return false;

	pl_ok = (!probe_hit(p->pl_br_lpw) || lpw_ok) &&
		(!probe_hit(p->pl_br_lf) || lf_ok) &&
		(!probe_hit(p->pl_br_wc) || wc_ok) &&
		(probe_hit(p->pl_bl_dl) || (probe_hit(p->pl_br_lf) && lf_ok) ||
		 (probe_hit(p->pl_br_wc) && wc_ok));
	if (!pl_ok)
		return false;

	po_ok = (!probe_hit(p->po_br_lpw) || lpw_ok) &&
		(!probe_hit(p->po_br_lf) || lf_ok) &&
		(!probe_hit(p->po_br_lfo) || lfo_ok) &&
		(!probe_hit(p->po_br_oll) || oll_ok) &&
		((probe_hit(p->po_br_lf) && lf_ok) ||
		 (probe_hit(p->po_br_lfo) && lfo_ok) ||
		 (probe_hit(p->po_br_oll) && oll_ok) ||
		 (!probe_hit(p->po_br_lf) && !probe_hit(p->po_br_lfo) &&
		  !probe_hit(p->po_br_oll) && probe_hit(p->po_bl_dl)));
	return po_ok;
}

static bool iterate_one_covered(int range_rc, int direct_bl, int br_do,
				int do_bl, int br_ksys, int ksys_bl)
{
	if (range_rc == -ENOENT)
		return true;
	if (range_rc != 0 || probe_err(direct_bl) || probe_err(br_do) ||
	    probe_err(do_bl) || probe_err(br_ksys) || probe_err(ksys_bl))
		return false;
	if (probe_hit(br_do) && !probe_hit(do_bl))
		return false;
	if (probe_hit(br_ksys) && !probe_hit(ksys_bl))
		return false;
	return probe_hit(direct_bl) || (probe_hit(br_do) && probe_hit(do_bl)) ||
	       (probe_hit(br_ksys) && probe_hit(ksys_bl));
}

bool tosya_iterate_covered(const struct tosya_iterate_probes *p)
{
	if (!p || !p->iterate_present)
		return false;
	if (!iterate_one_covered(0, p->gd64_bl, p->gd64_br_do, p->do_gd64_bl,
				 p->gd64_br_ksys, p->ksys_gd64_bl))
		return false;
	if (!iterate_one_covered(p->gd_range_rc, p->gd_bl, p->gd_br_do,
				 p->do_gd_bl, 0, 0))
		return false;
	if (!iterate_one_covered(p->cgd_range_rc, p->cgd_bl, p->cgd_br_do,
				 p->do_cgd_bl, 0, 0))
		return false;
	if (!iterate_one_covered(p->cold_range_rc, p->cold_bl, p->cold_br_do,
				 p->do_cold_bl, 0, 0))
		return false;
	return iterate_one_covered(p->cgd64_range_rc, p->cgd64_bl,
				   p->cgd64_br_do, p->do_cgd64_bl,
				   p->cgd64_br_ksys, p->ksys_gd64_bl);
}

#ifdef __KERNEL__

#define TOSYA_CALLSITE_MAX_SITES 4096u
#define TOSYA_CALLSITE_MAX_HOOKS 24u

struct callsite_hit {
	unsigned long site;
	u32 orig_insn;
	u32 hook_idx;
};

static struct tosya_inline_region g_island;

struct callsite_scan_state {
	struct callsite_hit *hits;
	size_t nhits;
	size_t cap;
	u32 *chunk;
	unsigned long cfi_jt[TOSYA_CALLSITE_MAX_HOOKS];
	bool need_veneer[TOSYA_CALLSITE_MAX_HOOKS];
	bool any_veneer;
	unsigned long veneer_min;
	unsigned long veneer_max;
};

static int scan_range(unsigned long start, unsigned long end,
		      const struct tosya_callsite_hook *hooks, size_t count,
		      u32 hook_mask, struct callsite_scan_state *st)
{
	unsigned long pc;
	size_t i, k;

	if ((start & 3UL) || (end & 3UL) || end < start)
		return -EINVAL;

	for (pc = start; pc < end;) {
		const size_t page_rem =
			PAGE_SIZE - (size_t)(pc & (PAGE_SIZE - 1UL));
		const size_t bytes = min_t(size_t, page_rem, end - pc);
		const size_t words = bytes / sizeof(u32);

		if (!tosya_read((const void *)pc, st->chunk, bytes)) {
			pr_err("tosya: callsite text read failed at %#lx\n",
			       pc);
			return -EFAULT;
		}
		for (i = 0; i < words; i++) {
			const u32 insn = st->chunk[i];
			const unsigned long site = pc + i * sizeof(u32);
			unsigned long dst;

			if (!arm64_is_bl(insn))
				continue;
			dst = arm64_bl_target(site, insn);
			for (k = 0; k < count; k++) {
				size_t m;
				bool dup = false;

				if (!(hook_mask & (1u << k)) ||
				    (dst != hooks[k].orig &&
				     (!st->cfi_jt[k] || dst != st->cfi_jt[k])))
					continue;
				for (m = 0; m < st->nhits; m++) {
					if (st->hits[m].site == site) {
						dup = true;
						break;
					}
				}
				if (dup)
					break;
				if (st->nhits >= TOSYA_CALLSITE_MAX_SITES)
					return -E2BIG;
				if (st->nhits == st->cap) {
					const size_t next =
						st->cap ? st->cap * 2 : 128;
					struct callsite_hit *grown = krealloc(
						st->hits,
						next * sizeof(*st->hits),
						GFP_KERNEL);

					if (!grown)
						return -ENOMEM;
					st->hits = grown;
					st->cap = next;
				}
				st->hits[st->nhits].site = site;
				st->hits[st->nhits].orig_insn = insn;
				st->hits[st->nhits].hook_idx = (u32)k;
				st->nhits++;
				break;
			}
		}
		pc += bytes;
	}
	return 0;
}

int tosya_callsite_install_all(struct tosya_callsite_hook *hooks, size_t count)
{
	const struct tosya_text_span *spans = NULL;
	size_t span_count = 0;
	unsigned long veneer_va[TOSYA_CALLSITE_MAX_HOOKS] = { 0 };
	struct callsite_scan_state st = { 0 };
	struct tosya_insn_patch *patches = NULL;
	u32 global_mask = 0;
	size_t i, k, active_hooks = 0;
	int rc = 0;

	if (!hooks || !count || count > TOSYA_CALLSITE_MAX_HOOKS)
		return -EINVAL;
	if (!tosya_text_spans(&spans, &span_count))
		return -ENOENT;

	for (k = 0; k < count; k++) {
		hooks[k].orig = 0;
		hooks[k].patched = 0;
		if (!hooks[k].name || !hooks[k].hook)
			continue;
		hooks[k].orig = tosya_lookup_raw(hooks[k].name);
		if (!hooks[k].orig) {
			pr_warn("tosya: callsite %s: symbol not found\n",
				hooks[k].name);
			continue;
		}
		st.cfi_jt[k] =
			tosya_lookup_cfi_jt(hooks[k].name, hooks[k].orig);
		if (!hooks[k].callers)
			global_mask |= 1u << k;
		active_hooks++;
	}
	if (active_hooks == 0)
		return 0;

	st.chunk = kmalloc(PAGE_SIZE, GFP_KERNEL);
	if (!st.chunk)
		return -ENOMEM;

	/* Scan caller-scoped hooks only inside their allowlisted caller bodies. */
	for (k = 0; k < count; k++) {
		const char *const *c;
		const size_t first = st.nhits;
		int caller_err = 0;

		if (!hooks[k].orig || !hooks[k].callers)
			continue;
		for (c = hooks[k].callers; *c; c++) {
			char cold[128];
			unsigned long addr = 0, size = 0;
			int sym_rc, n;

			sym_rc = tosya_symbol_range(*c, &addr, &size);
			if (sym_rc == -ENOENT)
				continue;
			if (sym_rc != 0) {
				pr_warn("tosya: callsite %s: caller %s range unavailable (%d)\n",
					hooks[k].name, *c, sym_rc);
				caller_err = sym_rc;
				break;
			}
			if (size > 32768UL) {
				caller_err = -E2BIG;
				break;
			}
			rc = scan_range(addr, addr + size, hooks, count,
					1u << k, &st);
			if (rc)
				goto out;
			if (strstr(*c, ".cold"))
				continue;
			n = snprintf(cold, sizeof(cold), "%s.cold", *c);
			if (n <= 0 || (size_t)n >= sizeof(cold)) {
				caller_err = -ENAMETOOLONG;
				break;
			}
			sym_rc = tosya_symbol_range(cold, &addr, &size);
			if (sym_rc == 0) {
				if (size > 32768UL) {
					caller_err = -E2BIG;
					break;
				}
				rc = scan_range(addr, addr + size, hooks, count,
						1u << k, &st);
				if (rc)
					goto out;
			} else if (sym_rc != -ENOENT) {
				caller_err = sym_rc;
				break;
			}
		}
		if (caller_err) {
			pr_warn("tosya: callsite %s: incomplete caller scan (%d); skipped\n",
				hooks[k].name, caller_err);
			st.nhits = first;
			hooks[k].orig = 0;
			st.cfi_jt[k] = 0;
			st.need_veneer[k] = false;
		}
	}

	if (global_mask) {
		for (i = 0; i < span_count; i++) {
			rc = scan_range(spans[i].start, spans[i].end, hooks,
					count, global_mask, &st);
			if (rc)
				goto out;
		}
	}

	kfree(st.chunk);
	st.chunk = NULL;

	if (st.nhits == 0) {
		rc = 0;
		goto out;
	}

	/* Compute the island span only after incomplete caller sets were dropped. */
	for (i = 0; i < st.nhits; i++) {
		const unsigned long site = st.hits[i].site;

		k = st.hits[i].hook_idx;
		if (arm64_branch(ARM64_BL, site, hooks[k].hook))
			continue;
		st.need_veneer[k] = true;
		st.any_veneer = true;
		if (!st.veneer_min || site < st.veneer_min)
			st.veneer_min = site;
		if (site > st.veneer_max)
			st.veneer_max = site;
	}

	if (st.any_veneer) {
		size_t slot = 0;

		rc = tosya_inline_alloc(&g_island, st.veneer_min,
					st.veneer_max);
		if (rc) {
			pr_err("tosya: callsite near island alloc failed (%d)\n",
			       rc);
			goto out;
		}
		for (k = 0; k < count; k++) {
			u8 *dst;

			if (!st.need_veneer[k])
				continue;
			if ((slot + 1) * TOSYA_CALLSITE_VENEER_SIZE >
			    g_island.size) {
				rc = -ENOSPC;
				goto err_island;
			}
			dst = (u8 *)g_island.addr +
			      slot * TOSYA_CALLSITE_VENEER_SIZE;
			rc = tosya_callsite_veneer(
				dst, TOSYA_CALLSITE_VENEER_SIZE, hooks[k].hook);
			if (rc < 0)
				goto err_island;
			veneer_va[k] = (unsigned long)dst;
			slot++;
		}
		rc = tosya_inline_seal(&g_island);
		if (rc) {
			pr_err("tosya: callsite near island seal failed (%d)\n",
			       rc);
			goto err_island;
		}
	}

	patches = kmalloc_array(st.nhits, sizeof(*patches), GFP_KERNEL);
	if (!patches) {
		rc = -ENOMEM;
		goto err_island;
	}

	for (i = 0; i < st.nhits; i++) {
		const u32 k_idx = st.hits[i].hook_idx;
		const unsigned long site = st.hits[i].site;
		u32 repl = arm64_branch(ARM64_BL, site, hooks[k_idx].hook);

		if (!repl && veneer_va[k_idx])
			repl = arm64_branch(ARM64_BL, site, veneer_va[k_idx]);
		if (!repl) {
			pr_err("tosya: callsite %s at %#lx out of BL range (hook=%#lx island=%#lx)\n",
			       hooks[k_idx].name, site, hooks[k_idx].hook,
			       veneer_va[k_idx]);
			rc = -ERANGE;
			goto err_island;
		}
		patches[i].addr = (void *)site;
		patches[i].expected = st.hits[i].orig_insn;
		patches[i].replacement = repl;
	}

	/*
	 * Pin the module permanently before any kernel call site can branch
	 * into our handlers or near-island veneers.
	 */
	if (!try_module_get(THIS_MODULE)) {
		rc = -ENODEV;
		goto err_island;
	}

	rc = tosya_patch_insns(patches, st.nhits);
	if (rc) {
		module_put(THIS_MODULE);
		pr_err("tosya: callsite batch patch failed (%d)\n", rc);
		goto err_island;
	}

	if (g_island.addr) {
		g_island.published = true;
		pr_info("tosya: callsite near island at %px, %zu bytes RO/X\n",
			g_island.addr, g_island.size);
	}

	for (i = 0; i < st.nhits; i++)
		hooks[st.hits[i].hook_idx].patched++;

	rc = 0;
	for (k = 0; k < count; k++) {
		if (!hooks[k].orig)
			continue;
		if (hooks[k].patched > 0) {
			pr_info("tosya: callsite %s: %u BL site(s) patched (%s)\n",
				hooks[k].name, hooks[k].patched,
				st.need_veneer[k] ? "island" : "direct");
			rc++;
		} else {
			pr_warn("tosya: callsite %s: no BL call sites found\n",
				hooks[k].name);
		}
	}

out:
	kfree(patches);
	kfree(st.hits);
	kfree(st.chunk);
	return rc;

err_island:
	tosya_inline_free(&g_island);
	goto out;
}

#endif
