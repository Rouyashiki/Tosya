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

#ifdef __KERNEL__

#define TOSYA_CALLSITE_MAX_SITES 4096u
#define TOSYA_CALLSITE_MAX_HOOKS 16u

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
