// SPDX-License-Identifier: GPL-2.0
/*
 * Host-side unit tests for the unified callsite BL hook engine:
 *   - 16-byte range-extension veneer encoding and alignment/input checks
 *   - ARM64 BL scanner (forward/backward BL, B ignored, other insns ignored,
 *     output buffer cap, boundary alignment)
 */
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "callsite.h"

#define ARM64_B 0x14000000u
#define ARM64_BL 0x94000000u

static u32 encode_branch(u32 op, unsigned long from, unsigned long to)
{
	long off = (long)(to - from);

	if ((off & 3) || off < -(1L << 27) || off >= (1L << 27))
		return 0;
	return op | (((u32)(off >> 2)) & 0x03FFFFFFu);
}

static int failures;

static void check(int cond, const char *msg)
{
	if (!cond) {
		fprintf(stderr, "FAIL: %s\n", msg);
		failures++;
	}
}

static void test_veneer(void)
{
	_Alignas(8) uint8_t buf[32];
	uint32_t w0, w1;
	uint64_t lit;
	const unsigned long target = 0xffff800081234560UL;

	memset(buf, 0xaa, sizeof(buf));
	check(tosya_callsite_veneer(NULL, sizeof(buf), target) == -EINVAL,
	      "veneer rejects NULL");
	check(tosya_callsite_veneer(buf + 4, 16, target) == -EINVAL,
	      "veneer rejects 4-byte misaligned output");
	check(tosya_callsite_veneer(buf, 12, target) == -EINVAL,
	      "veneer rejects small buffer");
	check(tosya_callsite_veneer(buf, 16, 0) == -EINVAL,
	      "veneer rejects zero target");
	check(tosya_callsite_veneer(buf, 16, target + 2) == -EINVAL,
	      "veneer rejects unaligned target");

	check(tosya_callsite_veneer(buf, sizeof(buf), target) ==
		      (int)TOSYA_CALLSITE_VENEER_SIZE,
	      "veneer succeeds");
	memcpy(&w0, buf, 4);
	memcpy(&w1, buf + 4, 4);
	memcpy(&lit, buf + 8, 8);
	check(w0 == 0x58000050u, "veneer word 0 is ldr x16, #8");
	check(w1 == 0xd61f0200u, "veneer word 1 is br x16");
	check(lit == (uint64_t)target, "veneer literal matches target");
}

static void test_scan(void)
{
	const unsigned long base = 0xffff800080010000UL;
	const unsigned long target = 0xffff800080010020UL;
	const unsigned long other = 0xffff800080020000UL;
	u32 code[16];
	unsigned long sites[8];
	size_t i, n;

	for (i = 0; i < 16; i++)
		code[i] = 0xd503201fu; // nop

	// Forward BL at index 1 (+0x04) -> target (+0x20)
	code[1] = encode_branch(ARM64_BL, base + 4, target);
	// Direct B at index 2 (+0x08) -> target (must NOT match)
	code[2] = encode_branch(ARM64_B, base + 8, target);
	// BL to a different symbol at index 3 (+0x0c) -> other (must NOT match)
	code[3] = encode_branch(ARM64_BL, base + 12, other);
	// Backward BL at index 12 (+0x30) -> target (+0x20)
	code[12] = encode_branch(ARM64_BL, base + 48, target);
	// Backward BL at index 15 (+0x3c) -> target (+0x20)
	code[15] = encode_branch(ARM64_BL, base + 60, target);

	n = tosya_callsite_scan(code, base, 16, target, sites, 8);
	check(n == 3, "scan finds exact 3 BL sites");
	check(sites[0] == base + 4, "site 0 is forward BL");
	check(sites[1] == base + 48, "site 1 is first backward BL");
	check(sites[2] == base + 60, "site 2 is second backward BL");

	// Cap smaller than total matches still returns total count
	memset(sites, 0, sizeof(sites));
	n = tosya_callsite_scan(code, base, 16, target, sites, 2);
	check(n == 3, "scan returns full count when capped");
	check(sites[0] == base + 4 && sites[1] == base + 48 && sites[2] == 0,
	      "scan respects max_sites cap");

	// Invalid arguments
	check(tosya_callsite_scan(NULL, base, 16, target, sites, 8) == 0,
	      "scan rejects NULL buf");
	check(tosya_callsite_scan(code, base + 2, 16, target, sites, 8) == 0,
	      "scan rejects unaligned text_va");
	check(tosya_callsite_scan(code, base, 16, target + 2, sites, 8) == 0,
	      "scan rejects unaligned target_va");
}

static void test_cfi_jt(void)
{
	const unsigned long orig = 0xffff80008052a018UL;
	const unsigned long jt = 0xffff800081833ee8UL;
	const unsigned long other = 0xffff80008052a100UL;
	u32 stub[2];

	stub[0] = 0xd503245fu; // bti c
	stub[1] = encode_branch(ARM64_B, jt + 4, orig);
	check(tosya_is_cfi_jt_to(jt, stub, orig), "cfi_jt accepts bti c + b");

	stub[0] = 0xd503201fu; // nop
	stub[1] = encode_branch(ARM64_B, jt + 4, orig);
	check(tosya_is_cfi_jt_to(jt, stub, orig), "cfi_jt accepts nop + b");

	stub[0] = encode_branch(ARM64_B, jt, orig);
	stub[1] = 0;
	check(tosya_is_cfi_jt_to(jt, stub, orig), "cfi_jt accepts direct b");

	/* Crossing LONG_MIN (0x8000000000000000) must not signed-overflow under UBSan. */
	{
		const unsigned long boundary_jt = 0x8000000000000000UL;
		const unsigned long boundary_orig = 0x7fffffffffffff00UL;

		stub[0] = encode_branch(ARM64_B, boundary_jt, boundary_orig);
		stub[1] = 0;
		check(tosya_is_cfi_jt_to(boundary_jt, stub, boundary_orig),
		      "cfi_jt handles backward branch across LONG_MIN");
	}

	stub[0] = 0xd503245fu;
	stub[1] = encode_branch(ARM64_BL, jt + 4, orig);
	check(!tosya_is_cfi_jt_to(jt, stub, orig), "cfi_jt rejects bl");

	stub[0] = 0xd503245fu;
	stub[1] = encode_branch(ARM64_B, jt + 4, other);
	check(!tosya_is_cfi_jt_to(jt, stub, orig),
	      "cfi_jt rejects wrong target");

	stub[0] = encode_branch(ARM64_B, jt, orig);
	check(!tosya_is_cfi_jt_to(orig, stub, orig),
	      "cfi_jt rejects self target");
	check(!tosya_is_cfi_jt_to(jt + 2, stub, orig),
	      "cfi_jt rejects unaligned jt");
	check(!tosya_is_cfi_jt_to(jt, NULL, orig),
	      "cfi_jt rejects NULL buffer");
}

static void test_lto_alias(void)
{
	check(tosya_is_lto_alias("__lookup_slow.llvm.16620525419468640538",
				 "__lookup_slow", strlen("__lookup_slow")),
	      "lto_alias matches .llvm.<dec>");
	check(tosya_is_lto_alias("filename_create.llvm.12345.cold",
				 "filename_create.cold",
				 strlen("filename_create.cold")),
	      "lto_alias matches .llvm.<dec>.cold");
	check(tosya_is_lto_alias("f2fs_lookup$4f29e7b45ba54cc232543b4e45f49701",
				 "f2fs_lookup", strlen("f2fs_lookup")),
	      "lto_alias matches $<32-hex>");
	check(tosya_is_lto_alias(
		      "f2fs_lookup$4f29e7b45ba54cc232543b4e45f49701.cold",
		      "f2fs_lookup.cold", strlen("f2fs_lookup.cold")),
	      "lto_alias matches $<32-hex>.cold");
	check(tosya_is_lto_alias(
		      "f2fs_lookup$4f29e7b45ba54cc232543b4e45f49701.llvm.99",
		      "f2fs_lookup", strlen("f2fs_lookup")),
	      "lto_alias matches $<32-hex>.llvm.<dec>");

	check(!tosya_is_lto_alias(
		      "f2fs_lookup$4f29e7b45ba54cc232543b4e45f49701.cfi_jt",
		      "f2fs_lookup", strlen("f2fs_lookup")),
	      "lto_alias rejects .cfi_jt stub");
	check(tosya_is_lto_cfi_jt_alias(
		      "f2fs_lookup$4f29e7b45ba54cc232543b4e45f49701.cfi_jt",
		      "f2fs_lookup", strlen("f2fs_lookup")),
	      "lto_cfi_jt_alias matches $<32-hex>.cfi_jt");
	check(tosya_is_lto_cfi_jt_alias(
		      "__lookup_slow.llvm.16620525419468640538.cfi_jt",
		      "__lookup_slow", strlen("__lookup_slow")),
	      "lto_cfi_jt_alias matches .llvm.<dec>.cfi_jt");
	check(!tosya_is_lto_cfi_jt_alias("f2fs_lookup.cfi_jt", "f2fs_lookup",
					 strlen("f2fs_lookup")),
	      "lto_cfi_jt_alias rejects non-LTO .cfi_jt");
	check(!tosya_is_lto_cfi_jt_alias(
		      "f2fs_lookup$4f29e7b45ba54cc232543b4e45f49701",
		      "f2fs_lookup", strlen("f2fs_lookup")),
	      "lto_cfi_jt_alias rejects raw LTO body");
	check(!tosya_is_lto_alias("f2fs_lookup$4f29e7b45ba54cc2", "f2fs_lookup",
				  strlen("f2fs_lookup")),
	      "lto_alias rejects short hex hash");
	check(!tosya_is_lto_alias("f2fs_lookup$4F29E7B45BA54CC232543B4E45F49701",
				  "f2fs_lookup", strlen("f2fs_lookup")),
	      "lto_alias rejects uppercase hex");
	check(!tosya_is_lto_alias("$d.107", "$d", 2),
	      "lto_alias rejects mapping symbol");
	check(!tosya_is_lto_alias("f2fs_lookup", "f2fs_lookup",
				  strlen("f2fs_lookup")),
	      "lto_alias rejects exact non-suffixed symbol");
}

static void test_text_spans(void)
{
	struct tosya_text_span spans[TOSYA_TEXT_MAX_SPANS];
	int n;

	/*
	 * GKI android14-6.1 layout:
	 *   _stext               = 0xffffffc008010000
	 *   __hyp_idmap_text     = 0xffffffc00901f000 .. 0xffffffc00901fba0
	 *   __hyp_text           = 0xffffffc00901fba0 .. 0xffffffc00903d000
	 *   __idmap_text         = 0xffffffc00903d000 .. 0xffffffc00903d90c
	 *   _etext               = 0xffffffc009040000
	 *   __entry_tramp_text   = 0xffffffc009c31000 .. 0xffffffc009c34000 (outside)
	 *   __hibernate_exit     = 0xffffffc009c34010 .. 0xffffffc009c340f4 (outside)
	 *   __relocate_new_kernel = absent (0, 0)
	 */
	{
		const struct tosya_text_exclusion excl61[] = {
			{ 0xffffffc00901f000UL, 0xffffffc00901fba0UL, true },
			{ 0xffffffc00901fba0UL, 0xffffffc00903d000UL, true },
			{ 0xffffffc00903d000UL, 0xffffffc00903d90cUL, false },
			{ 0xffffffc009c31000UL, 0xffffffc009c34000UL, false },
			{ 0xffffffc009c34010UL, 0xffffffc009c340f4UL, false },
			{ 0UL, 0UL, false },
		};

		n = tosya_build_text_spans(0xffffffc008010000UL,
					   0xffffffc009040000UL, 4096UL, excl61,
					   6, spans, TOSYA_TEXT_MAX_SPANS);
		check(n == 2, "6.1 layout produces 2 disjoint host EL1 spans");
		check(spans[0].start == 0xffffffc008010000UL &&
			      spans[0].end == 0xffffffc00901f000UL,
		      "6.1 span 0 stops right before __hyp_idmap_text_start");
		check(spans[1].start == 0xffffffc00903d90cUL &&
			      spans[1].end == 0xffffffc009040000UL,
		      "6.1 span 1 resumes right after __idmap_text_end");

		check(tosya_text_spans_contain(spans, (size_t)n,
					       0xffffffc008010000UL, 64),
		      "contain accepts host function in span 0");
		check(tosya_text_spans_contain(spans, (size_t)n,
					       0xffffffc00901effcUL, 4),
		      "contain accepts last word before __hyp_idmap_text_start");
		check(!tosya_text_spans_contain(spans, (size_t)n,
						0xffffffc00901f000UL, 4),
		      "contain rejects __hyp_idmap_text_start page");
		check(!tosya_text_spans_contain(spans, (size_t)n,
						0xffffffc00901effcUL, 8),
		      "contain rejects range straddling into __hyp_idmap_text");
		check(!tosya_text_spans_contain(spans, (size_t)n,
						0xffffffc00903d000UL, 4),
		      "contain rejects __idmap_text");
		check(tosya_text_spans_contain(spans, (size_t)n,
					       0xffffffc00903d90cUL, 4),
		      "contain accepts word immediately after __idmap_text_end");
	}

	/*
	 * Out-of-order multi-hole layout (5.15 style) + 16K page size check:
	 * non-page-aligned transition sections must not over-trim same-16K-page
	 * host code, whereas hypervisor sections expand to full 16K pages.
	 */
	{
		const struct tosya_text_exclusion excl16k[] = {
			{ 0xffff800081041000UL, 0xffff80008104190cUL, false },
			{ 0xffff800081004ba0UL, 0xffff80008103c100UL, true },
			{ 0xffff800081040000UL, 0xffff800081040000UL, false },
			{ 0xffff800081004000UL, 0xffff800081004ba0UL, true },
		};

		n = tosya_build_text_spans(0xffff800080010000UL,
					   0xffff800081050000UL, 16384UL,
					   excl16k, 4, spans,
					   TOSYA_TEXT_MAX_SPANS);
		check(n == 3, "16K-page multi-hole layout produces 3 spans");
		check(spans[0].start == 0xffff800080010000UL &&
			      spans[0].end == 0xffff800081004000UL,
		      "16K-page hyp start rounds down to 16K boundary");
		check(spans[1].start == 0xffff800081040000UL &&
			      spans[1].end == 0xffff800081041000UL,
		      "16K-page hyp end rounds up to 16K while preserving 4K idmap gap");
		check(spans[2].start == 0xffff80008104190cUL &&
			      spans[2].end == 0xffff800081050000UL,
		      "16K-page idmap end stays exact 4-byte aligned");
	}

	/* No exclusions -> single full [_stext, _etext) span. */
	n = tosya_build_text_spans(0xffff800080010000UL, 0xffff800081000000UL,
				   4096UL, NULL, 0, spans,
				   TOSYA_TEXT_MAX_SPANS);
	check(n == 1 && spans[0].start == 0xffff800080010000UL &&
		      spans[0].end == 0xffff800081000000UL,
	      "empty exclusions preserve single full text span");

	/* Nested hole inside a wider hole must not shrink the running union end. */
	{
		const struct tosya_text_exclusion nested_excl[] = {
			{ 0xffff800080100000UL, 0xffff800080500000UL, false },
			{ 0xffff800080200000UL, 0xffff800080300000UL, false },
			{ 0xffff800080400000UL, 0xffff800080600000UL, false },
		};

		n = tosya_build_text_spans(0xffff800080010000UL,
					   0xffff800081000000UL, 4096UL,
					   nested_excl, 3, spans,
					   TOSYA_TEXT_MAX_SPANS);
		check(n == 2 && spans[0].start == 0xffff800080010000UL &&
			      spans[0].end == 0xffff800080100000UL &&
			      spans[1].start == 0xffff800080600000UL &&
			      spans[1].end == 0xffff800081000000UL,
		      "nested hole inside wider exclusion merges into full union");
	}

	/* Boundary clamping, sub-word rounding, and capacity exhaustion. */
	{
		const struct tosya_text_exclusion edge_excl[] = {
			{ 0xffff800080008000UL, 0xffff80008000f000UL, true },
			{ 0xffff80008000f800UL, 0xffff800080012000UL, true },
			{ 0xffff800080500002UL, 0xffff80008050000eUL, false },
			{ 0xffff800080ffe000UL, 0xffff800081004000UL, true },
		};

		n = tosya_build_text_spans(0xffff800080010000UL,
					   0xffff800081000000UL, 4096UL,
					   edge_excl, 4, spans,
					   TOSYA_TEXT_MAX_SPANS);
		check(n == 2,
		      "left/right straddling exclusions clamp cleanly to [_stext, _etext)");
		check(spans[0].start == 0xffff800080012000UL &&
			      spans[0].end == 0xffff800080500000UL,
		      "left clamp and sub-word start rounding");
		check(spans[1].start == 0xffff800080500010UL &&
			      spans[1].end == 0xffff800080ffe000UL,
		      "sub-word end rounding and right clamp");

		check(tosya_build_text_spans(0xffff800080010000UL,
					     0xffff800081000000UL, 4096UL,
					     edge_excl, 4, spans, 1) == -ENOSPC,
		      "returns -ENOSPC when output span capacity is too small");
	}

	/*
	 * Half-missing outer bound strictly outside [_stext, _etext) after
	 * granularity expansion is harmless and ignored, whereas sharing a
	 * page-aligned boundary page with unaligned text still fails closed.
	 */
	{
		const struct tosya_text_exclusion outer_half[] = {
			{ 0UL, 0xffff800080010000UL, false },
			{ 0UL, 0xffff80008000f000UL, true },
			{ 0xffff800081000000UL, 0UL, false },
			{ 0xffff800081001000UL, 0UL, true },
		};
		const struct tosya_text_exclusion shared_head_page[] = {
			{ 0UL, 0xffff800080010800UL, true },
		};
		const struct tosya_text_exclusion shared_tail_page[] = {
			{ 0xffff800080fff800UL, 0UL, true },
		};

		n = tosya_build_text_spans(0xffff800080010000UL,
					   0xffff800081000000UL, 4096UL,
					   outer_half, 4, spans,
					   TOSYA_TEXT_MAX_SPANS);
		check(n == 1 && spans[0].start == 0xffff800080010000UL &&
			      spans[0].end == 0xffff800081000000UL,
		      "ignores missing outer bound for section strictly outside [_stext, _etext)");
		check(tosya_build_text_spans(0xffff800080010800UL,
					     0xffff800081000000UL, 4096UL,
					     shared_head_page, 1, spans,
					     TOSYA_TEXT_MAX_SPANS) == -EINVAL,
		      "rejects missing start when page-aligned end shares head page with _stext");
		check(tosya_build_text_spans(0xffff800080010000UL,
					     0xffff800080fff800UL, 4096UL,
					     shared_tail_page, 1, spans,
					     TOSYA_TEXT_MAX_SPANS) == -EINVAL,
		      "rejects missing end when page-aligned start shares tail page with _etext");
	}

	/* Fail-closed validation for malformed symbol pairs and bounds. */
	{
		const struct tosya_text_exclusion half_start[] = {
			{ 0xffff800080500000UL, 0UL, true },
		};
		const struct tosya_text_exclusion half_end[] = {
			{ 0UL, 0xffff800080510000UL, true },
		};
		const struct tosya_text_exclusion inverted[] = {
			{ 0xffff800080510000UL, 0xffff800080500000UL, true },
		};
		const struct tosya_text_exclusion full_cover[] = {
			{ 0xffff800080010000UL, 0xffff800081000000UL, true },
		};
		const struct tosya_text_exclusion overflow_end[] = {
			{ ~(unsigned long)0 - 2047UL, ~(unsigned long)0 - 15UL,
			  true },
		};

		check(tosya_build_text_spans(0xffff800080010000UL,
					     0xffff800081000000UL, 4096UL,
					     half_start, 1, spans,
					     TOSYA_TEXT_MAX_SPANS) == -EINVAL,
		      "rejects missing end symbol");
		check(tosya_build_text_spans(0xffff800080010000UL,
					     0xffff800081000000UL, 4096UL,
					     half_end, 1, spans,
					     TOSYA_TEXT_MAX_SPANS) == -EINVAL,
		      "rejects missing start symbol");
		check(tosya_build_text_spans(0xffff800080010000UL,
					     0xffff800081000000UL, 4096UL,
					     inverted, 1, spans,
					     TOSYA_TEXT_MAX_SPANS) == -EINVAL,
		      "rejects inverted exclusion range");
		check(tosya_build_text_spans(0xffff800080010000UL,
					     0xffff800081000000UL, 4096UL,
					     full_cover, 1, spans,
					     TOSYA_TEXT_MAX_SPANS) == -EINVAL,
		      "rejects exclusion wiping entire kernel text");
		check(tosya_build_text_spans(0xffff800080010000UL,
					     0xffff800081000000UL, 4096UL,
					     overflow_end, 1, spans,
					     TOSYA_TEXT_MAX_SPANS) == -EINVAL,
		      "rejects page alignment wrap-around near ULONG_MAX");
		check(tosya_build_text_spans(0xffff800080010002UL,
					     0xffff800081000000UL, 4096UL, NULL,
					     0, spans,
					     TOSYA_TEXT_MAX_SPANS) == -EINVAL,
		      "rejects unaligned text_start");
		check(tosya_build_text_spans(0xffff800080010000UL,
					     0xffff800081000002UL, 4096UL, NULL,
					     0, spans,
					     TOSYA_TEXT_MAX_SPANS) == -EINVAL,
		      "rejects unaligned text_end");
		check(tosya_build_text_spans(0UL, 0xffff800081000000UL, 4096UL,
					     NULL, 0, spans,
					     TOSYA_TEXT_MAX_SPANS) == -EINVAL,
		      "rejects zero text_start");
		check(tosya_build_text_spans(0xffff800081000000UL,
					     0xffff800080010000UL, 4096UL, NULL,
					     0, spans,
					     TOSYA_TEXT_MAX_SPANS) == -EINVAL,
		      "rejects inverted text bounds");
		check(tosya_build_text_spans(0xffff800080010000UL,
					     0xffff800081000000UL, 4096UL, NULL,
					     0, NULL,
					     TOSYA_TEXT_MAX_SPANS) == -EINVAL,
		      "rejects NULL output buffer");
		check(tosya_build_text_spans(0xffff800080010000UL,
					     0xffff800081000000UL, 4096UL, NULL,
					     0, spans, 0) == -EINVAL,
		      "rejects zero output capacity");
		check(tosya_build_text_spans(
			      0xffff800080010000UL, 0xffff800081000000UL, 0UL,
			      NULL, 0, spans, TOSYA_TEXT_MAX_SPANS) == -EINVAL,
		      "rejects zero page_size");
		check(tosya_build_text_spans(0xffff800080010000UL,
					     0xffff800081000000UL, 4095UL, NULL,
					     0, spans,
					     TOSYA_TEXT_MAX_SPANS) == -EINVAL,
		      "rejects non-power-of-two page_size");
		check(tosya_build_text_spans(0xffff800080010000UL,
					     0xffff800081000000UL, 4096UL, NULL,
					     1, spans,
					     TOSYA_TEXT_MAX_SPANS) == -EINVAL,
		      "rejects NULL excl with non-zero count");
		check(tosya_build_text_spans(
			      0xffff800080010000UL, 0xffff800081000000UL,
			      4096UL, half_start,
			      TOSYA_TEXT_MAX_EXCLUSIONS + 1u, spans,
			      TOSYA_TEXT_MAX_SPANS) == -EINVAL,
		      "rejects excl_count above TOSYA_TEXT_MAX_EXCLUSIONS");

		spans[0].start = 0xffff800080010000UL;
		spans[0].end = 0xffff800081000000UL;
		check(!tosya_text_spans_contain(NULL, 1, 0xffff800080010000UL,
						4),
		      "contain rejects NULL spans");
		check(!tosya_text_spans_contain(spans, 0, 0xffff800080010000UL,
						4),
		      "contain rejects zero nspans");
		check(!tosya_text_spans_contain(spans, 1, 0UL, 4),
		      "contain rejects zero addr");
		check(!tosya_text_spans_contain(spans, 1, 0xffff800080010000UL,
						0),
		      "contain rejects zero size");
		check(!tosya_text_spans_contain(spans, 1, 0xffff800080010002UL,
						4),
		      "contain rejects unaligned addr");
		check(!tosya_text_spans_contain(spans, 1, 0xffff800080010000UL,
						6),
		      "contain rejects unaligned size");
		check(!tosya_text_spans_contain(spans, 1, ~(unsigned long)0 - 3,
						8),
		      "contain rejects address+size wrap-around");
		spans[0].end = spans[0].start;
		check(!tosya_text_spans_contain(spans, 1, 0xffff800080010000UL,
						4),
		      "contain rejects empty/inverted span entry");
	}
}

static void test_evict_plan(void)
{
	struct tosya_evict_probes p;

	check(tosya_plan_evict(NULL) == TOSYA_EVICT_PLAN_NONE,
	      "evict plan rejects NULL");

	/* Standard non-inlined GKI (5.10..6.12): iput -> iput_final -> BL evict,
	 * batch callers -> dispose_list -> BL evict. */
	memset(&p, 0, sizeof(p));
	p.evict_present = true;
	p.wb_wait_present = true;
	p.invalidate_range_rc = 0;
	p.iput_br_iput_final = 1;
	p.iput_final_bl_evict = 1;
	p.dispose_bl_evict = 1;
	p.evict_inodes_br_dispose = 1;
	p.prune_br_dispose = 1;
	p.invalidate_br_dispose = 1;
	check(tosya_plan_evict(&p) == TOSYA_EVICT_PLAN_DIRECT,
	      "evict plan selects direct evict when all roots reach BL evict");

	/* GKI 6.18 without invalidate_inodes (-ENOENT). */
	p.invalidate_range_rc = -ENOENT;
	p.invalidate_br_dispose = -ENOENT;
	p.invalidate_bl_evict = -ENOENT;
	check(tosya_plan_evict(&p) == TOSYA_EVICT_PLAN_DIRECT,
	      "evict plan accepts absent invalidate_inodes (-ENOENT)");

	/* Issue #9 OnePlus 6.1 PGO topology:
	 * iput inlines iput_final + evict (calling BL inode_wait_for_writeback);
	 * evict_inodes and prune_icache_sb inline dispose_list and BL evict;
	 * invalidate_inodes calls BL dispose_list -> BL evict;
	 * android_vh_evict is absent. */
	memset(&p, 0, sizeof(p));
	p.evict_present = true;
	p.wb_wait_present = true;
	p.tracepoint_ok = false;
	p.invalidate_range_rc = 0;
	p.iput_bl_evict = 0;
	p.iput_final_bl_evict = -ENOENT;
	p.iput_br_iput_final = -ENOENT;
	p.dispose_bl_evict = 1;
	p.evict_inodes_bl_evict = 1;
	p.prune_bl_evict = 1;
	p.invalidate_bl_evict = 0;
	p.invalidate_br_dispose = 1;
	p.dispose_br_evict = 1;
	p.evict_inodes_br_evict = 1;
	p.prune_br_evict = 1;
	p.evict_bl_wb = 1;
	p.iput_bl_wb = 1;
	p.iput_final_bl_wb = -ENOENT;
	check(tosya_plan_evict(&p) == TOSYA_EVICT_PLAN_WRITEBACK_WAIT,
	      "evict plan selects inode_wait_for_writeback on OnePlus 6.1 PGO topology");

	/* When android_vh_evict tracepoint is available (6.12/6.18), prefer it
	 * over inode_wait_for_writeback once direct evict is incomplete. */
	p.tracepoint_ok = true;
	check(tosya_plan_evict(&p) == TOSYA_EVICT_PLAN_TRACEPOINT,
	      "evict plan prefers android_vh_evict over writeback wait");
	p.tracepoint_ok = false;

	/* Tail-call B evict in iput cannot be patched directly by BL scanner,
	 * but still reaches BL inode_wait_for_writeback inside evict(). */
	p.iput_bl_wb = 0;
	p.iput_br_evict = 1;
	check(tosya_plan_evict(&p) == TOSYA_EVICT_PLAN_WRITEBACK_WAIT,
	      "evict plan rejects tail-call B for direct evict but accepts forwarding to writeback wait");

	/* Fail-closed when prune_icache_sb lacks coverage. */
	p.prune_br_evict = 0;
	p.prune_br_dispose = 0;
	p.prune_bl_wb = 0;
	check(tosya_plan_evict(&p) == TOSYA_EVICT_PLAN_NONE,
	      "evict plan fails closed when prune_icache_sb is uncovered");
	p.prune_br_evict = 1;

	/* Fail-closed when invalidate_inodes exists in text but is uncovered. */
	p.invalidate_br_dispose = 0;
	p.invalidate_br_evict = 0;
	p.invalidate_bl_wb = 0;
	check(tosya_plan_evict(&p) == TOSYA_EVICT_PLAN_NONE,
	      "evict plan fails closed when present invalidate_inodes is uncovered");
	p.invalidate_br_dispose = 1;

	/* Fail-closed on malformed invalidate_inodes range or probe read error. */
	p.invalidate_range_rc = -ERANGE;
	check(tosya_plan_evict(&p) == TOSYA_EVICT_PLAN_NONE,
	      "evict plan fails closed on -ERANGE invalidate_inodes range");
	p.invalidate_range_rc = 0;

	p.iput_bl_wb = -EFAULT;
	p.iput_br_evict = 0;
	check(tosya_plan_evict(&p) == TOSYA_EVICT_PLAN_NONE,
	      "evict plan fails closed on -EFAULT probe error");

	/* Partial multi-site inlining inside evict_inodes (one site inlined to
	 * BL inode_wait_for_writeback, one cold site still calling BL evict):
	 * direct BL evict must be rejected; writeback wait succeeds iff evict()
	 * itself also calls BL inode_wait_for_writeback. */
	memset(&p, 0, sizeof(p));
	p.evict_present = true;
	p.wb_wait_present = true;
	p.invalidate_range_rc = -ENOENT;
	p.iput_bl_evict = 1;
	p.iput_br_evict = 1;
	p.evict_inodes_bl_evict = 1;
	p.evict_inodes_br_evict = 1;
	p.evict_inodes_bl_wb = 1;
	p.prune_bl_evict = 1;
	p.prune_br_evict = 1;
	p.evict_bl_wb = 1;
	check(tosya_plan_evict(&p) == TOSYA_EVICT_PLAN_WRITEBACK_WAIT,
	      "evict plan rejects partial direct evict and selects writeback wait");
	p.evict_bl_wb = 0;
	check(tosya_plan_evict(&p) == TOSYA_EVICT_PLAN_NONE,
	      "evict plan fails closed when partial evict_inodes branches to evict without wb BL");

	/* Probe error (-E2BIG / -EFAULT) on a negative-guard probe must fail
	 * closed for direct/wb plans while still allowing android_vh_evict. */
	memset(&p, 0, sizeof(p));
	p.evict_present = true;
	p.wb_wait_present = true;
	p.invalidate_range_rc = -ENOENT;
	p.iput_bl_evict = 1;
	p.evict_inodes_bl_evict = 1;
	p.prune_bl_evict = 1;
	p.evict_inodes_bl_wb = -E2BIG;
	check(tosya_plan_evict(&p) == TOSYA_EVICT_PLAN_NONE,
	      "evict plan fails closed when direct wb negative-guard probe returns -E2BIG");
	p.tracepoint_ok = true;
	check(tosya_plan_evict(&p) == TOSYA_EVICT_PLAN_TRACEPOINT,
	      "evict plan still accepts android_vh_evict when scan probes error");
	p.tracepoint_ok = false;

	/* Probe error on *_br_evict negative-guard probe must fail closed for wb. */
	memset(&p, 0, sizeof(p));
	p.evict_present = true;
	p.wb_wait_present = true;
	p.invalidate_range_rc = -ENOENT;
	p.iput_bl_wb = 1;
	p.evict_inodes_bl_wb = 1;
	p.prune_bl_wb = 1;
	p.evict_bl_wb = 0;
	p.evict_inodes_br_evict = -EFAULT;
	check(tosya_plan_evict(&p) == TOSYA_EVICT_PLAN_NONE,
	      "evict plan fails closed when wb evict-branch probe returns -EFAULT");

	/* Partial multi-site dispose_list / iput_final inlining where one site
	 * hits BL evict (or BL wb) and another still branches to an uncovered
	 * helper must fail closed. */
	memset(&p, 0, sizeof(p));
	p.evict_present = true;
	p.wb_wait_present = true;
	p.invalidate_range_rc = -ENOENT;
	p.iput_bl_evict = 1;
	p.evict_inodes_bl_evict = 1;
	p.evict_inodes_br_dispose = 1;
	p.dispose_bl_evict = 0;
	p.prune_bl_evict = 1;
	check(tosya_plan_evict(&p) == TOSYA_EVICT_PLAN_NONE,
	      "evict plan rejects direct evict when evict_inodes also branches to uncovered dispose_list");

	p.evict_inodes_br_dispose = 0;
	p.iput_br_iput_final = 1;
	p.iput_final_bl_evict = 0;
	check(tosya_plan_evict(&p) == TOSYA_EVICT_PLAN_NONE,
	      "evict plan rejects direct evict when iput also branches to uncovered iput_final");

	memset(&p, 0, sizeof(p));
	p.evict_present = true;
	p.wb_wait_present = true;
	p.invalidate_range_rc = -ENOENT;
	p.iput_bl_wb = 1;
	p.evict_inodes_bl_wb = 1;
	p.evict_inodes_br_dispose = 1;
	p.dispose_bl_wb = 0;
	p.dispose_br_evict = 0;
	p.prune_bl_wb = 1;
	check(tosya_plan_evict(&p) == TOSYA_EVICT_PLAN_NONE,
	      "evict plan rejects wb when evict_inodes also branches to uncovered dispose_list");

	p.evict_inodes_br_dispose = 0;
	p.iput_br_iput_final = 1;
	p.iput_final_bl_wb = 0;
	p.iput_final_br_evict = 0;
	check(tosya_plan_evict(&p) == TOSYA_EVICT_PLAN_NONE,
	      "evict plan rejects wb when iput also branches to uncovered iput_final");
}

static void test_dlookup_plan(void)
{
	struct tosya_dlookup_probes p;

	check(tosya_plan_dlookup(NULL) == TOSYA_DLOOKUP_PLAN_NONE,
	      "dlookup plan rejects NULL");

	/* Standard GKI: lookup_fast hooked directly, callers BL d_lookup. */
	memset(&p, 0, sizeof(p));
	p.lookup_fast_usable = true;
	p.fast_hook_active = true;
	p.raw_present = true;
	p.d_probe = 1;
	p.self_bl = 1;
	p.direct_raw_bl = 0;
	check(tosya_plan_dlookup(&p) == TOSYA_DLOOKUP_PLAN_D_LOOKUP,
	      "dlookup plan selects single d_lookup when lookup_fast is direct");

	/* ThinLTO GKI: lookup_fast inlined (__d_lookup_rcu active), d_lookup
	 * calls BL __d_lookup -> single __d_lookup covers everything. */
	p.lookup_fast_usable = false;
	p.ref_raw_bl = 1;
	check(tosya_plan_dlookup(&p) == TOSYA_DLOOKUP_PLAN_RAW_ONLY,
	      "dlookup plan selects single __d_lookup when d_lookup calls BL __d_lookup");

	/* Issue #9 OnePlus 6.1 PGO topology: lookup_fast inlined (__d_lookup_rcu
	 * active, REF walk calls BL __d_lookup), and d_lookup inlines __d_lookup
	 * (self_bl == 0) -> split d_lookup + __d_lookup hooks. */
	p.self_bl = 0;
	check(tosya_plan_dlookup(&p) == TOSYA_DLOOKUP_PLAN_SPLIT,
	      "dlookup plan selects split d_lookup + __d_lookup on OnePlus 6.1 PGO topology");

	/* Fail-closed if __d_lookup_rcu is active (!lookup_fast_usable) but
	 * inlined lookup_fast's REF-walk __d_lookup was also inlined away. */
	p.ref_raw_bl = 0;
	check(tosya_plan_dlookup(&p) == TOSYA_DLOOKUP_PLAN_NONE,
	      "dlookup plan fails closed when inlined lookup_fast loses REF-walk BL __d_lookup");
	p.ref_raw_bl = 1;

	/* DIR_COMPAT candidate (fast_hook_active == false): keep single d_lookup
	 * when no direct d_lookup caller inlined __d_lookup so HOOK_REF_LOOKUP
	 * owns REF-walk __d_lookup. */
	p.fast_hook_active = false;
	p.direct_raw_bl = 0;
	check(tosya_plan_dlookup(&p) == TOSYA_DLOOKUP_PLAN_D_LOOKUP,
	      "dlookup plan leaves REF-walk __d_lookup to DIR_COMPAT when fast-walk is absent");

	/* If a direct d_lookup caller also inlined __d_lookup while self_bl == 0,
	 * split mode is still selected to cover both direct caller sets. */
	p.direct_raw_bl = 1;
	check(tosya_plan_dlookup(&p) == TOSYA_DLOOKUP_PLAN_SPLIT,
	      "dlookup plan selects split mode when direct callers mix BL d_lookup and BL __d_lookup");

	/* All d_lookup callers inlined d_lookup (d_probe == 0). */
	p.fast_hook_active = true;
	p.d_probe = 0;
	check(tosya_plan_dlookup(&p) == TOSYA_DLOOKUP_PLAN_RAW_ONLY,
	      "dlookup plan selects __d_lookup when no BL d_lookup sites exist");

	/* Fail-closed on missing __d_lookup or probe errors. */
	p.raw_present = false;
	check(tosya_plan_dlookup(&p) == TOSYA_DLOOKUP_PLAN_NONE,
	      "dlookup plan fails closed when __d_lookup is absent");
	p.raw_present = true;

	p.d_probe = -EFAULT;
	check(tosya_plan_dlookup(&p) == TOSYA_DLOOKUP_PLAN_NONE,
	      "dlookup plan fails closed on d_probe -EFAULT");
	p.d_probe = 1;

	p.self_bl = -E2BIG;
	check(tosya_plan_dlookup(&p) == TOSYA_DLOOKUP_PLAN_NONE,
	      "dlookup plan fails closed on self_bl -E2BIG");
}

static void test_splice_alias_plan(void)
{
	/* Pre-6.18 GKI: d_splice_alias_ops absent, filesystems BL d_splice_alias. */
	check(tosya_plan_splice_alias(1, -ENOENT, -ENOENT) ==
		      TOSYA_SPLICE_PLAN_SPLICE_ALIAS,
	      "splice plan selects d_splice_alias on < 6.18");

	/* Standard 6.18 GKI: filesystems BL d_splice_alias, /proc BL d_splice_alias_ops. */
	check(tosya_plan_splice_alias(1, 0, 1) ==
		      TOSYA_SPLICE_PLAN_SPLICE_ALIAS,
	      "splice plan keeps d_splice_alias on 6.18 when FS lookups do not inline it");

	/* 6.18+ LTO: all FS lookups inline d_splice_alias into BL d_splice_alias_ops. */
	check(tosya_plan_splice_alias(0, 1, 0) ==
		      TOSYA_SPLICE_PLAN_SPLICE_ALIAS_OPS,
	      "splice plan falls back to d_splice_alias_ops when d_splice_alias is fully inlined");

	/* 6.18+ partial LTO: mixed FS callers while d_splice_alias still BLs d_splice_alias_ops. */
	check(tosya_plan_splice_alias(1, 1, 1) ==
		      TOSYA_SPLICE_PLAN_SPLICE_ALIAS_OPS,
	      "splice plan selects d_splice_alias_ops on mixed inlining when wrapper BLs ops");

	/* Fail-closed if mixed FS callers exist and wrapper tail-branched without BL. */
	check(tosya_plan_splice_alias(1, 1, 0) == TOSYA_SPLICE_PLAN_NONE,
	      "splice plan fails closed on mixed callers without wrapper BL");
	check(tosya_plan_splice_alias(0, 0, 0) == TOSYA_SPLICE_PLAN_NONE,
	      "splice plan fails closed when neither target has FS BL sites");
	check(tosya_plan_splice_alias(-EFAULT, 0, 0) == TOSYA_SPLICE_PLAN_NONE,
	      "splice plan fails closed on probe error");
}

static void test_ref_walk_covered(void)
{
	struct tosya_refwalk_probes p;

	check(!tosya_ref_walk_covered(NULL), "ref_walk rejects NULL");

	/* Real GKI 5.10..6.18 topology: path_lookupat -> walk_component +
	 * link_path_walk, path_openat -> link_path_walk + lookup_fast,
	 * walk_component -> lookup_fast, link_path_walk -> lookup_fast +
	 * walk_component, lookup_fast -> BL __d_lookup. */
	memset(&p, 0, sizeof(p));
	p.lf_bl_dl = 1;
	p.wc_br_lf = 1;
	p.lpw_br_lf = 1;
	p.lpw_br_wc = 1;
	p.pl_br_lpw = 1;
	p.pl_br_wc = 1;
	p.po_br_lpw = 1;
	p.po_br_lf = 1;
	p.po_bl_dl = 1; /* 5.10/5.15 lookup_open inlined d_lookup */
	check(tosya_ref_walk_covered(&p),
	      "ref_walk accepts real GKI 5.10..6.18 call graph");

	/* Partial/broken lookup_fast: path_openat has BL __d_lookup from
	 * lookup_open, but still branches to lookup_fast whose __d_lookup was
	 * inlined away -> must fail closed. */
	p.lf_bl_dl = 0;
	check(!tosya_ref_walk_covered(&p),
	      "ref_walk rejects uncovered lookup_fast even when path_openat has lookup_open BL __d_lookup");

	/* Heavily LTO-inlined kernel: lookup_fast and __d_lookup_rcu inlined
	 * into walk_component, link_path_walk, and path_openat. */
	memset(&p, 0, sizeof(p));
	p.wc_bl_dl = 1;
	p.lpw_bl_dl = 1;
	p.lpw_br_wc = 1;
	p.pl_br_lpw = 1;
	p.pl_br_wc = 1;
	p.po_br_lpw = 1;
	p.po_bl_dl = 1;
	check(tosya_ref_walk_covered(&p),
	      "ref_walk accepts heavily LTO-inlined lookup_fast + __d_lookup_rcu topology");

	/* Extreme LTO-inlined kernel: walk_component and open_last_lookups also
	 * inlined directly into link_path_walk, path_lookupat, path_openat. */
	memset(&p, 0, sizeof(p));
	p.lpw_bl_dl = 1;
	p.pl_bl_dl = 1;
	p.pl_br_lpw = 1;
	p.po_bl_dl = 1;
	p.po_br_lpw = 1;
	check(tosya_ref_walk_covered(&p),
	      "ref_walk accepts extreme LTO-inlined 3-root BL __d_lookup topology");

	/* Non-inlined open_last_lookups -> lookup_fast_for_open -> lookup_fast. */
	memset(&p, 0, sizeof(p));
	p.lf_bl_dl = 1;
	p.wc_br_lf = 1;
	p.lfo_br_lf = 1;
	p.oll_br_lfo = 1;
	p.lpw_br_wc = 1;
	p.pl_br_lpw = 1;
	p.pl_br_wc = 1;
	p.po_br_lpw = 1;
	p.po_br_oll = 1;
	check(tosya_ref_walk_covered(&p),
	      "ref_walk accepts open_last_lookups -> lookup_fast_for_open -> lookup_fast chain");

	/* Probe error must fail closed. */
	p.oll_br_lfo = -EFAULT;
	check(!tosya_ref_walk_covered(&p),
	      "ref_walk fails closed on probe error");
}

static void test_iterate_covered(void)
{
	struct tosya_iterate_probes p;

	check(!tosya_iterate_covered(NULL), "iterate rejects NULL");

	/* GKI 5.10/5.15 topology: __arm64_sys_getdents* -> __do_* -> BL iterate_dir,
	 * compat old_readdir direct BL iterate_dir. */
	memset(&p, 0, sizeof(p));
	p.iterate_present = true;
	p.gd64_br_do = 1;
	p.do_gd64_bl = 1;
	p.gd_range_rc = 0;
	p.gd_br_do = 1;
	p.do_gd_bl = 1;
	p.cgd_range_rc = 0;
	p.cgd_br_do = 1;
	p.do_cgd_bl = 1;
	p.cold_range_rc = 0;
	p.cold_bl = 1;
	p.cgd64_range_rc = -ENOENT;
	check(tosya_iterate_covered(&p),
	      "iterate accepts GKI 5.10/5.15 __do_sys_getdents* topology");

	/* GKI 6.1..6.18 topology: all four syscall entrypoints direct BL iterate_dir. */
	memset(&p, 0, sizeof(p));
	p.iterate_present = true;
	p.gd64_bl = 1;
	p.gd_range_rc = 0;
	p.gd_bl = 1;
	p.cgd_range_rc = 0;
	p.cgd_bl = 1;
	p.cold_range_rc = 0;
	p.cold_bl = 1;
	p.cgd64_range_rc = -ENOENT;
	check(tosya_iterate_covered(&p),
	      "iterate accepts GKI 6.1..6.18 direct BL iterate_dir topology");

	/* 64-bit-only kernel without compat syscalls (-ENOENT). */
	p.cgd_range_rc = -ENOENT;
	p.cold_range_rc = -ENOENT;
	check(tosya_iterate_covered(&p),
	      "iterate accepts 64-bit-only kernel with -ENOENT compat syscalls");

	/* Partial inlining of iterate_dir into getdents64 must return false so
	 * Tosya disables HOOK_ITERATE_DIR and falls back cleanly to i_fop. */
	p.gd64_bl = 0;
	check(!tosya_iterate_covered(&p),
	      "iterate rejects partial inlining when getdents64 lacks BL iterate_dir");
}

static void test_security_create_plan(void)
{
	/* GKI 5.15..6.18 ThinLTO topology: may_o_create inlined into path_openat,
	 * emitting direct BL security_inode_create. */
	check(tosya_plan_security_create(1, -ENOENT, -ENOENT, 1) ==
		      TOSYA_CREATE_PLAN_SECURITY_CREATE,
	      "create plan selects security_inode_create when may_o_create is inlined");

	/* Non-inlined may_o_create that itself emits BL security_inode_create. */
	check(tosya_plan_security_create(0, 1, 1, 0) ==
		      TOSYA_CREATE_PLAN_SECURITY_CREATE,
	      "create plan selects security_inode_create via out-of-line may_o_create");

	/* Non-inlined may_o_create that tail-branches B security_inode_create
	 * or omits it under CONFIG_SECURITY=n. */
	check(tosya_plan_security_create(0, 0, 1, 0) ==
		      TOSYA_CREATE_PLAN_MAY_O_CREATE,
	      "create plan falls back to may_o_create on tail-branch");
	check(tosya_plan_security_create(-ENOENT, -ENOENT, 1, 0) ==
		      TOSYA_CREATE_PLAN_MAY_O_CREATE,
	      "create plan falls back to may_o_create when security_inode_create is absent");

	/* GKI 5.10 Full-LTO topology: both may_o_create and security_inode_create
	 * inlined into path_openat, leaving caller-scoped BL inode_permission. */
	check(tosya_plan_security_create(0, -ENOENT, -ENOENT, 1) ==
		      TOSYA_CREATE_PLAN_OPEN_PERM,
	      "create plan falls back to path_openat inode_permission on 5.10 Full-LTO");

	/* Missing coverage or probe error fails closed to NONE. */
	check(tosya_plan_security_create(0, 0, 0, 0) == TOSYA_CREATE_PLAN_NONE,
	      "create plan rejects missing BL coverage");
	check(tosya_plan_security_create(-EFAULT, 0, 1, 1) ==
		      TOSYA_CREATE_PLAN_NONE,
	      "create plan fails closed on probe error");
}

int main(void)
{
	test_veneer();
	test_scan();
	test_cfi_jt();
	test_lto_alias();
	test_text_spans();
	test_evict_plan();
	test_dlookup_plan();
	test_splice_alias_plan();
	test_ref_walk_covered();
	test_iterate_covered();
	test_security_create_plan();
	if (failures) {
		fprintf(stderr, "callsite_test: %d failure(s)\n", failures);
		return 1;
	}
	printf("callsite_test: ok\n");
	return 0;
}
