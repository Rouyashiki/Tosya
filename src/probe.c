// SPDX-License-Identifier: GPL-2.0
/* Bounded, read-only caller inspection. A failed read is never a negative match. */
#include <linux/errno.h>
#include <linux/slab.h>
#include <linux/string.h>

#include "tosya.h"
#include "callsite.h"

#define TOSYA_PROBE_BYTES 32768u

static bool tosya_buf_has_branch(const u32 *buf, unsigned long text_va,
				 size_t words, unsigned long target_va,
				 bool allow_b)
{
	size_t i;

	if (!allow_b)
		return tosya_callsite_scan(buf, text_va, words, target_va, NULL,
					   0) != 0;
	for (i = 0; i < words; i++) {
		const u32 insn = buf[i];
		const unsigned long pc = text_va + i * sizeof(u32);

		if ((insn & 0x7C000000u) != ARM64_B)
			continue;
		if (arm64_bl_target(pc, insn) == target_va)
			return true;
	}
	return false;
}

static int tosya_probe_has_branch(const char *sym, unsigned long target,
				  unsigned long alt_target, bool allow_b,
				  u32 *buf)
{
	unsigned long addr = 0, size = 0;
	size_t bytes, words;
	int rc = tosya_symbol_range(sym, &addr, &size);

	if (rc)
		return rc;
	bytes = size > TOSYA_PROBE_BYTES ? TOSYA_PROBE_BYTES : size;
	if (!tosya_read((const void *)addr, buf, bytes))
		return -EFAULT;
	words = bytes / sizeof(u32);
	if (tosya_buf_has_branch(buf, addr, words, target, allow_b) ||
	    (alt_target &&
	     tosya_buf_has_branch(buf, addr, words, alt_target, allow_b)))
		return 1;
	return size > bytes ? -E2BIG : 0;
}

static int tosya_probe_callers(const char *callee, const char *const *probes,
			       bool allow_b)
{
	const unsigned long target = tosya_lookup_raw(callee);
	const unsigned long alt_target = tosya_lookup_cfi_jt(callee, target);
	const char *const *p;
	u32 *buf;
	bool scanned = false;
	int error = 0, result = -ENOENT;

	if (!target)
		return -ENOENT;
	buf = kmalloc(TOSYA_PROBE_BYTES, GFP_KERNEL);
	if (!buf)
		return -ENOMEM;
	for (p = probes; *p; p++) {
		char cold[128];
		const char *name = *p;
		int part;

		for (part = 0; part < 2; part++) {
			int rc = tosya_probe_has_branch(
				name, target, alt_target, allow_b, buf);

			if (rc > 0) {
				result = 1;
				goto out;
			}
			if (rc == -ENOENT)
				break;
			if (rc == 0)
				scanned = true;
			else if (!error)
				error = rc;
			if (part || strstr(*p, ".cold"))
				break;
			rc = snprintf(cold, sizeof(cold), "%s.cold", *p);
			if (rc <= 0 || (size_t)rc >= sizeof(cold)) {
				error = -ENAMETOOLONG;
				break;
			}
			name = cold;
		}
	}
	result = error ? error : (scanned ? 0 : -ENOENT);
out:
	kfree(buf);
	return result;
}

int tosya_has_bl_to(const char *callee, const char *const *probes)
{
	return tosya_probe_callers(callee, probes, false);
}

int tosya_has_branch_to(const char *callee, const char *const *probes)
{
	return tosya_probe_callers(callee, probes, true);
}
