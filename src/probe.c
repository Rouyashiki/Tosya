// SPDX-License-Identifier: GPL-2.0
/* Bounded, read-only caller inspection. A failed read is never a negative match. */
#include <linux/errno.h>
#include <linux/slab.h>
#include <linux/string.h>

#include "tosya.h"
#include "callsite.h"

#define TOSYA_PROBE_BYTES 32768u

static int tosya_probe_has_bl(const char *sym, unsigned long target, u32 *buf)
{
	unsigned long addr = 0, size = 0;
	size_t bytes;
	int rc = tosya_symbol_range(sym, &addr, &size);

	if (rc)
		return rc;
	bytes = size > TOSYA_PROBE_BYTES ? TOSYA_PROBE_BYTES : size;
	if (!tosya_read((const void *)addr, buf, bytes))
		return -EFAULT;
	if (tosya_callsite_scan(buf, addr, bytes / sizeof(u32), target, NULL,
				0))
		return 1;
	return size > bytes ? -E2BIG : 0;
}

int tosya_has_bl_to(const char *callee, const char *const *probes)
{
	const unsigned long target = tosya_lookup_raw(callee);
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
			int rc = tosya_probe_has_bl(name, target, buf);

			if (rc > 0) {
				result = 1;
				goto out;
			}
			if (rc == 0)
				scanned = true;
			else if (rc != -ENOENT && !error)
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
