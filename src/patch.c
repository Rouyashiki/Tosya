// SPDX-License-Identifier: GPL-2.0
/*
 * patch.c - symbol resolution, safe kernel text reads, and atomic A64
 * instruction patching.
 *
 * Live instructions are rewritten through the running kernel's
 * aarch64_insn_patch_text_nosync() inside stop_machine(), comparing every
 * expected instruction before modifying anything, completing cache maintenance
 * while CPUs are stopped, and issuing ISB on every online CPU before resuming.
 */
#include <linux/atomic.h>
#include <linux/cpu.h>
#include <linux/fs.h>
#include <linux/kprobes.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/rcupdate.h>
#include <linux/stop_machine.h>
#include <linux/string.h>
#include <linux/version.h>

#include "tosya.h"
#include "callsite.h"

static int probe_noop(struct kprobe *p, struct pt_regs *r)
{
	return 0;
}

static unsigned long lookup_exported(const char *symbol)
{
	struct kprobe kp = { .symbol_name = symbol, .pre_handler = probe_noop };
	unsigned long addr;

	if (register_kprobe(&kp))
		return 0;
	addr = (unsigned long)kp.addr;
	unregister_kprobe(&kp);
	return addr;
}

#define TOSYA_USE_KCFI (LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0))

static DEFINE_MUTEX(g_kallsyms_mutex);
static bool g_kallsyms_ready;
static unsigned long g_kallsyms_lookup_name_addr;
static unsigned long g_kallsyms_lookup_size_addr;
static unsigned long g_kallsyms_walk_addr;
static int g_has_cold_syms = -1;

static noinline unsigned long __nocfi
call_kallsyms_lookup_name(unsigned long fn_addr, const char *name)
{
	unsigned long (*fn)(const char *) = (void *)fn_addr;

	return fn ? fn(name) : 0;
}

static noinline int __nocfi call_kallsyms_lookup_size(unsigned long fn_addr,
						      unsigned long addr,
						      unsigned long *size,
						      unsigned long *offset)
{
	int (*fn)(unsigned long, unsigned long *, unsigned long *) =
		(void *)fn_addr;

	return fn ? fn(addr, size, offset) : 0;
}

static void ensure_kallsyms_resolved(void)
{
	unsigned long fn;

	if (likely(smp_load_acquire(&g_kallsyms_ready)))
		return;
	mutex_lock(&g_kallsyms_mutex);
	if (!g_kallsyms_ready) {
		fn = lookup_exported("kallsyms_lookup_name");
		g_kallsyms_lookup_name_addr = fn;
		g_kallsyms_lookup_size_addr =
			fn ? call_kallsyms_lookup_name(
				     fn, "kallsyms_lookup_size_offset") :
			     0;
		if (!g_kallsyms_lookup_size_addr)
			g_kallsyms_lookup_size_addr =
				lookup_exported("kallsyms_lookup_size_offset");
		g_kallsyms_walk_addr =
			fn ? call_kallsyms_lookup_name(
				     fn, "kallsyms_on_each_symbol") :
			     0;
		if (!g_kallsyms_walk_addr)
			g_kallsyms_walk_addr =
				lookup_exported("kallsyms_on_each_symbol");
		smp_store_release(&g_kallsyms_ready, true);
	}
	mutex_unlock(&g_kallsyms_mutex);
}

static noinline unsigned long __nocfi lookup_name(const char *name)
{
	ensure_kallsyms_resolved();
	return call_kallsyms_lookup_name(g_kallsyms_lookup_name_addr, name);
}

struct find_ctx {
	const char *name;
	size_t name_len;
	unsigned long addr;
	unsigned long next;
	unsigned long lto_addr;
	unsigned long lto_next;
	unsigned long lto_cfi_addr;
	bool prefer_cfi;
	bool allow_lto;
	bool lto_ambiguous;
	bool lto_cfi_ambiguous;
	bool scan_cold;
	bool seen_cold;
};

static int find_symbol_cb(void *data, const char *name, unsigned long addr)
{
	struct find_ctx *ctx = data;

	if (ctx->scan_cold && !ctx->seen_cold && name &&
	    strstr(name, ".cold") != NULL)
		ctx->seen_cold = true;

	if (ctx->addr && addr > ctx->addr && (!ctx->next || addr < ctx->next))
		ctx->next = addr;
	if (ctx->lto_addr && addr > ctx->lto_addr &&
	    (!ctx->lto_next || addr < ctx->lto_next))
		ctx->lto_next = addr;

	if (!ctx->addr && name && strcmp(name, ctx->name) == 0)
		ctx->addr = addr;
#if !TOSYA_USE_KCFI
	if (ctx->prefer_cfi && name && ctx->name_len) {
		const size_t len = ctx->name_len;

		if (strncmp(name, ctx->name, len) == 0 &&
		    strcmp(name + len, ".cfi_jt") == 0) {
			ctx->addr = addr;
			return 1;
		}
		if (ctx->allow_lto &&
		    tosya_is_lto_cfi_jt_alias(name, ctx->name, len)) {
			if (!ctx->lto_cfi_addr)
				ctx->lto_cfi_addr = addr;
			else if (addr != ctx->lto_cfi_addr)
				ctx->lto_cfi_ambiguous = true;
		}
	}
#endif
	if (ctx->allow_lto && !ctx->addr &&
	    tosya_is_lto_alias(name, ctx->name, ctx->name_len)) {
		if (!ctx->lto_addr) {
			ctx->lto_addr = addr;
			ctx->lto_next = 0;
		} else if (addr != ctx->lto_addr) {
			ctx->lto_ambiguous = true;
		}
	}
	return 0;
}

#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 6, 0)
static int find_symbol_cb_mod(void *data, const char *name, struct module *mod,
			      unsigned long addr)
{
	if (mod)
		return 0;
	return find_symbol_cb(data, name, addr);
}
#endif

static noinline int __nocfi find_symbol(const char *name, struct find_ctx *ctx,
					bool prefer_cfi, bool allow_lto)
{
	if (!name || !*name)
		return -EINVAL;
	ensure_kallsyms_resolved();
	ctx->name = name;
	ctx->name_len = strlen(name);
	ctx->addr = 0;
	ctx->next = 0;
	ctx->lto_addr = 0;
	ctx->lto_next = 0;
	ctx->lto_cfi_addr = 0;
	ctx->prefer_cfi = prefer_cfi;
	ctx->allow_lto = allow_lto;
	ctx->lto_ambiguous = false;
	ctx->lto_cfi_ambiguous = false;
	ctx->scan_cold = !prefer_cfi && READ_ONCE(g_has_cold_syms) < 0;
	ctx->seen_cold = false;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 6, 0)
	{
		int (*walk)(int (*)(void *, const char *, unsigned long),
			    void *) = (void *)g_kallsyms_walk_addr;

		if (!walk)
			return -EOPNOTSUPP;
		walk(find_symbol_cb, ctx);
	}
#else
	{
		int (*walk)(int (*)(void *, const char *, struct module *,
				    unsigned long),
			    void *) = (void *)g_kallsyms_walk_addr;

		if (!walk)
			return -EOPNOTSUPP;
		walk(find_symbol_cb_mod, ctx);
	}
#endif
	if (ctx->scan_cold)
		WRITE_ONCE(g_has_cold_syms, ctx->seen_cold ? 1 : 0);
	if (!ctx->addr) {
		if (ctx->prefer_cfi && ctx->lto_cfi_addr &&
		    !ctx->lto_cfi_ambiguous && !ctx->lto_ambiguous) {
			ctx->addr = ctx->lto_cfi_addr;
		} else if (ctx->lto_addr && !ctx->lto_ambiguous) {
			ctx->addr = ctx->lto_addr;
			ctx->next = ctx->lto_next;
		}
	}
	return (ctx->lto_ambiguous || ctx->lto_cfi_ambiguous) && !ctx->addr ?
		       -ENOTUNIQ :
		       0;
}

unsigned long tosya_sym(const char *name)
{
	unsigned long addr;

	if (!name || !*name)
		return 0;

#if !TOSYA_USE_KCFI
	{
		char cfi[KSYM_NAME_LEN + 16];

		if (!strchr(name, '.') &&
		    snprintf(cfi, sizeof(cfi), "%s.cfi_jt", name) <
			    (int)sizeof(cfi)) {
			addr = lookup_name(cfi);
			if (addr)
				return addr;
		}
	}
#endif

	addr = lookup_name(name);
	if (addr)
		return addr;

	{
		struct find_ctx ctx;

		find_symbol(name, &ctx, true, true);
		return ctx.addr;
	}
}

unsigned long tosya_lookup_raw(const char *name)
{
	unsigned long addr;

	if (!name || !*name)
		return 0;
	addr = lookup_name(name);
	if (addr)
		return addr;

	{
		struct find_ctx ctx;

		find_symbol(name, &ctx, false, true);
		return ctx.addr;
	}
}

unsigned long tosya_lookup_cfi_jt(const char *name, unsigned long orig)
{
#if TOSYA_USE_KCFI
	(void)name;
	(void)orig;
	return 0;
#else
	char cfi[KSYM_NAME_LEN + 16];
	const struct tosya_text_span *spans = NULL;
	size_t span_count = 0;
	unsigned long jt;
	__le32 raw[2];
	u32 insns[2];

	if (!name || !*name || !orig || (orig & 3UL) || strchr(name, '.') ||
	    strchr(name, '$'))
		return 0;
	if (!tosya_text_spans(&spans, &span_count))
		return 0;
	if (snprintf(cfi, sizeof(cfi), "%s.cfi_jt", name) >= (int)sizeof(cfi))
		return 0;
	jt = lookup_name(cfi);
	if (!jt && !lookup_name(name)) {
		struct find_ctx ctx;

		if (find_symbol(name, &ctx, true, true) == 0 &&
		    ctx.addr != orig)
			jt = ctx.addr;
	}
	if (!jt || jt == orig ||
	    !tosya_text_spans_contain(spans, span_count, jt, sizeof(raw[0])))
		return 0;
	if (!tosya_read((const void *)jt, &raw[0], sizeof(raw[0])))
		return 0;
	insns[0] = le32_to_cpu(raw[0]);
	insns[1] = 0;
	if (tosya_text_spans_contain(spans, span_count, jt, sizeof(raw)) &&
	    tosya_read((const void *)(jt + sizeof(raw[0])), &raw[1],
		       sizeof(raw[1])))
		insns[1] = le32_to_cpu(raw[1]);
	return tosya_is_cfi_jt_to(jt, insns, orig) ? jt : 0;
#endif
}

static int symbol_range_check(unsigned long addr, unsigned long size)
{
	const struct tosya_text_span *spans = NULL;
	size_t span_count = 0;

	if (!tosya_text_spans(&spans, &span_count))
		return -EOPNOTSUPP;
	if ((addr & 3UL) || (size & 3UL) || size < sizeof(u32) ||
	    !tosya_text_spans_contain(spans, span_count, addr, size))
		return -ERANGE;
	return 0;
}

int noinline __nocfi tosya_symbol_range(const char *name, unsigned long *addr,
					unsigned long *size)
{
	struct find_ctx ctx;
	unsigned long raw = 0, bytes = 0, offset = 0;
	bool is_cold;
	int cold_state, rc;

	if (!addr || !size)
		return -EINVAL;
	*addr = 0;
	*size = 0;
	if (!name || !*name)
		return -EINVAL;

	ensure_kallsyms_resolved();
	is_cold = strstr(name, ".cold") != NULL;
	cold_state = is_cold ? READ_ONCE(g_has_cold_syms) : 1;
	if (cold_state == 0)
		return -ENOENT;

	/* Some GKI kernels compile the walker only with CONFIG_LIVEPATCH. */
	if (cold_state > 0 || !g_kallsyms_walk_addr) {
		raw = call_kallsyms_lookup_name(g_kallsyms_lookup_name_addr,
						name);
		if (raw &&
		    call_kallsyms_lookup_size(g_kallsyms_lookup_size_addr, raw,
					      &bytes, &offset)) {
			if (offset)
				return -ERANGE;
			rc = symbol_range_check(raw, bytes);
			if (rc)
				return rc;
			*addr = raw;
			*size = bytes;
			return 0;
		}
	}

	rc = find_symbol(name, &ctx, false, true);
	if (rc) {
		if (rc == -EOPNOTSUPP && !raw && g_kallsyms_lookup_name_addr)
			return -ENOENT;
		return rc;
	}
	if (!ctx.addr)
		return -ENOENT;
	if (call_kallsyms_lookup_size(g_kallsyms_lookup_size_addr, ctx.addr,
				      &bytes, &offset)) {
		if (offset)
			return -ERANGE;
	} else {
		if (ctx.next <= ctx.addr)
			return -ERANGE;
		bytes = ctx.next - ctx.addr;
	}
	rc = symbol_range_check(ctx.addr, bytes);
	if (rc)
		return rc;
	*addr = ctx.addr;
	*size = bytes;
	return 0;
}

static struct tosya_text_span g_text_spans[TOSYA_TEXT_MAX_SPANS];
static size_t g_text_span_count;
static unsigned long g_core_text_start;
static unsigned long g_core_text_end;
static unsigned long g_core_image_start;
static unsigned long g_core_image_end;
static unsigned long g_copy_from_nofault_addr;
static unsigned long g_patch_insn_addr;
static unsigned long g_module_address_addr;
static DEFINE_MUTEX(g_patch_mutex);

static const char *const g_known_ext_sym_names[] = {
	"nm_dops",
	"nm_d_revalidate_wrapper",
	"nm_d_revalidate_common",
	"nm_hijacked_lookup",
	"nm_hijacked_iterate_dir",
	"nm_hijacked_put_super",
	"nm_hijacked_evict_inode",
	"nm_file_fops",
	"nm_file_fops_mmap_prepare",
	"nm_file_iops",
	"nm_dir_fops",
	"nm_dir_iops",
	"nm_open",
	"nm_dir_lookup",
	"kasumi_dh_lookup",
	"kasumi_dh_getattr",
	"kasumi_vnode_dir_iops",
	"kasumi_vnode_dir_fops",
	"kasumi_vnode_file_iops",
	"kasumi_vnode_file_fops",
	"kasumi_vnode_special_fops",
	"kasumi_shadow_dname",
	"kasumi_sop_evict_inode",
};
static unsigned long g_known_ext_addrs[ARRAY_SIZE(g_known_ext_sym_names) * 2u];
static unsigned long g_ksm_dh_lookup_addrs[2];

struct text_excl_spec {
	const char *start_sym;
	const char *start_alt;
	const char *end_sym;
	const char *end_alt;
	bool page_align;
};

static const struct text_excl_spec
	g_text_excl_specs[TOSYA_TEXT_MAX_EXCLUSIONS] = {
		/*
		 * EL2 nVHE/pKVM hypervisor text and embedded __kvm_ex_table
		 * data: unmapped from Host Stage-2 at PAGE_SIZE granularity
		 * under kvm-arm.mode=protected (injecting a Stage-2 abort /
		 * -EFAULT when host_inject_abort() is present, or triggering an
		 * immediate EL2 hyp_panic on android12-5.10), and non-EL1 code
		 * otherwise.
		 */
		{ "__hyp_idmap_text_start", "__kvm_nvhe___hyp_idmap_text_start",
		  "__hyp_idmap_text_end", "__kvm_nvhe___hyp_idmap_text_end",
		  true },
		{ "__hyp_text_start", "__kvm_nvhe___hyp_text_start",
		  "__hyp_text_end", "__kvm_nvhe___hyp_text_end", true },
		/*
		 * Non-swapper_pg_dir transition sections linked inside
		 * [_stext, _etext) on older arm64 kernels (5.10-6.1); excluded
		 * at 4-byte instruction granularity so 16K/64K-page builds
		 * never over-trim adjacent text.
		 */
		{ "__idmap_text_start", NULL, "__idmap_text_end", NULL, false },
		{ "__entry_tramp_text_start", NULL, "__entry_tramp_text_end",
		  NULL, false },
		{ "__hibernate_exit_text_start", NULL,
		  "__hibernate_exit_text_end", NULL, false },
		{ "__relocate_new_kernel_start", NULL,
		  "__relocate_new_kernel_end", NULL, false },
	};

static unsigned long lookup_exact_symbol(const char *name)
{
	if (!name || !*name)
		return 0;
	ensure_kallsyms_resolved();
	if (g_kallsyms_lookup_name_addr)
		return call_kallsyms_lookup_name(g_kallsyms_lookup_name_addr,
						 name);
	{
		struct find_ctx ctx;

		if (find_symbol(name, &ctx, false, false) != 0)
			return 0;
		return ctx.addr;
	}
}

static unsigned long lookup_section_bound(const char *primary,
					  const char *fallback,
					  unsigned long image_start,
					  unsigned long image_limit)
{
	unsigned long addr = lookup_exact_symbol(primary);

	if (addr && (addr < image_start || addr >= image_limit))
		addr = 0;
	if (!addr && fallback) {
		addr = lookup_exact_symbol(fallback);
		if (addr && (addr < image_start || addr >= image_limit))
			addr = 0;
	}
	return addr;
}

typedef long (*tosya_copy_from_nofault_t)(void *dst, const void *src,
					  size_t size);
typedef int (*tosya_patch_insn_t)(void *addr, u32 insn);

static noinline int __nocfi patch_native_insn(void *addr, u32 insn)
{
	return ((tosya_patch_insn_t)g_patch_insn_addr)(addr, insn);
}

static noinline long __nocfi patch_copy_from_nofault(void *dst, const void *src,
						     size_t size)
{
	return ((tosya_copy_from_nofault_t)g_copy_from_nofault_addr)(dst, src,
								     size);
}

bool tosya_read(const void *src, void *dst, size_t len)
{
	if (!g_copy_from_nofault_addr)
		return false;
	return patch_copy_from_nofault(dst, src, len) == 0;
}

bool tosya_text_spans(const struct tosya_text_span **spans, size_t *count)
{
	if (!spans || !count || g_text_span_count == 0)
		return false;
	*spans = g_text_spans;
	*count = g_text_span_count;
	return true;
}

static int resolve_known_ext_cb(void *data, const char *name,
				unsigned long addr)
{
	size_t i;

	(void)data;
	if (!name || !addr || (name[0] != 'n' && name[0] != 'k'))
		return 0;
	if (name[0] == 'n' && (name[1] != 'm' || name[2] != '_'))
		return 0;
	if (name[0] == 'k' && strncmp(name, "kasumi_", 7) != 0)
		return 0;

	for (i = 0; i < ARRAY_SIZE(g_known_ext_sym_names); i++) {
		const char *sym = g_known_ext_sym_names[i];
		const size_t len = strlen(sym);

		if (g_known_ext_addrs[2u * i] == 0ul &&
		    (strcmp(name, sym) == 0 ||
		     tosya_is_lto_alias(name, sym, len)))
			g_known_ext_addrs[2u * i] = addr;
#if !TOSYA_USE_KCFI
		if (g_known_ext_addrs[2u * i + 1u] == 0ul &&
		    ((strncmp(name, sym, len) == 0 &&
		      strcmp(name + len, ".cfi_jt") == 0) ||
		     tosya_is_lto_cfi_jt_alias(name, sym, len)))
			g_known_ext_addrs[2u * i + 1u] = addr;
#endif
	}
	if (g_ksm_dh_lookup_addrs[0] == 0ul &&
	    (strcmp(name, "kasumi_dh_lookup") == 0 ||
	     tosya_is_lto_alias(name, "kasumi_dh_lookup", 16)))
		g_ksm_dh_lookup_addrs[0] = addr;
#if !TOSYA_USE_KCFI
	if (g_ksm_dh_lookup_addrs[1] == 0ul &&
	    (strcmp(name, "kasumi_dh_lookup.cfi_jt") == 0 ||
	     tosya_is_lto_cfi_jt_alias(name, "kasumi_dh_lookup", 16)))
		g_ksm_dh_lookup_addrs[1] = addr;
#endif
	return 0;
}

#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 6, 0)
static int resolve_known_ext_cb_mod(void *data, const char *name,
				    struct module *mod, unsigned long addr)
{
	(void)mod;
	return resolve_known_ext_cb(data, name, addr);
}
#endif

static noinline void __nocfi resolve_known_ext_syms(void)
{
	size_t i;

	for (i = 0; i < ARRAY_SIZE(g_known_ext_sym_names); i++) {
		const char *sym = g_known_ext_sym_names[i];

		g_known_ext_addrs[2u * i] = lookup_exact_symbol(sym);
#if !TOSYA_USE_KCFI
		{
			char cfi[KSYM_NAME_LEN + 16];

			if (snprintf(cfi, sizeof(cfi), "%s.cfi_jt", sym) <
			    (int)sizeof(cfi))
				g_known_ext_addrs[2u * i + 1u] =
					lookup_exact_symbol(cfi);
		}
#endif
	}
	g_ksm_dh_lookup_addrs[0] = lookup_exact_symbol("kasumi_dh_lookup");
#if !TOSYA_USE_KCFI
	g_ksm_dh_lookup_addrs[1] =
		lookup_exact_symbol("kasumi_dh_lookup.cfi_jt");
#endif
	if (!g_kallsyms_walk_addr)
		return;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 6, 0)
	{
		int (*walk)(int (*)(void *, const char *, unsigned long),
			    void *) = (void *)g_kallsyms_walk_addr;

		walk(resolve_known_ext_cb, NULL);
	}
#else
	{
		int (*walk)(int (*)(void *, const char *, struct module *,
				    unsigned long),
			    void *) = (void *)g_kallsyms_walk_addr;

		walk(resolve_known_ext_cb_mod, NULL);
	}
#endif
}

int tosya_patch_init(void)
{
	struct tosya_text_exclusion excl[TOSYA_TEXT_MAX_EXCLUSIONS];
	unsigned long text_start, core_text_end, nofault_addr, patch_addr;
	unsigned long image_start, image_limit;
	size_t i;
	int nspans;

	g_text_span_count = 0;
	g_core_text_start = 0;
	g_core_text_end = 0;
	g_core_image_start = 0;
	g_core_image_end = 0;
	g_copy_from_nofault_addr = 0;
	g_patch_insn_addr = 0;
	g_module_address_addr = 0;
	memset(g_known_ext_addrs, 0, sizeof(g_known_ext_addrs));
	memset(g_ksm_dh_lookup_addrs, 0, sizeof(g_ksm_dh_lookup_addrs));

	text_start = lookup_exact_symbol("_stext");
	core_text_end = lookup_exact_symbol("_etext");
	nofault_addr = tosya_sym("copy_from_kernel_nofault");
	if (!nofault_addr)
		nofault_addr = tosya_sym("__copy_from_kernel_nofault");
	patch_addr = tosya_sym("aarch64_insn_patch_text_nosync");

	if (!text_start || !core_text_end || core_text_end <= text_start ||
	    !patch_addr || !nofault_addr)
		return -ENOENT;
	if ((text_start & 3UL) || (core_text_end & 3UL))
		return -EINVAL;

	/*
	 * Constrain section-boundary lookups to the core vmlinux half-open
	 * footprint [_text, _end) so kallsyms_lookup_name() cannot match
	 * identically named symbols in an external loaded module (including a
	 * vmap allocation placed immediately at _end) when an optional vmlinux
	 * section is absent.
	 */
	image_start = lookup_exact_symbol("_text");
	if (!image_start || image_start > text_start)
		image_start = text_start;
	image_limit = lookup_exact_symbol("_end");
	if (!image_limit || image_limit <= core_text_end)
		image_limit = core_text_end + 1UL;

	for (i = 0; i < ARRAY_SIZE(g_text_excl_specs); i++) {
		excl[i].start =
			lookup_section_bound(g_text_excl_specs[i].start_sym,
					     g_text_excl_specs[i].start_alt,
					     image_start, image_limit);
		excl[i].end = lookup_section_bound(g_text_excl_specs[i].end_sym,
						   g_text_excl_specs[i].end_alt,
						   image_start, image_limit);
		excl[i].page_align = g_text_excl_specs[i].page_align;
	}

	nspans = tosya_build_text_spans(text_start, core_text_end, PAGE_SIZE,
					excl, ARRAY_SIZE(excl), g_text_spans,
					ARRAY_SIZE(g_text_spans));
	if (nspans < 0) {
		pr_err("tosya: invalid kernel text section bounds (%d)\n",
		       nspans);
		return nspans;
	}
	g_core_text_start = text_start;
	g_core_text_end = core_text_end;
	g_core_image_start = image_start;
	g_core_image_end = image_limit;
	g_copy_from_nofault_addr = nofault_addr;
	g_patch_insn_addr = patch_addr;
	g_module_address_addr = tosya_sym("__module_address");
	resolve_known_ext_syms();
	g_text_span_count = (size_t)nspans;

	if (TOSYA_DEBUG_ON())
		pr_info("tosya: text=%#lx-%#lx (%zu span(s)) patch_insn=%px nofault=%px\n",
			text_start, core_text_end, g_text_span_count,
			(void *)g_patch_insn_addr,
			(void *)g_copy_from_nofault_addr);
	return 0;
}

struct batch_patch_req {
	const struct tosya_insn_patch *patches;
	size_t count;
	atomic_t cpu_count;
	int result;
};

static int patch_insns_stopped(void *arg)
{
	struct batch_patch_req *r = arg;

	if (atomic_inc_return(&r->cpu_count) == num_online_cpus()) {
		size_t i;
		int rc = 0;

		/* Verify every expected instruction before mutating any site. */
		for (i = 0; i < r->count; i++) {
			__le32 observed;

			if (!tosya_read(r->patches[i].addr, &observed,
					sizeof(observed))) {
				rc = -EFAULT;
				break;
			}
			if (le32_to_cpu(observed) != r->patches[i].expected) {
				rc = -EBUSY;
				break;
			}
		}
		if (rc == 0) {
			for (i = 0; i < r->count; i++) {
				rc = patch_native_insn(
					r->patches[i].addr,
					r->patches[i].replacement);
				if (rc)
					break;
			}
		}
		r->result = rc;
		atomic_inc(&r->cpu_count);
	} else {
		while (atomic_read(&r->cpu_count) <= num_online_cpus())
			cpu_relax();
	}
	isb();
	return 0;
}

int tosya_patch_insns(const struct tosya_insn_patch *patches, size_t count)
{
	struct batch_patch_req req = {
		.patches = patches,
		.count = count,
		.cpu_count = ATOMIC_INIT(0),
	};
	size_t i;
	int ret;

	if (!patches || count == 0)
		return -EINVAL;
	if (!g_text_span_count || !g_patch_insn_addr ||
	    !g_copy_from_nofault_addr)
		return -EOPNOTSUPP;

	for (i = 0; i < count; i++) {
		const unsigned long addr = (unsigned long)patches[i].addr;

		if (addr & 3UL)
			return -EINVAL;
		if (!tosya_text_spans_contain(g_text_spans, g_text_span_count,
					      addr, sizeof(u32)))
			return -EPERM;
	}

	mutex_lock(&g_patch_mutex);
	ret = stop_machine(patch_insns_stopped, &req, cpu_online_mask);
	mutex_unlock(&g_patch_mutex);
	return ret ? ret : req.result;
}

static bool tosya_is_known_ext_addr(unsigned long addr)
{
	size_t i;

	if (addr == 0ul)
		return false;
	for (i = 0; i < ARRAY_SIZE(g_known_ext_addrs); i++) {
		if (g_known_ext_addrs[i] != 0ul && g_known_ext_addrs[i] == addr)
			return true;
	}
	return false;
}

bool tosya_is_native_vfs_table(const struct super_block *sb,
			       const void *ops_table)
{
	const unsigned long addr = (unsigned long)ops_table;
	struct module *fs_owner;

	if (addr == 0ul || tosya_is_known_ext_addr(addr))
		return false;
	if (g_core_image_start != 0ul && addr >= g_core_image_start &&
	    addr < g_core_image_end)
		return true;
	fs_owner = (sb != NULL && sb->s_type != NULL) ? sb->s_type->owner :
							NULL;
	if (fs_owner != NULL && fs_owner != THIS_MODULE)
		return within_module(addr, fs_owner);
	return false;
}

bool tosya_is_native_vfs_code(const struct super_block *sb,
			      unsigned long fn_addr)
{
	struct module *fs_owner;

	if (fn_addr == 0ul)
		return true;
	if (tosya_is_known_ext_addr(fn_addr))
		return false;
	if (g_core_text_start != 0ul && fn_addr >= g_core_text_start &&
	    fn_addr < g_core_text_end)
		return true;
	fs_owner = (sb != NULL && sb->s_type != NULL) ? sb->s_type->owner :
							NULL;
	if (fs_owner != NULL && fs_owner != THIS_MODULE)
		return within_module(fn_addr, fs_owner);
	return false;
}

typedef struct module *(*tosya_mod_addr_fn)(unsigned long);
typedef const struct inode_operations *(*tosya_ksm_orig_fn)(
	const struct inode *);
typedef int (*tosya_ksm_repl_fn)(struct inode *,
				 const struct inode_operations *,
				 const struct inode_operations *);

static noinline struct module *__nocfi
call_module_address(unsigned long fn_addr, unsigned long addr)
{
	return fn_addr ? ((tosya_mod_addr_fn)fn_addr)(addr) : NULL;
}

static noinline const struct inode_operations *__nocfi
call_ksm_orig_iops(unsigned long fn_addr, const struct inode *inode)
{
	return ((tosya_ksm_orig_fn)fn_addr)(inode);
}

static noinline int __nocfi
call_ksm_repl_iops(unsigned long fn_addr, struct inode *inode,
		   const struct inode_operations *expected,
		   const struct inode_operations *replacement)
{
	return ((tosya_ksm_repl_fn)fn_addr)(inode, expected, replacement);
}

static unsigned long lookup_exact_callable(const char *name)
{
#if !TOSYA_USE_KCFI
	char cfi[KSYM_NAME_LEN + 16];
	unsigned long addr;

	if (snprintf(cfi, sizeof(cfi), "%s.cfi_jt", name) < (int)sizeof(cfi)) {
		addr = lookup_exact_symbol(cfi);
		if (addr)
			return addr;
	}
#endif
	return lookup_exact_symbol(name);
}

static bool tosya_pin_kasumi_bridge(const struct inode *inode,
				    unsigned long *orig_fn_out,
				    unsigned long *repl_fn_out,
				    struct module **mod_out)
{
	const struct inode_operations *cur;
	unsigned long cur_lookup, orig_fn, repl_fn;
	struct module *mod = NULL;

	*orig_fn_out = 0ul;
	*repl_fn_out = 0ul;
	*mod_out = NULL;
	if (inode == NULL)
		return false;

	cur = READ_ONCE(inode->i_op);
	if (cur == NULL || cur->lookup == NULL)
		return false;
	cur_lookup = (unsigned long)cur->lookup;

	orig_fn = lookup_exact_callable("kasumi_dirhijack_original_iops");
	repl_fn = lookup_exact_callable("kasumi_dirhijack_replace_iops");
	if (orig_fn == 0ul || repl_fn == 0ul)
		return false;

	if (g_core_text_start != 0ul && orig_fn >= g_core_text_start &&
	    orig_fn < g_core_text_end) {
		if (repl_fn < g_core_text_start || repl_fn >= g_core_text_end)
			return false;
		if (cur_lookup != g_ksm_dh_lookup_addrs[0] &&
		    cur_lookup != g_ksm_dh_lookup_addrs[1])
			return false;
	} else {
		if (g_module_address_addr == 0ul)
			return false;
		rcu_read_lock_sched();
		mod = call_module_address(g_module_address_addr, orig_fn);
		if (mod == NULL || mod == THIS_MODULE ||
		    !within_module(cur_lookup, mod) ||
		    !within_module(orig_fn, mod) ||
		    !within_module(repl_fn, mod) || !try_module_get(mod))
			mod = NULL;
		rcu_read_unlock_sched();
		if (mod == NULL)
			return false;
	}
	*orig_fn_out = orig_fn;
	*repl_fn_out = repl_fn;
	*mod_out = mod;
	return true;
}

const struct inode_operations *tosya_ext_iop_original(const struct inode *inode)
{
	const struct inode_operations *cur, *orig;
	unsigned long orig_fn, repl_fn;
	struct module *mod;

	if (inode == NULL)
		return NULL;
	cur = READ_ONCE(inode->i_op);
	if (!tosya_pin_kasumi_bridge(inode, &orig_fn, &repl_fn, &mod))
		return NULL;
	orig = call_ksm_orig_iops(orig_fn, inode);
	if (mod != NULL)
		module_put(mod);
	return orig != cur ? orig : NULL;
}

int tosya_ext_iop_replace(struct inode *inode,
			  const struct inode_operations *expected,
			  const struct inode_operations *replacement)
{
	unsigned long orig_fn, repl_fn;
	struct module *mod;
	int rc;

	if (inode == NULL || expected == NULL || replacement == NULL ||
	    READ_ONCE(inode->i_op) == expected)
		return -EINVAL;
	if (!tosya_pin_kasumi_bridge(inode, &orig_fn, &repl_fn, &mod))
		return -EOPNOTSUPP;
	if (call_ksm_orig_iops(orig_fn, inode) != expected)
		rc = -EAGAIN;
	else
		rc = call_ksm_repl_iops(repl_fn, inode, expected, replacement);
	if (mod != NULL)
		module_put(mod);
	return rc;
}
