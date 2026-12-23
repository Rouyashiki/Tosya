// SPDX-License-Identifier: GPL-2.0
/*
 * conflict.c - mutual-exclusion guard against conflicting UID-hooking modules.
 *
 * Refuses initialization when a conflicting kernel module is already loaded,
 * when a conflicting feature is built into the running kernel (IKCONFIG or
 * known core symbols), or when the module list / loader lock cannot be
 * inspected. Once active, a high-priority module notifier rejects later loads
 * of conflicting modules before their init callbacks can patch shared call
 * sites or attach kprobes.
 */
#ifdef __KERNEL__
#include <linux/atomic.h>
#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/limits.h>
#include <linux/list.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/notifier.h>
#include <linux/sizes.h>
#include <linux/string.h>
#include <linux/zlib.h>

#include "tosya.h"
#include "conflict.h"
#else
#include <string.h>

#include "conflict.h"
#endif

static const char *const g_conflicting_modules[] = {
	"fgetpriority",
};

static const char *const g_conflicting_configs[] = {
	"CONFIG_FGETPRIORITY=y",
};

bool tosya_conflict_module_name(const char *name)
{
	size_t i;

	if (!name || !*name)
		return false;
	for (i = 0; i < sizeof(g_conflicting_modules) /
				sizeof(g_conflicting_modules[0]);
	     i++) {
		if (strcmp(name, g_conflicting_modules[i]) == 0)
			return true;
	}
	return false;
}

const char *tosya_conflict_scan_config(const char *config, size_t len)
{
	size_t pos = 0;

	if (!config || len == 0)
		return NULL;

	while (pos < len) {
		const char *line = config + pos;
		const char *nl = memchr(line, '\n', len - pos);
		size_t line_len = nl ? (size_t)(nl - line) : (len - pos);
		size_t i;

		if (line_len > 0 && line[line_len - 1] == '\r')
			line_len--;
		for (i = 0; i < sizeof(g_conflicting_configs) /
					sizeof(g_conflicting_configs[0]);
		     i++) {
			const size_t want = strlen(g_conflicting_configs[i]);

			if (line_len == want &&
			    memcmp(line, g_conflicting_configs[i], want) == 0)
				return g_conflicting_configs[i];
		}
		if (!nl)
			break;
		pos = (size_t)(nl - config) + 1;
	}
	return NULL;
}

#ifdef __KERNEL__

static const char *const g_conflicting_symbols[] = {
	"gphook_find_user",
};

static struct mutex *g_loader_mutex;
static struct list_head *g_loaded_modules;
static bool g_guard_registered;
static bool g_modules_blocked;
static atomic_t g_conflict_blocked = ATOMIC_INIT(0);

bool tosya_conflict_blocked(void)
{
	return atomic_read(&g_conflict_blocked) != 0;
}

static int tosya_module_notify(struct notifier_block *nb, unsigned long action,
			       void *data)
{
	const struct module *mod = data;

	(void)nb;
	if (action != MODULE_STATE_COMING || !READ_ONCE(g_modules_blocked) ||
	    !mod || !tosya_conflict_module_name(mod->name))
		return NOTIFY_DONE;

	pr_warn("tosya: refusing conflicting module %s while Tosya is active\n",
		mod->name);
	atomic_inc(&g_conflict_blocked);
	return notifier_from_errno(-EBUSY);
}

static struct notifier_block g_module_notifier = {
	.notifier_call = tosya_module_notify,
	.priority = INT_MAX,
};

int tosya_conflict_guard_acquire(void)
{
	struct module *mod;
	int ret = 0;

	if (!g_guard_registered)
		return -EOPNOTSUPP;
	mutex_lock(g_loader_mutex);
	if (g_modules_blocked)
		goto out;
	/* Include UNFORMED and GOING modules: both can still race hook setup. */
	list_for_each_entry(mod, g_loaded_modules, list) {
		if (tosya_conflict_module_name(mod->name)) {
			pr_err("tosya: %s must be unloaded before initialization\n",
			       mod->name);
			ret = -EBUSY;
		}
	}
	if (ret)
		goto out;
	/* Module insertion takes this mutex before the COMING notification. */
	WRITE_ONCE(g_modules_blocked, true);
out:
	mutex_unlock(g_loader_mutex);
	return ret;
}

void tosya_conflict_guard_release(void)
{
	if (!g_guard_registered)
		return;
	mutex_lock(g_loader_mutex);
	WRITE_ONCE(g_modules_blocked, false);
	mutex_unlock(g_loader_mutex);
}

int tosya_conflict_guard_init(void)
{
	int ret;

	g_loader_mutex = (struct mutex *)tosya_lookup_raw("module_mutex");
	g_loaded_modules = (struct list_head *)tosya_lookup_raw("modules");
	if (!g_loader_mutex || !g_loaded_modules)
		return -EOPNOTSUPP;
	ret = register_module_notifier(&g_module_notifier);
	if (!ret)
		g_guard_registered = true;
	return ret;
}

void tosya_conflict_guard_exit(void)
{
	if (!g_guard_registered)
		return;
	unregister_module_notifier(&g_module_notifier);
	g_guard_registered = false;
}

static noinline int __nocfi tosya_inflate_config(
	typeof(zlib_inflate_blob) *inflate_blob, void *dst,
	unsigned int dst_size, const void *src, unsigned int src_size)
{
	/* Symbol lookup can return a raw function without a CFI jump table. */
	return inflate_blob(dst, dst_size, src, src_size);
}

static int tosya_check_config_data(void)
{
	typeof(zlib_inflate_blob) *inflate_blob;
	unsigned long start, end;
	const u8 *data;
	const char *matched;
	size_t compressed_size;
	__le32 gzip_size;
	u32 config_size;
	char *config;
	int ret;

	/* A generic LKM's build config does not describe the running kernel. */
	start = tosya_lookup_raw("kernel_config_data");
	end = tosya_lookup_raw("kernel_config_data_end");
	if (!start || !end)
		return -ENOENT;
	if (end <= start || end - start > SZ_2M)
		return -EINVAL;

	data = (const u8 *)start;
	compressed_size = end - start;
	/* Kbuild generates IKCONFIG with gzip -n, without optional headers. */
	if (compressed_size <= 18 || memcmp(data, "\x1f\x8b\x08\x00", 4) != 0)
		return -EINVAL;
	memcpy(&gzip_size, data + compressed_size - sizeof(gzip_size),
	       sizeof(gzip_size));
	config_size = le32_to_cpu(gzip_size);
	if (!config_size || config_size > SZ_2M)
		return -E2BIG;

	inflate_blob = (void *)tosya_sym("zlib_inflate_blob");
	if (!inflate_blob)
		return -EOPNOTSUPP;
	config = kvmalloc(config_size + 1, GFP_KERNEL);
	if (!config)
		return -ENOMEM;

	ret = tosya_inflate_config(inflate_blob, config, config_size, data + 10,
				   (unsigned int)(compressed_size - 18));
	if (ret < 0)
		goto out;
	if ((u32)ret != config_size || memchr(config, '\0', config_size)) {
		ret = -EINVAL;
		goto out;
	}
	config[config_size] = '\0';
	matched = tosya_conflict_scan_config(config, config_size);
	if (matched) {
		pr_err("tosya: refusing initialization: running kernel has %s\n",
		       matched);
		ret = -EBUSY;
	} else {
		ret = 0;
	}
out:
	kvfree(config);
	return ret;
}

int tosya_conflict_check_builtin(void)
{
	size_t i;
	int ret;

	for (i = 0; i < ARRAY_SIZE(g_conflicting_symbols); i++) {
		if (tosya_lookup_raw(g_conflicting_symbols[i]) != 0ul) {
			pr_err("tosya: refusing initialization: conflicting fgetpriority symbol %s is present\n",
			       g_conflicting_symbols[i]);
			return -EBUSY;
		}
	}

	ret = tosya_check_config_data();
	if (ret && ret != -EBUSY) {
		pr_warn("tosya: running kernel config unavailable (%d); allowing initialization\n",
			ret);
		return 0;
	}
	return ret;
}

#endif
