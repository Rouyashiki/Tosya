// SPDX-License-Identifier: GPL-2.0
/*
 * dir_hook.c - kernel path registration, user directory scanning, and
 * netlink/policy integration for hidden package data directories.
 *
 * The directory guard is split across four units:
 *   dir_mask.c   name hashing, synthetic mask generation, and mask pool
 *   dir_index.c  per-parent single-cacheline 3-way perfect hash index
 *   dir_guard.c  VFS i_op guards, RCU-pinned / stack-buffered walk masking, staging
 *   dir_hook.c   path registration, /data/user* scanning, and public API
 *
 * The lookup_fast(), d_lookup(), and d_alloc_parallel() callsite BL hooks mask
 * hidden names to synthetic bytes and hashes before dcache consultation so
 * hidden and absent names follow the same path.
 */
#include <linux/bitops.h>
#include <linux/dcache.h>
#include <linux/err.h>
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/namei.h>
#include <linux/random.h>
#include <linux/rcupdate.h>
#include <linux/rwsem.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/stringhash.h>
#include <linux/version.h>
#include <linux/vmalloc.h>

#include "tosya.h"
#include "kaux.h"
#include "dir_internal.h"

#define DIR_PATH_MAX 160
#define DIR_SCAN_MAX 300

static DEFINE_MUTEX(g_dir_refresh_lock);
/* Per-boot 128-bit random seed for directory masks and bucket fingerprints. */
static u32 g_dir_key[4];

void tosya_dir_key_get(u32 out[4])
{
	memcpy(out, g_dir_key, sizeof(g_dir_key));
}

static int dir_register_path(const char *path, u32 scope)
{
	struct inode *inode;
	struct path p;
	int rc;

	rc = kern_path(path, LOOKUP_FOLLOW, &p);
	if (rc != 0)
		return rc;
	inode = d_backing_inode(p.dentry);
	if (inode == NULL || !S_ISDIR(inode->i_mode)) {
		path_put(&p);
		return -ENOTDIR;
	}
	down_write(&g_dir_sem);
	mutex_lock(&g_dir_lock);
	rc = dir_guard_add_inode_scoped(inode, p.dentry, scope);
	if (rc != 0)
		pr_info("tosya: parent %s not protected: %d\n", path, rc);
	mutex_unlock(&g_dir_lock);
	up_write(&g_dir_sem);
	path_put(&p);
	return rc;
}

struct dir_scan {
	struct dir_context ctx;
	char name[DIR_SCAN_MAX][12];
	u32 n;
	int error;
};

/*
 * filldir_t returns int (0 = keep going) before 6.0 and bool (true = keep going)
 * from 6.0 on. This actor only ever asks to go on: the list is short and a name
 * that is not a user id is skipped, not a reason to stop.
 */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 0, 0)
typedef bool dir_scan_ret;
#define DIR_SCAN_MORE true
#else
typedef int dir_scan_ret;
#define DIR_SCAN_MORE 0
#endif

static dir_scan_ret dir_scan_actor(struct dir_context *ctx, const char *name,
				   int len, loff_t pos, u64 ino, unsigned type)
{
	struct dir_scan *s = container_of(ctx, struct dir_scan, ctx);
	int i;

	(void)pos;
	(void)ino;
	(void)type;
	if (len <= 0 || len > 8)
		return DIR_SCAN_MORE;
	for (i = 0; i < len; i++)
		if (name[i] < '0' || name[i] > '9')
			return DIR_SCAN_MORE;
	if (s->n >= DIR_SCAN_MAX) {
		s->error = -E2BIG;
		return DIR_SCAN_MORE;
	}
	memcpy(s->name[s->n], name, len);
	s->name[s->n][len] = '\0';
	s->n++;
	return DIR_SCAN_MORE;
}

/*
 * Every numeric entry under root is a user id, and the directory named after it is
 * what gets registered.
 */
static int dir_collect_path(const char *name, struct dir_parent *parents,
			    u32 *n, u32 cap, u32 scope)
{
	struct path path;
	struct inode *inode;
	u32 i;
	int rc = kern_path(name, LOOKUP_FOLLOW, &path);
	if (rc) {
		if (rc == -ENOMEM)
			return rc;
		if (rc != -ENOENT)
			pr_info_ratelimited("tosya: skipping %s: %d\n", name,
					    rc);
		return 0;
	}
	inode = d_backing_inode(path.dentry);
	if (!inode || !S_ISDIR(inode->i_mode)) {
		path_put(&path);
		pr_info_ratelimited("tosya: skipping non-directory %s\n", name);
		return 0;
	}
	for (i = 0; i < *n; i++)
		if (parents[i].inode == inode) {
			path_put(&path);
			if (scope == DIR_SCOPE_ALL)
				parents[i].scope = DIR_SCOPE_ALL;
			return 0;
		}
	if (*n >= cap) {
		path_put(&path);
		pr_warn_once("tosya: parent list full; skipping extra paths\n");
		return 0;
	}
	parents[*n].path = path;
	parents[*n].inode = inode;
	parents[*n].dentry = path.dentry;
	parents[*n].scope = scope;
	(*n)++;
	return 0;
}

typedef struct file *(*tosya_filp_open_t)(const char *filename, int flags,
					  umode_t mode);
static tosya_filp_open_t g_filp_open;

static tosya_filp_open_t dir_filp_open(void)
{
	tosya_filp_open_t fn = READ_ONCE(g_filp_open);

	if (fn == NULL) {
		fn = (tosya_filp_open_t)tosya_sym("filp_open");
		if (fn != NULL)
			WRITE_ONCE(g_filp_open, fn);
	}
	return fn;
}

static noinline struct file *__nocfi dir_filp_open_call(tosya_filp_open_t fn,
							const char *filename,
							int flags, umode_t mode)
{
	return fn(filename, flags, mode);
}

static int dir_scan_users(const char *root, struct dir_parent *parents, u32 *n,
			  u32 cap, u32 scope)
{
	struct dir_scan *s;
	struct file *f;
	tosya_filp_open_t open;
	char path[DIR_PATH_MAX];
	u32 i;
	int rc;

	open = dir_filp_open();
	if (open == NULL) {
		pr_warn_once(
			"tosya: filp_open unavailable; user directories not scanned\n");
		return 0;
	}
	f = dir_filp_open_call(open, root, O_RDONLY | O_DIRECTORY, 0);
	if (IS_ERR(f))
		return PTR_ERR(f) == -ENOMEM ? -ENOMEM : 0;
	s = kvzalloc(sizeof(*s), GFP_KERNEL);
	if (!s) {
		filp_close(f, NULL);
		return -ENOMEM;
	}
	s->ctx.actor = dir_scan_actor;
	rc = iterate_dir(f, &s->ctx);
	filp_close(f, NULL);
	if (rc) {
		kvfree(s);
		return rc == -ENOMEM ? -ENOMEM : 0;
	}
	if (s->error == -E2BIG)
		pr_warn_once(
			"tosya: %s has more than %u numeric user directories; extra entries skipped\n",
			root, DIR_SCAN_MAX);

	for (i = 0; i < s->n; i++) {
		snprintf(path, sizeof(path), "%s/%s", root, s->name[i]);
		if (parents) {
			rc = dir_collect_path(path, parents, n, cap, scope);
			if (rc == -ENOMEM) {
				kvfree(s);
				return rc;
			}
		} else {
			(void)dir_register_path(path, scope);
		}
	}
	kvfree(s);
	return 0;
}

int tosya_dir_collect_parents(struct dir_parent **parents, u32 *nparents)
{
	const u32 cap = 2u * DIR_SCAN_MAX + 2u;
	struct dir_parent *found;
	u32 n = 0, i;
	int rc;
	*parents = NULL;
	*nparents = 0;
	if (!tosya_dir_evict_ready())
		return 0;
	found = kvzalloc(cap * sizeof(*found), GFP_KERNEL);
	if (!found)
		return -ENOMEM;
	rc = dir_scan_users("/data/user", found, &n, cap, DIR_SCOPE_PACKAGE);
	if (!rc)
		rc = dir_scan_users("/data/user_de", found, &n, cap,
				    DIR_SCOPE_PACKAGE);
	if (!rc)
		rc = dir_collect_path("/sys/fs/cgroup/apps", found, &n, cap,
				      DIR_SCOPE_ALL);
	if (!rc)
		rc = dir_collect_path("/sys/fs/cgroup/system", found, &n, cap,
				      DIR_SCOPE_ALL);
	if (rc) {
		for (i = 0; i < n; i++)
			path_put(&found[i].path);
		kvfree(found);
		return rc;
	}
	*parents = found;
	*nparents = n;
	return 0;
}

/*
 * Resolve the parents again. A user added since the last pass gets its
 * directories, and a directory already registered is left alone: its record
 * stays for the module's life, because the inode may still be pointing at the
 * copy and an unregistered parent cannot be given one back safely.
 */
void tosya_dir_refresh(void)
{
	if (!tosya_dir_evict_ready()) {
		pr_info_once(
			"tosya: directory registration skipped: inode reclaim unavailable\n");
		tosya_status_set_hidden(dir_name_count(), dir_guard_count());
		return;
	}
	mutex_lock(&g_dir_refresh_lock);
	dir_scan_users("/data/user", NULL, NULL, 0, DIR_SCOPE_PACKAGE);
	dir_scan_users("/data/user_de", NULL, NULL, 0, DIR_SCOPE_PACKAGE);
	/*
	 * The cgroup trees a running package is listed under. The entries there are uid_<n>, and the name
	 * is what leaks -- an app zygote reaches them with search only. Registering the directory makes the
	 * same name set answer them, and the index is the parent's, so the kernel's own hash is compared.
	 */
	dir_register_path("/sys/fs/cgroup/apps", DIR_SCOPE_ALL);
	dir_register_path("/sys/fs/cgroup/system", DIR_SCOPE_ALL);
	mutex_unlock(&g_dir_refresh_lock);
	tosya_status_set_hidden(dir_name_count(), dir_guard_count());
	pr_info("tosya: %u directory(ies) protected, %u hidden name(s)\n",
		dir_guard_count(), dir_name_count());
}

void tosya_dir_names_reset(void)
{
	dir_stage_reset();
}

/*
 * One record of a names stream. caller is 0 for every caller, otherwise an app
 * uid; the app id inside it is what the query is keyed by, exactly as the uid
 * policy is.
 */
int tosya_dir_name_add(u32 caller, const u8 *name, u32 len)
{
	u32 app;
	int rc;

	if (len == 0 || len > TOSYA_NAME_MAX ||
	    !tosya_package_name_ok(name, len))
		return -EINVAL;
	rc = dir_caller_app_of(caller, &app);
	if (rc != 0)
		return rc;
	rc = dir_stage_add_kind(app, name, len, true);
	if (rc == 0 && g_dir_stage_n > 65536u)
		return -E2BIG;
	return rc;
}

/* "uid_<decimal>": the name a cgroup gives the directory of one uid. */
static u32 dir_uid_name(u32 uid, u8 *out)
{
	u8 digits[10];
	u32 n = 0, i;

	do {
		digits[n++] = (u8)('0' + (uid % 10u));
		uid /= 10u;
	} while (uid != 0u && n < sizeof(digits));
	out[0] = 'u';
	out[1] = 'i';
	out[2] = 'd';
	out[3] = '_';
	for (i = 0; i < n; i++)
		out[4 + i] = digits[n - 1u - i];
	return 4u + n;
}

int tosya_dir_rules_prepare(const u32 *pairs, u32 npairs,
			    struct dir_transaction **out)
{
	const u32 package_names = g_dir_stage_unique;
	const u32 package_pairs = g_dir_stage_n;
	u32 i, derived;
	struct dir_parent *parents;
	u32 nparents;
	int rc;
	*out = NULL;
	if (npairs > 65536u || (npairs && pairs == NULL)) {
		dir_stage_reset();
		return -E2BIG;
	}
	for (i = 0; i < npairs; i++) {
		u8 name[16];
		u32 app, len;
		rc = dir_caller_app_of(pairs[2u * i], &app);
		if (rc)
			goto fail;
		len = dir_uid_name(pairs[2u * i + 1u], name);
		rc = dir_stage_add_kind(app, name, len, false);
		if (rc)
			goto fail;
	}
	derived = g_dir_stage_n - package_pairs;
	rc = tosya_dir_collect_parents(&parents, &nparents);
	if (rc)
		goto fail;
	rc = dir_names_prepare_parents(out, parents, nparents);
	if (rc)
		goto fail;
	dir_rules_set_source_counts(*out, package_names, package_pairs,
				    derived);
	return 0;
fail:
	dir_stage_reset();
	return rc;
}

u32 tosya_dir_staged_pairs(void)
{
	return g_dir_stage_n;
}

u32 tosya_dir_staged_names(void)
{
	return g_dir_stage_unique;
}

u32 tosya_dir_name_count(void)
{
	return dir_name_count();
}

u32 tosya_dir_guard_count(void)
{
	return dir_guard_count();
}

void tosya_dir_guard_counts(u32 *live, u32 *dormant)
{
	dir_guard_counts(live, dormant);
}

int tosya_dir_init(void)
{
	get_random_bytes(g_dir_key, sizeof(g_dir_key));
	if ((g_dir_key[0] | g_dir_key[1] | g_dir_key[2] | g_dir_key[3]) == 0u)
		g_dir_key[0] = 0x544f5359u;
	tosya_dir_refresh();
	return 0;
}

void tosya_dir_exit(void)
{
	dir_guard_remove_all();
}
