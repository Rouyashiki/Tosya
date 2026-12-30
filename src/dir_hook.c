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

static int dir_register_path(const char *path, u32 scope, u8 stat_kind,
			     bool filter_readdir)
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
	rc = dir_guard_add_inode_ex(inode, p.dentry, scope, stat_kind,
				    filter_readdir);
	if (rc != 0)
		pr_info("tosya: parent %s not protected: %d\n", path, rc);
	mutex_unlock(&g_dir_lock);
	up_write(&g_dir_sem);
	path_put(&p);
	return rc;
}

static void dir_register_stat_path(const char *path)
{
	struct inode *inode;
	struct path p;
	int rc;

	rc = kern_path(path, LOOKUP_FOLLOW, &p);
	if (rc != 0)
		return;
	inode = d_backing_inode(p.dentry);
	if (inode != NULL && S_ISDIR(inode->i_mode)) {
		down_write(&g_dir_sem);
		mutex_lock(&g_dir_lock);
		rc = stat_guard_add_inode(inode);
		if (rc != 0)
			pr_info("tosya: stat parent %s not protected: %d\n",
				path, rc);
		mutex_unlock(&g_dir_lock);
		up_write(&g_dir_sem);
	}
	path_put(&p);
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
			    u32 *n, u32 cap, u32 scope, u8 stat_kind,
			    bool filter_readdir)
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
			parents[i].scope =
				dir_scope_merge(parents[i].scope, scope);
			if (stat_kind != DIR_STAT_NONE)
				parents[i].stat_kind = stat_kind;
			if (filter_readdir)
				parents[i].filter_readdir = 1u;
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
	parents[*n].stat_kind = stat_kind;
	parents[*n].filter_readdir = filter_readdir ? 1u : 0u;
	(*n)++;
	return 0;
}

static int dir_add_or_collect(const char *path, struct dir_parent *parents,
			      u32 *n, u32 cap, u32 scope, u8 stat_kind,
			      bool filter_readdir)
{
	if (parents != NULL)
		return dir_collect_path(path, parents, n, cap, scope, stat_kind,
					filter_readdir);
	(void)dir_register_path(path, scope, stat_kind, filter_readdir);
	return 0;
}

static int dir_collect_storage_user(const char *uid_str,
				    struct dir_parent *parents, u32 *n, u32 cap)
{
	static const char *const subdirs[] = { "data", "obb", "media" };
	static const char *const fuse_roots[] = {
		"/mnt/user",
		"/mnt/pass_through",
		"/mnt/installer",
		"/mnt/androidwritable",
	};
	static const char *const runtime_roots[] = {
		"/mnt/runtime/default/emulated",
		"/mnt/runtime/read/emulated",
		"/mnt/runtime/write/emulated",
		"/mnt/runtime/full/emulated",
	};
	char path[DIR_PATH_MAX];
	size_t s, r;
	int rc;

	for (s = 0; s < ARRAY_SIZE(subdirs); s++) {
		snprintf(path, sizeof(path), "/data/media/%s/Android/%s",
			 uid_str, subdirs[s]);
		rc = dir_add_or_collect(path, parents, n, cap,
					DIR_SCOPE_PACKAGE, DIR_STAT_NONE, true);
		if (rc == -ENOMEM)
			return rc;

		for (r = 0; r < ARRAY_SIZE(fuse_roots); r++) {
			snprintf(path, sizeof(path),
				 "%s/%s/emulated/%s/Android/%s", fuse_roots[r],
				 uid_str, uid_str, subdirs[s]);
			rc = dir_add_or_collect(path, parents, n, cap,
						DIR_SCOPE_PACKAGE,
						DIR_STAT_NONE, true);
			if (rc == -ENOMEM)
				return rc;
		}

		snprintf(path, sizeof(path), "/storage/emulated/%s/Android/%s",
			 uid_str, subdirs[s]);
		rc = dir_add_or_collect(path, parents, n, cap,
					DIR_SCOPE_PACKAGE, DIR_STAT_NONE, true);
		if (rc == -ENOMEM)
			return rc;

		for (r = 0; r < ARRAY_SIZE(runtime_roots); r++) {
			snprintf(path, sizeof(path), "%s/%s/Android/%s",
				 runtime_roots[r], uid_str, subdirs[s]);
			rc = dir_add_or_collect(path, parents, n, cap,
						DIR_SCOPE_PACKAGE,
						DIR_STAT_NONE, true);
			if (rc == -ENOMEM)
				return rc;
		}
	}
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

static int dir_scan_fill_root(struct dir_scan *s, const char *root)
{
	tosya_filp_open_t open;
	struct file *f;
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
	s->ctx.actor = dir_scan_actor;
	s->ctx.pos = 0;
	rc = iterate_dir(f, &s->ctx);
	filp_close(f, NULL);
	if (rc)
		return rc == -ENOMEM ? -ENOMEM : 0;
	if (s->error == -E2BIG)
		pr_warn_once(
			"tosya: %s has more than %u numeric user directories; extra entries skipped\n",
			root, DIR_SCAN_MAX);
	return 0;
}

static int dir_scan_users(const char *root, struct dir_parent *parents, u32 *n,
			  u32 cap, u32 scope, u8 stat_kind)
{
	struct dir_scan *s;
	char path[DIR_PATH_MAX];
	u32 i;
	int rc;

	s = kvzalloc(sizeof(*s), GFP_KERNEL);
	if (!s)
		return -ENOMEM;
	rc = dir_scan_fill_root(s, root);
	if (rc) {
		kvfree(s);
		return rc;
	}
	for (i = 0; i < s->n; i++) {
		snprintf(path, sizeof(path), "%s/%s", root, s->name[i]);
		rc = dir_add_or_collect(path, parents, n, cap, scope, stat_kind,
					false);
		if (rc == -ENOMEM) {
			kvfree(s);
			return rc;
		}
	}
	kvfree(s);
	return 0;
}

static int dir_scan_storage_users(struct dir_parent *parents, u32 *n, u32 cap)
{
	struct dir_scan *s;
	u32 i, j;
	int rc;

	s = kvzalloc(sizeof(*s), GFP_KERNEL);
	if (!s)
		return -ENOMEM;
	rc = dir_scan_fill_root(s, "/data/user");
	if (!rc)
		rc = dir_scan_fill_root(s, "/mnt/user");
	if (rc) {
		kvfree(s);
		return rc;
	}
	for (i = 0; i < s->n; i++) {
		bool dup = false;

		for (j = 0; j < i; j++) {
			if (strcmp(s->name[j], s->name[i]) == 0) {
				dup = true;
				break;
			}
		}
		if (dup)
			continue;
		rc = dir_collect_storage_user(s->name[i], parents, n, cap);
		if (rc == -ENOMEM) {
			kvfree(s);
			return rc;
		}
	}
	kvfree(s);
	return 0;
}

int tosya_dir_collect_parents(struct dir_parent **parents, u32 *nparents)
{
	const u32 cap = TOSYA_DIR_MAX;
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
	rc = dir_scan_users("/data/user", found, &n, cap, DIR_SCOPE_PACKAGE,
			    DIR_STAT_USER_DATA);
	if (!rc)
		rc = dir_scan_users("/data/user_de", found, &n, cap,
				    DIR_SCOPE_PACKAGE, DIR_STAT_USER_DATA);
	if (!rc)
		rc = dir_scan_users("/data/misc/profiles/cur", found, &n, cap,
				    DIR_SCOPE_PACKAGE, DIR_STAT_USER_DATA);
	if (!rc)
		rc = dir_collect_path("/data/misc/profiles/ref", found, &n, cap,
				      DIR_SCOPE_PACKAGE, DIR_STAT_USER_DATA,
				      false);
	if (!rc)
		rc = dir_collect_path("/sys/fs/cgroup", found, &n, cap,
				      DIR_SCOPE_UID, DIR_STAT_NONE, false);
	if (!rc)
		rc = dir_collect_path("/sys/fs/cgroup/apps", found, &n, cap,
				      DIR_SCOPE_UID, DIR_STAT_NONE, false);
	if (!rc)
		rc = dir_collect_path("/sys/fs/cgroup/system", found, &n, cap,
				      DIR_SCOPE_UID, DIR_STAT_NONE, false);
	if (!rc)
		rc = dir_scan_storage_users(found, &n, cap);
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
	dir_register_stat_path("/data/app");
	dir_scan_users("/data/user", NULL, NULL, 0, DIR_SCOPE_PACKAGE,
		       DIR_STAT_USER_DATA);
	dir_scan_users("/data/user_de", NULL, NULL, 0, DIR_SCOPE_PACKAGE,
		       DIR_STAT_USER_DATA);
	dir_scan_users("/data/misc/profiles/cur", NULL, NULL, 0,
		       DIR_SCOPE_PACKAGE, DIR_STAT_USER_DATA);
	dir_register_path("/data/misc/profiles/ref", DIR_SCOPE_PACKAGE,
			  DIR_STAT_USER_DATA, false);
	/*
	 * The cgroup trees a running package is listed under. The entries there
	 * are uid_<n>, scoped strictly to DIR_SCOPE_UID so cgroup control files
	 * and package names are never matched.
	 */
	dir_register_path("/sys/fs/cgroup", DIR_SCOPE_UID, DIR_STAT_NONE,
			  false);
	dir_register_path("/sys/fs/cgroup/apps", DIR_SCOPE_UID, DIR_STAT_NONE,
			  false);
	dir_register_path("/sys/fs/cgroup/system", DIR_SCOPE_UID, DIR_STAT_NONE,
			  false);
	/*
	 * External storage package directories under Android/{data,obb,media}:
	 * guard both lower /data/media and upper FUSE /mnt/user views with
	 * lookup masking, write blocking, and readdir filtering.
	 */
	(void)dir_scan_storage_users(NULL, NULL, 0);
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
int tosya_dir_name_add_flags(u32 caller, const u8 *name, u32 len, u16 flags)
{
	u32 app;
	int rc;

#ifdef __KERNEL__
	BUILD_BUG_ON(DIR_NAME_F_DATA_APP != KAUX_NAME_F_DATA_APP);
	BUILD_BUG_ON(DIR_NAME_F_VALID != KAUX_NAME_F_VALID);
#endif
	if (len == 0 || len > TOSYA_NAME_MAX ||
	    (flags & ~DIR_NAME_F_VALID) != 0u ||
	    !tosya_package_name_ok(name, len))
		return -EINVAL;
	rc = dir_caller_app_of(caller, &app);
	if (rc != 0)
		return rc;
	rc = dir_stage_add_ex(app, name, len, DIR_STAGE_PKG, flags);
	if (rc == 0 && g_dir_stage_n > 65536u)
		return -E2BIG;
	return rc;
}

int tosya_dir_name_add(u32 caller, const u8 *name, u32 len)
{
	return tosya_dir_name_add_flags(caller, name, len, 0u);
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
#ifdef __KERNEL__
	struct path stat_path;
	bool has_stat = false;
#endif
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
		rc = dir_stage_add_ex(app, name, len, DIR_STAGE_UID, 0u);
		if (rc)
			goto fail;
	}
	derived = g_dir_stage_n - package_pairs;
	rc = tosya_dir_collect_parents(&parents, &nparents);
	if (rc)
		goto fail;
#ifdef __KERNEL__
	if (tosya_dir_evict_ready() &&
	    kern_path("/data/app", LOOKUP_FOLLOW, &stat_path) == 0) {
		struct inode *si = d_backing_inode(stat_path.dentry);

		if (si != NULL && S_ISDIR(si->i_mode))
			has_stat = true;
		else
			path_put(&stat_path);
	}
	rc = dir_names_prepare_parents_ex(out, parents, nparents,
					  has_stat ? &stat_path : NULL);
#else
	rc = dir_names_prepare_parents(out, parents, nparents);
#endif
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
