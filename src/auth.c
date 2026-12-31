// SPDX-License-Identifier: GPL-2.0
/*
 * auth.c - Viola kernel-side loader admission, manifest signature verifier,
 * and Generic Netlink caller authentication.
 */
#include <linux/binfmts.h>
#include <linux/cred.h>
#include <linux/dcache.h>
#include <linux/elf.h>
#include <linux/err.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/fs_struct.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/mount.h>
#include <linux/mutex.h>
#include <linux/namei.h>
#include <linux/pid.h>
#include <linux/pid_namespace.h>
#include <linux/ptrace.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/tracepoint.h>
#include <linux/uaccess.h>
#include <linux/uidgid.h>
#include <linux/version.h>
#include <linux/vmalloc.h>
#include <linux/workqueue.h>
#include <trace/events/sched.h>
#include <uapi/linux/magic.h>

#include "tosya.h"
#include "auth.h"

int vfs_path_lookup(struct dentry *dentry, struct vfsmount *mnt,
		    const char *name, unsigned int flags, struct path *path);

#ifdef TOSYA_QEMU_UNAUTH_TEST

#include <viola.h>
#include <viola_crypto.h>

/*
 * Exercise viola_libecc.o (two-block SHA-512 padding + NIST P-521 ECDSA) during
 * QEMU module init so non-PAC ARMv8.2 boots (-cpu max,pauth=off / cortex-a76)
 * validate kernel Dynamic-SCS scs_patch() across cross-TU calls.
 */
static int tosya_auth_qemu_scs_selftest(void)
{
	static const char k_m1[] =
		"Tosya QEMU Dynamic-SCS non-PAC ARM64 self-test ";
	static const char k_m2[] =
		"payload exercising two-block SHA-512 padding ";
	static const char k_m3[] = "and NIST P-521 ECDSA verify!!";
	static const u8 k_pub[VIOLA_P521_PUBKEY_SIZE] = {
		0x01, 0xcd, 0x1b, 0x91, 0x1a, 0xe4, 0x21, 0x83, 0x3f, 0xdf,
		0xd2, 0x7a, 0x97, 0x1f, 0x32, 0x01, 0x5b, 0x06, 0xa1, 0x06,
		0x39, 0xc0, 0x87, 0x70, 0x0a, 0xde, 0xf8, 0x80, 0xbc, 0xca,
		0xa5, 0x65, 0x54, 0x29, 0x6b, 0x46, 0x6a, 0xa0, 0xc6, 0xa2,
		0x4d, 0xb0, 0x2b, 0x61, 0xcb, 0x3a, 0xd0, 0x97, 0xa4, 0x49,
		0x6c, 0x80, 0x43, 0x05, 0x3a, 0x42, 0xd8, 0x01, 0xe6, 0x8b,
		0x76, 0x62, 0xc4, 0x90, 0x32, 0xf4, 0x01, 0x8b, 0x1c, 0x9d,
		0x62, 0xd4, 0x2c, 0x0b, 0x2a, 0xee, 0x49, 0xed, 0x70, 0x31,
		0x19, 0x77, 0x4c, 0xc8, 0xf4, 0xfd, 0xd0, 0x02, 0x5d, 0x26,
		0xdf, 0x2b, 0x29, 0x88, 0xcc, 0xf2, 0xf0, 0x59, 0x77, 0x02,
		0x2f, 0x63, 0x18, 0xaf, 0x0a, 0x98, 0x54, 0xf0, 0xd0, 0xe8,
		0xda, 0x64, 0xaa, 0x4e, 0xc8, 0xa5, 0xad, 0x35, 0x8e, 0x4f,
		0xff, 0x9c, 0xc3, 0xe7, 0xa4, 0x79, 0x08, 0x93, 0x2a, 0xb2,
		0x3e, 0xfd
	};
	static const u8 k_sig[VIOLA_P521_SIG_SIZE] = {
		0x00, 0x19, 0xa9, 0x76, 0x33, 0x2b, 0x61, 0xd1, 0x7e, 0x19,
		0xb4, 0xb6, 0x8d, 0x2b, 0xcd, 0x54, 0xe6, 0x98, 0x96, 0xd2,
		0x0e, 0xf8, 0x14, 0x2b, 0xad, 0x3f, 0x81, 0x22, 0xb3, 0xae,
		0x73, 0x98, 0x08, 0xa3, 0x61, 0x71, 0xdf, 0xac, 0x97, 0x72,
		0x02, 0x2e, 0xf9, 0x59, 0x45, 0xe8, 0x83, 0x4a, 0xdc, 0x28,
		0xb6, 0x69, 0x28, 0x6e, 0xdc, 0x48, 0xff, 0xa1, 0x53, 0xd7,
		0xd8, 0xef, 0xe2, 0x9f, 0xe0, 0x6f, 0x00, 0xd3, 0x44, 0x0b,
		0xb7, 0x76, 0x7e, 0x19, 0x84, 0x16, 0xbe, 0x8b, 0xd7, 0xf2,
		0x85, 0xc2, 0xf6, 0x0a, 0xef, 0xf3, 0xa1, 0xda, 0x4b, 0xc1,
		0x67, 0x0f, 0x69, 0x71, 0xf1, 0x70, 0xee, 0x42, 0xf8, 0x2b,
		0x14, 0x6e, 0xbe, 0x7b, 0xc0, 0x0b, 0x7b, 0xa4, 0xb4, 0x3e,
		0x56, 0x9b, 0x77, 0x6d, 0xf9, 0x9c, 0x60, 0x8a, 0x67, 0xfc,
		0xa0, 0x08, 0x71, 0x08, 0x11, 0x71, 0x0f, 0x10, 0x83, 0xb6,
		0x92, 0x6c
	};
	static const u8 k_sha512[VIOLA_DIGEST_SIZE] = {
		0xf0, 0xb3, 0x9f, 0x6e, 0x18, 0x32, 0x0d, 0x19, 0x0f, 0x50,
		0xb9, 0xbe, 0xb5, 0x06, 0x31, 0xd2, 0xfe, 0x42, 0x04, 0x38,
		0x3f, 0xec, 0x6d, 0x99, 0x6e, 0x2f, 0x6c, 0x7f, 0xed, 0xc2,
		0x91, 0x86, 0xca, 0xdb, 0x30, 0xa0, 0x72, 0x95, 0x0e, 0xb0,
		0x7d, 0xb0, 0x97, 0xa4, 0x73, 0x39, 0xd0, 0x72, 0xc2, 0x2b,
		0x7a, 0xa5, 0x02, 0x4c, 0x66, 0x93, 0xf7, 0x96, 0x07, 0x3b,
		0xb3, 0x3c, 0x65, 0x2e
	};
	struct viola_sha512_ctx ctx;
	u8 digest[VIOLA_DIGEST_SIZE];
	u8 bad_sig[VIOLA_P521_SIG_SIZE];

	viola_sha512_init(&ctx);
	viola_sha512_update(&ctx, k_m1, sizeof(k_m1) - 1u);
	viola_sha512_update(&ctx, k_m2, sizeof(k_m2) - 1u);
	viola_sha512_update(&ctx, k_m3, sizeof(k_m3) - 1u);
	viola_sha512_final(&ctx, digest);
	if (memcmp(digest, k_sha512, sizeof(digest)) != 0)
		return -EKEYREJECTED;

	if (viola_p521_verify(k_pub, k_sig, k_m1, sizeof(k_m1) - 1u, k_m2,
			      sizeof(k_m2) - 1u, k_m3, sizeof(k_m3) - 1u) != 0)
		return -EKEYREJECTED;

	memcpy(bad_sig, k_sig, sizeof(bad_sig));
	bad_sig[sizeof(bad_sig) - 1u] ^= 0x01u;
	if (viola_p521_verify(k_pub, bad_sig, k_m1, sizeof(k_m1) - 1u, k_m2,
			      sizeof(k_m2) - 1u, k_m3, sizeof(k_m3) - 1u) == 0)
		return -EKEYREJECTED;
	return 0;
}

int tosya_auth_init(void)
{
	int err;

	pr_warn("tosya: unauthenticated QEMU test build active\n");
	err = tosya_auth_qemu_scs_selftest();
	if (err)
		pr_err("tosya: QEMU crypto/SCS self-test failed (%d)\n", err);
	return err;
}

void tosya_auth_exit(void)
{
}

int tosya_auth_install_catalog(const void *manifest, size_t manifest_size,
			       const void *signature, size_t signature_size)
{
	(void)manifest;
	(void)manifest_size;
	(void)signature;
	(void)signature_size;
	return 0;
}

int tosya_auth_admit_caller(bool allow_viola)
{
	(void)allow_viola;
	return 0;
}

bool tosya_auth_catalog_ready(void)
{
	return true;
}

#else /* !TOSYA_QEMU_UNAUTH_TEST */

#include <viola.h>
#include <viola_build.h>
#include <viola_loader.h>

#ifndef VIOLA_KMI_ID
#error "VIOLA_KMI_ID must name this kernel build's authenticated KMI"
#endif

#define TOSYA_AUTH_IMAGE_MAX (64u << 20)
#define TOSYA_AUTH_PROP_MAX 16384u
#define TOSYA_AUTH_ENV_MAX (256u << 10)
#define TOSYA_AUTH_SESSION_MAX 16u

struct tosya_auth_session {
	struct pid *owner;
	struct mm_struct *mm;
	struct file *image;
	u32 exec_id;
	u16 role;
	u64 last_used;
	atomic_t revoked;
};

static const struct {
	u32 namesz, descsz, type;
	char name[8];
	struct {
		u8 magic[8];
		u8 sha512[64];
	} descriptor;
} __packed g_loader_note
	__attribute__((section(".note.viola.loader"), used, aligned(4))) = {
		6,
		72,
		2,
		{ 'V', 'I', 'O', 'L', 'A', 0, 0, 0 },
		{ { 'V', 'I', 'O', 'L', 'A', 'L', 'D', 'R' },
		  VIOLA_LOADER_SHA512_BYTES }
	};
#define g_loader_hash g_loader_note.descriptor.sha512

static DEFINE_MUTEX(g_auth_lock);
static DEFINE_SPINLOCK(g_session_spin);
static struct tosya_auth_session g_sessions[TOSYA_AUTH_SESSION_MAX];
static u64 g_use_seq;
static struct pid *g_loader_pid;
static struct mm_struct *g_loader_mm;
static struct tracepoint *g_exit_tp;
static struct tracepoint *g_exec_tp;
static bool g_exit_registered;
static bool g_exec_registered;
static bool g_auth_enabled;
static bool g_catalog_ready;
static void *g_manifest;
static struct viola_manifest_view g_catalog;
static u8 g_sync_hash[VIOLA_DIGEST_SIZE];
static u64 g_sync_size;
static bool g_sync_known;

static const char *const g_system_names[] = {
	"/system/bin/linker64",
	"/system/lib64/libc.so",
	"/system/lib64/libm.so",
	"/system/lib64/libdl.so",
	"/apex/com.android.runtime/bin/linker64",
	"/apex/com.android.runtime/lib64/bionic/libc.so",
	"/apex/com.android.runtime/lib64/bionic/libm.so",
	"/apex/com.android.runtime/lib64/bionic/libdl.so",
};
static struct path g_system_paths[ARRAY_SIZE(g_system_names)];

static const char *const g_system_root_names[] = {
	"/system/lib64",
	"/apex/com.android.runtime/lib64/bionic",
};
static struct path g_system_roots[ARRAY_SIZE(g_system_root_names)];

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
static typeof(&get_task_exe_file) g_get_task_exe_file;
static typeof(&is_subdir) g_is_subdir;
static typeof(&vfs_path_lookup) g_vfs_path_lookup;
static typeof(&dentry_open) g_dentry_open;
static typeof(&kernel_read) g_kernel_read;
static typeof(&dget_parent) g_dget_parent;
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 6, 0)
static typeof(&path_get) g_path_get;
#endif
#define tosya_is_subdir(d, root) (g_is_subdir && g_is_subdir((d), (root)))
#define tosya_vfs_path_lookup(d, m, n, f, p)                              \
	(g_vfs_path_lookup ? g_vfs_path_lookup((d), (m), (n), (f), (p)) : \
			     -EOPNOTSUPP)
#define tosya_dentry_open(p, f, c) \
	(g_dentry_open ? g_dentry_open((p), (f), (c)) : ERR_PTR(-EOPNOTSUPP))
#define tosya_kernel_read(f, b, c, p) \
	(g_kernel_read ? g_kernel_read((f), (b), (c), (p)) : -EOPNOTSUPP)
#define tosya_dget_parent(d) (g_dget_parent ? g_dget_parent((d)) : NULL)
#else
#define tosya_is_subdir(d, root) is_subdir((d), (root))
#define tosya_vfs_path_lookup(d, m, n, f, p) \
	vfs_path_lookup((d), (m), (n), (f), (p))
#define tosya_dentry_open(p, f, c) dentry_open((p), (f), (c))
#define tosya_kernel_read(f, b, c, p) kernel_read((f), (b), (c), (p))
#define tosya_dget_parent(d) dget_parent((d))
#endif

static bool tosya_auth_is_tamper_error(int err)
{
	return err != 0 && err != -ENOMEM && err != -EINTR &&
	       err != -ERESTARTSYS && err != -EAGAIN;
}

static void tosya_auth_cleanup_work_fn(struct work_struct *work);
static DECLARE_WORK(g_auth_cleanup_work, tosya_auth_cleanup_work_fn);

static struct file *tosya_get_current_exe_file(void)
{
	struct mm_struct *mm = current->mm;
	struct file *exe;

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
	if (g_get_task_exe_file)
		return g_get_task_exe_file(current);
#endif
	/*
	 * LTO can internalize get_task_exe_file when nothing exports it.
	 * Mirror get_mm_exe_file() for current, whose mm cannot go away.
	 */
	if (!mm)
		return NULL;
	rcu_read_lock();
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 7, 0)
	exe = get_file_rcu(&mm->exe_file);
#else
	exe = rcu_dereference(mm->exe_file);
	if (exe && !get_file_rcu(exe))
		exe = NULL;
#endif
	rcu_read_unlock();
	return exe;
}

static bool tosya_auth_same_image(const struct file *a, const struct file *b)
{
	return a && b && file_inode(a) == file_inode(b) &&
	       a->f_path.mnt == b->f_path.mnt;
}

static bool tosya_auth_trusted_reg_inode(const struct inode *inode)
{
	unsigned long magic;

	if (!inode || !S_ISREG(inode->i_mode) ||
	    !uid_eq(inode->i_uid, GLOBAL_ROOT_UID) ||
	    (inode->i_mode & (S_IWGRP | S_IWOTH)) != 0 || !inode->i_sb)
		return false;
	magic = inode->i_sb->s_magic;
	return magic != TMPFS_MAGIC && magic != RAMFS_MAGIC &&
	       magic != OVERLAYFS_SUPER_MAGIC;
}

static bool tosya_dentry_name_eq(struct dentry *d, const char *want)
{
	size_t len = strlen(want);
	bool eq;

	if (!d)
		return false;
	spin_lock(&d->d_lock);
	eq = !d_unhashed(d) && d->d_name.len == len &&
	     !memcmp(d->d_name.name, want, len);
	spin_unlock(&d->d_lock);
	return eq;
}

static bool tosya_auth_check_dentry_ancestry(struct dentry *leaf,
					     const char *parent_leaf,
					     const char *bin_leaf)
{
	struct dentry *d0, *d1 = NULL, *d2 = NULL, *d3 = NULL;
	bool ok = false;

	if (!leaf || IS_ROOT(leaf))
		return false;
	d0 = dget(leaf);
	if (!tosya_dentry_name_eq(d0, bin_leaf))
		goto out;
	d1 = tosya_dget_parent(d0);
	if (!d1 || d1 == d0 || IS_ROOT(d1) || !tosya_dentry_name_eq(d1, "bin"))
		goto out;
	d2 = tosya_dget_parent(d1);
	if (!d2 || d2 == d1 || IS_ROOT(d2) ||
	    !tosya_dentry_name_eq(d2, "tosya"))
		goto out;
	d3 = tosya_dget_parent(d2);
	if (!d3 || d3 == d2)
		goto out;
	if (IS_ROOT(d3) || tosya_dentry_name_eq(d3, parent_leaf))
		ok = true;
out:
	dput(d3);
	dput(d2);
	dput(d1);
	dput(d0);
	return ok;
}

static int tosya_get_global_root(struct path *root)
{
	struct task_struct *init_proc;
	bool ok = false;

	rcu_read_lock();
	init_proc = pid_task(find_pid_ns(1, &init_pid_ns), PIDTYPE_PID);
	if (init_proc)
		get_task_struct(init_proc);
	rcu_read_unlock();
	if (!init_proc)
		return -ENOENT;
	task_lock(init_proc);
	if (init_proc->fs) {
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0) && \
	LINUX_VERSION_CODE < KERNEL_VERSION(6, 6, 0)
		spin_lock(&init_proc->fs->lock);
		*root = init_proc->fs->root;
		g_path_get(root);
		spin_unlock(&init_proc->fs->lock);
#else
		get_fs_root(init_proc->fs, root);
#endif
		ok = true;
	}
	task_unlock(init_proc);
	put_task_struct(init_proc);
	return ok ? 0 : -ENOENT;
}

static int tosya_auth_read_prop_path(const struct path *path,
				     const struct vfsmount *expected_mnt,
				     char *buf, size_t cap, size_t *out_len)
{
	const struct inode *inode;
	struct file *file;
	loff_t length, pos = 0;

	if (!path || !path->dentry || path->mnt != expected_mnt)
		return -EACCES;
	inode = d_inode(path->dentry);
	if (!tosya_auth_trusted_reg_inode(inode))
		return -EACCES;
	length = i_size_read(inode);
	if (length <= 0 || (u64)length > cap)
		return -EBADMSG;
	file = tosya_dentry_open(path, O_RDONLY, current_cred());
	if (IS_ERR(file))
		return PTR_ERR(file);
	while (pos < length) {
		ssize_t n = tosya_kernel_read(file, buf + pos,
					      (size_t)(length - pos), &pos);

		if (n <= 0) {
			fput(file);
			return n < 0 ? (int)n : -EIO;
		}
	}
	if (i_size_read(file_inode(file)) != length) {
		fput(file);
		return -EBADMSG;
	}
	fput(file);
	*out_len = (size_t)length;
	return 0;
}

static int tosya_auth_verify_prop_lines(const char *text, size_t size)
{
	static const struct {
		const char *key;
		const char *expected;
	} fields[] = {
		{ "id=", VIOLA_MODULE_ID },
		{ "name=", VIOLA_MODULE_NAME },
		{ "version=", VIOLA_VERSION_NAME },
		{ "versionCode=", VIOLA_VERSION_CODE_STR },
		{ "author=", VIOLA_MODULE_AUTHOR },
		{ "actionIcon=", VIOLA_MODULE_ACTION_ICON },
		{ "updateJson=", VIOLA_MODULE_UPDATE_JSON },
	};
	unsigned int seen = 0;
	bool seen_desc = false;
	size_t pos = 0;

	if (!size || memchr(text, '\0', size) || memchr(text, '\r', size))
		return -EKEYREJECTED;
	while (pos < size) {
		const char *line = text + pos;
		const char *nl = memchr(line, '\n', size - pos);
		size_t len = nl ? (size_t)(nl - line) : (size - pos);
		unsigned int i;
		bool matched = false;

		if (!len) {
			if (!nl)
				break;
			return -EKEYREJECTED;
		}
		if (len >= 12 && !memcmp(line, "description=", 12)) {
			if (seen_desc || len == 12)
				return -EKEYREJECTED;
			seen_desc = true;
			matched = true;
		}
		for (i = 0; !matched && i < ARRAY_SIZE(fields); ++i) {
			size_t klen = strlen(fields[i].key);
			size_t vlen = strlen(fields[i].expected);

			if (len >= klen && !memcmp(line, fields[i].key, klen)) {
				if ((seen & (1u << i)) || len != klen + vlen ||
				    memcmp(line + klen, fields[i].expected,
					   vlen))
					return -EKEYREJECTED;
				seen |= 1u << i;
				matched = true;
			}
		}
		if (!matched)
			return -EKEYREJECTED;
		if (!nl)
			break;
		pos = (size_t)(nl - text) + 1;
	}
	return (seen == ((1u << ARRAY_SIZE(fields)) - 1u) && seen_desc) ?
		       0 :
		       -EKEYREJECTED;
}

static int tosya_auth_verify_global_prop(const struct path *global_root,
					 const struct vfsmount *parent_mnt,
					 const char *prop_path_str,
					 const char *orig_path_str,
					 bool require_orig)
{
	static const u8 expected_initial[VIOLA_DIGEST_SIZE] =
		VIOLA_INITIAL_PROP_SHA512_BYTES;
	struct path prop_path = {}, orig_path = {};
	u8 digest[VIOLA_DIGEST_SIZE];
	char *buf;
	size_t prop_len = 0, orig_len = 0;
	int err, orig_err;

	buf = kmalloc(TOSYA_AUTH_PROP_MAX, GFP_KERNEL);
	if (!buf)
		return -ENOMEM;

	err = tosya_vfs_path_lookup(global_root->dentry, global_root->mnt,
				    prop_path_str, LOOKUP_NO_SYMLINKS,
				    &prop_path);
	if (err)
		goto out_free;
	orig_err = tosya_vfs_path_lookup(global_root->dentry, global_root->mnt,
					 orig_path_str, LOOKUP_NO_SYMLINKS,
					 &orig_path);
	if (!orig_err) {
		err = tosya_auth_read_prop_path(&orig_path, parent_mnt, buf,
						TOSYA_AUTH_PROP_MAX, &orig_len);
		path_put(&orig_path);
		if (err)
			goto out_prop;
		if (viola_hash(digest, buf, orig_len) ||
		    viola_verify64(digest, expected_initial)) {
			err = -EKEYREJECTED;
			goto out_prop;
		}
		err = tosya_auth_read_prop_path(&prop_path, parent_mnt, buf,
						TOSYA_AUTH_PROP_MAX, &prop_len);
		if (!err)
			err = tosya_auth_verify_prop_lines(buf, prop_len);
	} else if (!require_orig && orig_err == -ENOENT) {
		err = tosya_auth_read_prop_path(&prop_path, parent_mnt, buf,
						TOSYA_AUTH_PROP_MAX, &prop_len);
		if (!err && (viola_hash(digest, buf, prop_len) ||
			     viola_verify64(digest, expected_initial)))
			err = -EKEYREJECTED;
	} else {
		err = tosya_auth_is_tamper_error(orig_err) ? -EKEYREJECTED :
							     orig_err;
	}

out_prop:
	path_put(&prop_path);
out_free:
	kfree(buf);
	if (err && tosya_auth_is_tamper_error(err))
		return -EKEYREJECTED;
	return err;
}

static int tosya_auth_matches_canonical_layout(
	const struct file *exe, const char *parent_dir,
	const char *canonical_path, const char *prop_path_str,
	const char *orig_path_str, const char *parent_leaf,
	const char *bin_leaf, bool require_orig)
{
	struct path local_parent = {}, local_expected = {};
	struct path global_root = {}, global_parent = {}, global_expected = {};
	int ret;

	if (!exe || !tosya_auth_check_dentry_ancestry(exe->f_path.dentry,
						      parent_leaf, bin_leaf))
		return -EACCES;

	if (kern_path(parent_dir, LOOKUP_NO_SYMLINKS, &local_parent))
		return -EACCES;
	if (kern_path(canonical_path, LOOKUP_NO_SYMLINKS, &local_expected)) {
		path_put(&local_parent);
		return -EACCES;
	}
	if (local_expected.dentry != exe->f_path.dentry ||
	    local_expected.mnt != exe->f_path.mnt ||
	    local_parent.mnt != exe->f_path.mnt) {
		path_put(&local_expected);
		path_put(&local_parent);
		return -EACCES;
	}
	path_put(&local_expected);
	path_put(&local_parent);

	if (tosya_get_global_root(&global_root))
		return -EACCES;
	if (tosya_vfs_path_lookup(global_root.dentry, global_root.mnt,
				  parent_dir, LOOKUP_NO_SYMLINKS,
				  &global_parent)) {
		path_put(&global_root);
		return -EACCES;
	}
	if (tosya_vfs_path_lookup(global_root.dentry, global_root.mnt,
				  canonical_path, LOOKUP_NO_SYMLINKS,
				  &global_expected)) {
		path_put(&global_parent);
		path_put(&global_root);
		return -EACCES;
	}
	if (global_expected.dentry != exe->f_path.dentry ||
	    global_parent.mnt != global_expected.mnt) {
		path_put(&global_expected);
		path_put(&global_parent);
		path_put(&global_root);
		return -EACCES;
	}
	ret = tosya_auth_verify_global_prop(&global_root, global_parent.mnt,
					    prop_path_str, orig_path_str,
					    require_orig);
	path_put(&global_expected);
	path_put(&global_parent);
	path_put(&global_root);
	return ret;
}

static int tosya_auth_check_canonical_exe(const struct file *exe, u16 role,
					  bool allow_update_staging)
{
	int ret;

	if (!exe || !tosya_auth_trusted_reg_inode(file_inode(exe)))
		return -EACCES;
	if (role == VIOLA_ROLE_VIOLA) {
		ret = tosya_auth_matches_canonical_layout(
			exe, "/data/adb/modules",
			"/data/adb/modules/tosya/bin/viola",
			"/data/adb/modules/tosya/module.prop",
			"/data/adb/modules/tosya/module.prop.orig", "modules",
			"viola", !allow_update_staging);
		if (!ret || !allow_update_staging)
			return ret;
		return tosya_auth_matches_canonical_layout(
			exe, "/data/adb/modules_update",
			"/data/adb/modules_update/tosya/bin/viola",
			"/data/adb/modules_update/tosya/module.prop",
			"/data/adb/modules_update/tosya/module.prop.orig",
			"modules_update", "viola", false);
	}
	if (role == VIOLA_ROLE_SYNC) {
		return tosya_auth_matches_canonical_layout(
			exe, "/data/adb/modules",
			"/data/adb/modules/tosya/bin/tosya-sync",
			"/data/adb/modules/tosya/module.prop",
			"/data/adb/modules/tosya/module.prop.orig", "modules",
			"tosya-sync", true);
	}
	return -EACCES;
}

static bool tosya_auth_readonly_path(const struct path *path)
{
	struct inode *inode;

	if (!path || !path->dentry)
		return false;
	inode = d_inode(path->dentry);
	return inode && (sb_rdonly(inode->i_sb) ||
			 (path->mnt && (path->mnt->mnt_flags & MNT_READONLY)));
}

static bool tosya_auth_same_system_mount(const struct path *pinned,
					 const struct file *file)
{
	const struct inode *inode = file_inode(file);

	return d_inode(pinned->dentry)->i_sb == inode->i_sb &&
	       (sb_rdonly(inode->i_sb) || pinned->mnt == file->f_path.mnt);
}

static bool tosya_auth_system_image(const struct file *file)
{
	struct inode *inode;
	unsigned int i;

	if (!file)
		return false;
	inode = file_inode(file);
	if (!S_ISREG(inode->i_mode) || !tosya_auth_readonly_path(&file->f_path))
		return false;
	for (i = 0; i < ARRAY_SIZE(g_system_paths); ++i) {
		const struct path *path = &g_system_paths[i];

		if (path->dentry && d_inode(path->dentry) == inode &&
		    tosya_auth_same_system_mount(path, file))
			return true;
	}
	for (i = 0; i < ARRAY_SIZE(g_system_roots); ++i) {
		const struct path *root = &g_system_roots[i];

		if (root->dentry && tosya_auth_same_system_mount(root, file) &&
		    tosya_is_subdir(file->f_path.dentry, root->dentry))
			return true;
	}
	return false;
}

static int tosya_auth_check_clean_env(struct mm_struct *mm)
{
	unsigned long env_start, env_end, len;
	char *env_buf;
	size_t pos = 0;

	if (!mm)
		return -EACCES;
	spin_lock(&mm->arg_lock);
	env_start = mm->env_start;
	env_end = mm->env_end;
	spin_unlock(&mm->arg_lock);

	if (env_end < env_start)
		return -EPERM;
	len = env_end - env_start;
	if (!len)
		return 0;
	if (len > TOSYA_AUTH_ENV_MAX)
		return -E2BIG;

	env_buf = kvmalloc(len, GFP_KERNEL);
	if (!env_buf)
		return -ENOMEM;
	if (copy_from_user(env_buf, (const void __user *)env_start, len)) {
		kvfree(env_buf);
		return -EFAULT;
	}
	if (env_buf[len - 1] != '\0') {
		kvfree(env_buf);
		return -EPERM;
	}
	while (pos < len) {
		const char *entry = env_buf + pos;
		size_t elen = strlen(entry);

		if (elen >= 3 && !memcmp(entry, "LD_", 3)) {
			kvfree(env_buf);
			return -EPERM;
		}
		pos += elen + 1;
	}
	kvfree(env_buf);
	return 0;
}

static int tosya_auth_check_mappings(struct file *exe, bool check_pc)
{
	struct mm_struct *mm = current->mm;
	struct vm_area_struct *vma;
	struct pt_regs *regs = task_pt_regs(current);
	unsigned long pc = regs ? instruction_pointer(regs) : 0;
	unsigned int count = 0;
	bool caller = false, mapped = false;
	int ret = -EACCES;

	if (!mm)
		return ret;
	mmap_read_lock(mm);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
	for (vma = find_vma(mm, 0); vma; vma = find_vma(mm, vma->vm_end)) {
#else
	for (vma = mm->mmap; vma; vma = vma->vm_next) {
#endif
		if (++count > 512)
			goto out;
		if (!(vma->vm_flags & VM_EXEC))
			continue;
		if (vma->vm_flags & VM_WRITE)
			goto out;
		if (tosya_auth_same_image(vma->vm_file, exe)) {
			if (vma->vm_flags & (VM_SHARED | VM_MAYSHARE))
				goto out;
			mapped = true;
			if (pc >= vma->vm_start && pc < vma->vm_end)
				caller = true;
			continue;
		}
		if (tosya_auth_system_image(vma->vm_file))
			continue;
		if (!vma->vm_file &&
		    vma->vm_start == (unsigned long)mm->context.vdso &&
		    vma->vm_end - vma->vm_start <= 16 * PAGE_SIZE &&
		    vma->vm_ops && vma->vm_private_data &&
		    (vma->vm_flags & VM_DONTEXPAND))
			continue;
		goto out;
	}
	if (mapped && (!check_pc || caller))
		ret = 0;
out:
	mmap_read_unlock(mm);
	return ret;
}

static int tosya_auth_read_image(struct file *file, void **bytes, size_t *size)
{
	loff_t length, pos = 0;
	ssize_t n;
	void *data;

	if (!S_ISREG(file_inode(file)->i_mode) ||
	    !(file->f_mode & FMODE_READ) || (file->f_mode & FMODE_WRITE))
		return -EINVAL;
	length = i_size_read(file_inode(file));
	if (length < EI_NIDENT || length > TOSYA_AUTH_IMAGE_MAX)
		return -EFBIG;
	data = kvmalloc((size_t)length, GFP_KERNEL);
	if (!data)
		return -ENOMEM;
	while (pos < length) {
		n = tosya_kernel_read(file, (char *)data + pos,
				      (size_t)(length - pos), &pos);
		if (n <= 0) {
			kvfree(data);
			return n < 0 ? (int)n : -EIO;
		}
	}
	if (i_size_read(file_inode(file)) != length) {
		kvfree(data);
		return -EBADMSG;
	}
	if (memcmp(data, ELFMAG, SELFMAG) ||
	    ((const u8 *)data)[EI_CLASS] != ELFCLASS64) {
		kvfree(data);
		return -ENOEXEC;
	}
	*bytes = data;
	*size = (size_t)length;
	return 0;
}

static int tosya_auth_check_loader_current(bool check_pc)
{
	struct file *exe;
	u8 digest[VIOLA_DIGEST_SIZE];
	void *bytes = NULL;
	size_t size = 0;
	int ret;

	if (READ_ONCE(current->ptrace))
		return -EPERM;
	exe = tosya_get_current_exe_file();

	if (!exe)
		return -EACCES;
	ret = tosya_auth_check_canonical_exe(exe, VIOLA_ROLE_VIOLA, false);
	if (ret) {
		fput(exe);
		return ret;
	}
	ret = deny_write_access(exe);
	if (ret) {
		fput(exe);
		return ret;
	}
	ret = tosya_auth_read_image(exe, &bytes, &size);
	if (!ret) {
		if (viola_hash(digest, bytes, size) ||
		    viola_verify64(digest, g_loader_hash))
			ret = -EKEYREJECTED;
		kvfree(bytes);
	}
	if (!ret)
		ret = tosya_auth_check_clean_env(current->mm);
	if (!ret)
		ret = tosya_auth_check_mappings(exe, check_pc);
	allow_write_access(exe);
	fput(exe);
	return ret;
}

static void tosya_auth_release_slot(struct tosya_auth_session *slot)
{
	if (!slot->owner)
		return;
	if (slot->image) {
		allow_write_access(slot->image);
		fput(slot->image);
	}
	if (slot->mm)
		mmdrop(slot->mm);
	put_pid(slot->owner);
	memset(slot, 0, sizeof(*slot));
}

static void tosya_auth_reap_locked(bool all)
{
	unsigned long flags;
	unsigned int i;

	for (i = 0; i < TOSYA_AUTH_SESSION_MAX; ++i) {
		struct tosya_auth_session dead = { 0 };
		struct tosya_auth_session *s = &g_sessions[i];

		spin_lock_irqsave(&g_session_spin, flags);
		if (s->owner && (all || atomic_read(&s->revoked))) {
			dead = *s;
			memset(s, 0, sizeof(*s));
		}
		spin_unlock_irqrestore(&g_session_spin, flags);
		tosya_auth_release_slot(&dead);
	}
}

static void tosya_auth_cleanup_work_fn(struct work_struct *work)
{
	(void)work;
	mutex_lock(&g_auth_lock);
	tosya_auth_reap_locked(false);
	mutex_unlock(&g_auth_lock);
}

static void tosya_auth_revoke_pid(struct pid *tgid)
{
	unsigned long flags;
	unsigned int i;
	bool changed = false;

	if (!tgid)
		return;
	spin_lock_irqsave(&g_session_spin, flags);
	for (i = 0; i < TOSYA_AUTH_SESSION_MAX; ++i) {
		if (g_sessions[i].owner == tgid &&
		    !atomic_read(&g_sessions[i].revoked)) {
			atomic_set(&g_sessions[i].revoked, 1);
			changed = true;
		}
	}
	spin_unlock_irqrestore(&g_session_spin, flags);
	if (changed)
		schedule_work(&g_auth_cleanup_work);
}

static void tosya_auth_on_exit(void *data, struct task_struct *task
#ifdef TOSYA_EXIT_HAS_GROUP_DEAD
			       ,
			       bool group_dead
#endif
)
{
	(void)data;
#ifdef TOSYA_EXIT_HAS_GROUP_DEAD
	if (!group_dead && task->pid != task->tgid)
		return;
#else
	if (task->pid != task->tgid)
		return;
#endif
	tosya_auth_revoke_pid(task_tgid(task));
}

static void tosya_auth_on_exec(void *data, struct task_struct *task,
			       pid_t old_pid, struct linux_binprm *bprm)
{
	(void)data;
	(void)old_pid;
	(void)bprm;
	tosya_auth_revoke_pid(task_tgid(task));
}

static void tosya_auth_find_tracepoint(struct tracepoint *tp, void *data)
{
	(void)data;
	if (!strcmp(tp->name, "sched_process_exit"))
		g_exit_tp = tp;
	else if (!strcmp(tp->name, "sched_process_exec"))
		g_exec_tp = tp;
}

bool tosya_auth_catalog_ready(void)
{
	return READ_ONCE(g_auth_enabled) && smp_load_acquire(&g_catalog_ready);
}

int tosya_auth_install_catalog(const void *manifest, size_t manifest_size,
			       const void *signature, size_t signature_size)
{
	struct viola_manifest_view view;
	struct viola_entry ko_entry, viola_entry, sync_entry;
	struct task_struct *loader;
	bool original_loader_alive = false;
	void *copy;
	int ret;

	if (!current->mm || !uid_eq(current_euid(), GLOBAL_ROOT_UID) ||
	    READ_ONCE(current->ptrace))
		return -EPERM;
	if (!manifest || !manifest_size || manifest_size > VIOLA_MANIFEST_MAX ||
	    !signature || !signature_size ||
	    signature_size > VIOLA_SIGNATURE_MAX)
		return -EINVAL;

	copy = kmemdup(manifest, manifest_size, GFP_KERNEL);
	if (!copy)
		return -ENOMEM;

	mutex_lock(&g_auth_lock);
	if (!g_auth_enabled) {
		ret = -ENODEV;
		goto out;
	}
	if (!g_catalog_ready && (task_tgid(current) != g_loader_pid ||
				 current->mm != g_loader_mm)) {
		rcu_read_lock();
		loader = pid_task(g_loader_pid, PIDTYPE_TGID);
		original_loader_alive =
			loader && !(READ_ONCE(loader->flags) & PF_EXITING);
		rcu_read_unlock();
		if (original_loader_alive) {
			ret = -EPERM;
			goto out;
		}
	}
	ret = tosya_auth_check_loader_current(true);
	if (ret)
		goto out;
	if (viola_manifest_verify(copy, manifest_size, signature,
				  signature_size, &view)) {
		ret = -EKEYREJECTED;
		goto out;
	}
	if (viola_manifest_find(&view, VIOLA_ROLE_KO, VIOLA_ABI_ARM64,
				VIOLA_KMI_ID, &ko_entry) ||
	    viola_manifest_find(&view, VIOLA_ROLE_VIOLA, VIOLA_ABI_ARM64, 0,
				&viola_entry) ||
	    viola_verify64(viola_entry.sha512, g_loader_hash) ||
	    viola_manifest_find(&view, VIOLA_ROLE_SYNC, VIOLA_ABI_ARM64, 0,
				&sync_entry)) {
		ret = -EKEYREJECTED;
		goto out;
	}
	if (g_manifest) {
		if (g_catalog.size != view.size ||
		    memcmp(g_manifest, copy, view.size))
			ret = -EKEYREJECTED;
		goto out;
	}
	memcpy(g_sync_hash, sync_entry.sha512, sizeof(g_sync_hash));
	g_sync_size = sync_entry.size;
	g_sync_known = true;
	g_catalog = view;
	g_manifest = copy;
	copy = NULL;
	smp_store_release(&g_catalog_ready, true);
	pr_info("tosya: Viola signed manifest verified in kernel\n");
out:
	mutex_unlock(&g_auth_lock);
	kfree(copy);
	return ret;
}

int tosya_auth_admit_caller(bool allow_viola)
{
	struct file *exe;
	struct pid *tgid;
	struct mm_struct *mm;
	u32 exec_id;
	u16 role = 0;
	u8 digest[VIOLA_DIGEST_SIZE];
	void *bytes = NULL;
	size_t size = 0;
	unsigned long flags;
	unsigned int i, victim = 0;
	u64 oldest = ~0ull;
	int ret;

	if (!tosya_auth_catalog_ready())
		return -ENOKEY;
	if (!current->mm || !uid_eq(current_euid(), GLOBAL_ROOT_UID))
		return -EPERM;

	mutex_lock(&g_auth_lock);
	if (!g_auth_enabled || !g_catalog_ready || !g_sync_known) {
		mutex_unlock(&g_auth_lock);
		return -ENOKEY;
	}
	tosya_auth_reap_locked(false);

	tgid = task_tgid(current);
	mm = current->mm;
	exec_id = READ_ONCE(current->self_exec_id);
	for (i = 0; i < TOSYA_AUTH_SESSION_MAX; ++i) {
		struct tosya_auth_session *s = &g_sessions[i];

		if (!s->owner || atomic_read(&s->revoked))
			continue;
		if (s->owner == tgid && s->mm == mm && s->exec_id == exec_id) {
			bool sync_session = (s->role == VIOLA_ROLE_SYNC);

			if (!sync_session &&
			    !(allow_viola && s->role == VIOLA_ROLE_VIOLA)) {
				mutex_unlock(&g_auth_lock);
				return -EPERM;
			}
			ret = READ_ONCE(current->ptrace) ? -EPERM : 0;
			if (!ret)
				ret = tosya_auth_check_canonical_exe(
					s->image, s->role, allow_viola);
			if (!ret)
				ret = tosya_auth_check_mappings(
					s->image, s->role == VIOLA_ROLE_VIOLA);
			if (!ret) {
				s->last_used = ++g_use_seq;
				mutex_unlock(&g_auth_lock);
				return 0;
			}
			if (!tosya_auth_is_tamper_error(ret)) {
				mutex_unlock(&g_auth_lock);
				return ret;
			}
			atomic_set(&s->revoked, 1);
			tosya_auth_reap_locked(false);
			mutex_unlock(&g_auth_lock);
			if (sync_session)
				tosya_netlink_clear_rules();
			return ret;
		}
	}

	if (READ_ONCE(current->ptrace)) {
		mutex_unlock(&g_auth_lock);
		return -EPERM;
	}
	exe = tosya_get_current_exe_file();
	if (!exe) {
		mutex_unlock(&g_auth_lock);
		return -EACCES;
	}
	ret = deny_write_access(exe);
	if (ret) {
		fput(exe);
		mutex_unlock(&g_auth_lock);
		return ret;
	}
	ret = tosya_auth_read_image(exe, &bytes, &size);
	if (!ret) {
		if (viola_hash(digest, bytes, size)) {
			ret = -EKEYREJECTED;
		} else if (size == g_sync_size &&
			   !viola_verify64(digest, g_sync_hash)) {
			role = VIOLA_ROLE_SYNC;
		} else if (!viola_verify64(digest, g_loader_hash)) {
			if (allow_viola)
				role = VIOLA_ROLE_VIOLA;
			else
				ret = -EPERM;
		} else {
			ret = -EKEYREJECTED;
		}
		kvfree(bytes);
	}
	if (!ret) {
		ret = tosya_auth_check_canonical_exe(exe, role, allow_viola);
		if (ret == -EKEYREJECTED && role == VIOLA_ROLE_SYNC) {
			allow_write_access(exe);
			fput(exe);
			mutex_unlock(&g_auth_lock);
			tosya_netlink_clear_rules();
			return ret;
		}
	}
	if (!ret)
		ret = tosya_auth_check_clean_env(mm);
	if (!ret)
		ret = tosya_auth_check_mappings(exe, role == VIOLA_ROLE_VIOLA);
	if (ret) {
		allow_write_access(exe);
		fput(exe);
		mutex_unlock(&g_auth_lock);
		return ret;
	}

	for (i = 0; i < TOSYA_AUTH_SESSION_MAX; ++i) {
		if (!g_sessions[i].owner) {
			victim = i;
			break;
		}
		if (g_sessions[i].last_used < oldest) {
			oldest = g_sessions[i].last_used;
			victim = i;
		}
	}
	if (g_sessions[victim].owner) {
		struct tosya_auth_session evicted;

		spin_lock_irqsave(&g_session_spin, flags);
		evicted = g_sessions[victim];
		memset(&g_sessions[victim], 0, sizeof(g_sessions[victim]));
		spin_unlock_irqrestore(&g_session_spin, flags);
		tosya_auth_release_slot(&evicted);
	}

	tgid = get_task_pid(current, PIDTYPE_TGID);
	if (!tgid) {
		allow_write_access(exe);
		fput(exe);
		mutex_unlock(&g_auth_lock);
		return -ESRCH;
	}
	mmgrab(mm);
	spin_lock_irqsave(&g_session_spin, flags);
	g_sessions[victim].owner = tgid;
	g_sessions[victim].mm = mm;
	g_sessions[victim].image = exe;
	g_sessions[victim].exec_id = exec_id;
	g_sessions[victim].role = role;
	g_sessions[victim].last_used = ++g_use_seq;
	atomic_set(&g_sessions[victim].revoked, 0);
	spin_unlock_irqrestore(&g_session_spin, flags);

	mutex_unlock(&g_auth_lock);
	return 0;
}

int tosya_auth_init(void)
{
	unsigned int i;
	int ret;

	if (!current->mm || !uid_eq(current_euid(), GLOBAL_ROOT_UID) ||
	    READ_ONCE(current->ptrace))
		return -EPERM;

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
	g_get_task_exe_file =
		(typeof(&get_task_exe_file))tosya_sym("get_task_exe_file");
	g_is_subdir = (typeof(&is_subdir))tosya_sym("is_subdir");
	g_vfs_path_lookup =
		(typeof(&vfs_path_lookup))tosya_sym("vfs_path_lookup");
	g_dentry_open = (typeof(&dentry_open))tosya_sym("dentry_open");
	g_kernel_read = (typeof(&kernel_read))tosya_sym("kernel_read");
	g_dget_parent = (typeof(&dget_parent))tosya_sym("dget_parent");
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 6, 0)
	g_path_get = (typeof(&path_get))tosya_sym("path_get");
#endif
	if (!g_is_subdir || !g_vfs_path_lookup || !g_dentry_open ||
	    !g_kernel_read || !g_dget_parent
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 6, 0)
	    || !g_path_get
#endif
	) {
		pr_err("tosya: required VFS helper unavailable for Viola admission\n");
		return -EOPNOTSUPP;
	}
#endif

	for (i = 0; i < ARRAY_SIZE(g_system_names); ++i) {
		struct path *path = &g_system_paths[i];

		ret = kern_path(g_system_names[i], LOOKUP_FOLLOW, path);
		if (ret) {
			memset(path, 0, sizeof(*path));
			continue;
		}
		if (!S_ISREG(d_inode(path->dentry)->i_mode) ||
		    !tosya_auth_readonly_path(path)) {
			path_put(path);
			memset(path, 0, sizeof(*path));
		}
	}
	for (i = 0; i < ARRAY_SIZE(g_system_root_names); ++i) {
		struct path *path = &g_system_roots[i];

		ret = kern_path(g_system_root_names[i], LOOKUP_FOLLOW, path);
		if (ret) {
			memset(path, 0, sizeof(*path));
			continue;
		}
		if (!S_ISDIR(d_inode(path->dentry)->i_mode) ||
		    !tosya_auth_readonly_path(path)) {
			path_put(path);
			memset(path, 0, sizeof(*path));
		}
	}

	ret = tosya_auth_check_loader_current(true);
	if (ret) {
		pr_err("tosya: Viola loader authentication failed (%d)\n", ret);
		goto fail;
	}
	g_loader_pid = get_task_pid(current, PIDTYPE_TGID);
	if (!g_loader_pid) {
		ret = -ESRCH;
		goto fail;
	}
	g_loader_mm = current->mm;
	mmgrab(g_loader_mm);

#ifdef CONFIG_TRACEPOINTS
	for_each_kernel_tracepoint(tosya_auth_find_tracepoint, NULL);
	if (!g_exit_tp || !g_exec_tp) {
		ret = -EOPNOTSUPP;
		goto fail;
	}
	check_trace_callback_type_sched_process_exit(tosya_auth_on_exit);
	ret = tracepoint_probe_register(g_exit_tp, (void *)tosya_auth_on_exit,
					NULL);
	if (ret)
		goto fail;
	g_exit_registered = true;
	check_trace_callback_type_sched_process_exec(tosya_auth_on_exec);
	ret = tracepoint_probe_register(g_exec_tp, (void *)tosya_auth_on_exec,
					NULL);
	if (ret)
		goto fail;
	g_exec_registered = true;
#else
	ret = -EOPNOTSUPP;
	goto fail;
#endif

	WRITE_ONCE(g_auth_enabled, true);
	return 0;
fail:
	tosya_auth_exit();
	return ret;
}

void tosya_auth_exit(void)
{
	unsigned int i;

	WRITE_ONCE(g_auth_enabled, false);
	smp_store_release(&g_catalog_ready, false);
#ifdef CONFIG_TRACEPOINTS
	if (g_exec_registered) {
		tracepoint_probe_unregister(g_exec_tp,
					    (void *)tosya_auth_on_exec, NULL);
		g_exec_registered = false;
	}
	if (g_exit_registered) {
		tracepoint_probe_unregister(g_exit_tp,
					    (void *)tosya_auth_on_exit, NULL);
		g_exit_registered = false;
	}
	synchronize_rcu();
#endif
	cancel_work_sync(&g_auth_cleanup_work);
	mutex_lock(&g_auth_lock);
	tosya_auth_reap_locked(true);
	kfree(g_manifest);
	g_manifest = NULL;
	memset(&g_catalog, 0, sizeof(g_catalog));
	memset(g_sync_hash, 0, sizeof(g_sync_hash));
	g_sync_size = 0;
	g_sync_known = false;
	mutex_unlock(&g_auth_lock);

	for (i = 0; i < ARRAY_SIZE(g_system_paths); ++i) {
		if (g_system_paths[i].dentry)
			path_put(&g_system_paths[i]);
		memset(&g_system_paths[i], 0, sizeof(struct path));
	}
	for (i = 0; i < ARRAY_SIZE(g_system_roots); ++i) {
		if (g_system_roots[i].dentry)
			path_put(&g_system_roots[i]);
		memset(&g_system_roots[i], 0, sizeof(struct path));
	}
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
	g_get_task_exe_file = NULL;
	g_is_subdir = NULL;
	g_vfs_path_lookup = NULL;
	g_dentry_open = NULL;
	g_kernel_read = NULL;
	g_dget_parent = NULL;
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 6, 0)
	g_path_get = NULL;
#endif
#endif
	if (g_loader_mm) {
		mmdrop(g_loader_mm);
		g_loader_mm = NULL;
	}
	if (g_loader_pid) {
		put_pid(g_loader_pid);
		g_loader_pid = NULL;
	}
}

#endif /* !TOSYA_QEMU_UNAUTH_TEST */
