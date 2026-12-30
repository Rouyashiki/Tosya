/* SPDX-License-Identifier: GPL-2.0 */
#ifndef TOSYA_DIR_COMPAT_H
#define TOSYA_DIR_COMPAT_H

#ifdef __KERNEL__
#include <linux/types.h>
#else
#include <stdbool.h>
#endif

struct dentry;
struct inode;
struct qstr;
struct super_block;

/* Select from verified call paths, independently of kernel release or device. */
bool tosya_dir_compat_allowed(void);
bool tosya_dir_compat_ready(void);
void tosya_dir_compat_enable(bool global_evict, bool global_put_super,
			     bool kernfs_evict);

/* First registration requires reclaim coverage before publishing a guard.
 * Refreshing a live guard retains that coverage and checks only its alias. */
int tosya_dir_compat_prepare_reclaim(struct inode *inode, bool wrap_perm);
void tosya_dir_compat_forget_super(struct super_block *sb);
int tosya_dir_compat_attach_dentry(struct dentry *dentry);
int tosya_dir_compat_attach_alias(struct inode *inode);

/* Drain old permission readers when replacing a live inode's NULL permission
 * callback; fresh I_NEW needs no drain. */
void tosya_dir_compat_drain_readers(void);

/* Clear IOP_FASTPERM after publishing i_op. Drain old permission readers when
 * replacing a live inode's NULL permission callback; fresh I_NEW needs no drain. */
void tosya_dir_compat_publish_inode(struct inode *inode, bool drain);

/* Policy bridges implemented by the directory guard, shared with VFS callbacks. */
bool tosya_dir_compat_reject(const struct dentry *dentry,
			     const struct qstr *name);
struct dentry *tosya_dir_compat_lookup(
	const struct dentry *parent, const struct qstr *name,
	struct dentry *(*orig_fn)(const struct dentry *, const struct qstr *));

#endif
