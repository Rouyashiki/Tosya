/* SPDX-License-Identifier: GPL-2.0 */
#ifndef TOSYA_CONFLICT_H
#define TOSYA_CONFLICT_H

#ifdef __KERNEL__
#include <linux/stddef.h>
#include <linux/types.h>
#else
#include <stdbool.h>
#include <stddef.h>
#endif

/* Pure conflict matchers shared with host tests. */
bool tosya_conflict_module_name(const char *name);
const char *tosya_conflict_scan_config(const char *config, size_t len);

#ifdef __KERNEL__
int tosya_conflict_guard_init(void);
int tosya_conflict_guard_acquire(void);
void tosya_conflict_guard_release(void);
void tosya_conflict_guard_exit(void);
int tosya_conflict_check_builtin(void);
bool tosya_conflict_blocked(void);
#endif

#endif
