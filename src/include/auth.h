/* SPDX-License-Identifier: GPL-2.0 */
#ifndef TOSYA_AUTH_H
#define TOSYA_AUTH_H

#include <linux/types.h>

int tosya_auth_init(void);
void tosya_auth_exit(void);
int tosya_auth_install_catalog(const void *manifest, size_t manifest_size,
			       const void *signature, size_t signature_size);
int tosya_auth_admit_caller(bool allow_viola);
bool tosya_auth_catalog_ready(void);

#endif
