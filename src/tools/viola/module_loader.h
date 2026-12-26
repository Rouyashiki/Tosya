/* SPDX-License-Identifier: GPL-2.0 */
#ifndef TOSYA_VIOLA_MODULE_LOADER_H
#define TOSYA_VIOLA_MODULE_LOADER_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
using viola_module_syscall = long (*)(long, unsigned long, unsigned long, unsigned long);
#else
typedef long (*viola_module_syscall)(long, unsigned long, unsigned long, unsigned long);
#endif

int viola_load_verified_kernel(const void* image, size_t size, const char* parameters,
                               viola_module_syscall admission);

#ifdef __cplusplus
}
#endif
#endif
