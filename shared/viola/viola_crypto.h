/* SPDX-License-Identifier: GPL-2.0 */
#ifndef TOSYA_VIOLA_CRYPTO_H
#define TOSYA_VIOLA_CRYPTO_H
#include "viola_port.h"
#ifdef __cplusplus
extern "C" {
#endif
#define VIOLA_P521_COORD_SIZE 66u
#define VIOLA_P521_PUBKEY_SIZE 132u
#define VIOLA_P521_SIG_SIZE 132u

int viola_p521_verify(const uint8_t public_xy[VIOLA_P521_PUBKEY_SIZE],
		      const uint8_t sig_rs[VIOLA_P521_SIG_SIZE], const void *m1,
		      size_t n1, const void *m2, size_t n2, const void *m3,
		      size_t n3);
#ifdef __cplusplus
}
#endif
#endif
