/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#ifndef CAPSULE_PROTECTED_CRYPTO_H
#define CAPSULE_PROTECTED_CRYPTO_H
struct capsule_config;
int protected_crypto_prepare(const struct capsule_config *);
/* A failed boot ends the boot: the next attempt prepares afresh. */
void protected_crypto_release(void);
int protected_crypto_open(const char *);
#endif
