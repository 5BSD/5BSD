/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#ifndef _NETWORKCMP_FAKE_SERVICE_H_
#define _NETWORKCMP_FAKE_SERVICE_H_
#include <stdint.h>
enum {
    FAKE_SNAPSHOT_NORMAL, FAKE_SNAPSHOT_EMPTY,
    FAKE_SNAPSHOT_CHANGED_ID, FAKE_SNAPSHOT_CHANGED_WATERMARK,
    FAKE_SNAPSHOT_BAD_CURSOR, FAKE_SNAPSHOT_BAD_UUID, FAKE_SNAPSHOT_EXPECTED
};
void fake_service_fabric_snapshot(unsigned);
void fake_service_reset(void);
/* The next call closes the session (the provider went away). */
void fake_service_fail(int);
void fake_service_malformed_reply(void);
void fake_service_fabric_port(uint8_t, uint32_t);
unsigned fake_service_created(void);
unsigned fake_service_closed(void);
unsigned fake_service_calls(void);
unsigned fake_service_max_concurrent(void);
#endif
