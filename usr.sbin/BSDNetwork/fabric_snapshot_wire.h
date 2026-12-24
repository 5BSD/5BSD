/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#ifndef BSDNETWORK_FABRIC_SNAPSHOT_WIRE_H
#define BSDNETWORK_FABRIC_SNAPSHOT_WIRE_H

#include <fidl/bsd.network.v1/c/bsd.h>
#include "fabric_snapshot.h"

/*
 * Reply from a validated capture page, or encode a positive application errno.
 * The caller retains session serialization and capture ownership through this
 * call. Generated reply encoding consumes the borrowed strings synchronously.
 * A nonzero return is a local/send failure: the caller must close the session.
 * Admission and per-message identity checking precede this helper.
 */
int fabric_snapshot_reply(struct fidl_bsd_connection *, struct fidl_bsd_request *,
    const struct fabric_snapshot_page *, int);
#endif
