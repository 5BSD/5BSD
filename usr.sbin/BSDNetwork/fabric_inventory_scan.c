/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include "fabric_control.h"
#include "fabric_inventory.h"
#include "fabric_keeper_inspect.h"
#include "fabric_inventory_scan.h"

enum scan_phase { SCAN_SEND, SCAN_WAIT, SCAN_DONE, SCAN_FAILED };
struct fabric_inventory_scan {
	struct channel *channel;
	struct fabric_control_peer peer;
	struct fabric_keeper_info *records;
	size_t capacity, count;
	uint64_t cursor;
	enum scan_phase phase;
	int error;
};
static int
scan_fail(struct fabric_inventory_scan *scan, int error)
{
	scan->phase = SCAN_FAILED;
	scan->error = error > 0 && error <= ELAST ? error : EPROTO;
	return (scan->error);
}
int
fabric_inventory_scan_create(struct channel *channel,
    const struct fabric_control_peer *peer, size_t capacity,
    struct fabric_inventory_scan **out)
{
	struct fabric_inventory_scan *scan;

	if (channel == NULL || peer == NULL || out == NULL || capacity == 0 ||
	    peer->generation == 0 || peer->uniqueid == 0 || peer->execgen == 0 ||
	    peer->prison < 0)
		return (EINVAL);
	if (capacity > SIZE_MAX / sizeof(*scan->records))
		return (EOVERFLOW);
	scan = calloc(1, sizeof(*scan));
	if (scan == NULL)
		return (ENOMEM);
	scan->records = calloc(capacity, sizeof(*scan->records));
	if (scan->records == NULL) {
		free(scan);
		return (ENOMEM);
	}
	scan->channel = channel;
	scan->peer = *peer;
	scan->capacity = capacity;
	scan->phase = SCAN_SEND;
	*out = scan;
	return (0);
}
int
fabric_inventory_scan_pump(struct fabric_inventory_scan *scan)
{
	int error;

	if (scan == NULL)
		return (EINVAL);
	if (scan->phase == SCAN_FAILED)
		return (scan->error);
	if (scan->phase != SCAN_SEND)
		return (0);
	error = fabric_inventory_send_next(scan->channel, scan->peer.generation,
	    scan->cursor);
	if (error == EAGAIN || error == ENOBUFS)
		return (error);
	if (error != 0)
		return (scan_fail(scan, error));
	scan->phase = SCAN_WAIT;
	return (0);
}
int
fabric_inventory_scan_receive(struct fabric_inventory_scan *scan,
    const struct channel_message *message)
{
	struct fabric_keeper_info record;
	int error, status;

	if (scan == NULL || message == NULL)
		return (EINVAL);
	if (scan->phase == SCAN_FAILED)
		return (scan->error);
	error = fabric_inventory_receive_item(&scan->peer, message, scan->cursor,
	    &status, &record);
	if (error == ENOMSG)
		return (error);
	if (error != 0)
		return (scan_fail(scan, error));
	if (scan->phase != SCAN_WAIT)
		return (scan_fail(scan, EPROTO));
	if (status == ENOENT) {
		scan->phase = SCAN_DONE;
		return (0);
	}
	if (status != 0)
		return (scan_fail(scan, status));
	if (record.slot <= scan->cursor)
		return (scan_fail(scan, EPROTO));
	if (scan->count == scan->capacity)
		return (scan_fail(scan, ENOSPC));
	scan->records[scan->count++] = record;
	scan->cursor = record.slot;
	scan->phase = SCAN_SEND;
	return (0);
}
int
fabric_inventory_scan_view(const struct fabric_inventory_scan *scan,
    const struct fabric_keeper_info **records, size_t *count)
{
	if (scan == NULL || records == NULL || count == NULL)
		return (EINVAL);
	if (scan->phase == SCAN_FAILED)
		return (scan->error);
	if (scan->phase != SCAN_DONE)
		return (EAGAIN);
	*records = scan->records;
	*count = scan->count;
	return (0);
}
void
fabric_inventory_scan_destroy(struct fabric_inventory_scan *scan)
{
	if (scan == NULL)
		return;
	free(scan->records);
	free(scan);
}
