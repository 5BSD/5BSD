/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#include <sys/param.h>
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include "fabric_snapshot.h"

#ifdef FABRIC_SNAPSHOT_TESTING
static int allocation_fault = -1;
void
fabric_snapshot_test_fail_after(int count)
{
	allocation_fault = count;
}
static void *
capture_calloc(size_t count, size_t size)
{
	if (allocation_fault == 0) {
		allocation_fault = -1;
		return (NULL);
	}
	if (allocation_fault > 0)
		allocation_fault--;
	return (calloc(count, size));
}
#else
#define capture_calloc calloc
#endif

static void
capture_free(struct networkcmp_fabric_snapshot *capture)
{
	if (capture == NULL)
		return;
	free(capture->networks);
	free(capture->ports);
	free(capture);
}

void
fabric_snapshot_close(struct fabric_snapshot_session *session)
{
	if (session == NULL)
		return;
	capture_free(session->capture);
	session->capture = NULL;
	/* Preserve exhaustion: closing storage cannot reopen this session. */
	session->last_id = UINT64_MAX;
}

static bool
uuid_valid(const char id[37], bool optional)
{
	size_t i;
	if (optional && id[0] == '\0')
		return (true);
	if (id[36] != '\0')
		return (false);
	for (i = 0; i < 36; i++) {
		if (i == 8 || i == 13 || i == 18 || i == 23) {
			if (id[i] != '-')
				return (false);
		} else if (!((id[i] >= '0' && id[i] <= '9') ||
		    (id[i] >= 'a' && id[i] <= 'f') ||
		    (id[i] >= 'A' && id[i] <= 'F')))
			return (false);
	}
	return (true);
}

static int
network_compare(const void *a, const void *b)
{
	const struct networkcmp_fabric_snapshot_network *na = a, *nb = b;
	return (strcasecmp(na->net_id, nb->net_id));
}

static int
port_compare(const void *a, const void *b)
{
	const struct networkcmp_fabric_snapshot_port *pa = a, *pb = b;
	return (strcasecmp(pa->port_id, pb->port_id));
}

int
fabric_snapshot_validate_network(const struct networkcmp_fabric_snapshot_network *n)
{
	if (n == NULL)
		return (EINVAL);
	if (!uuid_valid(n->net_id, false) || n->net_gen == 0 ||
	    n->error < 0 || n->error > ELAST ||
	    n->type < NETWORKCMP_FABRIC_NETWORK_FLAT ||
	    n->type > NETWORKCMP_FABRIC_NETWORK_LOCAL ||
	    n->isolation < NETWORKCMP_FABRIC_ISOLATION_VNET ||
	    n->isolation > NETWORKCMP_FABRIC_ISOLATION_RDOMAIN ||
	    memchr(n->physnet, '\0', sizeof(n->physnet)) == NULL ||
	    (n->type == NETWORKCMP_FABRIC_NETWORK_LOCAL ? n->physnet[0] != '\0' : n->physnet[0] == '\0') ||
	    (n->type != NETWORKCMP_FABRIC_NETWORK_VLAN && n->segmentation_id != 0) ||
	    (n->type == NETWORKCMP_FABRIC_NETWORK_VLAN &&
	    (n->segmentation_id == 0 || n->segmentation_id > 4094)))
		return (EPROTO);
	return (0);
}

int
fabric_snapshot_validate_port(const struct networkcmp_fabric_snapshot_port *p)
{
	if (p == NULL)
		return (EINVAL);
	if (!uuid_valid(p->port_id, false) || !uuid_valid(p->net_id, true) ||
	    !uuid_valid(p->instance_uuid, true) || p->error < 0 || p->error > ELAST ||
	    p->state < NETWORKCMP_FABRIC_SNAPSHOT_EXPECTED ||
	    p->state > NETWORKCMP_FABRIC_SNAPSHOT_FAILED ||
	    (p->state == NETWORKCMP_FABRIC_SNAPSHOT_EXPECTED &&
	    (p->plug_gen != 0 || p->binding_gen == 0 || p->net_id[0] == '\0' || p->instance_uuid[0] != '\0')) ||
	    ((p->state == NETWORKCMP_FABRIC_SNAPSHOT_BOUND ||
	    p->state == NETWORKCMP_FABRIC_SNAPSHOT_QUARANTINED) &&
	    (p->plug_gen == 0 || p->instance_uuid[0] == '\0')) ||
	    (p->state == NETWORKCMP_FABRIC_SNAPSHOT_BOUND &&
	    (p->binding_gen == 0 || p->port_gen == 0 || p->net_id[0] == '\0')))
		return (EPROTO);
	return (0);
}

static int
capture_validate(struct networkcmp_fabric_snapshot *capture)
{
	size_t i;
	int error;

	for (i = 0; i < capture->nnetworks; i++)
		if ((error = fabric_snapshot_validate_network(&capture->networks[i])) != 0)
			return (error);
	for (i = 0; i < capture->nports; i++)
		if ((error = fabric_snapshot_validate_port(&capture->ports[i])) != 0)
			return (error);

	if (capture->nnetworks > 1)
		qsort(capture->networks, capture->nnetworks, sizeof(*capture->networks), network_compare);
	if (capture->nports > 1)
		qsort(capture->ports, capture->nports, sizeof(*capture->ports), port_compare);
	for (i = 1; i < capture->nnetworks; i++)
		if (network_compare(&capture->networks[i - 1], &capture->networks[i]) == 0)
			return (EPROTO);
	for (i = 1; i < capture->nports; i++)
		if (port_compare(&capture->ports[i - 1], &capture->ports[i]) == 0)
			return (EPROTO);
	return (0);
}

int
fabric_snapshot_take(struct fabric_snapshot_session *session,
    size_t max_networks, size_t max_ports, fabric_snapshot_reader *reader,
    void *context)
{
	struct networkcmp_fabric_snapshot *capture;
	int error;
	if (session == NULL || reader == NULL)
		return (EINVAL);
	if (session->last_id == UINT64_MAX || max_networks > UINT32_MAX ||
	    max_ports > UINT32_MAX - max_networks ||
	    max_networks > SIZE_MAX / sizeof(*capture->networks) ||
	    max_ports > SIZE_MAX / sizeof(*capture->ports))
		return (EOVERFLOW);
	capture = capture_calloc(1, sizeof(*capture));
	if (capture == NULL)
		return (ENOMEM);
	if (max_networks != 0)
		capture->networks = capture_calloc(max_networks, sizeof(*capture->networks));
	if (max_ports != 0)
		capture->ports = capture_calloc(max_ports, sizeof(*capture->ports));
	if ((max_networks != 0 && capture->networks == NULL) ||
	    (max_ports != 0 && capture->ports == NULL)) {
		error = ENOMEM;
		goto fail;
	}
	error = reader(context, capture->networks, max_networks,
	    capture->ports, max_ports, &capture->nnetworks, &capture->nports,
	    &capture->high_watermark);
	if (error != 0) {
		if (error < 0 || error > ELAST)
			error = EPROTO;
		goto fail;
	}
	if (capture->nnetworks > max_networks || capture->nports > max_ports ||
	    capture->high_watermark == 0) {
		error = EPROTO;
		goto fail;
	}
	if ((error = capture_validate(capture)) != 0)
		goto fail;
	capture->snapshot_id = session->last_id + 1;
	capture_free(session->capture);
	session->capture = capture;
	session->last_id = capture->snapshot_id;
	return (0);
fail:
	capture_free(capture);
	return (error);
}

int
fabric_snapshot_read(const struct fabric_snapshot_session *session,
    uint64_t id, uint32_t offset, struct fabric_snapshot_page *out)
{
	const struct networkcmp_fabric_snapshot *capture;
	struct fabric_snapshot_page page = { 0 };
	size_t total, count, port_offset;
	if (session == NULL || out == NULL || id == 0)
		return (EINVAL);
	capture = session->capture;
	if (capture == NULL || id != capture->snapshot_id)
		return (ESTALE);
	total = capture->nnetworks + capture->nports;
	if (offset > total)
		return (EINVAL);
	count = MIN(total - offset, FABRIC_SNAPSHOT_PAGE_MAX);
	page.snapshot_id = id;
	page.high_watermark = capture->high_watermark;
	page.total_networks = capture->nnetworks;
	page.total_ports = capture->nports;
	page.next_offset = offset + count;
	page.done = page.next_offset == total;
	if (offset < capture->nnetworks) {
		page.nnetworks = MIN(count, capture->nnetworks - offset);
		page.networks = capture->networks + offset;
	}
	page.nports = count - page.nnetworks;
	if (page.nports != 0) {
		port_offset = offset + page.nnetworks - capture->nnetworks;
		page.ports = capture->ports + port_offset;
	}
	*out = page;
	return (0);
}

int
fabric_snapshot_request(struct fabric_snapshot_session *session, uint64_t id,
    uint32_t offset, size_t max_networks, size_t max_ports,
    fabric_snapshot_reader *reader, void *context,
    struct fabric_snapshot_page *out)
{
	int error;

	/* Reject malformed requests before replacing or allocating a capture. */
	if (session == NULL || out == NULL || (id == 0 && offset != 0))
		return (EINVAL);
	if (id == 0) {
		error = fabric_snapshot_take(session, max_networks, max_ports,
		    reader, context);
		if (error != 0)
			return (error);
		id = session->capture->snapshot_id;
	}
	return (fabric_snapshot_read(session, id, offset, out));
}
