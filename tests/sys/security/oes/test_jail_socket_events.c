/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * OES reports a jail_socket target relative to the event subject, without
 * exposing a sibling jail when a socket is passed across jail boundaries.
 * Test-created VNET jails and a descendant-scoped NOTIFY client only.
 */
#include <sys/param.h>
#include <sys/types.h>
#include <sys/jail.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <netinet/in.h>
#include <security/oes/oes.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "test_common.h"

static int
make_vnet(const char *name, int *jdp)
{
	struct iovec iov[10];
	int n, vnet;

	*jdp = -1;
	vnet = JAIL_SYS_NEW;
	n = 0;
#define ITEM(p, l) do { iov[n].iov_base = __DECONST(void *, (p)); \
    iov[n++].iov_len = (l); } while (0)
	ITEM("name", sizeof("name"));
	ITEM(name, strlen(name) + 1);
	ITEM("path", sizeof("path"));
	ITEM("/", sizeof("/"));
	ITEM("persist", sizeof("persist"));
	ITEM(NULL, 0);
	ITEM("vnet", sizeof("vnet"));
	ITEM(&vnet, sizeof(vnet));
	ITEM("desc", sizeof("desc"));
	ITEM(jdp, sizeof(*jdp));
#undef ITEM
	return (jail_set(iov, n, JAIL_CREATE | JAIL_OWN_DESC));
}

static int
reap(pid_t pid)
{
	int status;

	if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status))
		return (-1);
	return (WEXITSTATUS(status));
}

int
main(void)
{
	oes_event_type_t events[] = { OES_EVENT_NOTIFY_SOCKET_CREATE,
	    OES_EVENT_NOTIFY_SOCKET_BIND, OES_EVENT_NOTIFY_SOCKET_STAT };
	oes_message_t msg;
	struct sockaddr_in sin;
	char first[64], second[64];
	pid_t child;
	int client, fd, j1, j2, jd1, jd2, status, failed;

	client = fd = jd1 = jd2 = -1;
	failed = 1;
	(void)snprintf(first, sizeof(first), "oesjs_a_%d", (int)getpid());
	(void)snprintf(second, sizeof(second), "oesjs_b_%d", (int)getpid());
	j1 = make_vnet(first, &jd1);
	j2 = make_vnet(second, &jd2);
	if (j1 < 0 || j2 < 0 || jd1 < 0 || jd2 < 0) {
		perror("make_vnet");
		goto out;
	}
	client = test_open_oes();
	if (client < 0 || test_set_descendants_scope(client) != 0 ||
	    test_set_mode(client, OES_MODE_NOTIFY) != 0 ||
	    test_subscribe(client, events, nitems(events), OES_SUB_REPLACE) != 0) {
		perror("OES setup");
		goto out;
	}
	child = fork();
	if (child < 0)
		goto out;
	if (child == 0) {
		int s;

		s = jail_socket(jd1, AF_INET, SOCK_DGRAM, 0);
		if (s < 0)
			_exit(101);
		memset(&sin, 0, sizeof(sin));
		sin.sin_len = sizeof(sin);
		sin.sin_family = AF_INET;
		if (bind(s, (struct sockaddr *)&sin, sizeof(sin)) != 0)
			_exit(102);
		close(s);
		_exit(0);
	}
	status = reap(child);
	if (status != 0 || test_wait_event_pid(client, child,
	    OES_EVENT_NOTIFY_SOCKET_CREATE, 10000, &msg) != 0 ||
	    msg.em_event_data.socket_create.jid != j1 ||
	    test_wait_event_pid(client, child, OES_EVENT_NOTIFY_SOCKET_BIND,
	    10000, &msg) != 0 ||
	    msg.em_event_data.socket_bind.socket.es_jid != j1) {
		fprintf(stderr, "target jid events: status %d, jid %d\n", status, j1);
		goto out;
	}
	fd = jail_socket(jd1, AF_INET, SOCK_DGRAM, 0);
	if (fd < 0)
		goto out;
	child = fork();
	if (child < 0)
		goto out;
	if (child == 0) {
		struct stat st;

		if (jail_attach(j2) != 0)
			_exit(103);
		/* The event itself is the observation; fstat may be denied. */
		(void)fstat(fd, &st);
		_exit(0);
	}
	status = reap(child);
	if (status != 0 || test_wait_event_pid(client, child,
	    OES_EVENT_NOTIFY_SOCKET_STAT, 10000, &msg) != 0 ||
	    msg.em_event_data.socket_stat.socket.es_jid != OES_SOCKET_JID_HIDDEN) {
		fprintf(stderr, "hidden jid event: status %d\n", status);
		goto out;
	}
	failed = 0;
out:
	if (fd >= 0)
		close(fd);
	if (client >= 0)
		close(client);
	if (jd2 >= 0)
		close(jd2);
	if (jd1 >= 0)
		close(jd1);
	return (failed);
}
