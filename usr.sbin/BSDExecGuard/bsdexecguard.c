/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * bsdexecguard(8): the reference exec guard.  Reads its configuration and
 * the policy declarations, binds and arms the exec guard queue, exposes
 * system.ExecGuard.Broker and declares itself ready; from then on it
 * decides execs and takes Broker registrations until it is stopped.  The
 * core is guard.c; the tests build it with BSDEXECGUARD_TESTING and no
 * main().
 */

#ifndef BSDEXECGUARD_TESTING

#include <sys/param.h>

#include <err.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <sysexits.h>
#include <unistd.h>

#include <execguard.h>
#include <libservice.h>

#include "guard.h"

static void
usage(void)
{

	fprintf(stderr, "usage: bsdexecguard [-f config]\n");
	exit(EX_USAGE);
}

int
main(int argc, char **argv)
{
	struct service_identity id;
	struct service_listener *listener;
	struct service_provider *provider;
	struct eg_config *cfg;
	struct eg_guard *g;
	const char *config;
	char errbuf[512];
	int ch, error, fd;

	config = EG_DEFAULT_CONFIG;
	while ((ch = getopt(argc, argv, "f:")) != -1) {
		switch (ch) {
		case 'f':
			config = optarg;
			break;
		default:
			usage();
		}
	}
	if (argc != optind)
		usage();
	openlog("bsdexecguard", LOG_PID, LOG_DAEMON);
	error = eg_config_load(config, EG_POLICY_BASE, EG_POLICY_LOCAL, &cfg,
	    errbuf, sizeof(errbuf));
	if (error != 0)
		errx(1, "%s", errbuf[0] != '\0' ? errbuf : strerror(error));
	error = eg_guard_start(cfg, &g);
	if (error != 0)
		errc(1, error, "binding the exec guard queue");
	if (service_provider_create(&provider) != 0 ||
	    service_provider_expose(provider, EXECGUARD_SERVICE,
	    &listener) != 0)
		err(1, "exposing %s", EXECGUARD_SERVICE);
	if (service_provider_ready(provider) != 0)
		err(1, "ready");
	syslog(LOG_INFO, "armed, epoch %016jx",
	    (uintmax_t)eg_guard_epoch(g));
	for (;;) {
		memset(&id, 0, sizeof(id));
		id.size = sizeof(id);
		if (service_listener_accept(listener, &id, &fd) != 0) {
			if (errno == EINTR)
				continue;
			syslog(LOG_ERR, "accept: %m");
			break;
		}
		error = eg_guard_serve_session(g, fd, id.client_label);
		if (error != 0)
			syslog(LOG_ERR, "session of %s: %s", id.client_label,
			    strerror(error));
	}
	eg_guard_stop(g);
	eg_config_free(cfg);
	return (1);
}

#endif /* !BSDEXECGUARD_TESTING */
