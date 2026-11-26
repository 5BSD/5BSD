/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * bsdexecguard(8): the reference exec guard.  Reads its configuration and
 * the policy declarations, binds and arms the exec guard queue, exposes
 * system.ExecGuard.Broker and declares itself ready; from then on it
 * decides execs and takes Broker registrations until it is stopped.
 * SIGHUP reads the configuration again.  The core is guard.c; the tests
 * build it with BSDEXECGUARD_TESTING and no main().
 *
 * The main thread waits on one kqueue for a session to accept, SIGHUP and,
 * while it backs off, the end of a session: an accept that fails for want
 * of descriptors or memory (EMFILE, ENFILE, ENOMEM, ENOBUFS) waits until a
 * session ends and gives its resources back.  With no session to wait for
 * there is nothing that will free them, and the guard ends.
 */

#ifndef BSDEXECGUARD_TESTING

#include <sys/param.h>
#include <sys/event.h>

#include <err.h>
#include <errno.h>
#include <signal.h>
#include <stdbool.h>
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

static void
reload(struct eg_guard *g, const char *config)
{
	struct eg_config *cfg;
	char errbuf[512];
	int error;

	errbuf[0] = '\0';
	error = eg_config_load(config, EG_POLICY_BASE, EG_POLICY_LOCAL, &cfg,
	    errbuf, sizeof(errbuf));
	if (error != 0) {
		syslog(LOG_ERR, "reload: %s: the configuration in use is kept",
		    errbuf[0] != '\0' ? errbuf : strerror(error));
		return;
	}
	eg_guard_reload(g, cfg);
}

/* Watch fd for reading, or stop watching it. */
static void
watch(int kq, int fd, bool on)
{
	struct kevent kev;

	EV_SET(&kev, fd, EVFILT_READ, on ? EV_ADD | EV_ENABLE : EV_DISABLE, 0,
	    0, NULL);
	if (kevent(kq, &kev, 1, NULL, 0, NULL) != 0)
		err(1, "kevent");
}

int
main(int argc, char **argv)
{
	struct service_identity id;
	struct service_listener *listener;
	struct service_provider *provider;
	struct eg_config *cfg;
	struct eg_guard *g;
	struct kevent kev;
	const char *config;
	char errbuf[512], drain[64];
	int ch, error, fd, kq, lfd, efd;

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
	errbuf[0] = '\0';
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
	kq = kqueue();
	if (kq == -1)
		err(1, "kqueue");
	if (signal(SIGHUP, SIG_IGN) == SIG_ERR)
		err(1, "SIGHUP");
	EV_SET(&kev, SIGHUP, EVFILT_SIGNAL, EV_ADD, 0, 0, NULL);
	if (kevent(kq, &kev, 1, NULL, 0, NULL) != 0)
		err(1, "kevent");
	lfd = service_listener_fd(listener);
	efd = eg_guard_ended_fd(g);
	watch(kq, lfd, true);
	if (service_provider_ready(provider) != 0)
		err(1, "ready");
	syslog(LOG_INFO, "armed, epoch %016jx",
	    (uintmax_t)eg_guard_epoch(g));
	for (;;) {
		if (kevent(kq, NULL, 0, &kev, 1, NULL) == -1) {
			if (errno == EINTR)
				continue;
			err(1, "kevent");
		}
		if (kev.filter == EVFILT_SIGNAL) {
			reload(g, config);
			continue;
		}
		if ((int)kev.ident == efd) {
			/* A session ended: try the accept again. */
			while (read(efd, drain, sizeof(drain)) > 0)
				continue;
			watch(kq, efd, false);
			watch(kq, lfd, true);
			continue;
		}
		memset(&id, 0, sizeof(id));
		id.size = sizeof(id);
		if (service_listener_accept(listener, &id, &fd) != 0) {
			switch (errno) {
			case EINTR:
			case EAGAIN:
			case ECONNABORTED:
				continue;
			case EMFILE:
			case ENFILE:
			case ENOMEM:
			case ENOBUFS:
				if (eg_guard_sessions(g) == 0) {
					syslog(LOG_CRIT, "accept: %m, with no "
					    "session to wait for: aborting");
					abort();
				}
				/*
				 * Ends already signalled wake it at once; the
				 * wake drains them, so it never spins.
				 */
				syslog(LOG_WARNING, "accept: %m: waiting for a "
				    "session to end");
				watch(kq, lfd, false);
				watch(kq, efd, true);
				continue;
			default:
				syslog(LOG_CRIT, "accept: %m: aborting");
				abort();
			}
		}
		/* Refusals (a label not under brokers) are logged there. */
		(void)eg_guard_serve_session(g, fd, id.client_label);
	}
}

#endif /* !BSDEXECGUARD_TESTING */
