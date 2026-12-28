/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * bsdexecguard(8): the reference exec guard.  Reads its configuration and
 * the policy declarations, compiles them into its store, binds and arms
 * the exec guard queue, exposes system.ExecGuard.Broker, enters capability
 * mode and declares itself ready; from then on it decides execs and takes
 * Broker registrations until it is stopped.  SIGHUP reads the
 * configuration again; SIGTERM stops the guard and closes its stores in
 * order.  The core is guard.c; the tests build it with BSDEXECGUARD_TESTING
 * and no main().
 *
 * The store (mapped-state-library.md 7.3, 7.5, 10.4, 10.5) is the cache
 * claim "execguard" of system.Filesystem, opened before capability mode.
 * With no claim (ENXIO: no pool; or any other failure, logged) the guard
 * starts on two anonymous memory objects and asks for the claim again at
 * each SIGHUP until it has it; the claim then replaces the memory-only
 * store at the workers' next decisions (the READY switch, 7.5 L7).  The
 * base has no event for system.Filesystem becoming READY (SwitchBoard has
 * no status watch, 5bsd-issues 2026-11-22-switchboard-no-status-watch.md),
 * so SIGHUP is the trigger until the guard's unit declares its dependency.
 *
 * Capability mode follows the store's open.  What the guard does after it,
 * and why each works there: decisions read the store and the queue
 * (descriptors); Broker sessions are channels already exposed; a reload
 * reads its files from a descriptor of "/" opened before (eg_config_load_at,
 * links followed by the guard itself); the boot environment's identity is
 * read once before (eg_store_be); kern.dq.max_io is CTLFLAG_CAPRD; syslog's
 * socket is connected before (LOG_NDELAY); the claim's storage request is a
 * channel call whose answer is a directory descriptor, and the store opens
 * from it (mapstate(3) never takes a path).  One lookup is refused: the
 * jail parents of offer rule 1 (jail_get(2)), which fails closed (guard.c).
 *
 * The main thread waits on one kqueue for a session to accept, SIGHUP,
 * SIGTERM and, while it backs off, the end of a session: an accept that
 * fails for want of descriptors or memory (EMFILE, ENFILE, ENOMEM, ENOBUFS)
 * waits until a session ends and gives its resources back.  With no session
 * to wait for there is nothing that will free them, and the guard ends.
 */

#ifndef BSDEXECGUARD_TESTING

#include <sys/param.h>
#include <sys/event.h>

#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <sysexits.h>
#include <unistd.h>

#include <execguard.h>
#include <filesystemcmp.h>
#include <libservice.h>

#include "guard.h"

static void
usage(void)
{

	fprintf(stderr, "usage: bsdexecguard [-f config]\n");
	exit(EX_USAGE);
}

/*
 * The cache claim's store, opened, not compiled, and in *anchorp the
 * claim's descriptor, which the caller keeps open while it uses the store
 * (-1 when there is none).  NULL with the reason logged (no pool at
 * prio_no_pool): no claim, or a store that cannot be opened.  readers: the
 * workers and the compiling thread (10.1).
 */
static struct eg_store *
claim_open(int nworkers, int prio_no_pool, int *anchorp)
{
	struct service_context *ctx;
	struct eg_store *st;
	int dirfd, error;

	*anchorp = -1;
	st = NULL;
	error = service_acquire(&ctx) != 0 ? errno :
	    service_storage_open_cache(ctx, "execguard", &dirfd) != 0 ?
	    errno : 0;
	if (error == 0) {
		error = eg_store_open(dirfd, (uint32_t)nworkers + 1, 0, &st);
		/*
		 * The delivered descriptor is itself a mount anchor of the
		 * claim (libfilesystemcmp): it stays open for the guard's
		 * lifetime, so a BSDFilesystem restart, which drops its own
		 * per-connection anchor, does not unmount the store under
		 * the guard's mapping.  One descriptor, never used again.
		 */
		if (error != 0) {
			(void)close(dirfd);
			syslog(LOG_ERR, "store: claim: %s: memory only",
			    strerror(error));
		} else
			*anchorp = dirfd;
	} else if (error == ENXIO)
		syslog(prio_no_pool, "store: no pool: memory only");
	else
		syslog(LOG_ERR, "store: claim: %s: memory only",
		    strerror(error));
	return (st);
}

static void
store_log(const struct eg_store *st, int what)
{

	syslog(LOG_INFO, "store: %s%s%s", eg_store_anon(st) ? "memory only" :
	    "cache claim", (what & EG_STORE_COMPILED) != 0 ? ", compiled" :
	    ", kept", (what & EG_STORE_BE_CHANGED) != 0 ?
	    " (boot environment changed)" : "");
}

/*
 * The store at start (10.4): the claim, else memory only, compiled from
 * cfg before the first answer.  NULL: the guard decides from the parsed
 * configuration alone (logged).
 */
static struct eg_store *
store_open(const struct eg_config *cfg, int nworkers)
{
	uint8_t manifest[EG_STORE_MANIFEST_LEN];
	struct eg_store *st;
	int error, what, anchor;

	st = claim_open(nworkers, LOG_NOTICE, &anchor);
	if (st == NULL) {
		error = eg_store_open_anon((uint32_t)nworkers + 1, &st);
		if (error != 0) {
			syslog(LOG_ERR, "store: memory only: %s: no store",
			    strerror(error));
			return (NULL);
		}
	}
	eg_store_manifest(cfg, NULL, manifest);
	error = eg_store_sync_config(st, cfg, manifest, &what);
	if (error != 0) {
		syslog(LOG_ERR, "store: compile: %s: no store",
		    strerror(error));
		(void)eg_store_close(st);
		if (anchor != -1)
			(void)close(anchor);
		return (NULL);
	}
	store_log(st, what);
	return (st);
}

/* While memory only, a SIGHUP asks for the claim again (7.5 L7). */
static void
store_switch(struct eg_guard *g, int nworkers)
{
	struct eg_store *cur, *st;
	int anchor, error, what;

	cur = eg_guard_store(g);
	if (cur != NULL && !eg_store_anon(cur))
		return;
	st = claim_open(nworkers, LOG_INFO, &anchor);
	if (st == NULL)
		return;
	error = eg_guard_swap_store(g, st, &what);
	if (error != 0) {
		syslog(LOG_ERR, "store: switch to the claim: %s: memory only",
		    strerror(error));
		(void)eg_store_close(st);
		(void)close(anchor);
		return;
	}
	store_log(st, what);
}

static void
reload(struct eg_guard *g, int rootfd, const char *config)
{
	struct eg_config *cfg;
	char errbuf[512];
	int error;

	errbuf[0] = '\0';
	error = eg_config_load_at(rootfd, config, EG_POLICY_BASE,
	    EG_POLICY_LOCAL, &cfg, errbuf, sizeof(errbuf));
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
	struct eg_store *st;
	struct kevent kev;
	const char *config;
	char cpath[PATH_MAX], cwd[PATH_MAX], errbuf[512], drain[64];
	int ch, error, fd, kq, lfd, efd, nworkers, rootfd;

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
	/* Connected now: capability mode refuses a later connect(2). */
	openlog("bsdexecguard", LOG_PID | LOG_NDELAY, LOG_DAEMON);
	/* Reloads name the file from "/" (eg_config_load_at). */
	if (config[0] != '/') {
		if (getcwd(cwd, sizeof(cwd)) == NULL)
			err(1, "getcwd");
		if (snprintf(cpath, sizeof(cpath), "%s/%s", cwd, config) >=
		    (int)sizeof(cpath))
			errc(1, ENAMETOOLONG, "%s", config);
		config = cpath;
	}
	rootfd = open("/", O_SEARCH | O_DIRECTORY | O_CLOEXEC);
	if (rootfd == -1)
		err(1, "/");
	errbuf[0] = '\0';
	error = eg_config_load_at(rootfd, config, EG_POLICY_BASE,
	    EG_POLICY_LOCAL, &cfg, errbuf, sizeof(errbuf));
	if (error != 0)
		errx(1, "%s", errbuf[0] != '\0' ? errbuf : strerror(error));
	error = eg_guard_workers(cfg, &nworkers);
	if (error != 0)
		errc(1, error, "security.execguard.hold_max");
	/* Before capability mode, which refuses statfs(2) by name. */
	(void)eg_store_be();
	st = store_open(cfg, nworkers);
	error = eg_guard_start_store(cfg, st, &g);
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
	/*
	 * SIGTERM (SwitchBoard's stop) closes the stores in order, so the
	 * next start is a clean one (mapstate(3): an unclean start verifies,
	 * and ms_unclean_max of them rebuild).
	 */
	if (signal(SIGTERM, SIG_IGN) == SIG_ERR)
		err(1, "SIGTERM");
	EV_SET(&kev, SIGTERM, EVFILT_SIGNAL, EV_ADD, 0, 0, NULL);
	if (kevent(kq, &kev, 1, NULL, 0, NULL) != 0)
		err(1, "kevent");
	lfd = service_listener_fd(listener);
	efd = eg_guard_ended_fd(g);
	watch(kq, lfd, true);
	/* After the store's open (10.5); every later step is listed above. */
	if (service_provider_enter_capability_mode(provider) != 0)
		err(1, "capability mode");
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
			if (kev.ident == SIGTERM) {
				error = eg_guard_stop(g);
				if (error != 0)
					syslog(LOG_ERR, "store: close: %s",
					    strerror(error));
				syslog(LOG_INFO, "stopped");
				exit(error != 0);
			}
			reload(g, rootfd, config);
			store_switch(g, nworkers);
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
