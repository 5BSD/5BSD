/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * Shared by channel_inject_test, its helper and its PID 1 fixture
 * (channel-ipc-promotion.md, slice S4a).
 */

#ifndef _CHANNEL_INJECT_H_
#define	_CHANNEL_INJECT_H_

/* The kenv(2) names the PID 1 fixture records its steps under. */
#define	CI_KENV_PREFIX	"chan_inject."
#define	CI_KENV_STARTED	CI_KENV_PREFIX "started"
#define	CI_KENV_DONE	CI_KENV_PREFIX "done"

/*
 * The fixture's steps, in order; each records an errno (0 for success)
 * as CI_KENV_PREFIX<name>, and channel_inject_test:pid1_system_route
 * compares them with the expected column.  A step that could not run
 * records -1.
 */
#define	CI_STEPS(X)							\
	X(pid1_get,		ENOENT)	/* PID 1 never has a default route */ \
	X(unarmed_get,		ENOENT)	/* no default before PID 1's issuer */ \
	X(armed_test_issuer,	0)	/* a test issuer does not arm it */ \
	X(issuer1,		0)	/* PID 1 creates two issuers */	\
	X(armed_issuer1,	1)	/* PID 1's first issuer arms it */ \
	X(issuer2,		0)					\
	X(early_get,		0)	/* a line before any bind ... */ \
	X(early_request,	0)	/* ... and a request on it */	\
	X(early_queued,		0)	/* sysroute_queued is 1 (0: yes) */ \
	X(bind_not_issuer,	EPERM)	/* a pipe as the issuer */	\
	X(bind_test_issuer,	EPERM)	/* a revoked test issuer, -2 if no
					   test issuers on this kernel */ \
	X(bind1,		0)	/* the first binder */		\
	X(bind_busy,		EBUSY)	/* a second listener, live issuer */ \
	X(early_accepted,	0)	/* the early line reaches it: 0 */ \
	X(early_bootstrap,	0)	/* ... flagged CHAN_IF_BOOTSTRAP: 0 */ \
	X(early_peer,		0)	/* ... its ci_peer is the client: 0 */ \
	X(early_reply,		0)	/* the early request is answered */ \
	X(late_get,		0)	/* a line after the bind */	\
	X(late_call,		0)	/* ... answered by the binder */ \
	X(binder_exit,		0)	/* the first binder exits (status) */ \
	X(dead_get,		ECONNRESET) /* its line, after it exited */ \
	X(dead_call,		ECONNRESET) /* a call on that line */	\
	X(unbound_get,		ECONNRESET) /* a new program, no listener */ \
	X(rebind,		0)	/* a second process, fresh issuer */ \
	X(rebind_get,		0)	/* a new program's line ... */	\
	X(rebind_call,		0)	/* ... is answered by it */	\
	X(old_line_get,		ECONNRESET) /* the old line stays dead */ \
	X(shut_line_get,	0)	/* a line pending on the bound ... */ \
	X(shut_rebind,		0)	/* ... listener, shut down: a rebind */ \
	X(shut_old_pending,	0)	/* drops it from the old one (0: yes) */ \
	X(shut_line_call,	ECONNRESET) /* and its client sees the end */ \
	X(rebinder_exit,	0)

#endif /* !_CHANNEL_INJECT_H_ */
