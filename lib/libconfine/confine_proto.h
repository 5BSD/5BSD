/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * The constants of org.5bsd.Confine (bsd.confine.v1, confine.fidl) that
 * the schema states in comments, for confine(1) and BSDConfine(8).
 */
#ifndef _CONFINE_PROTO_H_
#define	_CONFINE_PROTO_H_

#define	CONFINE_SERVICE		"org.5bsd.Confine"
#define	CONFINE_WIRE_VERSION	1

#define	CONFINE_OPEN_F_WAIT_ALL	0x00000001
#define	CONFINE_OPEN_F_SHELL	0x00000002	/* confine shell (5.8.3) */
#define	CONFINE_OPEN_F_VALID	0x00000003

#define	CONFINE_REVIEW_F_SEALED	0x00000001	/* meta/SEAL names the changes */

#define	CONFINE_NET_NONE	0

#define	CONFINE_ENDED_EXITED	0
#define	CONFINE_ENDED_FAILED	1
#define	CONFINE_ENDED_ABORTED	2

#define	CONFINE_STATE_RUNNING	0
#define	CONFINE_STATE_ENDED	1
#define	CONFINE_STATE_ABORTED	2

/*
 * The end-of-session hint lists at most this many hidden names (D6), then
 * a count of the rest: enough for every name of a typical installer's
 * search, few enough to read (confine.fidl Ended.hidden).
 */
#define	CONFINE_HIDDEN_MAX	64

/* At most this many --expose paths: the daemon's list bound, CF_MAXLIST. */
#define	CONFINE_EXPOSE_MAX	64

/* A session id: 128 random bits as 32 lowercase hexadecimal digits. */
#define	CONFINE_SID_BYTES	16
#define	CONFINE_SID_LEN		(2 * CONFINE_SID_BYTES)

/* Exit statuses of confine run (5.1). */
#define	CONFINE_EXIT_FAILURE	125	/* confine failed before exec */
#define	CONFINE_EXIT_NOEXEC	126	/* exec refused */
#define	CONFINE_EXIT_NOTFOUND	127	/* program not found */

#endif /* !_CONFINE_PROTO_H_ */
