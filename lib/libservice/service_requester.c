/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * service_requester_supervised(3): whether the process a request's audit
 * token names is supervised by a dq(4) queue
 * (dq-supervision-follows-responsibility.md G-5).  A service that runs code
 * its requester names (a launcher) asks before it launches, so that it can
 * refuse, or make its launch follow the requester (responsibility_set(2)).
 */

#include <sys/types.h>
#include <sys/capsicum.h>
#include <sys/procctl.h>

#include <bsm/audit.h>
#include <bsm/libbsm.h>
#include <errno.h>
#include <string.h>

#include "libservice.h"

/*
 * 1 supervised (*qgidp, if not NULL, the queue's id), 0 not (*qgidp 0), or
 * -1 with errno: EINVAL (token is NULL), ECAPMODE (the caller is in
 * capability mode), ESRCH (no visible process matches the token exactly,
 * before or after the status read), EPERM (the process is visible but its
 * status is not readable by the caller).  No process descriptor is opened,
 * so nothing is signalled; the token's uniqueid is never reused, so a pid
 * recycled between the reads is ESRCH, never another process's answer.
 */
int
service_requester_supervised(const audit_token_t *token, uint64_t *qgidp)
{
	struct procctl_dq_status st;
	u_int mode;

	if (qgidp != NULL)
		*qgidp = 0;
	if (token == NULL) {
		errno = EINVAL;
		return (-1);
	}
	/*
	 * First: in capability mode audit_token_check(2) answers ESRCH for
	 * anything but the caller and its descendants.
	 */
	if (cap_getmode(&mode) == 0 && mode != 0) {
		errno = ECAPMODE;
		return (-1);
	}
	if (audit_token_check(token, 0) != 0)
		return (-1);
	memset(&st, 0, sizeof(st));
	if (procctl(P_PID, audit_token_to_pid(*token), PROC_DQ_STATUS,
	    &st) != 0)
		return (-1);
	/* The answer is the token's process's, not a successor's. */
	if (audit_token_check(token, 0) != 0)
		return (-1);
	if ((st.flags & (PROC_DQ_ATTACHED | PROC_DQ_FOLLOW)) == 0)
		return (0);
	if (qgidp != NULL)
		*qgidp = st.qgid;
	return (1);
}
