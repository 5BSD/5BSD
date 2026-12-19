/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * DTrace USDT probes for the libservice ambient discovery path.
 *
 * Provider: service_ambient
 *
 * Usage:
 *   dtrace -n 'service_ambient*:::'             -- trace all probes
 *   dtrace -n 'service_ambient*:::line'         -- the own line's GET result
 *
 * The probes carry no capability material: only an errno, so tracing them
 * leaks no authority.  When DTrace is disabled
 * they compile to nothing.
 */

#ifndef SERVICE_AMBIENT_PROBES_H
#define SERVICE_AMBIENT_PROBES_H

#ifdef WITH_DTRACE
#include <sys/sdt.h>
#else
/* No-op stubs when DTrace is disabled. */
#define	DTRACE_PROBE1(provider, name, arg1) \
	do { if (0) { (void)(arg1); } } while (0)
#define	DTRACE_PROBE2(provider, name, arg1, arg2) \
	do { if (0) { (void)(arg1); (void)(arg2); } } while (0)
#define	DTRACE_PROBE4(provider, name, arg1, arg2, arg3, arg4) \
	do { if (0) { (void)(arg1); (void)(arg2); (void)(arg3); (void)(arg4); } } \
	while (0)
#endif

/* GET for the process's own line returned (error 0, or its errno). */
#define	SERVICE_AMBIENT_PROBE_LINE(error)	\
	DTRACE_PROBE1(service_ambient, line, error)

#endif /* SERVICE_AMBIENT_PROBES_H */
