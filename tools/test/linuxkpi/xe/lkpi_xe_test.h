/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

/*
 * Shared by the files of the lkpi_xe_test module.
 *
 * Each area lives in its own file and exports one entry point, called once
 * from the MOD_LOAD handler in lkpi_xe_test.c in a sleepable thread with the
 * LinuxKPI current task set.  It returns 0 or a positive errno, and leaves
 * nothing behind either way.
 */

#ifndef _LKPI_XE_TEST_H_
#define	_LKPI_XE_TEST_H_

/*
 * Red builds.  LKPI_XE_TEST_RED: the module is built against the headers of
 * 64b07efbc3e (before review round 1).  LKPI_XE_TEST_RED2: against those of
 * ceae55a0961 (before round 2).  Each leaves out only what does not compile
 * there; everything else is built and is expected to fail at its check.
 * The Makefile sets them from LKPI_XE_RED=1 or 2.
 */
#if defined(LKPI_XE_TEST_RED) && !defined(LKPI_XE_TEST_RED2)
#define	LKPI_XE_TEST_RED2
#endif

int	lkpi_xe_test_headers(void);	/* lkpi_xe_test_headers.c */
int	lkpi_xe_test_pci(void);		/* lkpi_xe_test_pci.c */
int	lkpi_xe_test_sysfs(void);	/* lkpi_xe_test_sysfs.c */
int	lkpi_xe_test_debug(void);	/* lkpi_xe_test_debug.c */

/*
 * True when the kernel environment (debug.lkpi_xe_test.skip, .only) leaves
 * the case out; lkpi_xe_test.c says what a skip does to the result.
 */
bool	lkpi_xe_test_skip(const char *name);
/* How many cases were skipped so far in this load. */
int	lkpi_xe_test_skipped(void);

/* Needs "int error = 0;" and a label "out:" in the calling function. */
#define	LKPI_CHECK(e) do {						\
	if (!(e)) {							\
		printf("LKPI FAIL %s:%d: %s\n", __FILE__, __LINE__, #e);	\
		error = EINVAL;						\
		goto out;						\
	}								\
} while (0)

#endif /* _LKPI_XE_TEST_H_ */
