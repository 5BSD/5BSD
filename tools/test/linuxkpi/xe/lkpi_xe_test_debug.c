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
 * pr_debug() and pr_debug_once() as a consumer built with DEBUG sees them.
 * DEBUG has to be defined before <linux/kernel.h> is first included, so
 * this file is on its own.
 *
 * Both are single statements (they stand in front of an else), and
 * pr_debug_once() evaluates its arguments and prints at most once per call
 * site; while linuxkpi_debug is 0 neither evaluates or prints anything.
 * Red on 64b07efbc3e, where pr_debug_once() under DEBUG did not compile; ceae55a0961 fixed it
 * without a committed test, so that side passes.
 */

#define	DEBUG

#include <sys/param.h>
#include <sys/systm.h>

#include <linux/kernel.h>

#include "lkpi_xe_test.h"

static int td_evaluated;

static void
td_site(int which)
{
	if (which == 0)
		pr_debug_once("LKPI debug once %d\n", ++td_evaluated);
	else if (which == 1)
		pr_debug("LKPI debug %d\n", ++td_evaluated);
	else
		pr_debug_once("LKPI debug other site %d\n", ++td_evaluated);
}

int
lkpi_xe_test_debug(void)
{
	int error = 0, saved;

	saved = linuxkpi_debug;
	td_evaluated = 0;
	linuxkpi_debug = 1;
	td_site(0);
	td_site(0);
	td_site(0);
	LKPI_CHECK(td_evaluated == 1);
	td_site(1);
	td_site(1);
	LKPI_CHECK(td_evaluated == 3);
	/* Debugging off: nothing is evaluated, at a fresh site either. */
	linuxkpi_debug = 0;
	td_site(1);
	td_site(2);
	LKPI_CHECK(td_evaluated == 3);
	printf("LKPI DEBUG TEST PASS\n");
out:
	linuxkpi_debug = saved;
	return (error);
}
