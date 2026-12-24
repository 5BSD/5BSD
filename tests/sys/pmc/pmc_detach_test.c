/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Alexander Leidinger <netchild@FreeBSD.org>
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other advertising materials provided with the
 *    distribution.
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
 * Regression tests for detaching a process-mode PMC from a target that
 * still has it loaded on hardware.  The runcount reference for a live
 * PMC is dropped only by the context-switch-out reclaim, which the
 * scheduler gates on P_HWPMC; detaching used to clear P_HWPMC without
 * draining the reference, so the following release spun forever in
 * pmc_wait_for_pmc_idle() - a panic ("waiting too long for pmc to be
 * free") on an INVARIANTS kernel, an unkillable loop holding the hwpmc
 * lock otherwise.
 *
 * The failure is deterministic: attaching a counting PMC to the current
 * (running) thread and detaching it before release always left the
 * reference live.  On a kernel that carries the fix these tests complete
 * immediately; run against a kernel that lacks it they would wedge, so
 * (like any hwpmc regression test) they ship alongside the fix.
 *
 * They need an allocatable process-mode counting event, and skip where
 * none is available (hwpmc(4) not loaded, or a VM without a vPMU).
 */

#include <sys/types.h>
#include <sys/param.h>
#include <sys/cpuset.h>
#include <sys/wait.h>

#include <errno.h>
#include <pmc.h>
#include <pthread.h>
#include <signal.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <atf-c.h>

static const char *counting_events[] = {
	"instructions",
	"cycles",
	"branches",
	"unhalted-core-cycles",
	"inst_retired.any",
	"cpu_clk_unhalted.thread",
	"ls_not_halted_cyc",
	NULL
};

static volatile int spin_stop;

static void *
spinner(void *arg __unused)
{
	volatile unsigned long s __unused = 0;

	while (spin_stop == 0)
		s += 1;
	return (NULL);
}

static void
burn_cpu(void)
{
	volatile unsigned long s __unused = 0;
	int i;

	for (i = 0; i < 1000000; i++)
		s += i;
}

/* Allocate the first available process-mode counting PMC, or skip. */
static pmc_id_t
alloc_counting_pmc(void)
{
	pmc_id_t id;
	int i;

	if (pmc_init() != 0)
		atf_tc_skip("hwpmc(4) is not available: %s", strerror(errno));

	for (i = 0; counting_events[i] != NULL; i++) {
		id = PMC_ID_INVALID;
		if (pmc_allocate(counting_events[i], PMC_MODE_TC, 0,
		    PMC_CPU_ANY, &id, 0) == 0)
			return (id);
	}
	atf_tc_skip("no allocatable process-mode counting event "
	    "(no vPMU?)");
	return (PMC_ID_INVALID); /* not reached */
}

ATF_TC(detach_live_self);
ATF_TC_HEAD(detach_live_self, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Detaching a running counting PMC from the current thread and "
	    "then releasing it does not leak its runcount reference");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(detach_live_self, tc)
{
	pmc_id_t id;

	id = alloc_counting_pmc();

	ATF_REQUIRE(pmc_attach(id, 0) == 0);	/* 0 == current process */
	ATF_REQUIRE(pmc_start(id) == 0);
	burn_cpu();				/* make the counter live */

	/* Detach while still loaded on this CPU, then release. */
	ATF_REQUIRE(pmc_detach(id, 0) == 0);
	ATF_REQUIRE(pmc_release(id) == 0);	/* wedged before the fix */
}

ATF_TC(detach_live_multithread);
ATF_TC_HEAD(detach_live_multithread, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Detaching a running process-scope counting PMC drains the "
	    "references held by the process' other threads");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(detach_live_multithread, tc)
{
	pthread_t th[3];
	pmc_id_t id;
	int i, n;

	id = alloc_counting_pmc();

	/* Sibling threads keep the process-scope PMC live on other CPUs. */
	spin_stop = 0;
	for (n = 0; n < 3; n++)
		ATF_REQUIRE(pthread_create(&th[n], NULL, spinner, NULL) == 0);

	ATF_REQUIRE(pmc_attach(id, 0) == 0);
	ATF_REQUIRE(pmc_start(id) == 0);
	burn_cpu();
	/* Let the siblings be scheduled and pick up the PMC. */
	usleep(200 * 1000);

	ATF_REQUIRE(pmc_detach(id, 0) == 0);
	ATF_REQUIRE(pmc_release(id) == 0);	/* must drain the siblings */

	spin_stop = 1;
	for (i = 0; i < n; i++)
		pthread_join(th[i], NULL);
}

/* Each child bounds itself even if the test process fails unexpectedly. */
static pid_t
spawn_busy_child(int cpu)
{
	cpuset_t set;
	pid_t pid;
	ssize_t n;
	int fds[2], error, status;

	if (pipe(fds) != 0)
		return (-1);
	pid = fork();
	if (pid == 0) {
		(void)close(fds[0]);
		alarm(15);
		CPU_ZERO(&set);
		CPU_SET(cpu, &set);
		error = cpuset_setaffinity(CPU_LEVEL_WHICH, CPU_WHICH_PID,
		    -1, sizeof(set), &set) == 0 ? 0 : errno;
		if (write(fds[1], &error, sizeof(error)) != sizeof(error) ||
		    error != 0)
			_exit(1);
		(void)close(fds[1]);
		for (;;)
			burn_cpu();
	}
	(void)close(fds[1]);
	if (pid < 0) {
		error = errno;
		(void)close(fds[0]);
		errno = error;
		return (-1);
	}
	do {
		n = read(fds[0], &error, sizeof(error));
	} while (n < 0 && errno == EINTR);
	(void)close(fds[0]);
	if (n != sizeof(error) || error != 0) {
		if (n != sizeof(error))
			error = EIO;
		(void)kill(pid, SIGTERM);
		while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
			;
		errno = error;
		return (-1);
	}
	return (pid);
}

static void
stop_busy_child(pid_t pid)
{
	int status;

	if (pid <= 0)
		return;
	(void)kill(pid, SIGTERM);
	while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
		;
}

static void
require_disposable_guest(const atf_tc_t *tc)
{
	if (strcmp(atf_tc_get_config_var_wd(tc, "disposable_vm", "no"),
	    "yes") != 0)
		atf_tc_skip("DEFERRED_DISPOSABLE_GUEST: the detach race may "
		    "wedge an unfixed kernel; set disposable_vm=yes");
}

static void
allowed_cpus(int cpus[2])
{
	cpuset_t allowed;
	int cpu, found;

	if (cpuset_getaffinity(CPU_LEVEL_WHICH, CPU_WHICH_PID, -1,
	    sizeof(allowed), &allowed) != 0)
		atf_tc_skip("cannot query CPU affinity: %s", strerror(errno));
	found = 0;
	for (cpu = 0; cpu < CPU_SETSIZE && found < 2; cpu++)
		if (CPU_ISSET(cpu, &allowed))
			cpus[found++] = cpu;
	if (found < 2)
		atf_tc_skip("requires at least two CPUs in the allowed affinity");
}

/* Hardware where available; SOFT still exercises the MI virtual lifecycle. */
static pmc_id_t
alloc_remote_counting_pmc(void)
{
	const char **names;
	char spec[128];
	pmc_id_t id;
	int i, nnames;

	if (pmc_init() != 0)
		atf_tc_skip("hwpmc(4) is not available: %s", strerror(errno));
	for (i = 0; counting_events[i] != NULL; i++) {
		if (pmc_allocate(counting_events[i], PMC_MODE_TC, 0,
		    PMC_CPU_ANY, &id, 0) == 0) {
			printf("remote test event: %s class=%u\n", counting_events[i],
			    (unsigned)PMC_ID_TO_CLASS(id));
			return (id);
		}
	}
	if (pmc_event_names_of_class(PMC_CLASS_SOFT, &names, &nnames) == 0) {
		for (i = 0; i < nnames; i++) {
			(void)snprintf(spec, sizeof(spec), "SOFT-%s", names[i]);
			if (pmc_allocate(spec, PMC_MODE_TC, 0, PMC_CPU_ANY,
			    &id, 0) == 0) {
				printf("remote test event: %s class=%u\n", spec,
				    (unsigned)PMC_ID_TO_CLASS(id));
				return (id);
			}
		}
	}
	atf_tc_skip("no process-mode hardware or soft counting PMC");
	return (PMC_ID_INVALID);
}

ATF_TC(detach_remote_multitarget);
ATF_TC_HEAD(detach_remote_multitarget, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Detaching one busy target of a shared PMC and releasing it "
	    "does not strand a remote running reference");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "60");
}
ATF_TC_BODY(detach_remote_multitarget, tc)
{
	pid_t a, b;
	pmc_id_t id;
	int cpus[2], error, iteration;
	const char *failed;

	require_disposable_guest(tc);
	allowed_cpus(cpus);
	id = alloc_remote_counting_pmc();
	ATF_REQUIRE(pmc_release(id) == 0);

	for (iteration = 0; iteration < 4; iteration++) {
		id = alloc_remote_counting_pmc();
		a = spawn_busy_child(cpus[0]);
		b = a > 0 ? spawn_busy_child(cpus[1]) : -1;
		failed = NULL;
		if (a <= 0 || b <= 0)
			failed = "start or pin child";
		else if (pmc_attach(id, a) != 0)
			failed = "first attach";
		else if (pmc_attach(id, b) != 0)
			failed = "second attach";
		else if (pmc_start(id) != 0)
			failed = "start";
		else {
			/* Let both runnable targets acquire the virtual PMC. */
			usleep(200 * 1000);
			if (pmc_detach(id, a) != 0)
				failed = "detach first target";
			else if (pmc_detach(id, b) != 0)
				failed = "detach second target";
		}
		error = errno;
		stop_busy_child(a);
		stop_busy_child(b);
		if (pmc_release(id) != 0 && failed == NULL) {
			failed = "release";
			error = errno;
		}
		ATF_REQUIRE_MSG(failed == NULL, "%s: %s", failed,
		    strerror(error));
	}
}

ATF_TC(release_remote_multitarget);
ATF_TC_HEAD(release_remote_multitarget, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Releasing a PMC with two busy remote targets completes while "
	    "both targets remain alive");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "60");
}
ATF_TC_BODY(release_remote_multitarget, tc)
{
	pid_t a, b, result;
	pmc_id_t id;
	int cpus[2], error, iteration, status;
	const char *failed;

	require_disposable_guest(tc);
	allowed_cpus(cpus);
	id = alloc_remote_counting_pmc();
	ATF_REQUIRE(pmc_release(id) == 0);
	for (iteration = 0; iteration < 2; iteration++) {
		id = alloc_remote_counting_pmc();
		a = spawn_busy_child(cpus[0]);
		b = a > 0 ? spawn_busy_child(cpus[1]) : -1;
		failed = NULL;
		if (a <= 0 || b <= 0)
			failed = "start or pin child";
		else if (pmc_attach(id, a) != 0)
			failed = "first attach";
		else if (pmc_attach(id, b) != 0)
			failed = "second attach";
		else if (pmc_start(id) != 0)
			failed = "start";
		if (failed == NULL) {
			usleep(200 * 1000);
			if (pmc_release(id) != 0)
				failed = "release";
			else
				id = PMC_ID_INVALID;
		}
		error = errno;
		if (failed == NULL) {
			result = waitpid(a, &status, WNOHANG);
			if (result != 0) {
				if (result == a)
					a = -1;
				failed = "first child exited before release";
			}
			result = waitpid(b, &status, WNOHANG);
			if (result != 0) {
				if (result == b)
					b = -1;
				if (failed == NULL)
					failed = "second child exited before release";
			}
		}
		stop_busy_child(a);
		stop_busy_child(b);
		if (id != PMC_ID_INVALID)
			(void)pmc_release(id);
		ATF_REQUIRE_MSG(failed == NULL, "%s (errno %d)", failed,
		    error);
	}
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, detach_live_self);
	ATF_TP_ADD_TC(tp, detach_live_multithread);
	ATF_TP_ADD_TC(tp, detach_remote_multitarget);
	ATF_TP_ADD_TC(tp, release_remote_multitarget);

	return (atf_no_error());
}
