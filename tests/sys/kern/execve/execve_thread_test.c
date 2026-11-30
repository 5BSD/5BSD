/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * execve(2) by one thread of a multithreaded process (pre_execve()'s
 * single-threading), with no exec guard: the exec ends the other threads,
 * and a SIGKILL sent while it runs is never lost.  Pins for
 * 2026-11-28-sigkill-lost-when-exiting-sibling-loses-single-threading-to-
 * exec.md: a sibling that takes the SIGKILL in ast() while the exec is
 * single-threading enters exit1() and suspends there; an exec that went on
 * would end that thread, and the SIGKILL with it.
 */

#include <sys/param.h>
#include <sys/wait.h>

#include <atf-c.h>
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define	HELPER		"execve_thread_helper"
/*
 * The siblings: half spin in user mode (they reach the boundary only on
 * an AST), half loop on a system call, so they are in the kernel when the
 * SIGKILL lands and reach ast() with TDA_SIG and TDA_SUSPEND both pending,
 * the order the defect needs (review 3 S4).
 */
#define	SIBLINGS	2

static char helper[PATH_MAX];
static volatile int spin_sink;

static void *
spin(void *arg __unused)
{

	for (;;)
		spin_sink++;
	return (NULL);
}

static void *
in_kernel(void *arg __unused)
{

	for (;;)
		(void)getppid();
	return (NULL);
}

static void *
sleeper(void *arg __unused)
{

	for (;;)
		pause();
	return (NULL);
}

static void
helper_path(const atf_tc_t *tc)
{

	snprintf(helper, sizeof(helper), "%s/%s",
	    atf_tc_get_config_var(tc, "srcdir"), HELPER);
}

/*
 * In the child: SIBLINGS spinning threads (they reach the user boundary
 * only on an AST) and one asleep, then this thread writes to sync and
 * execs the helper with mode.
 */
static void
threaded_exec(int sync, const char *mode)
{
	pthread_t t;
	int i;

	for (i = 0; i < SIBLINGS; i++)
		if (pthread_create(&t, NULL, spin, NULL) != 0 ||
		    pthread_create(&t, NULL, in_kernel, NULL) != 0)
			_exit(125);
	if (pthread_create(&t, NULL, sleeper, NULL) != 0)
		_exit(125);
	if (write(sync, "x", 1) != 1)
		_exit(125);
	execl(helper, HELPER, mode, (char *)NULL);
	_exit(126);
}

ATF_TC(exec_ends_siblings);
ATF_TC_HEAD(exec_ends_siblings, tc)
{
	atf_tc_set_md_var(tc, "descr", "an execve(2) by one thread of a "
	    "process with spinning and sleeping siblings runs the new image "
	    "once, single-threaded, and its exit status is the image's");
}
ATF_TC_BODY(exec_ends_siblings, tc)
{
	char buf[64];
	int out[2], sync[2], status;
	ssize_t n;
	pid_t pid;

	helper_path(tc);
	ATF_REQUIRE(pipe(out) == 0 && pipe(sync) == 0);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		if (dup2(out[1], STDOUT_FILENO) < 0)
			_exit(125);
		close(out[0]);
		close(sync[0]);
		threaded_exec(sync[1], "threads");
	}
	close(out[1]);
	close(sync[1]);
	n = read(out[0], buf, sizeof(buf) - 1);
	ATF_REQUIRE(n > 0);
	buf[n] = '\0';
	ATF_CHECK_STREQ_MSG("threads=1\n", buf, "the image saw: %s", buf);
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "status %#x", status);
}

/*
 * The iterations of sigkill_never_lost: each is a new chance for the
 * SIGKILL to land while the exec single-threads.  The case runs them for
 * half its own timeout (a quiet guest runs more than a loaded one) and at
 * least MIN_ITERATIONS: a fixed 300 ran into the timeout on a loaded
 * 4-vCPU guest, and a fixed 100 caught the defect in only some runs.
 */
#define	MIN_ITERATIONS	100

ATF_TC(sigkill_never_lost);
ATF_TC_HEAD(sigkill_never_lost, tc)
{
	atf_tc_set_md_var(tc, "descr", "a SIGKILL sent while one thread of "
	    "a multithreaded process execs always kills the process: the new "
	    "image never runs past it (it would read the byte written after "
	    "the kill and exit 0)");
	/* The loop runs for half of it. */
	atf_tc_set_md_var(tc, "timeout", "300");
}
ATF_TC_BODY(sigkill_never_lost, tc)
{
	struct timespec start, now;
	char c;
	int go[2], sync[2], status, i, lost, other, epipe;
	time_t budget;
	pid_t pid;

	helper_path(tc);
	/*
	 * The byte written after the kill can find the child gone (EPIPE):
	 * not a loss, since a lost kill leaves the reader alive.  Counted
	 * and reported (review 4 S1: the fix makes the death fast exactly in
	 * the window where a kernel without it kills late or not at all).
	 */
	ATF_REQUIRE(signal(SIGPIPE, SIG_IGN) != SIG_ERR);
	budget = atoi(atf_tc_get_md_var(tc, "timeout")) / 2;
	ATF_REQUIRE(budget > 0);
	ATF_REQUIRE_EQ(0, clock_gettime(CLOCK_MONOTONIC, &start));
	lost = other = epipe = 0;
	for (i = 0;; i++) {
		ATF_REQUIRE_EQ(0, clock_gettime(CLOCK_MONOTONIC, &now));
		if (i >= MIN_ITERATIONS && now.tv_sec - start.tv_sec >= budget)
			break;
		ATF_REQUIRE(pipe(go) == 0 && pipe(sync) == 0);
		pid = fork();
		ATF_REQUIRE(pid >= 0);
		if (pid == 0) {
			if (dup2(go[0], STDIN_FILENO) < 0)
				_exit(125);
			close(go[1]);
			close(sync[0]);
			threaded_exec(sync[1], "read");
		}
		close(go[0]);
		close(sync[1]);
		ATF_REQUIRE_EQ(1, read(sync[0], &c, 1));
		ATF_REQUIRE_EQ(0, kill(pid, SIGKILL));
		/* After the kill: an image that reads this was not killed. */
		if (write(go[1], "k", 1) == -1 && errno == EPIPE)
			epipe++;
		ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
		/*
		 * Exit 0: the image read the byte, so it ran past the
		 * SIGKILL.  Any other end but SIGKILL is reported apart
		 * (2026-11-30-sigkill-during-threaded-exec-sigabrt-under-
		 * dqpass.md).
		 */
		if (WIFEXITED(status) && WEXITSTATUS(status) == 0) {
			lost++;
			printf("iteration %d: exit 0, the SIGKILL was lost\n",
			    i);
		} else if (!WIFSIGNALED(status) || WTERMSIG(status) != SIGKILL) {
			other++;
			printf("iteration %d: status %#x\n", i, status);
		}
		close(go[1]);
		close(sync[0]);
	}
	printf("%d iterations, %d writes after the kill found the child "
	    "gone (EPIPE)\n", i, epipe);
	ATF_CHECK_EQ_MSG(0, lost, "%d of %d SIGKILLs lost", lost, i);
	ATF_CHECK_EQ_MSG(0, other, "%d of %d processes ended otherwise",
	    other, i);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, exec_ends_siblings);
	ATF_TP_ADD_TC(tp, sigkill_never_lost);
	return (atf_no_error());
}
