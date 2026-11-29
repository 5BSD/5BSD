/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * The anchor of a test-issuer kernel (options MAC_CAPABILITY_TEST_PERMISSIVE,
 * booted with kern.mac_capability.test_issuer=1): PID 1's attempt to create
 * its issuer, here debug.mac_capability.test_issuer_anchor, revokes every
 * test issuer still alive, and no test issuer can be created afterwards.
 * (Its lease rows went with the lease, launch-authority-reshape.md 1.5.)
 *
 * The registered application is gone from exec selection afterwards, and
 * mac_capability:::issuer-decision fires REVOKE (reason ANCHORED) once for
 * every test issuer the anchor revoked.  dtrace(1) needs its providers
 * preloaded (dtraceall_load="YES").
 *
 * The anchor lasts for the boot, so this program runs only in a guest of
 * its own: the runner sets test_suites.FreeBSD.authority_anchor=1 for it
 * (require.config), and every other test-issuer case expects an unanchored
 * boot.
 */

#include <sys/param.h>
#include <sys/cap_authority.h>
#include <sys/syscall.h>
#include <sys/sysctl.h>
#include <sys/wait.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "authority_probe.h"

#define	THREADS		8
#define	HELD_MAX	4096

static int
op(int cmd, int fd, void *data)
{

	return (syscall(SYS_cap_process, cmd, fd, 0, data));
}

static void
state(char *buf, size_t size)
{
	size_t len = size - 1;

	memset(buf, 0, size);
	ATF_REQUIRE_MSG(sysctlbyname("kern.mac_capability.test_issuer_state",
	    buf, &len, NULL, 0) == 0, "not a test-issuer kernel: %s",
	    strerror(errno));
}

/* An image-less single-use grant (auth_grant(2)). */
static int
issue(int issuer)
{
	struct launch_grant_spec spec = {
		.version = LAUNCH_GRANT_VERSION, .mode = LG_SINGLE_USE,
	};

	return (auth_grant(issuer, &spec));
}

/* A grant registered for every exec of the image open on image. */
static int
registered_grant(int issuer, int image)
{
	struct launch_grant_spec spec = {
		.version = LAUNCH_GRANT_VERSION, .mode = LG_REGISTERED,
		.nimages = 1, .image_fds = { image },
	};

	return (auth_grant(issuer, &spec));
}

/* Exec ./image (the issuer helper) and return what authority it ran with. */
static void
exec_image(char *buf, size_t size)
{
	int fds[2], status;
	ssize_t n;
	pid_t child;

	ATF_REQUIRE(pipe(fds) == 0);
	child = fork();
	ATF_REQUIRE(child >= 0);
	if (child == 0) {
		dup2(fds[1], STDOUT_FILENO);
		execl("./image", "image", "info", (char *)NULL);
		_exit(127);
	}
	close(fds[1]);
	memset(buf, 0, size);
	n = read(fds[0], buf, size - 1);
	close(fds[0]);
	ATF_REQUIRE(waitpid(child, &status, 0) == child);
	ATF_REQUIRE_MSG(n > 0 && WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "image info: status %#x", status);
}

static _Atomic int anchored;
static _Atomic int held_count;
static _Atomic int dropped_count;
static int held[HELD_MAX];

/* Create test issuers until the anchor; keep every one created. */
static void *
creator(void *arg __unused)
{
	int fd, n;

	for (;;) {
		fd = auth_issuer(0);
		if (fd < 0) {
			if (errno != EPERM)
				return ((void *)(intptr_t)errno);
			/* Only refused once anchored. */
			if (!atomic_load(&anchored))
				return ((void *)(intptr_t)-1);
			return (NULL);
		}
		n = atomic_fetch_add(&held_count, 1);
		if (n >= HELD_MAX) {
			/* The anchor may revoke it before this close. */
			close(fd);
			atomic_fetch_sub(&held_count, 1);
			atomic_fetch_add(&dropped_count, 1);
			continue;
		}
		held[n] = fd;
	}
}

ATF_TC(anchor);
ATF_TC_HEAD(anchor, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "The anchor revokes every live test issuer and what it produced, refuses new ones, and races creation safely");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.config", "authority_anchor");
	atf_tc_set_md_var(tc, "require.progs", "/usr/sbin/dtrace");
	atf_tc_set_md_var(tc, "timeout", "600");
}
ATF_TC_BODY(anchor, tc)
{
	struct cap_authority_bind bind;
	struct launch_grant_info info;
	struct probe p;
	pthread_t threads[THREADS];
	char buf[32], ran[128], predicate[64], copy[PATH_MAX + 32], expect[64];
	char *out, *line, *next;
	uintmax_t identity, issuer_identity, latency;
	void *result;
	int issuer, registered, spare, image, image2, one = 1, n;
	int outcome, reason, perrno, revokes, own_revoked, dropped;

	state(buf, sizeof(buf));
	ATF_REQUIRE_MSG(strcmp(buf, "anchored") != 0,
	    "the boot is already anchored");

	/*
	 * A private image, the issuer helper: a registration must not touch a
	 * shared binary, and the helper reports what exec selected.  Copied
	 * before any grant is minted: system(3) forks.
	 */
	snprintf(copy, sizeof(copy), "cp %s/authority_issuer_helper ./image",
	    atf_tc_get_config_var(tc, "srcdir"));
	ATF_REQUIRE(system(copy) == 0);
	ATF_REQUIRE(system("cp /usr/bin/true ./image2") == 0);
	image = open("./image", O_RDONLY);
	image2 = open("./image2", O_RDONLY);
	ATF_REQUIRE(image >= 0 && image2 >= 0);

	/* One test issuer with everything it can produce. */
	issuer = auth_issuer(0);
	ATF_REQUIRE_MSG(issuer >= 0, "relaxed create: %s", strerror(errno));
	spare = issue(issuer);
	ATF_REQUIRE(spare >= 0);
	registered = registered_grant(issuer, image);
	ATF_REQUIRE_MSG(registered >= 0, "register: %s", strerror(errno));
	ATF_REQUIRE(auth_grant_info(spare, &info) == 0);
	ATF_REQUIRE_EQ(info.revoked, 0);
	issuer_identity = info.issuer;
	/* Exec of the registered image selects the application. */
	exec_image(ran, sizeof(ran));
	snprintf(expect, sizeof(expect), "valid=1 issuer=%ju revoked=0\n",
	    issuer_identity);
	ATF_REQUIRE_STREQ_MSG(ran, expect, "before the anchor");

	/* Count the anchor's REVOKE firings. */
	snprintf(predicate, sizeof(predicate), "progenyof(%d) && arg1 == %d",
	    (int)getpid(), CAP_AUTH_ISSUER_O_REVOKE);
	probe_start(&p, predicate);

	/* Creators race the anchor. */
	for (int i = 0; i < THREADS; i++)
		ATF_REQUIRE(pthread_create(&threads[i], NULL, creator,
		    NULL) == 0);
	usleep(1000 * (50 + arc4random_uniform(200)));
	atomic_store(&anchored, 1);
	ATF_REQUIRE_MSG(sysctlbyname("debug.mac_capability.test_issuer_anchor",
	    NULL, NULL, &one, sizeof(one)) == 0, "anchor: %s",
	    strerror(errno));
	for (int i = 0; i < THREADS; i++) {
		ATF_REQUIRE(pthread_join(threads[i], &result) == 0);
		ATF_CHECK_MSG(result == NULL,
		    "creator %d: %s", i, (intptr_t)result == -1 ?
		    "refused before the anchor" : strerror((int)(intptr_t)result));
	}
	n = atomic_load(&held_count);
	dropped = atomic_load(&dropped_count);
	printf("test issuers created during the race: %d held, %d closed\n",
	    n, dropped);
	out = probe_stop(&p);
	revokes = own_revoked = 0;
	for (line = out; *line != '\0'; line = next) {
		next = strchr(line, '\n');
		if (next != NULL)
			*next++ = '\0';
		else
			next = line + strlen(line);
		if (line[0] != 'D')
			continue;
		ATF_REQUIRE_MSG(sscanf(line, "D %ju %d %d %ju %d", &identity,
		    &outcome, &reason, &latency, &perrno) == 5,
		    "unparsed firing: %s", line);
		revokes++;
		ATF_CHECK_EQ(outcome, CAP_AUTH_ISSUER_O_REVOKE);
		ATF_CHECK_EQ(reason, CAP_AUTH_ISSUER_R_ANCHORED);
		ATF_CHECK_EQ(latency, 0);
		ATF_CHECK_EQ(perrno, 0);
		ATF_CHECK(identity != 0);
		if (identity == issuer_identity)
			own_revoked++;
	}
	free(out);
	/*
	 * This program runs in a guest of its own: no other issuer is alive.
	 * Every held issuer was revoked by the anchor (each refuses ISSUE
	 * below); one closed past HELD_MAX was revoked too if the anchor took
	 * it before the close.
	 */
	ATF_CHECK_MSG(revokes >= 1 + n && revokes <= 1 + n + dropped,
	    "%d REVOKE firings for %d held issuers and %d closed", revokes,
	    1 + n, dropped);
	ATF_CHECK_EQ_MSG(own_revoked, 1, "first issuer revoked %d times",
	    own_revoked);
	/* Exec no longer selects the application. */
	exec_image(ran, sizeof(ran));
	ATF_CHECK_MSG(strncmp(ran, "valid=0 ", 8) == 0,
	    "after the anchor: %s", ran);

	state(buf, sizeof(buf));
	ATF_CHECK_STREQ(buf, "anchored");
	/* Nothing can be created any more. */
	ATF_CHECK_ERRNO(EPERM, auth_issuer(0) == -1);
	/* What the first issuer produced is revoked. */
	ATF_REQUIRE(auth_grant_info(spare, &info) == 0);
	ATF_CHECK_EQ_MSG(info.revoked, 1, "grant not revoked");
	ATF_CHECK_EQ(info.valid, 0);
	ATF_REQUIRE(auth_grant_info(registered, &info) == 0);
	ATF_CHECK_EQ_MSG(info.revoked, 1, "registration not revoked");
	/* A revoked issuer refuses new work: a grant, a registration, a bind. */
	ATF_CHECK_ERRNO(EPERM, issue(issuer) == -1);
	ATF_CHECK_ERRNO(EPERM, registered_grant(issuer, image2) == -1);
	bind = (struct cap_authority_bind){ .token_fd = spare,
	    .capability_fd = -1 };
	ATF_CHECK_ERRNO(EPERM, op(CAP_AUTH_BIND, issuer, &bind) == -1);
	/* So does every issuer created during the race. */
	for (int i = 0; i < n; i++) {
		ATF_CHECK_ERRNO(EPERM, issue(held[i]) == -1);
		close(held[i]);
	}
	close(spare); close(registered); close(image); close(image2);
	close(issuer);
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, anchor);
	return (atf_no_error());
}
