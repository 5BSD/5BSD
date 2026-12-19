/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
/*
 * The discovery context's lifetime and attenuation (cap_process(2)).  Since
 * channel S4b a route is a channel(4) connector (SET): the listener and its
 * connector come from chan_listen(2), and GET gives the process's own line
 * through it, connected on first use, which nobody here accepts (a line
 * waits on its listener).  Anything else offered to SET, a channel end or a
 * mac_capability instance included, is EINVAL.
 */
#include <sys/types.h>
#include <sys/cap_process.h>
#include <sys/capsicum.h>
#include <sys/channel.h>
#include <sys/ioctl.h>
#include <sys/procdesc.h>
#include <sys/wait.h>

#include <bsm/audit.h>

#include <dev/mac_capability/mac_capability_ioctl.h>

#include <channel.h>
#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#define CHECK(x)                                                        \
	do {                                                            \
		if (!(x))                                               \
			errx(1, "line %d: %s (errno %d)", __LINE__, #x, \
			    errno);                                     \
	} while (0)
static int
call(int op, int fd, uid_t uid, void *p)
{
	return cap_process(op, fd, uid, p);
}
static void
info(struct mac_cap_process_info *i)
{
	CHECK(call(MAC_CAP_PROCESS_INFO, -1, 0, i) == 0);
}
static void
waitok(pid_t p)
{
	int st;
	CHECK(waitpid(p, &st, 0) == p);
	CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
}
/* A listener (f[0]) and its connector (f[1]), the route SET installs. */
static void
pair(int f[2])
{
	CHECK(chan_listen(f, 0, 0, -1) == 0);
}
static void
set(int fd, uid_t uid)
{
	CHECK(call(MAC_CAP_PROCESS_SET, fd, uid, NULL) == 0);
}
static int
get(void)
{
	return call(MAC_CAP_PROCESS_GET, -1, 0, NULL);
}
static void
clear(void)
{
	CHECK(call(MAC_CAP_PROCESS_CLEAR, -1, 0, NULL) == 0);
}
/* No route (SET_NONE): since channel S4a CLEAR restores the default. */
static void
none(void)
{
	CHECK(call(MAC_CAP_PROCESS_SET_NONE, -1, 0, NULL) == 0);
}
static void
pass(const char *s)
{
	printf("PASS %s\n", s);
	fflush(stdout);
}
int
main(int argc, char **argv)
{
	struct mac_cap_process_info a, b, c;
	audit_token_t tok;
	int f[2], g[2], fd, gate[2], pd, r6, e5, e6;
	pid_t pid;
	char go;
	/*
	 * origin_calls_einval (kernel identity R2): operations 5 and 6, the
	 * retired ORIGIN_EXPORT and ORIGIN_SET, are EINVAL.  Where they still
	 * exist, 5 returns a token and 6 accepts it.
	 */
	if (argc == 2 && strcmp(argv[1], "origin-einval") == 0) {
		fd = call(5, -1, 0, NULL);
		e5 = errno;
		r6 = call(6, fd, 0, NULL);
		e6 = errno;
		if (fd >= 0)
			close(fd);
		if (fd != -1 || e5 != EINVAL || r6 != -1 || e6 != EINVAL)
			errx(1, "operation 5 returned %d (errno %d), operation "
			    "6 returned %d (errno %d); want -1 EINVAL for both",
			    fd, e5, r6, e6);
		puts("PROCESS_CONTEXT_ORIGIN_EINVAL_PASS");
		return 0;
	}
	if (argc == 2 && strcmp(argv[1], "exec") == 0) {
		fd = get();
		CHECK(fd >= 0);
		CHECK(fcntl(fd, F_GETFD) & FD_CLOEXEC);
		CHECK(fcntl(fd, F_GETFD) & FD_CLOFORK);
		close(fd);
		return 0;
	}
	none();
	CHECK(get() < 0 && errno == ENOENT);
	pair(f);
	set(f[1], getuid());
	info(&a);
	close(f[1]);
	fd = get();
	CHECK(fd >= 0);
	CHECK(fcntl(fd, F_GETFD) & FD_CLOEXEC);
	CHECK(fcntl(fd, F_GETFD) & FD_CLOFORK);
	close(fd);
	pass("held-reference-and-cloexec");
	pid = fork();
	CHECK(pid >= 0);
	if (pid == 0) {
		info(&b);
		CHECK(a.uniqueid != b.uniqueid);
		closefrom(3);
		clearenv();
		execl(argv[0], argv[0], "exec", NULL);
		_exit(99);
	}
	waitok(pid);
	pass("fork-exec-clearenv-closefrom");
	pid = vfork();
	CHECK(pid >= 0);
	if (pid == 0) {
		execl(argv[0], argv[0], "exec", NULL);
		_exit(99);
	}
	waitok(pid);
	pass("vfork-exec");
	info(&a);
	CHECK(
	    execl("/no-such-process-context-executable", "missing", NULL) < 0);
	info(&b);
	CHECK(a.uniqueid == b.uniqueid && a.generation == b.generation);
	pass("failed-exec-unchanged");
	pid = fork();
	CHECK(pid >= 0);
	if (pid == 0) {
		none();
		CHECK(get() < 0 && errno == ENOENT);
		_exit(0);
	}
	waitok(pid);
	fd = get();
	CHECK(fd >= 0);
	close(fd);
	pass("child-clear-isolated");
	/*
	 * The own line is not a route (channel S4b).  GET installs it
	 * close-on-exec and close-on-fork, both locked, and SET refuses a
	 * locked descriptor before it looks at what it is (no laundering of
	 * enforced attenuation, as before S4b): ENOTCAPABLE.
	 */
	fd = get();
	CHECK(fd >= 0);
	CHECK(call(MAC_CAP_PROCESS_SET, fd, getuid(), NULL) < 0 &&
	    errno == ENOTCAPABLE);
	close(fd);
	pass("own-line-is-not-a-route");
	pair(g);
	set(g[1], getuid());
	info(&b);
	CHECK(b.generation != a.generation);
	close(g[0]);
	close(g[1]);
	pass("replacement-generation");
	fd = open("/dev/null", O_RDONLY);
	CHECK(fd >= 0);
	CHECK(call(MAC_CAP_PROCESS_SET, fd, getuid(), NULL) < 0 &&
	    errno == EINVAL);
	close(fd);
	/*
	 * Since channel S4b only a connector routes: a mac_capability
	 * "channel" instance, a channel(4) end and a listener are all
	 * EINVAL (the own line is ENOTCAPABLE, above).
	 */
	CHECK(mac_capability_channel_create(g) == 0);
	CHECK(call(MAC_CAP_PROCESS_SET, g[0], getuid(), NULL) < 0 &&
	    errno == EINVAL);
	close(g[0]);
	close(g[1]);
	CHECK(chan_pair(g, 0, -1) == 0);
	CHECK(call(MAC_CAP_PROCESS_SET, g[0], getuid(), NULL) < 0 &&
	    errno == EINVAL);
	close(g[0]);
	close(g[1]);
	pair(g);
	CHECK(call(MAC_CAP_PROCESS_SET, g[0], getuid(), NULL) < 0 &&
	    errno == EINVAL);
	close(g[0]);
	close(g[1]);
	pass("wrong-object-rejected");
	for (int which = 0; which < 4; which++) {
		pair(g);
		if (which < 2)
			CHECK(cap_clofork_limit(g[1],
				  which == 0 ? CAP_CLOFORK_LOCKED :
					       CAP_CLOFORK_ONCE) == 0);
		else
			CHECK(cap_cloexec_limit(g[1],
				  which == 2 ? CAP_CLOEXEC_LOCKED :
					       CAP_CLOEXEC_ONCE) == 0);
		CHECK(call(MAC_CAP_PROCESS_SET, g[1], getuid(), NULL) < 0 &&
		    errno == ENOTCAPABLE);
		close(g[0]);
		close(g[1]);
	}
	pass("locked-and-once-propagation-rejected");
	/* A connector routes only with CAP_CONNECT (cap_process(2)). */
	pair(g);
	cap_rights_t rights;
	CHECK(cap_rights_limit(g[1], cap_rights_init(&rights, CAP_FSTAT)) ==
	    0);
	CHECK(call(MAC_CAP_PROCESS_SET, g[1], getuid(), NULL) < 0 &&
	    errno == ENOTCAPABLE);
	close(g[0]);
	close(g[1]);
	pass("connect-right-required");
	pair(g);
	set(g[1], getuid());
	pid = fork();
	CHECK(pid >= 0);
	if (pid == 0) {
		CHECK(setuid(2001) == 0);
		fd = get();
		CHECK(fd >= 0);
		close(fd);
		_exit(0);
	}
	waitok(pid);
	pass("uid-transition-preserves-discovery-route");
	pid = fork();
	CHECK(pid >= 0);
	if (pid == 0) {
		set(g[1], 2001);
		CHECK(setuid(2001) == 0);
		fd = get();
		CHECK(fd >= 0);
		close(fd);
		_exit(0);
	}
	waitok(pid);
	pass("legacy-uid-metadata-does-not-gate-discovery");
	pid = fork();
	CHECK(pid >= 0);
	if (pid == 0) {
		CHECK(cap_enter() == 0);
		fd = get();
		CHECK(fd >= 0);
		close(fd);
		_exit(0);
	}
	waitok(pid);
	pass("capability-mode-discovery");
	/*
	 * INFO reports the responsible process of responsibility_set(2): a
	 * child this process attributes to itself before the child runs on
	 * (it waits at the gate) reports this process, and a fork of that
	 * child inherits it.
	 */
	info(&a);
	CHECK(audit_token_get(-1, 0, 0, &tok) == 0);
	CHECK(pipe(gate) == 0);
	pid = pdfork(&pd, 0);
	CHECK(pid >= 0);
	if (pid == 0) {
		close(gate[1]);
		CHECK(read(gate[0], &go, 1) == 1);
		info(&b);
		CHECK(b.uniqueid != a.uniqueid &&
		    b.responsible_uniqueid == a.uniqueid &&
		    b.responsible_pid == a.pid);
		pid_t child = fork();
		CHECK(child >= 0);
		if (child == 0) {
			info(&c);
			CHECK(c.uniqueid != b.uniqueid &&
			    c.responsible_uniqueid == a.uniqueid);
			_exit(0);
		}
		waitok(child);
		_exit(0);
	}
	close(gate[0]);
	CHECK(responsibility_set(pd, &tok, 0) == 0);
	CHECK(write(gate[1], "g", 1) == 1);
	close(gate[1]);
	waitok(pid);
	close(pd);
	pass("separate-responsible-process-and-inheritance");
	info(&b);
	CHECK(b.responsible_uniqueid == a.responsible_uniqueid &&
	    b.responsible_pid == a.responsible_pid &&
	    b.responsible_uniqueid != 0);
	pass("child-attribution-does-not-change-parent");
	for (int i = 0; i < 128; i++) {
		pid = fork();
		CHECK(pid >= 0);
		if (pid == 0) {
			fd = get();
			CHECK(fd >= 0);
			close(fd);
			_exit(0);
		}
		waitok(pid);
	}
	pass("fork-exit-reference-churn");
	struct timespec start, end;
	clock_gettime(CLOCK_MONOTONIC, &start);
	for (int i = 0; i < 10000; i++) {
		fd = get();
		CHECK(fd >= 0);
		close(fd);
	}
	clock_gettime(CLOCK_MONOTONIC, &end);
	printf("BENCH get-close 10000 operations %.6f seconds\n",
	    end.tv_sec - start.tv_sec + (end.tv_nsec - start.tv_nsec) / 1e9);
	clear();
	close(g[0]);
	close(g[1]);
	close(f[0]);
	for (int i = 0; i < 128; i++) {
		pair(g);
		set(g[1], getuid());
		close(g[0]);
		close(g[1]);
		clear();
	}
	pass("replace-clear-reference-churn");
	puts("PROCESS_CONTEXT_KERNEL_PASS");
	return 0;
}
