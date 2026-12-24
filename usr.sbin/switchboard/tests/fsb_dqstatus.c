/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * fsb_dqstatus: a process's dq(4) supervision, for the FSB pins
 * (dq-supervision-follows-responsibility.md F-6, G-6).
 *
 *   fsb_dqstatus pid	print "flags=0x<flags> qgid=<id>" from procctl(2)
 *			PROC_DQ_STATUS, read as a holder of launch-grant role
 *			CAP_AUTH_ROLE_RESPONSIBILITY (below)
 *   fsb_dqstatus -w pid	wait until pid exits (pdopenpid(2) with
 *			PD_DAEMON, EVFILT_PROCDESC NOTE_EXIT); exit 0 when it
 *			did, is exiting, or was already gone
 *   fsb_dqstatus -r pid	(internal) the read itself, run by the plain form
 *			as the role holder
 *
 * PROC_DQ_STATUS needs p_candebug(9) of the target, or p_cansee(9) for a
 * holder of CAP_AUTH_ROLE_RESPONSIBILITY (procctl(2); the design's Q10).
 * Root may not debug a unit that still holds its launch grant (EPERM), nor
 * SwitchBoard, so the status is read as SwitchBoard reads it, by a role
 * holder: a copy of this program pinned by a single-use grant of a test
 * issuer (kern.mac_capability.test_issuer=1, the stack tier), executed with
 * -r.  The exec of a pinned image is set-id, so this program is static and
 * the copy is made in the current directory, which must not be on a nosuid
 * mount (responsibility_test.c does the same).
 */

#include <sys/param.h>
#include <sys/cap_authority.h>
#include <sys/event.h>
#include <sys/mount.h>
#include <sys/procctl.h>
#include <sys/procdesc.h>
#include <sys/sysctl.h>
#include <sys/wait.h>

#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static pid_t
parse_pid(const char *s)
{
	char *end;
	long v;

	errno = 0;
	v = strtol(s, &end, 10);
	if (errno != 0 || *end != '\0' || v <= 1)
		errx(2, "invalid pid '%s'", s);
	return ((pid_t)v);
}

/* The copy this process made, removed at exit on every path (err() exits). */
static char role_copy[64];

static void
remove_copy(void)
{

	if (role_copy[0] != '\0')
		(void)unlink(role_copy);
}

/* Copy this program's image to `copy`. */
static void
copy_self(const char *copy)
{
	int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PATHNAME, -1 };
	char self[MAXPATHLEN], buf[65536];
	struct statfs sfs;
	size_t len;
	ssize_t n;
	int in, out;

	if (statfs(".", &sfs) != 0)
		err(1, "statfs .");
	if ((sfs.f_flags & MNT_NOSUID) != 0)
		errx(1, "the current directory is on a nosuid mount (%s)",
		    sfs.f_mntonname);
	len = sizeof(self);
	if (sysctl(mib, nitems(mib), self, &len, NULL, 0) != 0)
		err(1, "KERN_PROC_PATHNAME");
	in = open(self, O_RDONLY | O_CLOEXEC);
	if (in == -1)
		err(1, "%s", self);
	out = open(copy, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0755);
	if (out == -1)
		err(1, "%s", copy);
	(void)strlcpy(role_copy, copy, sizeof(role_copy));
	while ((n = read(in, buf, sizeof(buf))) > 0)
		if (write(out, buf, n) != n)
			err(1, "write %s", copy);
	if (n == -1)
		err(1, "read %s", self);
	if (close(in) != 0 || close(out) != 0)
		err(1, "close");
}

/* Run "copy -r pid" under a role grant pinning the copy; its exit status. */
static int
status_as_role_holder(const char *pidarg)
{
	struct launch_grant_spec spec;
	char copy[64];
	char *argv[4];
	int grant, image, issuer, status;
	pid_t child;

	snprintf(copy, sizeof(copy), "fsb_dqstatus.role.%d", (int)getpid());
	if (atexit(remove_copy) != 0)
		errx(1, "atexit");
	copy_self(copy);
	image = open(copy, O_RDONLY | O_CLOEXEC);
	if (image == -1)
		err(1, "%s", copy);
	issuer = auth_issuer(0);
	if (issuer == -1)
		err(1, "auth_issuer (no test issuer?)");
	memset(&spec, 0, sizeof(spec));
	spec.version = LAUNCH_GRANT_VERSION;
	spec.mode = LG_SINGLE_USE;
	spec.role = CAP_AUTH_ROLE_RESPONSIBILITY;
	spec.nimages = 1;
	spec.image_fds[0] = image;
	grant = auth_grant(issuer, &spec);
	if (grant == -1)
		err(1, "auth_grant");
	argv[0] = __DECONST(char *, "fsb_dqstatus");
	argv[1] = __DECONST(char *, "-r");
	argv[2] = __DECONST(char *, pidarg);
	argv[3] = NULL;
	child = fork();
	if (child == -1)
		err(1, "fork");
	if (child == 0) {
		/* _exit: the parent removes the copy, not the child's atexit. */
		if (auth_install(grant) != 0) {
			warn("auth_install");
			_exit(1);
		}
		execv(copy, argv);
		warn("exec %s", copy);
		_exit(1);
	}
	if (waitpid(child, &status, 0) != child)
		err(1, "waitpid");
	if (unlink(copy) != 0)
		err(1, "unlink %s", copy);
	role_copy[0] = '\0';
	(void)close(grant);
	(void)close(issuer);
	(void)close(image);
	return (WIFEXITED(status) ? WEXITSTATUS(status) : 1);
}

int
main(int argc, char **argv)
{
	struct procctl_dq_status st;
	struct kevent kev;
	pid_t pid;
	int kq, pd;

	if (argc == 3 && strcmp(argv[1], "-w") == 0) {
		pid = parse_pid(argv[2]);
		pd = pdopenpid(pid, PD_DAEMON | PD_CLOEXEC);
		if (pd == -1) {
			/*
			 * EBUSY: the process is exiting (P_WEXIT), which
			 * audit_token_check(2) already reports as gone.
			 * pdopenpid(2) also answers EBUSY for a system process
			 * (P_SYSTEM), which no case here waits for.
			 */
			if (errno == ESRCH || errno == EBUSY)
				return (0);
			err(1, "pdopenpid %d", (int)pid);
		}
		kq = kqueue();
		if (kq == -1)
			err(1, "kqueue");
		EV_SET(&kev, pd, EVFILT_PROCDESC, EV_ADD, NOTE_EXIT, 0, NULL);
		if (kevent(kq, &kev, 1, NULL, 0, NULL) == -1)
			err(1, "kevent");
		while (kevent(kq, NULL, 0, &kev, 1, NULL) != 1)
			if (errno != EINTR)
				err(1, "kevent wait");
		return (0);
	}
	if (argc == 2) {
		(void)parse_pid(argv[1]);
		return (status_as_role_holder(argv[1]));
	}
	if (argc != 3 || strcmp(argv[1], "-r") != 0) {
		/* -r pid is the role holder's own run, made by the plain form. */
		fprintf(stderr, "usage: fsb_dqstatus [-w] pid\n");
		return (2);
	}
	pid = parse_pid(argv[2]);
	memset(&st, 0, sizeof(st));
	if (procctl(P_PID, pid, PROC_DQ_STATUS, &st) != 0)
		err(1, "PROC_DQ_STATUS %d", (int)pid);
	printf("flags=0x%x qgid=%ju\n", st.flags, (uintmax_t)st.qgid);
	return (0);
}
