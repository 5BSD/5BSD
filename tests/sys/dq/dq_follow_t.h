/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * The pre-exec process T of dq_follow_test (FK1, dq-supervision-follows-
 * responsibility.md 8.2), shared with the role launcher of dq_follow_helper
 * (which forks T itself).  T is a fork child that has not executed: it
 * reads fixed-size commands from a pipe and reports on another, one line
 * per write (atomic: shorter than PIPE_BUF), so a test can attribute T
 * (responsibility_set(2) refuses a process that has executed) and then
 * drive it.  T's standard output is the report pipe, so the images it
 * executes report there too.
 *
 *   'e'  execv(argv[0], argv); on failure "exec=<errno>" and wait again
 *   'x'  fexecve(2) of argv[0] opened read-only ("-": descriptor -1) with
 *        argv; on failure "fexec=<errno>" and wait again
 *   'f'  fork a child that executes argv; "child=<pid>"
 *   's'  setcred(2) to uid and gid n (all three ids); "setcred=<errno>"
 *   'd'  open "." as a directory, not close-on-exec; "dir=<fd or -errno>"
 *   'h'  close 0, 1 and 2 and put /dev/null at descriptor 7 (holes in
 *        the table); "holes=<errno>" (written before the closes)
 *   'j'  jail_attach(n); "jail=<errno>"
 *   'g'  auth_install(descriptor n); "install=<errno>"
 *   'c'  cap_enter(2), then fexecve(2) of descriptor n with argv; on failure
 *        "capexec=<errno>" and wait again (in capability mode)
 *   'q'  _exit(0)
 *
 * Every report line starts with its name and '='.
 */

#ifndef _DQ_FOLLOW_T_H_
#define	_DQ_FOLLOW_T_H_

#include <sys/param.h>
#include <sys/cap_authority.h>
#include <sys/capsicum.h>
#include <sys/jail.h>
#include <sys/ucred.h>

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

extern char **environ;

#define	FKT_ARGS	4
#define	FKT_ARGLEN	100

struct fkt_cmd {
	char	op;
	int	n;
	char	argv[FKT_ARGS][FKT_ARGLEN];
};
_Static_assert(sizeof(struct fkt_cmd) <= PIPE_BUF, "fkt_cmd: one write");

static void
fkt_argv(struct fkt_cmd *c, char **argv)
{
	int i;

	for (i = 0; i < FKT_ARGS && c->argv[i][0] != '\0'; i++)
		argv[i] = c->argv[i];
	argv[i] = NULL;
}

static void
fkt_setcred(int out, int id)
{
	struct setcred sc = SETCRED_INITIALIZER;

	sc.sc_uid = sc.sc_ruid = sc.sc_svuid = (uid_t)id;
	sc.sc_gid = sc.sc_rgid = sc.sc_svgid = (gid_t)id;
	sc.sc_supp_groups_nb = 0;
	dprintf(out, "setcred=%d\n", setcred(SETCREDF_UID | SETCREDF_RUID |
	    SETCREDF_SVUID | SETCREDF_GID | SETCREDF_RGID | SETCREDF_SVGID |
	    SETCREDF_SUPP_GROUPS, &sc, sizeof(sc)) == 0 ? 0 : errno);
}

/* T: cmd is the command pipe's read end, out the report pipe's write end. */
static void __dead2
fkt_loop(int cmd, int out)
{
	struct fkt_cmd c;
	char *argv[FKT_ARGS + 1];
	pid_t pid;
	int fd;

	if (dup2(out, STDOUT_FILENO) == -1)
		_exit(125);
	for (;;) {
		if (read(cmd, &c, sizeof(c)) != (ssize_t)sizeof(c))
			_exit(124);
		fkt_argv(&c, argv);
		switch (c.op) {
		case 'e':
			execv(argv[0], argv);
			dprintf(out, "exec=%d\n", errno);
			break;
		case 'x':
			fd = strcmp(argv[0], "-") == 0 ? -1 :
			    open(argv[0], O_RDONLY | O_CLOEXEC);
			fexecve(fd, argv, environ);
			dprintf(out, "fexec=%d\n", errno);
			if (fd != -1)
				(void)close(fd);
			break;
		case 'f':
			pid = fork();
			if (pid == 0) {
				execv(argv[0], argv);
				dprintf(out, "cexec=%d\n", errno);
				_exit(123);
			}
			dprintf(out, "child=%d\n", pid == -1 ? -errno : pid);
			break;
		case 's':
			fkt_setcred(out, c.n);
			break;
		case 'd':
			fd = open(".", O_RDONLY | O_DIRECTORY);
			dprintf(out, "dir=%d\n", fd == -1 ? -errno : fd);
			break;
		case 'h':
			/* Keep the pipes off descriptor 7. */
			fd = 0;
			if (cmd == 7 && (fd = fcntl(cmd, F_DUPFD, 8)) != -1) {
				(void)close(cmd);
				cmd = fd;
			}
			if (fd != -1 && out == 7 &&
			    (fd = fcntl(out, F_DUPFD, 8)) != -1) {
				(void)close(out);
				out = fd;
			}
			if (fd == -1) {
				dprintf(out, "holes=%d\n", errno);
				break;
			}
			fd = open("/dev/null", O_RDONLY);
			if (fd == -1 || dup2(fd, 7) == -1) {
				dprintf(out, "holes=%d\n", errno);
				break;
			}
			if (fd != 7)
				(void)close(fd);
			dprintf(out, "holes=0\n");
			(void)close(STDIN_FILENO);
			(void)close(STDOUT_FILENO);
			(void)close(STDERR_FILENO);
			break;
		case 'j':
			dprintf(out, "jail=%d\n", jail_attach(c.n) == 0 ? 0 :
			    errno);
			break;
		case 'g':
			dprintf(out, "install=%d\n", auth_install(c.n) == 0 ? 0 :
			    errno);
			break;
		case 'c':
			if (cap_enter() == 0)
				fexecve(c.n, argv, environ);
			dprintf(out, "capexec=%d\n", errno);
			break;
		case 'q':
			_exit(0);
		default:
			_exit(122);
		}
	}
}

#endif /* !_DQ_FOLLOW_T_H_ */
