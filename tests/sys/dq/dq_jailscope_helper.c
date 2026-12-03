/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * dq_jailscope_pins_test's DTrace target (S0-J11, S0-J13): the program
 * dtrace(1) runs with -c, so its probes can name it by $target.
 *
 *   badcreate NAME	jail_set(JAIL_CREATE | JAIL_ATTACH) of a jail NAME
 *			whose "meta" value has no terminating NUL: jailmeta's
 *			PR_METHOD_SET refuses it (EINVAL) after every
 *			PR_METHOD_CREATE ran.  Prints "ERRNO <n>".
 *   exitinjail JID	pdfork a child that enters JID and exits; wait for
 *			NOTE_EXIT on its process descriptor.  Prints
 *			"NOTE_EXIT <pid>" (or "FAIL <why>").
 */

#include <sys/param.h>
#include <sys/event.h>
#include <sys/jail.h>
#include <sys/procdesc.h>
#include <sys/uio.h>
#include <sys/wait.h>

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int
badcreate(const char *name)
{
	struct iovec iov[6];
	char meta[3] = { 'a', 'b', 'c' };	/* no NUL: EINVAL in SET */
	int jid;

	iov[0].iov_base = __DECONST(char *, "path");
	iov[0].iov_len = sizeof("path");
	iov[1].iov_base = __DECONST(char *, "/");
	iov[1].iov_len = sizeof("/");
	iov[2].iov_base = __DECONST(char *, "name");
	iov[2].iov_len = sizeof("name");
	iov[3].iov_base = __DECONST(char *, name);
	iov[3].iov_len = strlen(name) + 1;
	iov[4].iov_base = __DECONST(char *, "meta");
	iov[4].iov_len = sizeof("meta");
	iov[5].iov_base = meta;
	iov[5].iov_len = sizeof(meta);
	jid = jail_set(iov, 6, JAIL_CREATE | JAIL_ATTACH);
	printf("ERRNO %d\n", jid == -1 ? errno : 0);
	return (0);
}

static int
exitinjail(int jid)
{
	struct kevent kev;
	pid_t pid;
	int kq, pd, status;

	kq = kqueue();
	if (kq == -1) {
		printf("FAIL kqueue %d\n", errno);
		return (1);
	}
	pid = pdfork(&pd, 0);
	if (pid == -1) {
		printf("FAIL pdfork %d\n", errno);
		return (1);
	}
	if (pid == 0) {
		if (jail_attach(jid) != 0)
			_exit(2);
		_exit(0);
	}
	EV_SET(&kev, pd, EVFILT_PROCDESC, EV_ADD, NOTE_EXIT, 0, NULL);
	if (kevent(kq, &kev, 1, NULL, 0, NULL) != 0) {
		printf("FAIL kevent-add %d\n", errno);
		return (1);
	}
	if (kevent(kq, NULL, 0, &kev, 1, NULL) != 1 ||
	    (kev.fflags & NOTE_EXIT) == 0) {
		printf("FAIL kevent %d\n", errno);
		return (1);
	}
	status = (int)kev.data;
	if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		printf("FAIL status %#x\n", status);
		return (1);
	}
	printf("NOTE_EXIT %d\n", (int)pid);
	(void)close(pd);
	return (0);
}

int
main(int argc, char **argv)
{

	setvbuf(stdout, NULL, _IONBF, 0);
	if (argc == 3 && strcmp(argv[1], "badcreate") == 0)
		return (badcreate(argv[2]));
	if (argc == 3 && strcmp(argv[1], "exitinjail") == 0)
		return (exitinjail(atoi(argv[2])));
	fprintf(stderr, "usage: dq_jailscope_helper badcreate NAME | "
	    "exitinjail JID\n");
	return (64);
}
