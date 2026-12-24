/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * The session pty (confine-and-learning-mode.md 5.1, H7, U5).  A pty is
 * made only when one of the caller's descriptors 0, 1 and 2 is a terminal;
 * those become the slave in the session, the others are passed as they
 * are.  The slave belongs to the caller (owner, group tty, 0620), as
 * login(1) leaves a terminal, so /dev/tty and ttyname(3) work in the
 * session.  The terminal's modes and size are read from the caller's own
 * terminal descriptor, which the session never holds.
 */

#include <sys/param.h>
#include <sys/ioctl.h>
#include <sys/stat.h>

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>

#include "bsdconfine.h"

int
cf_pty_open(struct cf_pty *p, const int *stdio, uid_t uid, gid_t ttygid)
{
	const char *name;
	int i, tty, error;

	memset(p, 0, sizeof(*p));
	p->cp_master = p->cp_slave = -1;
	tty = -1;
	for (i = 0; i < 3; i++)
		if (stdio[i] >= 0 && isatty(stdio[i])) {
			tty = stdio[i];
			break;
		}
	if (tty < 0)
		return (0);	/* no terminal: no pty */
	if (tcgetattr(tty, &p->cp_tio) == 0)
		p->cp_have_tio = true;
	if (ioctl(tty, TIOCGWINSZ, &p->cp_ws) != 0)
		memset(&p->cp_ws, 0, sizeof(p->cp_ws));
	p->cp_master = posix_openpt(O_RDWR | O_NOCTTY | O_CLOEXEC);
	if (p->cp_master < 0)
		return (errno);
	if (grantpt(p->cp_master) != 0 || unlockpt(p->cp_master) != 0 ||
	    (name = ptsname(p->cp_master)) == NULL)
		goto fail;
	p->cp_slave = open(name, O_RDWR | O_NOCTTY | O_CLOEXEC);
	if (p->cp_slave < 0 || fchown(p->cp_slave, uid, ttygid) != 0 ||
	    fchmod(p->cp_slave, S_IRUSR | S_IWUSR | S_IWGRP) != 0)
		goto fail;
	return (0);
fail:
	error = errno;
	if (p->cp_slave >= 0)
		(void)close(p->cp_slave);
	(void)close(p->cp_master);
	p->cp_master = p->cp_slave = -1;
	return (error);
}
