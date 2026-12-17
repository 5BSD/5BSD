/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard
 *
 * Baseline for VNET-scoped PF delegation.  The test supplies a disposable
 * descendant VNET's jid; never bind to the host.  The parent binds a fresh
 * PF descriptor, narrows the ioctl list, and forks an unprivileged child.
 * The child enters capability mode and commits one ICMP drop rule.
 */
#include <sys/param.h>
#include <sys/types.h>
#include <sys/capsicum.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <net/if.h>
#include <netinet/in.h>
#include <net/pfvar.h>

#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void
child(int fd, int jid)
{
	struct pfioc_trans_e entry;
	struct pfioc_trans transaction;
	struct pfioc_rule rule;

	if (setgroups(0, NULL) == -1 || setgid(65534) == -1 ||
	    setuid(65534) == -1 || cap_enter() == -1)
		err(1, "drop privilege and enter capability mode");
	/* The delivered descriptor cannot be rebound to another VNET. */
	errno = 0;
	if (ioctl(fd, DIOCBINDJAIL, &jid) != -1 || errno != ENOTCAPABLE)
		errx(1, "rebind was not rejected by the ioctl limit");
	memset(&entry, 0, sizeof(entry));
	entry.type = PF_TRANS_RULESET;
	memset(&transaction, 0, sizeof(transaction));
	transaction.size = 1;
	transaction.esize = sizeof(entry);
	transaction.array = &entry;
	if (ioctl(fd, DIOCXBEGIN, &transaction) == -1)
		err(1, "DIOCXBEGIN");
	memset(&rule, 0, sizeof(rule));
	rule.ticket = entry.ticket;
	rule.rule.action = PF_DROP;
	rule.rule.direction = PF_IN;
	rule.rule.af = AF_INET;
	rule.rule.proto = IPPROTO_ICMP;
	rule.rule.rtableid = -1;
	rule.rule.onrdomain = -1;
	rule.rule.src.addr.type = PF_ADDR_ADDRMASK;
	rule.rule.dst.addr.type = PF_ADDR_ADDRMASK;
	rule.rule.nat.addr.type = PF_ADDR_NONE;
	rule.rule.rdr.addr.type = PF_ADDR_NONE;
	rule.rule.route.addr.type = PF_ADDR_NONE;
	if (ioctl(fd, DIOCADDRULE, &rule) == -1)
		err(1, "DIOCADDRULE");
	if (ioctl(fd, DIOCXCOMMIT, &transaction) == -1)
		err(1, "DIOCXCOMMIT");
	_exit(0);
}

int
main(int argc, char **argv)
{
	static const unsigned long commands[] = {
		DIOCXBEGIN, DIOCADDRULE, DIOCXCOMMIT, DIOCXROLLBACK
	};
	cap_rights_t rights;
	char *end;
	long value;
	pid_t pid;
	int fd, jid, status;

	if (argc != 2)
		errx(1, "usage: pf_delegated descendant-jid");
	errno = 0;
	value = strtol(argv[1], &end, 10);
	if (errno != 0 || *argv[1] == '\0' || *end != '\0' ||
	    value <= 0 || value > INT_MAX)
		errx(1, "invalid descendant jid");
	jid = (int)value;
	fd = open("/dev/pf", O_RDWR);
	if (fd == -1 || ioctl(fd, DIOCBINDJAIL, &jid) == -1)
		err(1, "open and bind /dev/pf");
	/* A bound descriptor cannot be bound a second time. */
	errno = 0;
	if (ioctl(fd, DIOCBINDJAIL, &jid) != -1 || errno != EBUSY)
		errx(1, "second bind was not rejected as busy");
	cap_rights_init(&rights, CAP_IOCTL);
	if (cap_rights_limit(fd, &rights) == -1 ||
	    cap_ioctls_limit(fd, commands, nitems(commands)) == -1)
		err(1, "limit /dev/pf");
	pid = fork();
	if (pid == -1)
		err(1, "fork");
	if (pid == 0)
		child(fd, jid);
	close(fd);
	if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) ||
	    WEXITSTATUS(status) != 0)
		errx(1, "delegated PF child failed");
	puts("delegated transaction passed");
	return (0);
}
