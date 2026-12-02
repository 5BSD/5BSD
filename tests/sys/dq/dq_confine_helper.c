/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * dq_confine_pins_test's image.  "pathname" prints kern.proc.pathname of
 * this process (CF0-16).  "origin" prints this process's capability
 * process information, credential, login name and jail, then the result of
 * service_open(SERVICE) (CF0-12).  SERVICE is system.Log, a core provider
 * every plane-on guest runs whose manifest says visible = ["user"].  The
 * design's system.Network is SYSTEM-only (no "user" visibility), and
 * switchboard answers a lookup of a SYSTEM-only name from a caller's
 * (USER-domain) channel with ENOENT, indistinguishable from an
 * unregistered name (usr.sbin/switchboard/domain.c), so ENOENT there
 * would not tell a missing context from a policy refusal.
 */

#include <sys/param.h>
#include <sys/cap_process.h>
#include <sys/sysctl.h>
#include <sys/user.h>

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <libservice.h>

#define	SERVICE		"system.Log"

static int
pathname(void)
{
	char path[PATH_MAX];
	size_t len;
	int mib[4];

	mib[0] = CTL_KERN;
	mib[1] = KERN_PROC;
	mib[2] = KERN_PROC_PATHNAME;
	mib[3] = -1;
	len = sizeof(path);
	if (sysctl(mib, nitems(mib), path, &len, NULL, 0) != 0) {
		printf("pathname errno=%d\n", errno);
		return (1);
	}
	printf("pathname=%s\n", path);
	return (0);
}

static int
origin(void)
{
	struct mac_cap_process_info info;
	char login[MAXLOGNAME];
	size_t len;
	int fd, rv, e, jailed;

	if (cap_process(MAC_CAP_PROCESS_INFO, -1, 0, &info) != 0) {
		printf("info errno=%d\n", errno);
		return (1);
	}
	printf("present=%u\n", info.present);
	printf("identity=%ju\n", (uintmax_t)info.identity);
	printf("responsible_identity=%ju\n",
	    (uintmax_t)info.responsible_identity);
	printf("uid=%u euid=%u\n", (u_int)getuid(), (u_int)geteuid());
	if (getlogin_r(login, sizeof(login)) == 0)
		printf("login=%s\n", login);
	len = sizeof(jailed);
	if (sysctlbyname("security.jail.jailed", &jailed, &len, NULL, 0) == 0)
		printf("jailed=%d\n", jailed);
	fflush(stdout);
	fd = -1;
	errno = 0;
	rv = service_open(SERVICE, &fd);
	e = rv == -1 ? errno : 0;
	printf("service_open=%d errno=%d\n", rv, e);
	if (fd >= 0)
		close(fd);
	return (0);
}

int
main(int argc, char **argv)
{
	int rv;

	rv = 2;
	if (argc == 2 && strcmp(argv[1], "pathname") == 0)
		rv = pathname();
	else if (argc == 2 && strcmp(argv[1], "origin") == 0)
		rv = origin();
	else
		printf("usage: dq_confine_helper pathname | origin\n");
	fflush(stdout);
	return (rv);
}
