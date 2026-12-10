/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 */

#include <sys/param.h>
#include <sys/ioctl.h>
#include <sys/rdom.h>

#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define	EXIT_NOEXEC	126
#define	EXIT_NOTFOUND	127

static void	usage(void);
static int	open_keys(char *const *keys, int nkeys);
static int	parse_fd(const char *arg);

int
main(int argc, char *argv[])
{
	char **keys;
	const char *fdarg;
	int ch, fd, nkeys, save;

	keys = calloc(argc, sizeof(*keys));
	if (keys == NULL)
		err(1, "calloc");
	nkeys = 0;
	fdarg = NULL;
	while ((ch = getopt(argc, argv, "f:k:")) != -1) {
		switch (ch) {
		case 'f':
			fdarg = optarg;
			break;
		case 'k':
			keys[nkeys++] = optarg;
			break;
		default:
			usage();
		}
	}
	argc -= optind;
	argv += optind;
	if (argc < 1 || (fdarg != NULL) == (nkeys > 0))
		usage();

	if (fdarg != NULL)
		fd = parse_fd(fdarg);
	else
		fd = open_keys(keys, nkeys);
	if (rdom_join(fd) == -1)
		err(1, "rdom_join");
	/*
	 * The command must not inherit a handle that carries the right to
	 * delete or reconfigure the domain it now belongs to.
	 */
	if (close(fd) == -1)
		err(1, "close");

	execvp(argv[0], argv);
	save = errno;
	warn("%s", argv[0]);
	_exit(save == ENOENT ? EXIT_NOTFOUND : EXIT_NOEXEC);
}

static int
parse_fd(const char *arg)
{
	char *end;
	long v;

	errno = 0;
	v = strtol(arg, &end, 10);
	if (errno != 0 || end == arg || *end != '\0' || v < 0 || v > INT_MAX)
		errx(1, "%s: invalid descriptor", arg);
	return ((int)v);
}

/*
 * A descriptor for the domain named by walking keys from the root, outermost
 * first.  Needs the authority of RDOM_ROOT, so a host-root tool.
 */
static int
open_keys(char *const *keys, int nkeys)
{
	struct rdom_root r;
	struct rdom_open o;
	size_t len;
	int ctl, cur, i;

	ctl = open("/dev/rdom", O_RDWR | O_CLOEXEC);
	if (ctl == -1)
		err(1, "/dev/rdom");
	memset(&r, 0, sizeof(r));
	r.version = RDOM_VERSION;
	r.size = sizeof(r);
	if (ioctl(ctl, RDOM_ROOT, &r) == -1)
		err(1, "RDOM_ROOT");
	cur = r.fd;
	for (i = 0; i < nkeys; i++) {
		len = strlen(keys[i]);
		if (len == 0 || len > RDOM_KEY_MAX)
			errx(1, "%s: key must be 1 to %d bytes", keys[i],
			    RDOM_KEY_MAX);
		memset(&o, 0, sizeof(o));
		o.version = RDOM_VERSION;
		o.size = sizeof(o);
		o.parent_fd = cur;
		o.key_len = len;
		memcpy(o.boot, r.boot, sizeof(o.boot));
		memcpy(o.key, keys[i], len);
		if (ioctl(ctl, RDOM_OPEN, &o) == -1)
			err(1, "RDOM_OPEN %s", keys[i]);
		(void)close(cur);
		cur = o.fd;
	}
	(void)close(ctl);
	return (cur);
}

static void
usage(void)
{

	fprintf(stderr, "%s\n%s\n",
	    "usage: rdomexec -f fd command [argument ...]",
	    "       rdomexec -k key [-k key ...] command [argument ...]");
	exit(1);
}
