/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * nullfs_ro_test's helper: the descriptor calls a shell cannot make, each
 * printing its result as "ok" or the errno's name on standard output.
 *
 *	[-u user] fchmod FILE			fchmod(fd, 0600), O_RDONLY
 *	[-u user] setextattr-fd FILE NAME VALUE	user namespace
 *	[-u user] getextattr FILE NAME		prints the value
 *	[-u user] setacl-fd FILE		adds "user nobody may read"
 *	[-u user] aclhas FILE			"yes" when that entry is there
 *	[-u user] aclkind PATH			nfs4, posix or none
 *	[-u user] listen SOCK			prints "listening", then holds
 *						the socket until stdin closes
 *	[-u user] connect SOCK
 *	[-u user] bind SOCK
 *	[-u user] lock HKIND HOLD TKIND TRY	a child holds a lock on HOLD;
 *						the result of trying TRY
 *
 * Lock kinds: flock (LOCK_EX), rd and wr (fcntl F_SETLK of the whole
 * file, F_RDLCK and F_WRLCK; wr opens O_RDWR), exlock (open with
 * O_EXLOCK, the try with O_NONBLOCK).  The holder's own failure is printed
 * as "holder <errno>" and exits 1.
 */

#include <sys/param.h>
#include <sys/acl.h>
#include <sys/extattr.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>

#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static const struct {
	int		 e;
	const char	*name;
} names[] = {
	{ EACCES, "EACCES" }, { EAGAIN, "EAGAIN" }, { EBADF, "EBADF" },
	{ ECONNREFUSED, "ECONNREFUSED" }, { EINVAL, "EINVAL" },
	{ ENOENT, "ENOENT" }, { ENOATTR, "ENOATTR" },
	{ EOPNOTSUPP, "EOPNOTSUPP" }, { EPERM, "EPERM" }, { EROFS, "EROFS" },
	{ ENXIO, "ENXIO" },
};

static void
result(int e)
{
	size_t i;

	if (e == 0) {
		printf("ok\n");
		return;
	}
	for (i = 0; i < nitems(names); i++) {
		if (names[i].e == e) {
			printf("%s\n", names[i].name);
			return;
		}
	}
	printf("errno %d\n", e);
}

#define	ERR_OF(call)	((call) == -1 ? errno : 0)

static int
open_or_die(const char *path, int flags)
{
	int fd;

	fd = open(path, flags);
	if (fd == -1) {
		printf("open ");
		result(errno);
		exit(1);
	}
	return (fd);
}

static void
become(const char *user)
{
	struct passwd *pw;

	pw = getpwnam(user);
	if (pw == NULL)
		errx(2, "no user %s", user);
	if (initgroups(pw->pw_name, pw->pw_gid) != 0 ||
	    setgid(pw->pw_gid) != 0 || setuid(pw->pw_uid) != 0)
		err(2, "become %s", user);
}

/* The ACL entry the tests add and look for. */
static int
setacl_fd(int fd)
{
	acl_t acl;
	int e, nfs4;

	nfs4 = fpathconf(fd, _PC_ACL_NFS4) > 0;
	acl = acl_get_fd_np(fd, nfs4 ? ACL_TYPE_NFS4 : ACL_TYPE_ACCESS);
	if (acl == NULL)
		return (errno);
	acl_free(acl);
	acl = acl_from_text(nfs4 ?
	    "user:nobody:r-----a-R-c---:-------:allow,"
	    "owner@:rw-p--aARWcCos:-------:allow,"
	    "group@:r-----a-R-c--s:-------:allow,"
	    "everyone@:r-----a-R-c--s:-------:allow" :
	    "user::rw-,user:nobody:r--,group::r--,mask::r--,other::r--");
	if (acl == NULL)
		return (errno);
	e = ERR_OF(acl_set_fd_np(fd, acl, nfs4 ? ACL_TYPE_NFS4 :
	    ACL_TYPE_ACCESS));
	acl_free(acl);
	return (e);
}

static int
aclhas(const char *path)
{
	acl_t acl;
	char *text;
	int has;

	acl = acl_get_file(path, pathconf(path, _PC_ACL_NFS4) > 0 ?
	    ACL_TYPE_NFS4 : ACL_TYPE_ACCESS);
	if (acl == NULL)
		return (-1);
	text = acl_to_text(acl, NULL);
	has = text != NULL && strstr(text, "user:nobody:") != NULL;
	acl_free(text);
	acl_free(acl);
	return (has);
}

static int
sock_call(const char *path, bool do_bind, int *fdp)
{
	struct sockaddr_un sun;
	int fd, e;

	fd = socket(PF_LOCAL, SOCK_STREAM, 0);
	if (fd == -1)
		return (errno);
	memset(&sun, 0, sizeof(sun));
	sun.sun_family = AF_UNIX;
	if (strlcpy(sun.sun_path, path, sizeof(sun.sun_path)) >=
	    sizeof(sun.sun_path))
		return (ENAMETOOLONG);
	sun.sun_len = SUN_LEN(&sun);
	e = do_bind ? ERR_OF(bind(fd, (struct sockaddr *)&sun, sun.sun_len)) :
	    ERR_OF(connect(fd, (struct sockaddr *)&sun, sun.sun_len));
	if (fdp != NULL && e == 0)
		*fdp = fd;
	else
		close(fd);
	return (e);
}

static int
lock_kind_flags(const char *kind)
{

	return (strcmp(kind, "wr") == 0 ? O_RDWR : O_RDONLY);
}

/* Take a lock of kind on path; 0 or the errno.  *fdp holds it. */
static int
lock_take(const char *kind, const char *path, bool wait, int *fdp)
{
	struct flock fl;
	int fd;

	*fdp = -1;
	if (strcmp(kind, "exlock") == 0) {
		fd = open(path, O_RDONLY | O_EXLOCK | (wait ? 0 : O_NONBLOCK));
		if (fd == -1)
			return (errno);
		*fdp = fd;
		return (0);
	}
	fd = open(path, lock_kind_flags(kind));
	if (fd == -1)
		return (errno);
	*fdp = fd;
	if (strcmp(kind, "flock") == 0)
		return (ERR_OF(flock(fd, LOCK_EX | (wait ? 0 : LOCK_NB))));
	if (strcmp(kind, "rd") == 0 || strcmp(kind, "wr") == 0) {
		memset(&fl, 0, sizeof(fl));
		fl.l_type = strcmp(kind, "rd") == 0 ? F_RDLCK : F_WRLCK;
		fl.l_whence = SEEK_SET;
		return (ERR_OF(fcntl(fd, wait ? F_SETLKW : F_SETLK, &fl)));
	}
	errx(2, "lock kind %s", kind);
}

/*
 * A child holds HKIND on hold; once it reports, this process tries TKIND
 * on try without blocking; then the child lets go.
 */
static int
lock_pair(const char *hkind, const char *hold, const char *tkind,
    const char *try)
{
	int held[2], release[2], status, e, fd, tfd;
	pid_t pid;
	char c;

	if (pipe(held) != 0 || pipe(release) != 0)
		err(2, "pipe");
	pid = fork();
	if (pid == -1)
		err(2, "fork");
	if (pid == 0) {
		close(held[0]);
		close(release[1]);
		e = lock_take(hkind, hold, false, &fd);
		(void)write(held[1], &e, sizeof(e));
		(void)read(release[0], &c, 1);
		_exit(0);
	}
	close(held[1]);
	close(release[0]);
	if (read(held[0], &e, sizeof(e)) != sizeof(e))
		errx(2, "the holder died");
	if (e != 0) {
		printf("holder ");
		result(e);
		return (1);
	}
	e = lock_take(tkind, try, false, &tfd);
	result(e);
	if (tfd != -1)
		close(tfd);
	close(release[1]);
	if (waitpid(pid, &status, 0) != pid)
		err(2, "waitpid");
	return (0);
}

static void
usage(void)
{

	fprintf(stderr, "usage: nullfs_ro_helper [-u user] command args\n");
	exit(2);
}

int
main(int argc, char **argv)
{
	char buf[256];
	ssize_t n;
	int c, fd, e;

	while ((c = getopt(argc, argv, "u:")) != -1) {
		switch (c) {
		case 'u':
			become(optarg);
			break;
		default:
			usage();
		}
	}
	argc -= optind;
	argv += optind;
	if (argc < 2)
		usage();
	setvbuf(stdout, NULL, _IOLBF, 0);
	if (strcmp(argv[0], "fchmod") == 0) {
		fd = open_or_die(argv[1], O_RDONLY);
		result(ERR_OF(fchmod(fd, 0600)));
	} else if (strcmp(argv[0], "setextattr-fd") == 0 && argc == 4) {
		fd = open_or_die(argv[1], O_RDONLY);
		result(ERR_OF(extattr_set_fd(fd, EXTATTR_NAMESPACE_USER,
		    argv[2], argv[3], strlen(argv[3]))));
	} else if (strcmp(argv[0], "getextattr") == 0 && argc == 3) {
		n = extattr_get_file(argv[1], EXTATTR_NAMESPACE_USER, argv[2],
		    buf, sizeof(buf) - 1);
		if (n == -1)
			result(errno);
		else {
			buf[n] = '\0';
			printf("%s\n", buf);
		}
	} else if (strcmp(argv[0], "setacl-fd") == 0) {
		fd = open_or_die(argv[1], O_RDONLY);
		result(setacl_fd(fd));
	} else if (strcmp(argv[0], "aclkind") == 0) {
		printf("%s\n", pathconf(argv[1], _PC_ACL_NFS4) > 0 ? "nfs4" :
		    pathconf(argv[1], _PC_ACL_EXTENDED) > 0 ? "posix" : "none");
	} else if (strcmp(argv[0], "aclhas") == 0) {
		e = aclhas(argv[1]);
		if (e == -1)
			result(errno);
		else
			printf("%s\n", e ? "yes" : "no");
	} else if (strcmp(argv[0], "listen") == 0) {
		fd = -1;
		e = sock_call(argv[1], true, &fd);
		if (e == 0)
			e = ERR_OF(listen(fd, 4));
		if (e != 0) {
			result(e);
			return (1);
		}
		printf("listening\n");
		while (read(STDIN_FILENO, buf, sizeof(buf)) > 0)
			;
	} else if (strcmp(argv[0], "connect") == 0) {
		result(sock_call(argv[1], false, NULL));
	} else if (strcmp(argv[0], "bind") == 0) {
		result(sock_call(argv[1], true, NULL));
	} else if (strcmp(argv[0], "lock") == 0 && argc == 5) {
		return (lock_pair(argv[1], argv[2], argv[3], argv[4]));
	} else
		usage();
	return (0);
}
