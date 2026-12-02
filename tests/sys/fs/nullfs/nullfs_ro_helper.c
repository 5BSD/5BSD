/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * nullfs_ro_test's helper: the descriptor calls a shell cannot make, each
 * printing its result as "ok" or the errno's name on standard output.
 *
 *	[-u user] fchmod FILE			fchmod(fd, 0600), O_RDONLY
 *	[-u user] setextattr-fd FILE NAME VALUE	user namespace
 *	[-u user] setextattr FILE NAME VALUE	by path
 *	[-u user] delextattr-fd FILE NAME
 *	[-u user] delextattr FILE NAME		by path
 *	[-u user] getextattr FILE NAME		prints the value
 *	[-u user] setacl-fd FILE		adds "user nobody may read"
 *	[-u user] setacl FILE			the same, by path
 *	[-u user] aclhas FILE			"yes" when that entry is there
 *	[-u user] aclkind PATH			nfs4, posix or none
 *	[-u user] listen SOCK			prints "listening", then holds
 *						the socket until stdin closes
 *	[-u user] connect SOCK
 *	[-u user] bind SOCK
 *	[-u user] lock HKIND HOLD TKIND TRY	a child holds a lock on HOLD;
 *						the result of trying TRY
 *	[-u user] remote HOLD TRY		a child holds a flock on HOLD;
 *						the result of an F_SETLK_REMOTE
 *						read lock of TRY
 *	[-u user] remote-close FILE		a remote read lock, closed, then a
 *						child's flock (both results)
 *	nmount-privlocks LOWER MNT		ro,privlocks by the MNT_RDONLY flag
 *	export-update MNT			mountd's export update and its
 *						withdrawal (both results)
 *	[-u user] lifetime FILE			a child's tries while a flock
 *						and an O_EXLOCK are held and
 *						after their descriptors close
 *	purge FILE MNT				the F_SETLKW sleeper of a forced
 *						unmount of MNT (dtrace(1))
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
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>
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
	{ ENXIO, "ENXIO" }, { EINTR, "EINTR" },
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

/*
 * The ACL entry the tests add and look for, through fd, or by path when
 * path is not NULL (fd then only answers which ACL type applies).
 */
static int
setacl_fd(int fd, const char *path)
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
	if (path != NULL)
		e = ERR_OF(acl_set_file(path, nfs4 ? ACL_TYPE_NFS4 :
		    ACL_TYPE_ACCESS, acl));
	else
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

/*
 * Lock lifetime: a flock taken through fd, with a dup of fd open, holds
 * until the last descriptor of that open file closes; an O_EXLOCK open
 * holds until it closes.  Prints the result of a child's try after the
 * lock, after the first close and after the last.
 */
static int
child_try(const char *kind, const char *path)
{
	int p[2], e, fd, status;
	pid_t pid;

	if (pipe(p) != 0)
		err(2, "pipe");
	pid = fork();
	if (pid == -1)
		err(2, "fork");
	if (pid == 0) {
		close(p[0]);
		e = lock_take(kind, path, false, &fd);
		(void)write(p[1], &e, sizeof(e));
		_exit(0);
	}
	close(p[1]);
	if (read(p[0], &e, sizeof(e)) != sizeof(e))
		errx(2, "the child died");
	close(p[0]);
	if (waitpid(pid, &status, 0) != pid)
		err(2, "waitpid");
	return (e);
}

static int
lifetime(const char *path)
{
	int fd, fd2;

	fd = open_or_die(path, O_RDONLY);
	if (flock(fd, LOCK_EX) != 0)
		err(2, "flock");
	fd2 = dup(fd);
	result(child_try("flock", path));
	close(fd);
	result(child_try("flock", path));
	close(fd2);
	result(child_try("flock", path));
	fd = open(path, O_RDONLY | O_EXLOCK);
	if (fd == -1)
		err(2, "O_EXLOCK");
	result(child_try("exlock", path));
	close(fd);
	result(child_try("exlock", path));
	return (0);
}

/*
 * A remote (NLM-style) lock request through path, as the NFS lock
 * manager makes it (F_SETLK_REMOTE, l_sysid not 0): whatever it gets is
 * released again with F_UNLCK for the same system id.
 */
static int
remote_try(const char *path)
{
	struct flock fl;
	int fd, e;

	fd = open_or_die(path, O_RDONLY);
	memset(&fl, 0, sizeof(fl));
	fl.l_type = F_RDLCK;
	fl.l_whence = SEEK_SET;
	fl.l_pid = getpid();
	fl.l_sysid = 1;
	e = ERR_OF(fcntl(fd, F_SETLK_REMOTE, &fl));
	if (e == 0) {
		fl.l_type = F_UNLCK;
		(void)fcntl(fd, F_SETLK_REMOTE, &fl);
	}
	close(fd);
	return (e);
}

/* A child holds a flock on hold; this process makes a remote request. */
static int
remote_pair(const char *hold, const char *try)
{
	int held[2], release[2], status, e, fd;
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
		e = lock_take("flock", hold, false, &fd);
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
	result(remote_try(try));
	close(release[1]);
	if (waitpid(pid, &status, 0) != pid)
		err(2, "waitpid");
	return (0);
}

/*
 * The close-then-check shape (review 1, N1): a remote read lock through
 * path (or its refusal), its descriptor closed, then a child's flock of
 * path.  Prints both results; whatever was taken is released afterwards
 * with F_UNLCK for the same system id and pid.
 */
static int
remote_close(const char *path)
{
	struct flock fl;
	int fd;

	fd = open_or_die(path, O_RDONLY);
	memset(&fl, 0, sizeof(fl));
	fl.l_type = F_RDLCK;
	fl.l_whence = SEEK_SET;
	fl.l_pid = getpid();
	fl.l_sysid = 1;
	result(ERR_OF(fcntl(fd, F_SETLK_REMOTE, &fl)));
	close(fd);
	result(child_try("flock", path));
	fd = open_or_die(path, O_RDONLY);
	fl.l_type = F_UNLCK;
	(void)fcntl(fd, F_SETLK_REMOTE, &fl);
	close(fd);
	return (0);
}

static void
iov_add(struct iovec *iov, int *n, const char *name, const void *val,
    size_t len)
{

	iov[*n].iov_base = __DECONST(char *, name);
	iov[*n].iov_len = strlen(name) + 1;
	(*n)++;
	iov[*n].iov_base = __DECONST(void *, val);
	iov[*n].iov_len = val == NULL ? 0 : len;
	(*n)++;
}

/* A privlocks layer made read-only by the nmount(2) flag, no "ro" option. */
static int
nmount_privlocks(const char *lower, const char *mnt)
{
	struct iovec iov[8];
	int n;

	n = 0;
	iov_add(iov, &n, "fstype", "nullfs", sizeof("nullfs"));
	iov_add(iov, &n, "fspath", mnt, strlen(mnt) + 1);
	iov_add(iov, &n, "target", lower, strlen(lower) + 1);
	iov_add(iov, &n, "privlocks", NULL, 0);
	result(ERR_OF(nmount(iov, n, MNT_RDONLY)));
	return (0);
}

/*
 * The update mountd(8) makes to export mnt to everyone (do_mount(), a
 * default export) and then to withdraw it: "update" and "export" with the
 * file system's own f_flags.  Prints both results.
 */
static int
export_update(const char *mnt)
{
	struct export_args ea;
	struct statfs sfs;
	struct iovec iov[12];
	char errmsg[255];
	int n, i;

	if (statfs(mnt, &sfs) != 0)
		err(2, "statfs %s", mnt);
	for (i = 0; i < 2; i++) {
		memset(&ea, 0, sizeof(ea));
		ea.ex_flags = i == 0 ? MNT_EXPORTED | MNT_EXRDONLY :
		    MNT_DELEXPORT;
		ea.ex_uid = 65534;
		ea.ex_numsecflavors = 1;
		ea.ex_secflavors[0] = 1;	/* AUTH_SYS */
		errmsg[0] = '\0';
		n = 0;
		iov_add(iov, &n, "fstype", sfs.f_fstypename,
		    strlen(sfs.f_fstypename) + 1);
		iov_add(iov, &n, "fspath", sfs.f_mntonname,
		    strlen(sfs.f_mntonname) + 1);
		iov_add(iov, &n, "from", sfs.f_mntfromname,
		    strlen(sfs.f_mntfromname) + 1);
		iov_add(iov, &n, "update", NULL, 0);
		iov_add(iov, &n, "export", &ea, sizeof(ea));
		iov_add(iov, &n, "errmsg", errmsg, sizeof(errmsg));
		result(ERR_OF(nmount(iov, n, (int)sfs.f_flags)));
	}
	return (0);
}

#define	DTRACE		"/usr/sbin/dtrace"

/*
 * A forced unmount wakes an F_SETLKW sleeper: a child holds a flock
 * through file, a second child sleeps in F_SETLKW (F_RDLCK) on it; once
 * dtrace(1) has seen that child sleep on "lockf" (an event, not a sample),
 * mnt is unmounted with MNT_FORCE, and then the holder lets go.  The
 * sleeper's result tells which woke it: EINTR from the unmount's
 * lf_purgelocks() (which returns only once every thread has left the
 * vnode's lock state), "ok" when it slept on until the holder let go.
 */
static int
purge(const char *file, const char *mnt)
{
	struct flock fl;
	char line[64], spid[16], *script;
	int held[2], release[2], go[2], res[2], dt[2], e, fd, status;
	pid_t holder, sleeper, dpid;
	FILE *dout;
	char c;

	if (pipe(held) != 0 || pipe(release) != 0 || pipe(go) != 0 ||
	    pipe(res) != 0 || pipe(dt) != 0)
		err(2, "pipe");
	holder = fork();
	if (holder == -1)
		err(2, "fork");
	if (holder == 0) {
		close(held[0]);
		close(release[1]);
		e = lock_take("flock", file, false, &fd);
		(void)write(held[1], &e, sizeof(e));
		(void)read(release[0], &c, 1);
		_exit(0);
	}
	close(held[1]);
	close(release[0]);
	if (read(held[0], &e, sizeof(e)) != sizeof(e) || e != 0)
		errx(2, "the holder could not lock: %d", e);
	sleeper = fork();
	if (sleeper == -1)
		err(2, "fork");
	if (sleeper == 0) {
		close(go[1]);
		close(res[0]);
		fd = open(file, O_RDONLY);
		if (fd == -1)
			e = errno;
		else if (read(go[0], &c, 1) != 1)
			_exit(1);
		else {
			memset(&fl, 0, sizeof(fl));
			fl.l_type = F_RDLCK;
			fl.l_whence = SEEK_SET;
			e = ERR_OF(fcntl(fd, F_SETLKW, &fl));
		}
		(void)write(res[1], &e, sizeof(e));
		_exit(0);
	}
	close(go[0]);
	close(res[1]);
	/* dtrace: READY once every probe is enabled, then the sleep. */
	script = __DECONST(char *, "BEGIN { printf(\"READY\\n\"); }\n"
	    "sched:::sleep /pid == $1 &&\n"
	    "    stringof(curthread->td_wmesg) == \"lockf\"/ {\n"
	    "	printf(\"ASLEEP\\n\"); exit(0); }\n");
	snprintf(spid, sizeof(spid), "%d", (int)sleeper);
	dpid = fork();
	if (dpid == -1)
		err(2, "fork");
	if (dpid == 0) {
		close(dt[0]);
		if (dup2(dt[1], STDOUT_FILENO) == -1)
			_exit(126);
		closefrom(3);
		execl(DTRACE, "dtrace", "-q", "-b", "64k", "-x",
		    "switchrate=100hz", "-n", script, spid, (char *)NULL);
		_exit(127);
	}
	close(dt[1]);
	dout = fdopen(dt[0], "r");
	if (dout == NULL)
		err(2, "fdopen");
	if (fgets(line, sizeof(line), dout) == NULL ||
	    strcmp(line, "READY\n") != 0)
		errx(2, "dtrace did not start (%s)", DTRACE);
	if (write(go[1], "g", 1) != 1)
		err(2, "go");
	if (fgets(line, sizeof(line), dout) == NULL ||
	    strcmp(line, "ASLEEP\n") != 0)
		errx(2, "dtrace saw no sleep");
	(void)waitpid(dpid, &status, 0);
	fclose(dout);
	if (unmount(mnt, MNT_FORCE) != 0)
		err(2, "unmount -f %s", mnt);
	close(release[1]);
	if (read(res[0], &e, sizeof(e)) != sizeof(e))
		errx(2, "the sleeper died");
	result(e);
	(void)waitpid(sleeper, &status, 0);
	(void)waitpid(holder, &status, 0);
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
	} else if (strcmp(argv[0], "setextattr") == 0 && argc == 4) {
		result(ERR_OF(extattr_set_file(argv[1], EXTATTR_NAMESPACE_USER,
		    argv[2], argv[3], strlen(argv[3]))));
	} else if (strcmp(argv[0], "delextattr-fd") == 0 && argc == 3) {
		fd = open_or_die(argv[1], O_RDONLY);
		result(ERR_OF(extattr_delete_fd(fd, EXTATTR_NAMESPACE_USER,
		    argv[2])));
	} else if (strcmp(argv[0], "delextattr") == 0 && argc == 3) {
		result(ERR_OF(extattr_delete_file(argv[1],
		    EXTATTR_NAMESPACE_USER, argv[2])));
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
		result(setacl_fd(fd, NULL));
	} else if (strcmp(argv[0], "aclkind") == 0) {
		printf("%s\n", pathconf(argv[1], _PC_ACL_NFS4) > 0 ? "nfs4" :
		    pathconf(argv[1], _PC_ACL_EXTENDED) > 0 ? "posix" : "none");
	} else if (strcmp(argv[0], "setacl") == 0) {
		fd = open_or_die(argv[1], O_RDONLY);
		result(setacl_fd(fd, argv[1]));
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
	} else if (strcmp(argv[0], "remote") == 0 && argc == 3) {
		return (remote_pair(argv[1], argv[2]));
	} else if (strcmp(argv[0], "remote-close") == 0) {
		return (remote_close(argv[1]));
	} else if (strcmp(argv[0], "nmount-privlocks") == 0 && argc == 3) {
		return (nmount_privlocks(argv[1], argv[2]));
	} else if (strcmp(argv[0], "export-update") == 0) {
		return (export_update(argv[1]));
	} else if (strcmp(argv[0], "lifetime") == 0) {
		return (lifetime(argv[1]));
	} else if (strcmp(argv[0], "purge") == 0 && argc == 3) {
		return (purge(argv[1], argv[2]));
	} else
		usage();
	return (0);
}
