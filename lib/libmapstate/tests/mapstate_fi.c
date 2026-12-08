/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * libmapstate_fi: the counted fault-injection shim of mapstate_fi.h.
 * The real functions are found with dlsym(RTLD_NEXT) on first use: a
 * library may call one before any constructor runs.
 */

#include <sys/param.h>
#include <sys/capsicum.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/uio.h>

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "mapstate_fi.h"

static struct {
	enum fi_mode	 mode;
	uint64_t	 at;		/* the call to act on */
	int		 arg;		/* errno, or torn bytes */
	_Atomic(uint64_t) calls;
	int		 logfd;		/* fi_log(): -1 when off */
	int		 countfd;	/* MAPSTATE_FI count:FD */
	int		 tracefd;	/* MAPSTATE_FI trace:FD */
} fi = { .logfd = -1, .countfd = -1, .tracefd = -1 };

static ssize_t (*real_pwrite)(int, const void *, size_t, off_t);
static ssize_t (*real_pwritev)(int, const struct iovec *, int, off_t);
static ssize_t (*real_write)(int, const void *, size_t);
static ssize_t (*real_writev)(int, const struct iovec *, int);
static int (*real_fsync)(int);
static int (*real_fdatasync)(int);
static int (*real_ftruncate)(int, off_t);
static int (*real_msync)(void *, size_t, int);
static int (*real_mkdirat)(int, const char *, mode_t);
static int (*real_renameat)(int, const char *, int, const char *);
static int (*real_unlinkat)(int, const char *, int);

#define	REAL(fn) do {							\
	if (real_##fn == NULL)						\
		real_##fn = dlsym(RTLD_NEXT, #fn);			\
} while (0)

/*
 * A descriptor of the store: a regular file or a directory, other than
 * the shim's own.  Not by number: a program whose standard input is
 * closed opens its first file as descriptor 0.
 */
static bool
fi_store_fd(int fd, struct stat *sb)
{

	if (fd < 0 || fd == fi.logfd || fd == fi.tracefd || fd == fi.countfd ||
	    fstat(fd, sb) != 0)
		return (false);
	return (S_ISREG(sb->st_mode) || S_ISDIR(sb->st_mode));
}

/*
 * Count a call and act on it.  Returns true when the call must fail with
 * errno already set; a crash or a torn write does not return.
 */
static bool
fi_step(void)
{
	uint64_t n;

	if (fi.mode == FI_OFF)
		return (false);
	n = atomic_fetch_add(&fi.calls, 1) + 1;
	if (n != fi.at)
		return (false);
	switch (fi.mode) {
	case FI_CRASH:
	case FI_TORN:		/* a call that writes no data: a crash */
		_exit(FI_EXIT_CRASH);
	case FI_FAIL:
		errno = fi.arg;
		return (true);
	default:
		return (false);
	}
}

static void
fi_logrec(enum fi_op op, const struct stat *sb, int fd, uint64_t off,
    const void *data, uint64_t len)
{
	struct fi_rec r;
	int fl;

	if (fi.logfd < 0)
		return;
	memset(&r, 0, sizeof(r));
	r.fr_op = op;
	fl = fd >= 0 ? fcntl(fd, F_GETFL) : 0;
	r.fr_dsync = fl >= 0 && (fl & (O_DSYNC | O_SYNC)) != 0;
	r.fr_ino = sb != NULL ? sb->st_ino : 0;
	r.fr_off = off;
	r.fr_len = data != NULL ? len : 0;
	REAL(write);
	(void)real_write(fi.logfd, &r, sizeof(r));
	if (data != NULL && len > 0)
		(void)real_write(fi.logfd, data, len);
}

static void
fi_trace(const char *op, int fd, const char *path)
{
	char line[PATH_MAX + 64];
	int n;

	if (fi.tracefd < 0)
		return;
	n = snprintf(line, sizeof(line), "%s %d %s\n", op, fd,
	    path != NULL ? path : "-");
	REAL(write);
	if (n > 0)
		(void)real_write(fi.tracefd, line, (size_t)MIN(n,
		    (int)sizeof(line) - 1));
}

/* A torn write: the first fi.arg bytes, then the process ends. */
static void __dead2
fi_tear(int fd, const void *buf, size_t n, off_t off, bool positioned)
{
	size_t k;

	k = MIN((size_t)fi.arg, n);
	REAL(pwrite);
	REAL(write);
	if (positioned)
		(void)real_pwrite(fd, buf, k, off);
	else
		(void)real_write(fd, buf, k);
	_exit(FI_EXIT_CRASH);
}

static bool
fi_is_torn(void)
{

	return (fi.mode == FI_TORN && atomic_load(&fi.calls) + 1 == fi.at);
}

ssize_t
pwrite(int fd, const void *buf, size_t n, off_t off)
{
	struct stat sb;

	REAL(pwrite);
	if (!fi_store_fd(fd, &sb))
		return (real_pwrite(fd, buf, n, off));
	if (fi_is_torn()) {
		(void)atomic_fetch_add(&fi.calls, 1);
		fi_tear(fd, buf, n, off, true);
	}
	if (fi_step())
		return (-1);
	fi_logrec(FI_OP_WRITE, &sb, fd, (uint64_t)off, buf, n);
	return (real_pwrite(fd, buf, n, off));
}

ssize_t
pwritev(int fd, const struct iovec *iov, int cnt, off_t off)
{
	struct stat sb;
	off_t o;
	int i;

	REAL(pwritev);
	if (!fi_store_fd(fd, &sb))
		return (real_pwritev(fd, iov, cnt, off));
	if (fi_is_torn()) {
		(void)atomic_fetch_add(&fi.calls, 1);
		fi_tear(fd, iov[0].iov_base, iov[0].iov_len, off, true);
	}
	if (fi_step())
		return (-1);
	for (i = 0, o = off; i < cnt; o += (off_t)iov[i].iov_len, i++)
		fi_logrec(FI_OP_WRITE, &sb, fd, (uint64_t)o, iov[i].iov_base,
		    iov[i].iov_len);
	return (real_pwritev(fd, iov, cnt, off));
}

ssize_t
write(int fd, const void *buf, size_t n)
{
	struct stat sb;
	off_t pos;

	REAL(write);
	if (!fi_store_fd(fd, &sb))
		return (real_write(fd, buf, n));
	if (fi_is_torn()) {
		(void)atomic_fetch_add(&fi.calls, 1);
		fi_tear(fd, buf, n, 0, false);
	}
	if (fi_step())
		return (-1);
	pos = lseek(fd, 0, SEEK_CUR);
	fi_logrec(FI_OP_WRITE, &sb, fd, (uint64_t)MAX(pos, 0), buf, n);
	return (real_write(fd, buf, n));
}

ssize_t
writev(int fd, const struct iovec *iov, int cnt)
{
	struct stat sb;
	off_t pos, o;
	int i;

	REAL(writev);
	if (!fi_store_fd(fd, &sb))
		return (real_writev(fd, iov, cnt));
	if (fi_is_torn()) {
		(void)atomic_fetch_add(&fi.calls, 1);
		fi_tear(fd, iov[0].iov_base, iov[0].iov_len, 0, false);
	}
	if (fi_step())
		return (-1);
	/* LMDB without pwritev: lseek, then writev of the run of pages. */
	pos = lseek(fd, 0, SEEK_CUR);
	for (i = 0, o = MAX(pos, 0); i < cnt; o += (off_t)iov[i].iov_len, i++)
		fi_logrec(FI_OP_WRITE, &sb, fd, (uint64_t)o, iov[i].iov_base,
		    iov[i].iov_len);
	return (real_writev(fd, iov, cnt));
}

int
fsync(int fd)
{
	struct stat sb;

	REAL(fsync);
	fi_trace("fsync", fd, NULL);
	if (!fi_store_fd(fd, &sb))
		return (real_fsync(fd));
	if (fi_step())
		return (-1);
	fi_logrec(FI_OP_SYNC, &sb, fd, 0, NULL, 0);
	return (real_fsync(fd));
}

int
fdatasync(int fd)
{
	struct stat sb;

	REAL(fdatasync);
	if (!fi_store_fd(fd, &sb))
		return (real_fdatasync(fd));
	if (fi_step())
		return (-1);
	fi_logrec(FI_OP_SYNC, &sb, fd, 0, NULL, 0);
	return (real_fdatasync(fd));
}

int
ftruncate(int fd, off_t len)
{
	struct stat sb;

	REAL(ftruncate);
	if (!fi_store_fd(fd, &sb))
		return (real_ftruncate(fd, len));
	if (fi_step())
		return (-1);
	fi_logrec(FI_OP_TRUNC, &sb, fd, (uint64_t)len, NULL, 0);
	return (real_ftruncate(fd, len));
}

int
msync(void *addr, size_t len, int flags)
{

	REAL(msync);
	if (fi_step())
		return (-1);
	fi_logrec(FI_OP_SYNC, NULL, -1, 0, NULL, 0);
	return (real_msync(addr, len, flags));
}

int
mkdirat(int fd, const char *path, mode_t mode)
{

	REAL(mkdirat);
	fi_trace("mkdirat", fd, path);
	if (fi_step())
		return (-1);
	return (real_mkdirat(fd, path, mode));
}

int
renameat(int fd, const char *from, int tfd, const char *to)
{

	REAL(renameat);
	fi_trace("renameat", fd, from);
	if (fi_step())
		return (-1);
	return (real_renameat(fd, from, tfd, to));
}

int
unlinkat(int fd, const char *path, int flags)
{

	REAL(unlinkat);
	fi_trace("unlinkat", fd, path);
	if (fi_step())
		return (-1);
	return (real_unlinkat(fd, path, flags));
}

void
fi_arm(enum fi_mode mode, uint64_t at, int arg)
{

	atomic_store(&fi.calls, 0);
	fi.at = at;
	fi.arg = arg;
	fi.mode = mode;
}

uint64_t
fi_count(void)
{

	return (atomic_load(&fi.calls));
}

/* Log every write and sync, with its data, to fd (crash-state images). */
void
fi_log(int fd)
{

	fi.logfd = fd;
}

/* Mark in the log that the commit numbered k has returned. */
void
fi_mark(uint64_t k)
{
	struct fi_rec r;

	if (fi.logfd < 0)
		return;
	memset(&r, 0, sizeof(r));
	r.fr_op = FI_OP_MARK;
	r.fr_off = k;
	REAL(write);
	(void)real_write(fi.logfd, &r, sizeof(r));
}

#ifdef FI_PRELOAD
/*
 * Preloaded only (a test program may interpose it itself): trace each
 * verify of a data file, so that an order of verify and renames shows.
 */
int	mdb_env_verify_fd(int, unsigned int, unsigned int, void *);

int
mdb_env_verify_fd(int fd, unsigned int psize, unsigned int flags,
    void *rep)
{
	static int (*real_verify)(int, unsigned int, unsigned int, void *);

	if (real_verify == NULL)
		real_verify = dlsym(RTLD_NEXT, "mdb_env_verify_fd");
	fi_trace("verify", fd, NULL);
	return (real_verify(fd, psize, flags, rep));
}

/* Preloaded only: trace the rights a program limits a descriptor to. */
int
cap_rights_limit(int fd, const cap_rights_t *rights)
{
	static int (*real_limit)(int, const cap_rights_t *);
	char word[96];

	if (real_limit == NULL)
		real_limit = dlsym(RTLD_NEXT, "cap_rights_limit");
	snprintf(word, sizeof(word), "%#jx:%#jx",
	    (uintmax_t)rights->cr_rights[0], (uintmax_t)rights->cr_rights[1]);
	fi_trace("rights", fd, word);
	return (real_limit(fd, rights));
}

static void
fi_count_out(void)
{
	char line[32];
	int n;

	n = snprintf(line, sizeof(line), "%ju\n", (uintmax_t)fi_count());
	REAL(write);
	if (n > 0)
		(void)real_write(fi.countfd, line, (size_t)n);
}

/* Preloaded: the knobs come from MAPSTATE_FI (mapstate_fi.h). */
static void __attribute__((constructor))
fi_preload(void)
{
	const char *e;
	char *end;
	unsigned long long a, b;

	if ((e = getenv("MAPSTATE_FI")) == NULL)
		return;
	if (strncmp(e, "count:", 6) == 0) {
		fi.countfd = (int)strtol(e + 6, &end, 10);
		fi_arm(FI_COUNT, 0, 0);
		(void)atexit(fi_count_out);
	} else if (strncmp(e, "trace:", 6) == 0)
		fi.tracefd = (int)strtol(e + 6, &end, 10);
	else if (strncmp(e, "crash:", 6) == 0) {
		a = strtoull(e + 6, &end, 10);
		fi_arm(FI_CRASH, a, 0);
	} else if (strncmp(e, "fail:", 5) == 0) {
		a = strtoull(e + 5, &end, 10);
		b = *end == ':' ? strtoull(end + 1, &end, 10) : EIO;
		fi_arm(FI_FAIL, a, (int)b);
	} else if (strncmp(e, "torn:", 5) == 0) {
		a = strtoull(e + 5, &end, 10);
		b = *end == ':' ? strtoull(end + 1, &end, 10) : 0;
		fi_arm(FI_TORN, a, (int)b);
	}
}
#endif
