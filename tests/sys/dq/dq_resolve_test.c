/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * RESOLVE (stage 1c-i): every name an attached process resolves is posted
 * before the lookup runs, with the operation, the class (the requester's
 * own path, a path for a kernel consumer, a kernel-origin lookup) and the
 * path(s); the controller answers PASS or an errno.  The oracle for PASS
 * is the same sequence of calls run unattached: results must be equal.
 * Then the wait rules: errno answers, the allow-list, deadlines, a dead
 * controller, signals (first consultation restarts, rename never does),
 * the path-swap race, queue depth, and I5 (what an attached process may
 * not become).
 */

#include <sys/param.h>
#include <sys/extattr.h>
#include <sys/imgact_binmisc.h>
#include <sys/ioctl.h>
#include <sys/jail.h>
#include <sys/ktrace.h>
#include <sys/linker.h>
#include <sys/mdioctl.h>
#include <sys/mount.h>
#include <sys/procctl.h>
#include <sys/procdesc.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <sys/ucred.h>

#include <ufs/ufs/extattr.h>
#include <ufs/ufs/quota.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <jail.h>
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "dqt.h"

/*
 * The families.  Each step is one call on a tagged path, run first
 * unattached (the oracle, in directory "oracle") and then attached (in
 * "attached"); the results must agree and the attached run must post the
 * listed event.
 */
enum step {
	S_OPEN, S_OPENAT, S_STAT, S_LSTAT, S_ACCESS, S_SYMLINK, S_READLINK,
	S_MKDIR, S_RMDIR, S_LINK, S_RENAME, S_UNLINK, S_TRUNCATE, S_CHMOD,
	S_CHOWN, S_UTIMES, S_MKFIFO, S_MKNOD, S_CHDIR, S_CHROOT, S_EXEC,
	S_INTERP, S_KTRACE, S_KLDLOAD, S_BIND, S_CONNECT, S_SENDTO, S_NSTEPS
};

struct expect {
	const char	*tag;		/* in the event's path or path2 */
	uint32_t	 op;
	uint32_t	 cls;
	bool		 pending;	/* kernel half not yet in (1c-i notes) */
};

static const struct expect expects[S_NSTEPS] = {
	[S_OPEN] = { "rt-open", DQ_ROP_OPEN, DQ_RCLASS_USER, false },
	[S_OPENAT] = { "rt-openat", DQ_ROP_OPEN, DQ_RCLASS_USER, false },
	[S_STAT] = { "rt-open", DQ_ROP_STAT, DQ_RCLASS_USER, false },
	[S_LSTAT] = { "rt-lstat", DQ_ROP_STAT, DQ_RCLASS_USER, false },
	[S_ACCESS] = { "rt-open", DQ_ROP_ACCESS, DQ_RCLASS_USER, false },
	[S_SYMLINK] = { "rt-symlink", DQ_ROP_SYMLINK, DQ_RCLASS_USER, false },
	[S_READLINK] = { "rt-symlink", DQ_ROP_READLINK, DQ_RCLASS_USER, false },
	[S_MKDIR] = { "rt-mkdir", DQ_ROP_MKDIR, DQ_RCLASS_USER, false },
	[S_RMDIR] = { "rt-mkdir", DQ_ROP_RMDIR, DQ_RCLASS_USER, false },
	[S_LINK] = { "rt-link", DQ_ROP_LINK, DQ_RCLASS_USER, false },
	[S_RENAME] = { "rt-renamed", DQ_ROP_RENAME, DQ_RCLASS_USER, false },
	[S_UNLINK] = { "rt-renamed", DQ_ROP_UNLINK, DQ_RCLASS_USER, false },
	[S_TRUNCATE] = { "rt-open", DQ_ROP_TRUNCATE, DQ_RCLASS_USER, false },
	[S_CHMOD] = { "rt-open", DQ_ROP_SETATTR, DQ_RCLASS_USER, false },
	[S_CHOWN] = { "rt-open", DQ_ROP_SETATTR, DQ_RCLASS_USER, false },
	[S_UTIMES] = { "rt-open", DQ_ROP_SETATTR, DQ_RCLASS_USER, false },
	[S_MKFIFO] = { "rt-fifo", DQ_ROP_MKFIFO, DQ_RCLASS_USER, false },
	[S_MKNOD] = { "rt-mknod", DQ_ROP_MKNOD, DQ_RCLASS_USER, false },
	[S_CHDIR] = { "rt-cdir", DQ_ROP_CHDIR, DQ_RCLASS_USER, false },
	[S_CHROOT] = { "rt-croot", DQ_ROP_CHROOT, DQ_RCLASS_USER, false },
	[S_EXEC] = { "rt-script", DQ_ROP_EXEC, DQ_RCLASS_USER, false },
	[S_INTERP] = { "/bin/sh", DQ_ROP_EXEC_INTERP, DQ_RCLASS_KERNEL, false },
	[S_KTRACE] = { "rt-ktrace", DQ_ROP_INTERNAL, DQ_RCLASS_KCONSUMER,
	    false },
	[S_KLDLOAD] = { "rt-kld.ko", DQ_ROP_INTERNAL, DQ_RCLASS_KCONSUMER,
	    false },
	[S_BIND] = { "rt-sock", DQ_ROP_BIND, DQ_RCLASS_USER, false },
	[S_CONNECT] = { "rt-sock", DQ_ROP_CONNECT, DQ_RCLASS_USER, false },
	[S_SENDTO] = { "rt-dsock", DQ_ROP_CONNECT, DQ_RCLASS_USER, false },
};

struct fam_res {
	long		 rv[S_NSTEPS];
	int		 err[S_NSTEPS];
	ino_t		 sh_ino;	/* stat("/bin/sh") through the lookup */
};

#define	STEP(r, s, call) do {						\
	errno = 0;							\
	(r)->rv[s] = (long)(call);					\
	(r)->err[s] = (r)->rv[s] == -1 ? errno : 0;			\
} while (0)

/* Run an image in a child and return its exit status (or -1). */
static long
run_image(const char *path, char *const argv[])
{
	pid_t pid;
	int status;

	pid = fork();
	if (pid == -1)
		return (-1);
	if (pid == 0) {
		execv(path, argv);
		_exit(126);
	}
	if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status))
		return (-1);
	return (WEXITSTATUS(status));
}

static long
chroot_child(const char *dir)
{
	pid_t pid;
	int status;

	pid = fork();
	if (pid == -1)
		return (-1);
	if (pid == 0)
		_exit(chroot(dir) == 0 ? 0 : errno);
	if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status))
		return (-1);
	return (WEXITSTATUS(status));
}

static void
child_families(void *arg, void *result)
{
	const char *dir = arg;
	struct fam_res *r = result;
	struct sockaddr_un sun;
	struct stat sb;
	char buf[64], *const shargv[] = { __DECONST(char *, "rt-script"),
	    NULL };
	int fd, s, s2;

	if (chdir(dir) != 0)
		_exit(4);
	/* Descriptor numbers differ between the runs: 0 or -1. */
	STEP(r, S_OPEN, (fd = open("rt-open", O_CREAT | O_RDWR, 0644)) == -1 ?
	    -1 : 0);
	if (fd != -1)
		(void)close(fd);
	STEP(r, S_OPENAT, (fd = openat(AT_FDCWD, "rt-openat",
	    O_CREAT | O_WRONLY, 0644)) == -1 ? -1 : 0);
	if (fd != -1)
		(void)close(fd);
	STEP(r, S_STAT, stat("rt-open", &sb));
	STEP(r, S_LSTAT, lstat("rt-lstat-missing", &sb));
	STEP(r, S_ACCESS, access("rt-open", R_OK));
	STEP(r, S_SYMLINK, symlink("rt-open", "rt-symlink"));
	STEP(r, S_READLINK, readlink("rt-symlink", buf, sizeof(buf)));
	STEP(r, S_MKDIR, mkdir("rt-mkdir", 0755));
	STEP(r, S_RMDIR, rmdir("rt-mkdir"));
	STEP(r, S_LINK, link("rt-open", "rt-link"));
	STEP(r, S_RENAME, rename("rt-link", "rt-renamed"));
	STEP(r, S_UNLINK, unlink("rt-renamed"));
	STEP(r, S_TRUNCATE, truncate("rt-open", 10));
	STEP(r, S_CHMOD, chmod("rt-open", 0600));
	STEP(r, S_CHOWN, chown("rt-open", 0, 0));
	STEP(r, S_UTIMES, utimes("rt-open", NULL));
	STEP(r, S_MKFIFO, mkfifo("rt-fifo", 0644));
	STEP(r, S_MKNOD, mknod("rt-mknod", S_IFCHR | 0600, 0));
	(void)mkdir("rt-cdir", 0755);
	STEP(r, S_CHDIR, chdir("rt-cdir"));
	(void)chdir("..");
	(void)mkdir("rt-croot", 0755);
	STEP(r, S_CHROOT, chroot_child("rt-croot"));
	fd = open("rt-script", O_CREAT | O_TRUNC | O_WRONLY, 0755);
	if (fd != -1) {
		(void)write(fd, "#!/bin/sh\nexit 5\n", 17);
		(void)close(fd);
	}
	STEP(r, S_EXEC, run_image("./rt-script", shargv));
	r->rv[S_INTERP] = r->rv[S_EXEC];	/* the same exec */
	STEP(r, S_KTRACE, ktrace("rt-ktrace", KTROP_SET, KTRFAC_SYSCALL,
	    getpid()));
	if (r->rv[S_KTRACE] == 0)
		(void)ktrace(NULL, KTROP_CLEARFILE, 0, 0);
	STEP(r, S_KLDLOAD, kldload("./rt-kld.ko"));
	memset(&sun, 0, sizeof(sun));
	sun.sun_family = AF_UNIX;
	(void)strlcpy(sun.sun_path, "rt-sock", sizeof(sun.sun_path));
	sun.sun_len = SUN_LEN(&sun);
	s = socket(AF_UNIX, SOCK_STREAM, 0);
	STEP(r, S_BIND, bind(s, (struct sockaddr *)&sun, sun.sun_len));
	(void)listen(s, 1);
	s2 = socket(AF_UNIX, SOCK_STREAM, 0);
	STEP(r, S_CONNECT, connect(s2, (struct sockaddr *)&sun, sun.sun_len));
	(void)close(s2);
	(void)close(s);
	s = socket(AF_UNIX, SOCK_DGRAM, 0);
	(void)strlcpy(sun.sun_path, "rt-dsock", sizeof(sun.sun_path));
	sun.sun_len = SUN_LEN(&sun);
	STEP(r, S_SENDTO, sendto(s, "x", 1, 0, (struct sockaddr *)&sun,
	    sun.sun_len));
	(void)close(s);
	r->sh_ino = stat("/bin/sh", &sb) == 0 ? sb.st_ino : 0;
}

static void
child_plain(void *arg, void *result)
{

	child_families(arg, result);
}

ATF_TC(families);
ATF_TC_HEAD(families, tc)
{
	atf_tc_set_md_var(tc, "descr", "each path-taking syscall family posts "
	    "one RESOLVE with its op, class and path (rename and link carry "
	    "both paths; exec's #! interpreter is class 3; ktrace and a "
	    "kldload path are class 2) and, answered PASS, returns what the "
	    "unattached run returns (fast-path lookups declined, results "
	    "unchanged)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(families, tc)
{
	struct dqt_resolve_seen rs;
	struct dqt_ctl c;
	struct dqt_achild ch;
	struct fam_res o, a;
	struct dq_stats2 st;
	struct stat sb;
	int i, k;

	ATF_REQUIRE_EQ(0, mkdir("oracle", 0755));
	ATF_REQUIRE_EQ(0, mkdir("attached", 0755));
	memset(&o, 0, sizeof(o));
	dqt_run_child(child_plain, __DECONST(void *, "oracle"), &o, sizeof(o));

	dqt_init(&c);
	dqt_attach_spawn(&c, &ch, child_families,
	    __DECONST(void *, "attached"));
	memset(&a, 0, sizeof(a));
	dqt_attach_collect(&ch, &a, sizeof(a));
	for (k = 0; k < S_NSTEPS; k++) {
		ATF_CHECK_EQ_MSG(o.rv[k], a.rv[k], "step %d (%s): rv attached "
		    "%ld unattached %ld", k, expects[k].tag, a.rv[k], o.rv[k]);
		ATF_CHECK_EQ_MSG(o.err[k], a.err[k], "step %d (%s): errno "
		    "attached %d unattached %d", k, expects[k].tag, a.err[k],
		    o.err[k]);
		i = dqt_find_resolve(&c, expects[k].tag, expects[k].op, 0);
		if (i == -1 && expects[k].pending) {
			fprintf(stderr, "step %d (%s): not consulted yet "
			    "(kernel half pending)\n", k, expects[k].tag);
			continue;
		}
		ATF_CHECK_MSG(i != -1, "step %d (%s): no RESOLVE of op %u", k,
		    expects[k].tag, expects[k].op);
		if (i == -1)
			continue;
		dqt_resolve_at(&c, i, &rs);
		ATF_CHECK_EQ_MSG(expects[k].cls, rs.cls,
		    "step %d (%s): class %u", k, expects[k].tag, rs.cls);
		if (expects[k].cls == DQ_RCLASS_USER)
			ATF_CHECK((rs.rflags & DQ_RF_USER) != 0);
		else
			ATF_CHECK((rs.rflags & DQ_RF_USER) == 0);
		if (expects[k].cls == DQ_RCLASS_KCONSUMER)
			ATF_CHECK((rs.rflags & DQ_RF_KCONSUMER) != 0);
	}
	/* RENAME and LINK carry both paths in one event. */
	i = dqt_find_resolve(&c, "rt-link", DQ_ROP_RENAME, 0);
	if (i != -1) {
		dqt_lock(&c);
		ATF_CHECK(strstr(c.rs[i].path, "rt-link") != NULL);
		ATF_CHECK(strstr(c.rs[i].path2, "rt-renamed") != NULL);
		dqt_unlock(&c);
	}
	ATF_CHECK_EQ(1, dqt_count_resolve(&c, "rt-renamed", DQ_ROP_RENAME));
	i = dqt_find_resolve(&c, "rt-link", DQ_ROP_LINK, 0);
	if (i != -1) {
		dqt_lock(&c);
		ATF_CHECK(strstr(c.rs[i].path, "rt-open") != NULL);
		ATF_CHECK(strstr(c.rs[i].path2, "rt-link") != NULL);
		dqt_unlock(&c);
	}
	/* Lookups resolve to the same objects. */
	ATF_REQUIRE_EQ(0, stat("/bin/sh", &sb));
	ATF_CHECK_EQ(sb.st_ino, a.sh_ino);
	dqt_stats2(&c, &st);
	ATF_CHECK_EQ(0, st.ds2_resolve_unmarked);
	ATF_CHECK_EQ(0, st.ds2_resolve_failclosed);
	ATF_CHECK(st.ds2_resolve_kernel >= 2);
	dqt_fini(&c);
}

struct one_res {
	struct dqt_rr	 r[4];
	long		 elapsed_ms;
};

static long
ms_since(const struct timespec *t0)
{
	struct timespec t1;

	(void)clock_gettime(CLOCK_MONOTONIC, &t1);
	return ((t1.tv_sec - t0->tv_sec) * 1000 +
	    (t1.tv_nsec - t0->tv_nsec) / 1000000);
}

static void
child_deny(void *arg __unused, void *result)
{
	struct one_res *r = result;
	struct stat sb;
	int fd;

	fd = open("rt-deny", O_CREAT | O_RDWR, 0644);
	r->r[0].rv = fd;
	r->r[0].err = fd == -1 ? errno : 0;
	r->r[1].rv = stat("rt-deny", &sb);
	r->r[1].err = r->r[1].rv == -1 ? errno : 0;
	r->r[2].rv = stat("rt-other", &sb);
	r->r[2].err = r->r[2].rv == -1 ? errno : 0;
}

ATF_TC(errno_answers);
ATF_TC_HEAD(errno_answers, tc)
{
	atf_tc_set_md_var(tc, "descr", "an errno answer is the syscall's "
	    "result and the real namespace is untouched (O_CREAT created "
	    "nothing); an errno outside the RESOLVE allow-list arrives as EIO "
	    "and counts in ds2_bad_replies; a PASS reply of the wrong size "
	    "or kind is EINVAL to the controller");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(errno_answers, tc)
{
	struct dqt_ctl c;
	struct dqt_achild ch;
	struct one_res r;
	struct dq_stats2 st;

	dqt_init(&c);
	dqt_resolve_fail(&c, "rt-deny", EACCES);
	dqt_attach_spawn(&c, &ch, child_deny, NULL);
	memset(&r, 0, sizeof(r));
	dqt_attach_collect(&ch, &r, sizeof(r));
	ATF_CHECK_EQ(EACCES, r.r[0].err);
	ATF_CHECK_EQ(EACCES, r.r[1].err);
	ATF_CHECK_EQ(ENOENT, r.r[2].err);
	ATF_CHECK_EQ(-1, access("rt-deny", F_OK));

	dqt_resolve_fail(&c, NULL, EPIPE);	/* not on the list */
	dqt_attach_spawn(&c, &ch, child_deny, NULL);
	memset(&r, 0, sizeof(r));
	dqt_attach_collect(&ch, &r, sizeof(r));
	ATF_CHECK_EQ(EIO, r.r[0].err);
	ATF_CHECK_EQ(EIO, r.r[1].err);
	ATF_CHECK_EQ(ENOENT, r.r[2].err);
	dqt_stats2(&c, &st);
	/* The two lookups of rt-deny, each answered EPIPE: two bad replies. */
	ATF_CHECK_EQ_MSG(2, st.ds2_bad_replies, "ds2_bad_replies %ju",
	    (uintmax_t)st.ds2_bad_replies);
	dqt_fini(&c);
}

ATF_TC(reply_validation);
ATF_TC_HEAD(reply_validation, tc)
{
	atf_tc_set_md_var(tc, "descr", "a RESOLVE reply other than an errno "
	    "with no body or exactly PASS (another kind, a padded PASS, a body "
	    "with an errno, a post-operation block) is EINVAL and the event "
	    "stays in flight; an FD answer with a post-operation block mints "
	    "nothing");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(reply_validation, tc)
{
	struct dqt_ctl c;
	struct dqt_achild ch;
	struct one_res r;
	struct dq_resolve_reply rr;
	struct {
		struct dq_resolve_reply	rr;
		struct dq_resolve_mint	rm;
	} fdr;
	struct dq_postop_attr pa;
	struct dq_stats st0, st1;
	char big[16];
	uint64_t id, oid;

	dqt_init(&c);
	dqt_resolve_hold(&c, "rt-deny", 0);
	dqt_attach_spawn(&c, &ch, child_deny, NULL);
	ATF_REQUIRE(dqt_wait_held(&c, 1, DQT_WAIT_MS));
	id = dqt_held_id(&c, 0);
	dqt_lock(&c);
	ATF_CHECK_EQ(DQ_OP_RESOLVE, c.held[0].op);
	dqt_unlock(&c);
	memset(&rr, 0, sizeof(rr));
	rr.drr_kind = DQ_RESOLVE_FD;	/* 1c-iii */
	errno = 0;
	ATF_CHECK_EQ(-1, dq_reply(c.q, id, 0, &rr, sizeof(rr)));
	ATF_CHECK_EQ(EINVAL, errno);
	rr.drr_kind = DQ_RESOLVE_PASS;
	rr.drr_flags = 0x2;	/* not a DQ_RR_F_* (was drr_pad0) */
	errno = 0;
	ATF_CHECK_EQ(-1, dq_reply(c.q, id, 0, &rr, sizeof(rr)));
	ATF_CHECK_EQ(EINVAL, errno);
	memset(big, 0, sizeof(big));
	((struct dq_resolve_reply *)(void *)big)->drr_kind = DQ_RESOLVE_PASS;
	errno = 0;
	ATF_CHECK_EQ(-1, dq_reply(c.q, id, 0, big, sizeof(big)));
	ATF_CHECK_EQ(EINVAL, errno);
	errno = 0;
	ATF_CHECK_EQ(-1, dq_reply(c.q, id, EACCES, &rr, sizeof(rr)));
	ATF_CHECK_EQ(EINVAL, errno);
	errno = 0;
	ATF_CHECK_EQ(-1, dq_reply(c.q, id, 0, NULL, 0));
	ATF_CHECK_EQ(EINVAL, errno);
	/*
	 * A RESOLVE has no post-operation block.  A PASS with one is EINVAL,
	 * and so is an FD answer with one, refused before the mint: no id is
	 * written and no object is made.
	 */
	memset(&pa, 0, sizeof(pa));
	memset(&rr, 0, sizeof(rr));
	rr.drr_kind = DQ_RESOLVE_PASS;
	errno = 0;
	ATF_CHECK_EQ(-1, dq_reply_postop(c.q, id, &rr, sizeof(rr), &pa));
	ATF_CHECK_EQ(EINVAL, errno);
	memset(&fdr, 0, sizeof(fdr));
	fdr.rr.drr_kind = DQ_RESOLVE_FD;
	fdr.rm.drm_kind = DQ_KIND_FILE;
	fdr.rm.drm_ident.di_mode = S_IFREG | 0644;
	dq_policy_default(&fdr.rm.drm_policy);
	oid = UINT64_MAX;
	fdr.rm.drm_objectp = &oid;
	dqt_stats(&c, &st0);
	errno = 0;
	ATF_CHECK_EQ(-1, dq_reply_postop(c.q, id, &fdr, sizeof(fdr), &pa));
	ATF_CHECK_EQ(EINVAL, errno);
	ATF_CHECK_EQ(UINT64_MAX, oid);
	dqt_stats(&c, &st1);
	ATF_CHECK_EQ(st0.ds_objects_total, st1.ds_objects_total);
	/* Still in flight: answer it, then let the rest through. */
	dqt_resolve_hold(&c, "", 0);
	ATF_CHECK_EQ(0, dq_reply_resolve_errno(c.q, id, EROFS));
	memset(&r, 0, sizeof(r));
	dqt_attach_collect(&ch, &r, sizeof(r));
	ATF_CHECK_EQ(EROFS, r.r[0].err);
	dqt_fini(&c);
}

#define	DEFAULT_DEADLINE	"kern.dq.default_deadline_ms"

static void
child_hold_stat(void *arg, void *result)
{
	const char *path = arg;
	struct one_res *r = result;
	struct timespec t0;
	struct stat sb;

	(void)clock_gettime(CLOCK_MONOTONIC, &t0);
	r->r[0].rv = stat(path, &sb);
	r->r[0].err = r->r[0].rv == -1 ? errno : 0;
	r->elapsed_ms = ms_since(&t0);
	/* After a failure: the real namespace stays out of reach. */
	r->r[1].rv = stat("/bin/sh", &sb);
	r->r[1].err = r->r[1].rv == -1 ? errno : 0;
	r->r[2].rv = open("/etc/passwd", O_RDONLY);
	r->r[2].err = r->r[2].rv == -1 ? errno : 0;
}

ATF_TC_WITH_CLEANUP(deadline_eio);
ATF_TC_HEAD(deadline_eio, tc)
{
	atf_tc_set_md_var(tc, "descr", "an unanswered user-origin RESOLVE "
	    "fails with EIO at kern.dq.default_deadline_ms and an INTERRUPT "
	    "names it; the next lookups are consulted again");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(deadline_eio, tc)
{
	struct dqt_ctl c;
	struct dqt_achild ch;
	struct one_res r;

	dqt_sysctl_save_set_uint(DEFAULT_DEADLINE, 500);

	dqt_init(&c);
	dqt_resolve_hold(&c, "rt-hold", 0);
	dqt_attach_spawn(&c, &ch, child_hold_stat,
	    __DECONST(void *, "rt-hold"));
	memset(&r, 0, sizeof(r));
	dqt_attach_collect(&ch, &r, sizeof(r));
	ATF_CHECK_EQ(EIO, r.r[0].err);
	ATF_CHECK_MSG(r.elapsed_ms >= 400 && r.elapsed_ms < 5000,
	    "waited %ld ms", r.elapsed_ms);
	ATF_CHECK_EQ(0, r.r[1].rv);
	ATF_REQUIRE(dqt_wait_held(&c, 1, DQT_WAIT_MS));
	ATF_CHECK(dqt_wait_interrupts(&c, 1, DQT_WAIT_MS));
	dqt_lock(&c);
	ATF_CHECK_EQ(c.held[0].id, c.interrupted[0]);
	dqt_unlock(&c);
	dqt_fini(&c);
}
ATF_TC_CLEANUP(deadline_eio, tc)
{

	(void)dqt_sysctl_restore(DEFAULT_DEADLINE);
}

ATF_TC(controller_exit_fails_closed);
ATF_TC_HEAD(controller_exit_fails_closed, tc)
{
	atf_tc_set_md_var(tc, "descr", "when the controller's queue closes, "
	    "the waiting lookup fails with EIO and every later lookup of the "
	    "attached process fails with EIO: the real namespace is never "
	    "reached without a controller");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(controller_exit_fails_closed, tc)
{
	struct dqt_ctl c;
	struct dqt_achild ch;
	struct one_res r;

	dqt_init(&c);
	dqt_resolve_hold(&c, "rt-exit", 0);
	dqt_attach_spawn(&c, &ch, child_hold_stat,
	    __DECONST(void *, "rt-exit"));
	ATF_REQUIRE(dqt_wait_held(&c, 1, DQT_WAIT_MS));
	dqt_close_queue(&c);
	memset(&r, 0, sizeof(r));
	dqt_attach_collect(&ch, &r, sizeof(r));
	ATF_CHECK_EQ(EIO, r.r[0].err);
	ATF_CHECK_EQ(EIO, r.r[1].err);
	ATF_CHECK_EQ(EIO, r.r[2].err);
	dqt_fini(&c);
}

static char swapbuf[32];

static void
on_usr1(int sig __unused)
{

	/* The bytes a restarted lookup copies in again. */
	memcpy(swapbuf, "rt-swap-B", sizeof("rt-swap-B"));
}

struct sig_arg {
	int		 restart;	/* SA_RESTART */
	int		 rename;	/* rename rt-ren-a rt-ren-b */
	int		 mkdir;		/* mkdir rt-mkd */
	int		 swap;		/* stat(swapbuf) */
};

static void
child_signal(void *arg, void *result)
{
	struct sig_arg *a = arg;
	struct one_res *r = result;
	struct sigaction sa;
	struct stat sb;

	memset(&sa, 0, sizeof(sa));
	/* Caught: the handler only matters to the swap case. */
	sa.sa_handler = on_usr1;
	sa.sa_flags = a->restart ? SA_RESTART : 0;
	(void)sigaction(SIGUSR1, &sa, NULL);
	memcpy(swapbuf, "rt-swap-A", sizeof("rt-swap-A"));
	if (a->rename)
		r->r[0].rv = rename("rt-ren-a", "rt-ren-b");
	else if (a->mkdir)
		r->r[0].rv = mkdir("rt-mkd", 0755);
	else if (a->swap)
		r->r[0].rv = stat(swapbuf, &sb);
	else
		r->r[0].rv = stat("rt-sig", &sb);
	r->r[0].err = r->r[0].rv == -1 ? errno : 0;
}

/*
 * Hold the first event matching match, release later ones, signal.  The
 * queue is DQ_QF_INTR: its lookups end on a signal (an NFS intr mount).
 */
static void
signal_during(struct dqt_ctl *c, struct dqt_achild *ch, struct sig_arg *a,
    const char *match, struct one_res *r)
    __requires_unlocked(c->mtx)
{

	ATF_REQUIRE_EQ(0, dq_queue_set_flags(c->q, DQ_QF_INTR, 0, NULL));
	dqt_resolve_hold(c, match, 0);
	dqt_attach_spawn(c, ch, child_signal, a);
	ATF_REQUIRE(dqt_wait_held(c, 1, DQT_WAIT_MS));
	dqt_resolve_hold(c, "", 0);
	ATF_REQUIRE_EQ(0, pdkill(ch->pd, SIGUSR1));
	memset(r, 0, sizeof(*r));
	dqt_attach_collect(ch, r, sizeof(*r));
	ATF_CHECK(dqt_wait_interrupts(c, 1, DQT_WAIT_MS));
	dqt_lock(c);
	ATF_CHECK_EQ(c->held[0].id, c->interrupted[0]);
	dqt_unlock(c);
}

/*
 * The default (D192): the held lookup is signalled, then answered PASS
 * after 300 ms; the call completes with that answer, one event, no
 * INTERRUPT.
 */
static void
signal_unintr(struct dqt_ctl *c, struct dqt_achild *ch, struct sig_arg *a,
    const char *match, struct one_res *r)
    __requires_unlocked(c->mtx)
{
	uint64_t id;

	dqt_resolve_hold(c, match, 0);
	dqt_attach_spawn(c, ch, child_signal, a);
	ATF_REQUIRE(dqt_wait_held(c, 1, DQT_WAIT_MS));
	dqt_resolve_hold(c, "", 0);
	ATF_REQUIRE_EQ(0, pdkill(ch->pd, SIGUSR1));
	dqt_msleep(300);
	dqt_lock(c);
	ATF_CHECK_EQ(0, c->ninterrupted);
	id = c->held[0].id;
	dqt_unlock(c);
	ATF_REQUIRE_EQ(0, dq_reply_resolve_pass(c->q, id));
	memset(r, 0, sizeof(*r));
	dqt_attach_collect(ch, r, sizeof(*r));
	dqt_lock(c);
	ATF_CHECK_EQ(0, c->ninterrupted);
	dqt_unlock(c);
}

ATF_TC(signal_lookup_uninterruptible);
ATF_TC_HEAD(signal_lookup_uninterruptible, tc)
{
	atf_tc_set_md_var(tc, "descr", "a caught signal, with or without "
	    "SA_RESTART, during a lookup's consultation does not end it: the "
	    "call completes with the controller's answer, as a local file "
	    "system's lookup (D192)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(signal_lookup_uninterruptible, tc)
{
	struct dqt_ctl c;
	struct dqt_achild ch;
	struct sig_arg a;
	struct one_res r;
	int fd;

	memset(&a, 0, sizeof(a));
	for (a.restart = 0; a.restart <= 1; a.restart++) {
		dqt_init(&c);
		signal_unintr(&c, &ch, &a, "rt-sig", &r);
		ATF_CHECK_EQ(ENOENT, r.r[0].err);	/* PASSed, once */
		ATF_CHECK_EQ(1, dqt_count_resolve(&c, "rt-sig", DQ_ROP_STAT));
		dqt_fini(&c);
	}

	fd = open("rt-ren-a", O_CREAT | O_WRONLY, 0644);
	ATF_REQUIRE(fd != -1);
	(void)close(fd);
	dqt_init(&c);
	a.restart = 0;
	a.rename = 1;
	signal_unintr(&c, &ch, &a, "rt-ren", &r);
	ATF_CHECK_EQ_MSG(0, r.r[0].rv, "rename: %s", strerror(r.r[0].err));
	ATF_CHECK_EQ(-1, access("rt-ren-a", F_OK));
	ATF_CHECK_EQ(0, access("rt-ren-b", F_OK));
	dqt_fini(&c);
	(void)unlink("rt-ren-b");
}

ATF_TC(signal_lookup_intr);
ATF_TC_HEAD(signal_lookup_intr, tc)
{
	atf_tc_set_md_var(tc, "descr", "DQ_QF_INTR: a caught signal during a "
	    "lookup's first consultation: with SA_RESTART the syscall restarts "
	    "and posts again (the abandoned event gets INTERRUPT), without it "
	    "EINTR; rename never restarts (EINTR, nothing renamed)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(signal_lookup_intr, tc)
{
	struct dqt_ctl c;
	struct dqt_achild ch;
	struct sig_arg a;
	struct one_res r;
	int fd;

	dqt_init(&c);
	memset(&a, 0, sizeof(a));
	a.restart = 1;
	signal_during(&c, &ch, &a, "rt-sig", &r);
	ATF_CHECK_EQ(ENOENT, r.r[0].err);	/* restarted and PASSed */
	ATF_CHECK_EQ(2, dqt_count_resolve(&c, "rt-sig", DQ_ROP_STAT));
	dqt_fini(&c);

	dqt_init(&c);
	a.restart = 0;
	signal_during(&c, &ch, &a, "rt-sig", &r);
	ATF_CHECK_EQ(EINTR, r.r[0].err);
	ATF_CHECK_EQ(1, dqt_count_resolve(&c, "rt-sig", DQ_ROP_STAT));
	dqt_fini(&c);

	fd = open("rt-ren-a", O_CREAT | O_WRONLY, 0644);
	ATF_REQUIRE(fd != -1);
	(void)close(fd);
	dqt_init(&c);
	a.restart = 1;
	a.rename = 1;
	signal_during(&c, &ch, &a, "rt-ren", &r);
	ATF_CHECK_EQ(-1, r.r[0].rv);
	ATF_CHECK_EQ(EINTR, r.r[0].err);
	ATF_CHECK_EQ(1, dqt_count_resolve(&c, "rt-ren-b", DQ_ROP_RENAME));
	ATF_CHECK_EQ(0, access("rt-ren-a", F_OK));
	ATF_CHECK_EQ(-1, access("rt-ren-b", F_OK));
	dqt_fini(&c);
}

/*
 * DQ_QF_INTR is not exempt from the rule that a mutation the controller
 * received is never restarted by the kernel (owner, 2026-11-23).  mkdir
 * may restart from its first consultation while the event is undelivered;
 * once the controller has it, a signal ends the call with EINTR whatever
 * SA_RESTART says.  A kernel that restarts it posts the MKDIR again.
 */
ATF_TC(signal_mutation_intr);
ATF_TC_HEAD(signal_mutation_intr, tc)
{
	atf_tc_set_md_var(tc, "descr", "DQ_QF_INTR: an SA_RESTART signal "
	    "while the controller holds a received mkdir consultation ends "
	    "the call with EINTR; it is not restarted, so the controller "
	    "sees one MKDIR and nothing is made (owner, 2026-11-23)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(signal_mutation_intr, tc)
{
	struct dqt_ctl c;
	struct dqt_achild ch;
	struct sig_arg a;
	struct one_res r;

	dqt_init(&c);
	memset(&a, 0, sizeof(a));
	a.restart = 1;
	a.mkdir = 1;
	signal_during(&c, &ch, &a, "rt-mkd", &r);
	ATF_CHECK_EQ_MSG(-1, r.r[0].rv, "the received mkdir was restarted");
	ATF_CHECK_EQ(EINTR, r.r[0].err);
	ATF_CHECK_EQ(1, dqt_count_resolve(&c, "rt-mkd", DQ_ROP_MKDIR));
	ATF_CHECK_EQ(-1, access("rt-mkd", F_OK));
	dqt_fini(&c);
	(void)rmdir("rt-mkd");
}

/*
 * A sibling single-threading the process to the user boundary is not a
 * signal.  Under DQ_QF_INTR too, a mkdir consultation the controller
 * received waits for its answer there (D404, D193): it is neither
 * restarted nor failed with an EINTR that no signal caused.
 */
struct bnd_arg {
	int		 go[2];
};

static struct one_res *bnd_r;

static void *
bnd_mkdir(void *arg __unused)
{

	DQT_RR(bnd_r->r[0], mkdir("rt-bmk", 0755));
	return (NULL);
}

static void
child_boundary(void *arg, void *result)
{
	struct bnd_arg *a = arg;
	pthread_t thr;
	char ch;

	bnd_r = result;
	if (pthread_create(&thr, NULL, bnd_mkdir, NULL) != 0)
		_exit(70);
	/* The parent has seen the controller hold the MKDIR. */
	if (read(a->go[0], &ch, 1) != 1)
		_exit(71);
	DQT_RR(bnd_r->r[1], execl("/nonexistent/dq_resolve_test",
	    "dq_resolve_test", (char *)NULL));
	(void)pthread_join(thr, NULL);
}

ATF_TC(boundary_mutation_intr);
ATF_TC_HEAD(boundary_mutation_intr, tc)
{
	atf_tc_set_md_var(tc, "descr", "DQ_QF_INTR: a mkdir consultation the "
	    "controller received waits for its answer while a sibling's "
	    "failing execve single-threads the process; the controller sees "
	    "one MKDIR and no INTERRUPT, and mkdir returns its answer");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "60");
}
ATF_TC_BODY(boundary_mutation_intr, tc)
{
	struct dqt_ctl c;
	struct dqt_achild ch;
	struct bnd_arg a;
	struct one_res r;
	int i, n, status;

	ATF_REQUIRE_EQ(0, pipe(a.go));
	dqt_init(&c);
	ATF_REQUIRE_EQ(0, dq_queue_set_flags(c.q, DQ_QF_INTR, 0, NULL));
	dqt_resolve_hold(&c, "rt-bmk", 0);
	dqt_attach_spawn(&c, &ch, child_boundary, &a);
	ATF_REQUIRE(dqt_wait_held(&c, 1, DQT_WAIT_MS));
	ATF_REQUIRE_EQ(1, write(a.go[1], "g", 1));
	/*
	 * A kernel that gives the consultation up never sleeps there: it
	 * fails the mkdir, or restarts it and the second MKDIR is held.
	 */
	ATF_CHECK_MSG(dqt_wait_wmesg(ch.pid, "dqbndy", DQT_WAIT_MS),
	    "the received mkdir did not wait for its answer at the boundary");
	dqt_resolve_hold(&c, "", 0);
	dqt_lock(&c);
	n = c.nheld;
	dqt_unlock(&c);
	for (i = 0; i < n; i++)
		(void)dq_reply_resolve_pass(c.q, dqt_held_id(&c, i));
	memset(&r, 0, sizeof(r));
	status = dqt_attach_wait(&ch, &r, sizeof(r));
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "status %#x", status);
	ATF_CHECK_EQ_MSG(0, r.r[0].rv, "mkdir: %s", strerror(r.r[0].err));
	ATF_CHECK_EQ(-1, r.r[1].rv);
	ATF_CHECK_EQ(ENOENT, r.r[1].err);
	ATF_CHECK_EQ(1, dqt_count_resolve(&c, "rt-bmk", DQ_ROP_MKDIR));
	dqt_lock(&c);
	ATF_CHECK_EQ(0, c.ninterrupted);
	dqt_unlock(&c);
	ATF_CHECK_EQ(0, access("rt-bmk", F_OK));
	(void)close(a.go[0]);
	(void)close(a.go[1]);
	dqt_fini(&c);
	(void)rmdir("rt-bmk");
}

ATF_TC(path_swap_reconsults);
ATF_TC_HEAD(path_swap_reconsults, tc)
{
	atf_tc_set_md_var(tc, "descr", "B1, DQ_QF_INTR: the path buffer "
	    "changes between the first consultation and the restart (a signal "
	    "handler rewrites it): the restart posts a second event with the "
	    "new bytes; the first is never PASSed");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(path_swap_reconsults, tc)
{
	struct dqt_ctl c;
	struct dqt_achild ch;
	struct sig_arg a;
	struct one_res r;
	int i;

	dqt_init(&c);
	memset(&a, 0, sizeof(a));
	a.restart = 1;
	a.swap = 1;
	signal_during(&c, &ch, &a, "rt-swap-A", &r);
	ATF_CHECK_EQ(ENOENT, r.r[0].err);
	ATF_CHECK_EQ(1, dqt_count_resolve(&c, "rt-swap-A", DQ_ROP_STAT));
	i = dqt_find_resolve(&c, "rt-swap-B", DQ_ROP_STAT, 0);
	ATF_CHECK_MSG(i != -1, "the restart did not re-consult the new bytes");
	dqt_fini(&c);
}

struct depth_arg {
	struct dqt_sync	 s;
};

static void
child_depth(void *arg, void *result)
{
	struct depth_arg *a = arg;
	struct one_res *r = result;
	struct stat sb;
	pid_t pid;
	int status;

	pid = fork();
	if (pid == 0)
		_exit(stat("rt-depth-g", &sb) == -1 ? errno : 0);
	/* The grandchild's RESOLVE now fills the queue. */
	if (!dqt_sync_wait(a->s.tochild[0], 4 * DQT_WAIT_MS))
		_exit(5);
	r->r[0].rv = stat("rt-depth-c", &sb);
	r->r[0].err = r->r[0].rv == -1 ? errno : 0;
	(void)waitpid(pid, &status, 0);
	r->r[1].rv = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

/* Wait until the queue's waited posts have waited for a slot n times. */
static bool
full_waits_reach(struct dqt_ctl *c, uint64_t n, int ms)
{
	struct dq_stats2 st;
	int64_t end;

	end = dqt_now_ms() + ms;
	for (;;) {
		dqt_stats2(c, &st);
		if (st.ds2_full_waits >= n)
			return (true);
		if (dqt_now_ms() >= end)
			return (false);
		dqt_msleep(5);
	}
}

ATF_TC(depth_full_waits);
ATF_TC_HEAD(depth_full_waits, tc)
{
	atf_tc_set_md_var(tc, "descr", "a RESOLVE that finds the queue full "
	    "waits for a slot and then posts (D205; it failed EIO at once and "
	    "counted a drop)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(depth_full_waits, tc)
{
	struct dqt_ctl c;
	struct dqt_achild ch;
	struct depth_arg a;
	struct one_res r;
	struct dq_stats st;

	dqt_init(&c);
	ATF_REQUIRE_EQ(0, dq_set_queue_depth(c.q, 1));
	dqt_sync_init(&a.s);
	dqt_pause(&c);
	dqt_attach_spawn(&c, &ch, child_depth, &a);
	ATF_REQUIRE(dqt_wait_stats(&c, dqt_pred_current, 1, DQT_WAIT_MS));
	dqt_sync_post(a.s.tochild[1]);
	/* The child's own lookup waits for the slot. */
	ATF_CHECK(full_waits_reach(&c, 1, DQT_WAIT_MS));
	dqt_resume(&c);
	memset(&r, 0, sizeof(r));
	dqt_attach_collect(&ch, &r, sizeof(r));
	ATF_CHECK_EQ(ENOENT, r.r[0].err);	/* posted, then PASSed */
	ATF_CHECK_EQ(ENOENT, r.r[1].rv);
	dqt_stats(&c, &st);
	ATF_CHECK_EQ(0, st.ds_events_dropped);
	dqt_fini(&c);
}

/*
 * I5: an attached process cannot gain privilege.
 */

struct i5_arg {
	int		 jid;
	int		 coredir;	/* run a crashing grandchild */
};

struct i5_res {
	char		 idout[32];
	struct dqt_rr	 setcred, jail_attach, nnp;
	int		 core_status;
};

/* Run ./rt-id -u and capture its output. */
static void
run_id(char *out, size_t outlen)
{
	int p[2], status;
	ssize_t n;
	pid_t pid;

	out[0] = '\0';
	if (pipe(p) != 0)
		return;
	pid = fork();
	if (pid == -1) {
		(void)close(p[0]);
		(void)close(p[1]);
		return;
	}
	if (pid == 0) {
		(void)dup2(p[1], STDOUT_FILENO);
		execl("./rt-id", "rt-id", "-u", (char *)NULL);
		_exit(126);
	}
	(void)close(p[1]);
	n = read(p[0], out, outlen - 1);
	out[n > 0 ? n : 0] = '\0';
	(void)close(p[0]);
	/* A child that did not exit 0 has printed no answer. */
	if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) ||
	    WEXITSTATUS(status) != 0)
		out[0] = '\0';
}

static void
child_i5(void *arg, void *result)
{
	struct i5_arg *a = arg;
	struct i5_res *r = result;
	struct setcred wc;
	struct rlimit rl;
	pid_t pid;
	int status, v;

	run_id(r->idout, sizeof(r->idout));
	/*
	 * The crash first: the unattached oracle's jail_attach below
	 * succeeds and marks it P_SUGID (setsugid() in do_jail_attach()),
	 * and kern.sugid_coredump then stops its core.  Before any
	 * credential or jail change both processes are comparable.
	 */
	if (a->coredir) {
		pid = fork();
		if (pid == 0) {
			rl.rlim_cur = rl.rlim_max = RLIM_INFINITY;
			(void)setrlimit(RLIMIT_CORE, &rl);
			(void)signal(SIGABRT, SIG_DFL);
			abort();
		}
		(void)waitpid(pid, &status, 0);
		r->core_status = status;
	}
	memset(&wc, 0, sizeof(wc));
	r->setcred.rv = setcred(0, &wc, sizeof(wc));
	r->setcred.err = r->setcred.rv == -1 ? errno : 0;
	if (a->jid > 0) {
		r->jail_attach.rv = jail_attach(a->jid);
		r->jail_attach.err = r->jail_attach.rv == -1 ? errno : 0;
	}
	r->nnp.rv = procctl(P_PID, getpid(), PROC_NO_NEW_PRIVS_STATUS, &v);
	r->nnp.err = v;
}

static void
make_setid_copy(void)
{
	char buf[8192];
	ssize_t n;
	int in, out;

	in = open("/usr/bin/id", O_RDONLY);
	ATF_REQUIRE(in != -1);
	out = open("rt-id", O_CREAT | O_TRUNC | O_WRONLY, 0755);
	ATF_REQUIRE(out != -1);
	while ((n = read(in, buf, sizeof(buf))) > 0)
		ATF_REQUIRE_EQ(n, write(out, buf, (size_t)n));
	(void)close(in);
	(void)close(out);
	ATF_REQUIRE_EQ(0, chown("rt-id", 65534, 65534));
	ATF_REQUIRE_EQ(0, chmod("rt-id", 04755));
}

#define	I5_JAIL	"dqt_i5"

ATF_TC_WITH_CLEANUP(i5_no_new_privileges);
ATF_TC_HEAD(i5_no_new_privileges, tc)
{
	atf_tc_set_md_var(tc, "descr", "I5: a set-user-id image exec'd "
	    "attached runs with the unchanged uid (unattached: the owner's); "
	    "setcred(2) and jail_attach(2) are EPERM; P2_NO_NEW_PRIVS is "
	    "visible through procctl; a crash dumps a core exactly when the "
	    "unattached oracle does (C18, D202)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(i5_no_new_privileges, tc)
{
	struct dqt_ctl c;
	struct dqt_achild ch;
	struct i5_arg a;
	struct i5_res o, r;

	make_setid_copy();
	memset(&a, 0, sizeof(a));
	a.jid = jail_setv(JAIL_CREATE, "path", "/", "name", I5_JAIL,
	    "persist", NULL, NULL);
	ATF_REQUIRE_MSG(a.jid > 0, "jail %s: %s", I5_JAIL, jail_errmsg);
	a.coredir = 1;
	memset(&o, 0, sizeof(o));
	dqt_run_child(child_i5, &a, &o, sizeof(o));

	dqt_init(&c);
	dqt_attach_spawn(&c, &ch, child_i5, &a);
	memset(&r, 0, sizeof(r));
	dqt_attach_collect(&ch, &r, sizeof(r));
	/* The oracle: unattached, the set-id copy runs as its owner. */
	ATF_REQUIRE_STREQ_MSG("65534\n", o.idout, "the work directory "
	    "ignores set-id bits: the exec row cannot be taken");
	ATF_CHECK_STREQ("0\n", r.idout);
	ATF_CHECK_EQ(-1, r.setcred.rv);
	ATF_CHECK_EQ(EPERM, r.setcred.err);
	ATF_CHECK_EQ(-1, r.jail_attach.rv);
	ATF_CHECK_EQ(EPERM, r.jail_attach.err);
	ATF_CHECK_EQ(0, jail_remove(a.jid));
	ATF_CHECK_EQ(0, r.nnp.rv);
	ATF_CHECK_EQ(PROC_NO_NEW_PRIVS_ENABLE, r.nnp.err);
	/*
	 * Core files: C18 (D202) removed the D153 refusal, so an attached
	 * process dumps its core as an unattached one does (its name
	 * consulted, PASSed here).  Before C18 no core was dumped.  The
	 * oracle must dump one, or the row proves nothing.
	 */
	ATF_CHECK_MSG(WIFSIGNALED(o.core_status) &&
	    WCOREDUMP(o.core_status), "the unattached oracle dumped no core: "
	    "the core row cannot be taken");
	ATF_CHECK(WIFSIGNALED(r.core_status));
	ATF_CHECK_MSG(WCOREDUMP(r.core_status), "an attached process dumped "
	    "no core where the unattached one did");
	dqt_fini(&c);
}
ATF_TC_CLEANUP(i5_no_new_privileges, tc)
{
	int jid;

	/* A persistent jail left behind would refuse the next run's create. */
	jid = jail_getid(I5_JAIL);
	if (jid > 0)
		(void)jail_remove(jid);
}

/*
 * Two-path calls: link with AT_SYMLINK_FOLLOW, renameat and linkat with an
 * absolute second path and with differing directory descriptors.  Each
 * posts exactly one event carrying both paths, and returns what the
 * unattached run returns.
 */
enum twostep { T_LINKF, T_RENAME_ABS, T_LINK_ABS, T_RENAME_FDS,
    T_LINK_FDS, T_NSTEPS };
static const char *const two_tag[T_NSTEPS] = { "rt2-linkf",
    "rt2-rabs", "rt2-labs", "rt2-rfds", "rt2-lfds" };
static const uint32_t two_op[T_NSTEPS] = { DQ_ROP_LINK, DQ_ROP_RENAME,
    DQ_ROP_LINK, DQ_ROP_RENAME, DQ_ROP_LINK };
/* The second path's own start: relative to the cwd, absolute, a dirfd. */
static const uint32_t two_start2[T_NSTEPS] = { DQ_START_REAL_CWD,
    DQ_START_REAL_ROOT, DQ_START_REAL_ROOT, DQ_START_REAL_DIRFD,
    DQ_START_REAL_DIRFD };

struct two_res {
	long		 rv[T_NSTEPS];
	int		 err[T_NSTEPS];
};

static void
child_two_path(void *arg, void *result)
{
	const char *dir = arg;
	struct two_res *r = result;
	char cwd[PATH_MAX], abs[PATH_MAX + 32];
	int d1, d2, fd;

	if (chdir(dir) != 0 || getcwd(cwd, sizeof(cwd)) == NULL)
		_exit(4);
	fd = open("rt2-src", O_CREAT | O_WRONLY, 0644);
	if (fd != -1)
		(void)close(fd);
	(void)symlink("rt2-src", "rt2-sl");
	(void)mkdir("rt2-dir", 0755);
	d1 = open(".", O_RDONLY | O_DIRECTORY);
	d2 = open("rt2-dir", O_RDONLY | O_DIRECTORY);

	/* link(2) of a symlink, following it. */
	STEP(r, T_LINKF, linkat(AT_FDCWD, "rt2-sl", AT_FDCWD, "rt2-linkf",
	    AT_SYMLINK_FOLLOW));
	/* An absolute second path. */
	(void)snprintf(abs, sizeof(abs), "%s/rt2-rabs", cwd);
	STEP(r, T_RENAME_ABS, renameat(AT_FDCWD, "rt2-linkf", AT_FDCWD, abs));
	(void)snprintf(abs, sizeof(abs), "%s/rt2-labs", cwd);
	STEP(r, T_LINK_ABS, linkat(AT_FDCWD, "rt2-src", AT_FDCWD, abs, 0));
	/* Differing directory descriptors. */
	STEP(r, T_RENAME_FDS, renameat(d1, "rt2-labs", d2, "rt2-rfds"));
	STEP(r, T_LINK_FDS, linkat(d2, "rt2-rfds", d1, "rt2-lfds", 0));
	(void)close(d1);
	(void)close(d2);
}

static void
child_two_plain(void *arg, void *result)
{

	child_two_path(arg, result);
}

ATF_TC(two_path_calls);
ATF_TC_HEAD(two_path_calls, tc)
{
	atf_tc_set_md_var(tc, "descr", "link with AT_SYMLINK_FOLLOW, renameat "
	    "and linkat with an absolute second path and with differing "
	    "directory descriptors: one event per call carrying both paths "
	    "(and the second start kind), results as unattached");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "60");
}
ATF_TC_BODY(two_path_calls, tc)
{
	struct dqt_resolve_seen rs;
	struct dqt_ctl c;
	struct dqt_achild ch;
	struct two_res o, a;
	int i, k, n;

	ATF_REQUIRE_EQ(0, mkdir("oracle", 0755));
	ATF_REQUIRE_EQ(0, mkdir("attached", 0755));
	memset(&o, 0, sizeof(o));
	dqt_run_child(child_two_plain, __DECONST(void *, "oracle"), &o,
	    sizeof(o));
	dqt_init(&c);
	dqt_attach_spawn(&c, &ch, child_two_path,
	    __DECONST(void *, "attached"));
	memset(&a, 0, sizeof(a));
	dqt_attach_collect(&ch, &a, sizeof(a));
	for (k = 0; k < T_NSTEPS; k++) {
		ATF_CHECK_EQ_MSG(o.rv[k], a.rv[k], "%s: rv attached %ld "
		    "unattached %ld", two_tag[k], a.rv[k], o.rv[k]);
		ATF_CHECK_EQ_MSG(o.err[k], a.err[k], "%s: errno attached %d "
		    "unattached %d", two_tag[k], a.err[k], o.err[k]);
		n = dqt_count_resolve(&c, two_tag[k], two_op[k]);
		ATF_CHECK_EQ_MSG(1, n, "%s: %d events of op %u", two_tag[k], n,
		    two_op[k]);
		i = dqt_find_resolve(&c, two_tag[k], two_op[k], 0);
		if (i != -1) {
			dqt_resolve_at(&c, i, &rs);
			ATF_CHECK_MSG(rs.path[0] != '\0' && rs.path2[0] != '\0',
			    "%s: path \"%s\" path2 \"%s\"", two_tag[k], rs.path,
			    rs.path2);
		}
		if (i != -1) {
			dqt_lock(&c);
			ATF_CHECK_EQ_MSG(two_start2[k], c.rs[i].start2_kind,
			    "%s: start2_kind %u want %u", two_tag[k],
			    c.rs[i].start2_kind, two_start2[k]);
			dqt_unlock(&c);
			/* Two real starts: PASS, OK or an errno (D170). */
			dqt_lock(&c);
			ATF_CHECK_EQ_MSG(DQ_RACCEPT(DQ_RESOLVE_PASS) |
			    DQ_RACCEPT(DQ_RESOLVE_OK), c.rs[i].accept,
			    "%s: drs_accept %#x", two_tag[k], c.rs[i].accept);
			dqt_unlock(&c);
		}
	}
	dqt_fini(&c);
}

/*
 * The second path of a rename is re-copied by its own lookup after the
 * consultation: a sibling thread rewrites it while the controller holds
 * the event.  The kernel must see the difference (ERELOOKUP, the rename
 * loops) and consult again with the new bytes; the PASS given for the old
 * bytes never covers the new ones.
 */
static char rv_path2[64];

struct rv_arg {
	struct dqt_sync	 s;
};

static void *
rv_rewriter(void *arg)
{
	struct rv_arg *a = arg;

	if (dqt_sync_wait(a->s.tochild[0], 4 * DQT_WAIT_MS)) {
		memcpy(rv_path2, "rt-sv-B2", sizeof("rt-sv-B2"));
		dqt_sync_post(a->s.toparent[1]);
	}
	return (NULL);
}

static void
child_rename_swap(void *arg, void *result)
{
	struct rv_arg *a = arg;
	struct one_res *r = result;
	pthread_t thr;
	int fd;

	memcpy(rv_path2, "rt-sv-B1", sizeof("rt-sv-B1"));
	fd = open("rt-sv-A", O_CREAT | O_WRONLY, 0644);
	if (fd != -1)
		(void)close(fd);
	if (pthread_create(&thr, NULL, rv_rewriter, a) != 0)
		_exit(5);
	r->r[0].rv = rename("rt-sv-A", rv_path2);
	r->r[0].err = r->r[0].rv == -1 ? errno : 0;
	(void)pthread_join(thr, NULL);
}

ATF_TC(slot_revalidation);
ATF_TC_HEAD(slot_revalidation, tc)
{
	atf_tc_set_md_var(tc, "descr", "rename's second path rewritten by a "
	    "sibling thread while the controller holds the event: the kernel "
	    "re-consults with the new bytes (ERELOOKUP); refusing them fails "
	    "the rename with EACCES and creates neither name");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "60");
}
ATF_TC_BODY(slot_revalidation, tc)
{
	struct dqt_ctl c;
	struct dqt_achild ch;
	struct rv_arg a;
	struct one_res r;
	int i;

	dqt_init(&c);
	dqt_sync_init(&a.s);
	dqt_resolve_hold(&c, "rt-sv-B1", 0);
	dqt_attach_spawn(&c, &ch, child_rename_swap, &a);
	ATF_REQUIRE(dqt_wait_held(&c, 1, DQT_WAIT_MS));
	dqt_lock(&c);
	ATF_REQUIRE_EQ(DQ_OP_RESOLVE, c.held[0].op);
	dqt_unlock(&c);
	/* Rewrite path2 while the event is held, then PASS the old bytes. */
	dqt_sync_post(a.s.tochild[1]);
	ATF_REQUIRE(dqt_sync_wait(a.s.toparent[0], DQT_WAIT_MS));
	/* The second consultation (the new bytes) is refused. */
	/* Refusal first, then release: no consultation slips through. */
	dqt_resolve_fail(&c, "rt-sv-B2", EACCES);
	dqt_resolve_hold(&c, "", 0);
	ATF_REQUIRE_EQ(0, dq_reply_resolve_pass(c.q, dqt_held_id(&c, 0)));
	memset(&r, 0, sizeof(r));
	dqt_attach_collect(&ch, &r, sizeof(r));
	i = dqt_find_resolve(&c, "rt-sv-B2", DQ_ROP_RENAME, 0);
	ATF_CHECK_MSG(i != -1, "the new second path was never consulted");
	ATF_CHECK_EQ(1, dqt_count_resolve(&c, "rt-sv-B1", DQ_ROP_RENAME));
	/* The PASS for the old bytes covered nothing: refused, nothing moved. */
	ATF_CHECK_EQ(-1, r.r[0].rv);
	ATF_CHECK_EQ_MSG(EACCES, r.r[0].err, "rename: %s",
	    strerror(r.r[0].err));
	ATF_CHECK_EQ(0, access("rt-sv-A", F_OK));
	ATF_CHECK_EQ(-1, access("rt-sv-B2", F_OK));
	ATF_CHECK_EQ(-1, access("rt-sv-B1", F_OK));
	dqt_fini(&c);
}

/*
 * Kernel-consumer paths (class 2): swapon/swapoff of an md vnode device,
 * unmount of a tmpfs, a nullfs mount's
 * mount point and target, extattrctl with a NULL file name.  A row whose
 * prerequisite is missing fails (one skip policy: a row not taken is not a
 * pass).  quotactl(Q_QUOTAON)'s quota file is kernel_consumer_quotaon.
 */
#define	KC_MD_SAVED	"rt-md.unit"

struct kc_arg {
	char		 md[32];	/* /dev/mdN, or "" */
	char		 tmpfs[PATH_MAX];	/* mounted tmpfs, or "" */
	char		 nullsrc[PATH_MAX];
	char		 nullmnt[PATH_MAX];
};

struct kc_res {
	struct dqt_rr	 swapon, swapoff, unmount, nullmount, nullunmount,
			 extattrctl;
};

static int
nullfs_mount(const char *src, const char *mnt)
{
	struct iovec iov[6];

	iov[0].iov_base = __DECONST(char *, "fstype");
	iov[0].iov_len = sizeof("fstype");
	iov[1].iov_base = __DECONST(char *, "nullfs");
	iov[1].iov_len = sizeof("nullfs");
	iov[2].iov_base = __DECONST(char *, "fspath");
	iov[2].iov_len = sizeof("fspath");
	iov[3].iov_base = __DECONST(char *, mnt);
	iov[3].iov_len = strlen(mnt) + 1;
	iov[4].iov_base = __DECONST(char *, "target");
	iov[4].iov_len = sizeof("target");
	iov[5].iov_base = __DECONST(char *, src);
	iov[5].iov_len = strlen(src) + 1;
	return (nmount(iov, 6, 0));
}

static void
child_kconsumers(void *arg, void *result)
{
	struct kc_arg *a = arg;
	struct kc_res *r = result;

	if (a->md[0] != '\0') {
		DQT_RR(r->swapon, swapon(a->md));
		if (r->swapon.rv == 0)
			DQT_RR(r->swapoff, swapoff(a->md, 0));
	}
	if (a->tmpfs[0] != '\0')
		DQT_RR(r->unmount, unmount(a->tmpfs, 0));
	DQT_RR(r->nullmount, nullfs_mount(a->nullsrc, a->nullmnt));
	if (r->nullmount.rv == 0)
		DQT_RR(r->nullunmount, unmount(a->nullmnt, 0));
	DQT_RR(r->extattrctl, extattrctl("rt-eactl-dir", UFS_EXTATTR_CMD_STOP, NULL, 0,
	    NULL));
}

static int
run_cmd(const char *cmd, char *out, size_t outlen)
{
	FILE *p;
	size_t n;

	p = popen(cmd, "r");
	if (p == NULL)
		return (-1);
	n = fread(out, 1, outlen - 1, p);
	out[n] = '\0';
	while (n > 0 && (out[n - 1] == '\n' || out[n - 1] == ' '))
		out[--n] = '\0';
	return (pclose(p));
}

/* A class-2 event naming tag exists. */
static void
check_kconsumer(struct dqt_ctl *c, const char *tag, const char *what)
{
	struct dqt_resolve_seen rs;
	int i;

	for (i = dqt_find_resolve(c, tag, 0, 0); i != -1;
	    i = dqt_find_resolve(c, tag, 0, i + 1)) {
		dqt_resolve_at(c, i, &rs);
		if (rs.cls == DQ_RCLASS_KCONSUMER)
			break;
	}
	ATF_CHECK_MSG(i != -1, "%s: no class-2 RESOLVE naming \"%s\"", what,
	    tag);
	if (i != -1)
		ATF_CHECK((rs.rflags & DQ_RF_KCONSUMER) != 0 &&
		    (rs.rflags & DQ_RF_USER) == 0);
}

/* How many class-2 events of op (0: any) name tag. */
static int
count_kconsumer(struct dqt_ctl *c, const char *tag, uint32_t op)
    __requires_unlocked(c->mtx)
{
	int i, n;

	n = 0;
	dqt_lock(c);
	for (i = 0; i < c->nrs; i++) {
		if (c->rs[i].cls == DQ_RCLASS_KCONSUMER &&
		    (op == 0 || c->rs[i].op == op) &&
		    strstr(c->rs[i].path, tag) != NULL)
			n++;
	}
	dqt_unlock(c);
	return (n);
}

ATF_TC_WITH_CLEANUP(kernel_consumer_rows);
ATF_TC_HEAD(kernel_consumer_rows, tc)
{
	atf_tc_set_md_var(tc, "descr", "class-2 consultations: swapon and "
	    "swapoff of an md device, unmount of a tmpfs, a nullfs mount's "
	    "mount point and target, extattrctl with a NULL file name (no "
	    "EFAULT)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(kernel_consumer_rows, tc)
{
	struct dqt_ctl c;
	struct dqt_achild ch;
	struct kc_arg a;
	struct kc_res r;
	char cwd[PATH_MAX], out[64], cmd[PATH_MAX + 64];
	FILE *fp;
	int fd;

	ATF_REQUIRE(getcwd(cwd, sizeof(cwd)) != NULL);
	memset(&a, 0, sizeof(a));
	/* An md vnode device to swap on. */
	fd = open("rt-swapfile", O_CREAT | O_RDWR, 0600);
	ATF_REQUIRE(fd != -1);
	ATF_REQUIRE_EQ(0, ftruncate(fd, 8 * 1024 * 1024));
	(void)close(fd);
	if (run_cmd("mdconfig -a -t vnode -f rt-swapfile 2>/dev/null", out,
	    sizeof(out)) == 0 && strncmp(out, "md", 2) == 0) {
		(void)snprintf(a.md, sizeof(a.md), "/dev/%s", out);
		fp = fopen(KC_MD_SAVED, "w");
		if (fp != NULL) {
			(void)fprintf(fp, "%s\n", out);
			(void)fclose(fp);
		}
	} else
		ATF_CHECK_MSG(false, "row not taken: no md device for swapon "
		    "(%s)", out);
	/* A tmpfs to unmount. */
	ATF_REQUIRE_EQ(0, mkdir("rt-tmpfs", 0755));
	if (run_cmd("mount -t tmpfs tmpfs rt-tmpfs 2>&1", out,
	    sizeof(out)) == 0)
		(void)snprintf(a.tmpfs, sizeof(a.tmpfs), "%s/rt-tmpfs", cwd);
	else
		ATF_CHECK_MSG(false, "row not taken: no tmpfs to unmount (%s)",
		    out);
	ATF_REQUIRE_EQ(0, mkdir("rt-nullsrc", 0755));
	ATF_REQUIRE_EQ(0, mkdir("rt-nullmnt", 0755));
	ATF_REQUIRE_EQ(0, mkdir("rt-eactl-dir", 0755));
	(void)snprintf(a.nullsrc, sizeof(a.nullsrc), "%s/rt-nullsrc", cwd);
	(void)snprintf(a.nullmnt, sizeof(a.nullmnt), "%s/rt-nullmnt", cwd);

	dqt_init(&c);
	dqt_attach_spawn(&c, &ch, child_kconsumers, &a);
	memset(&r, 0, sizeof(r));
	dqt_attach_collect(&ch, &r, sizeof(r));

	if (a.md[0] != '\0') {
		ATF_CHECK_EQ_MSG(0, r.swapon.rv, "swapon %s: %s", a.md,
		    strerror(r.swapon.err));
		check_kconsumer(&c, a.md + 5, "swapon");
		if (r.swapon.rv == 0) {
			ATF_CHECK_EQ(0, r.swapoff.rv);
			/* swapon's event and swapoff's own. */
			ATF_CHECK_EQ_MSG(2, count_kconsumer(&c, a.md + 5, 0),
			    "class-2 events naming %s: %d (want swapon's and "
			    "swapoff's)", a.md, count_kconsumer(&c, a.md + 5, 0));
		}
	}
	if (a.tmpfs[0] != '\0') {
		ATF_CHECK_EQ_MSG(0, r.unmount.rv, "unmount: %s",
		    strerror(r.unmount.err));
		check_kconsumer(&c, "rt-tmpfs", "unmount");
	}
	ATF_CHECK_EQ_MSG(0, r.nullmount.rv, "nullfs mount: %s",
	    strerror(r.nullmount.err));
	check_kconsumer(&c, "rt-nullmnt", "nullfs mount point");
	check_kconsumer(&c, "rt-nullsrc", "nullfs target");
	ATF_CHECK_MSG(r.extattrctl.err != EFAULT, "extattrctl with a NULL "
	    "file name: EFAULT");
	ATF_CHECK_EQ_MSG(1, count_kconsumer(&c, "rt-eactl-dir",
	    DQ_ROP_INTERNAL), "extattrctl: no class-2 INTERNAL event naming "
	    "its directory");
	dqt_fini(&c);
	(void)snprintf(cmd, sizeof(cmd), "umount -f %s/rt-nullmnt "
	    "%s/rt-tmpfs 2>/dev/null", cwd, cwd);
	(void)system(cmd);
}
ATF_TC_CLEANUP(kernel_consumer_rows, tc)
{
	char unit[32], cmd[128];
	FILE *fp;

	(void)system("umount -f rt-nullmnt rt-tmpfs 2>/dev/null");
	(void)system("swapoff /dev/$(cat " KC_MD_SAVED " 2>/dev/null) "
	    "2>/dev/null");
	fp = fopen(KC_MD_SAVED, "r");
	if (fp == NULL)
		return;
	if (fscanf(fp, "%31s", unit) == 1) {
		(void)snprintf(cmd, sizeof(cmd), "mdconfig -d -u %s", unit);
		(void)system(cmd);
	}
	(void)fclose(fp);
}

/*
 * AM-14 (anonymous-mounts-tmpfs-nullfs.md 2.2): mount_anon(2) names no path,
 * so an attached caller has nothing to consult: refused EPERM, before any
 * option is read, and no mount is made.  The same body run unattached in
 * the same case must mount, so the EPERM is the attachment's, not a lost
 * privilege's.
 */
struct ma_res {
	struct dqt_rr	ma;
	u_int		before, after;
	int		gauge_err;
};

static u_int
anon_mounts_gauge(int *errp)
{
	size_t len;
	u_int v;

	len = sizeof(v);
	if (sysctlbyname("vfs.anon_mounts", &v, &len, NULL, 0) != 0) {
		*errp = errno;
		return (0);
	}
	return (v);
}

static void
child_mount_anon(void *arg __unused, void *result)
{
	struct ma_res *r = result;
	struct iovec iov[2];

	iov[0].iov_base = __DECONST(char *, "size");
	iov[0].iov_len = sizeof("size");
	iov[1].iov_base = __DECONST(char *, "1m");
	iov[1].iov_len = sizeof("1m");
	r->gauge_err = 0;
	r->before = anon_mounts_gauge(&r->gauge_err);
	DQT_RR(r->ma, mount_anon("tmpfs", iov, nitems(iov), -1, 0));
	if (r->ma.rv >= 0)
		(void)close((int)r->ma.rv);
	r->after = anon_mounts_gauge(&r->gauge_err);
}

ATF_TC(mount_anon_attached_refused);
ATF_TC_HEAD(mount_anon_attached_refused, tc)
{
	atf_tc_set_md_var(tc, "descr", "AM-14: mount_anon(2) from an "
	    "attached thread is EPERM and mounts nothing");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(mount_anon_attached_refused, tc)
{
	struct dqt_ctl c;
	struct dqt_achild ch;
	struct ma_res r;

	/* Unattached control: the same body mounts. */
	memset(&r, 0, sizeof(r));
	child_mount_anon(NULL, &r);
	ATF_REQUIRE_EQ_MSG(0, r.gauge_err, "vfs.anon_mounts: %s",
	    strerror(r.gauge_err));
	ATF_REQUIRE_MSG(r.ma.rv >= 0, "unattached mount_anon: %s",
	    strerror(r.ma.err));

	dqt_init(&c);
	dqt_attach_spawn(&c, &ch, child_mount_anon, NULL);
	memset(&r, 0, sizeof(r));
	dqt_attach_collect(&ch, &r, sizeof(r));
	ATF_CHECK_EQ_MSG(0, r.gauge_err, "vfs.anon_mounts: %s",
	    strerror(r.gauge_err));
	ATF_CHECK_EQ_MSG(EPERM, r.ma.err, "mount_anon from an attached "
	    "thread: rv %ld, %s", r.ma.rv, strerror(r.ma.err));
	ATF_CHECK_EQ_MSG(r.before, r.after, "vfs.anon_mounts %u -> %u",
	    r.before, r.after);
	dqt_fini(&c);
}

/*
 * AM-6b (anonymous-mounts-tmpfs-nullfs.md 2.1): a nullfs lowerfd must have
 * a vnode, so a served object (DTYPE_DQ, no vnode) is EINVAL, as a socket
 * is, and mounts nothing.  The served descriptor has every right, so the
 * refusal is its type's.
 */
ATF_TC(mount_anon_nullfs_served_lowerfd);
ATF_TC_HEAD(mount_anon_nullfs_served_lowerfd, tc)
{
	atf_tc_set_md_var(tc, "descr", "AM-6b: mount_anon(2) nullfs with a "
	    "served (DTYPE_DQ) lowerfd is EINVAL");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(mount_anon_nullfs_served_lowerfd, tc)
{
	static const char data[] = "served";
	struct dqt_ctl c;
	struct dqt_object *o;
	char oracle_path[PATH_MAX];
	u_int before, after;
	int err, fd, gerr, oracle;

	oracle = dqt_make_oracle("oracle", data, sizeof(data), oracle_path,
	    sizeof(oracle_path));
	dqt_init(&c);
	o = dqt_mint(&c, oracle, oracle_path, data, sizeof(data), NULL);
	gerr = 0;
	before = anon_mounts_gauge(&gerr);
	fd = mount_anon("nullfs", NULL, 0, o->fd, 0);
	err = fd >= 0 ? 0 : errno;
	if (fd >= 0)
		(void)close(fd);
	after = anon_mounts_gauge(&gerr);
	ATF_CHECK_EQ_MSG(0, gerr, "vfs.anon_mounts: %s", strerror(gerr));
	ATF_CHECK_EQ_MSG(EINVAL, err, "served lowerfd: %s", strerror(err));
	ATF_CHECK_EQ_MSG(before, after, "vfs.anon_mounts %u -> %u", before,
	    after);
	dqt_fini(&c);
	(void)close(oracle);
}

/*
 * kernel_consumer_quotaon: the quota file named to quotactl(Q_QUOTAON) is
 * opened by the file system (ufs_quota.c quotaon), a class-2 consumer.
 * It needs a kernel with options QUOTA, as GENERIC has; a kernel without it
 * is the case's one skip, taken before anything is done
 * (kern.features.ufs_quota, set by options QUOTA).  With it, the case
 * makes its own UFS (md swap, newfs, mount -o userquota) and accepts only
 * success.
 */
#define	QC_MD_SAVED	"rt-qmd.unit"
#define	QC_MNT		"rt-qmnt"

struct qc_arg {
	char		 mnt[PATH_MAX];
	char		 qfile[PATH_MAX];
};

struct qc_res {
	struct dqt_rr	 quotaon, quotaoff;
};

static void
child_quotaon(void *arg, void *result)
{
	struct qc_arg *a = arg;
	struct qc_res *r = result;

	DQT_RR(r->quotaon, quotactl(a->mnt, QCMD(Q_QUOTAON, USRQUOTA), 0,
	    a->qfile));
	if (r->quotaon.rv == 0)
		DQT_RR(r->quotaoff, quotactl(a->mnt, QCMD(Q_QUOTAOFF,
		    USRQUOTA), 0, NULL));
}

ATF_TC_WITH_CLEANUP(kernel_consumer_quotaon);
ATF_TC_HEAD(kernel_consumer_quotaon, tc)
{
	atf_tc_set_md_var(tc, "descr", "class-2 consultation: the quota file "
	    "of quotactl Q_QUOTAON on a UFS mounted with userquota (needs "
	    "options QUOTA)");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.progs", "mdconfig newfs");
}
ATF_TC_BODY(kernel_consumer_quotaon, tc)
{
	struct dqt_ctl c;
	struct dqt_achild ch;
	struct qc_arg a;
	struct qc_res r;
	char cwd[PATH_MAX], out[64], cmd[PATH_MAX + 64];
	size_t len;
	int fd, on;

	len = sizeof(on);
	if (sysctlbyname("kern.features.ufs_quota", &on, &len, NULL, 0) != 0)
		atf_tc_skip("DEFERRED_QUOTA_KERNEL_TIER: kernel without "
		    "options QUOTA (no kern.features.ufs_quota): quotaon "
		    "cannot open a file");
	ATF_REQUIRE(getcwd(cwd, sizeof(cwd)) != NULL);
	ATF_REQUIRE_EQ_MSG(0, run_cmd("mdconfig -a -t swap -s 32m", out,
	    sizeof(out)), "mdconfig: %s", out);
	ATF_REQUIRE_MSG(strncmp(out, "md", 2) == 0, "mdconfig: %s", out);
	atf_utils_create_file(QC_MD_SAVED, "%s\n", out);
	(void)snprintf(cmd, sizeof(cmd), "newfs -U /dev/%s >/dev/null", out);
	ATF_REQUIRE_EQ_MSG(0, system(cmd), "%s", cmd);
	ATF_REQUIRE_EQ(0, mkdir(QC_MNT, 0755));
	(void)snprintf(cmd, sizeof(cmd), "mount -o userquota /dev/%s %s", out,
	    QC_MNT);
	ATF_REQUIRE_EQ_MSG(0, system(cmd), "%s", cmd);
	memset(&a, 0, sizeof(a));
	(void)snprintf(a.mnt, sizeof(a.mnt), "%s/%s", cwd, QC_MNT);
	(void)snprintf(a.qfile, sizeof(a.qfile), "%s/rt-quota.user", a.mnt);
	fd = open(a.qfile, O_CREAT | O_RDWR, 0600);
	ATF_REQUIRE_MSG(fd != -1, "%s: %s", a.qfile, strerror(errno));
	(void)close(fd);

	dqt_init(&c);
	dqt_attach_spawn(&c, &ch, child_quotaon, &a);
	memset(&r, 0, sizeof(r));
	dqt_attach_collect(&ch, &r, sizeof(r));
	ATF_CHECK_EQ_MSG(0, r.quotaon.rv, "quotactl Q_QUOTAON: %s",
	    strerror(r.quotaon.err));
	ATF_CHECK_EQ_MSG(0, r.quotaoff.rv, "quotactl Q_QUOTAOFF: %s",
	    strerror(r.quotaoff.err));
	check_kconsumer(&c, "rt-quota.user", "quotactl Q_QUOTAON");
	dqt_fini(&c);
}
ATF_TC_CLEANUP(kernel_consumer_quotaon, tc)
{
	char unit[32], cmd[128];
	FILE *fp;

	(void)system("umount -f " QC_MNT " 2>/dev/null");
	fp = fopen(QC_MD_SAVED, "r");
	if (fp == NULL)
		return;
	if (fscanf(fp, "%31s", unit) == 1) {
		(void)snprintf(cmd, sizeof(cmd), "mdconfig -d -u %s", unit);
		(void)system(cmd);
	}
	(void)fclose(fp);
}

/*
 * Round-5 rows: what an attached caller may not hand the kernel by path
 * (an md vnode attach, an imgact_binmisc interpreter: EPERM), unmount of a
 * path that does not resolve (its error, no fallback to matching the
 * mount-on name), and fhlink posting LINK for its new name.
 */
struct r5_arg {
	fhandle_t	 fh;
	int		 have_fh;
	int		 have_binmisc;
};

struct r5_res {
	struct dqt_rr	 mdattach, binmisc, unmount, fhlink;
};

static void
child_round5(void *arg, void *result)
{
	struct r5_arg *a = arg;
	struct r5_res *r = result;
	struct md_ioctl mdio;
	ximgact_binmisc_entry_t xbe;
	char file[] = "rt-mdfile";
	int fd;

	fd = open("/dev/" MDCTL_NAME, O_RDWR);
	if (fd != -1) {
		memset(&mdio, 0, sizeof(mdio));
		mdio.md_version = MDIOVERSION;
		mdio.md_type = MD_VNODE;
		mdio.md_file = file;
		mdio.md_options = MD_AUTOUNIT | MD_CLUSTER | MD_READONLY;
		/* A valid size, as mdconfig sets it, so only the refusal can fail it. */
		mdio.md_mediasize = 1024 * 1024;
		mdio.md_sectorsize = 512;
		DQT_RR(r->mdattach, ioctl(fd, MDIOCATTACH, &mdio));
		if (r->mdattach.rv == 0) {
			/* Not refused: undo it. */
			(void)ioctl(fd, MDIOCDETACH, &mdio);
		}
		(void)close(fd);
	} else {
		r->mdattach.rv = -2;
		r->mdattach.err = errno;
	}
	if (a->have_binmisc) {
		memset(&xbe, 0, sizeof(xbe));
		xbe.xbe_version = IBE_VERSION;
		xbe.xbe_flags = IBF_ENABLED;
		(void)strlcpy(xbe.xbe_name, "dqt_binmisc", IBE_NAME_MAX);
		(void)strlcpy(xbe.xbe_interpreter, "/bin/sh",
		    IBE_INTERP_LEN_MAX);
		memcpy(xbe.xbe_magic, "DQTBM1", 6);
		xbe.xbe_msize = 6;
		DQT_RR(r->binmisc, sysctlbyname(IBE_SYSCTL_NAME_ADD, NULL, NULL, &xbe,
		    sizeof(xbe)));
		if (r->binmisc.rv == 0)
			(void)sysctlbyname(IBE_SYSCTL_NAME_REMOVE, NULL, NULL,
			    &xbe, sizeof(xbe));
	}
	DQT_RR(r->unmount, unmount("rt-no-such-mount/x", 0));
	if (a->have_fh)
		DQT_RR(r->fhlink, fhlink(&a->fh, "rt-fh-link"));
}

ATF_TC(attached_kernel_paths);
ATF_TC_HEAD(attached_kernel_paths, tc)
{
	atf_tc_set_md_var(tc, "descr", "an attached caller is refused an md "
	    "vnode attach and an imgact_binmisc add with EPERM; unmount of a "
	    "path that does not resolve, after a PASS, falls back to the "
	    "mount-on name and is EINVAL as unattached (C18, D207); fhlink "
	    "posts LINK for its new name");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(attached_kernel_paths, tc)
{
	struct dqt_resolve_seen rs;
	struct dqt_ctl c;
	struct dqt_achild ch;
	struct r5_arg a;
	struct r5_res r;
	size_t len;
	int fd, i;

	memset(&a, 0, sizeof(a));
	fd = open("rt-mdfile", O_CREAT | O_RDWR, 0600);
	ATF_REQUIRE(fd != -1);
	ATF_REQUIRE_EQ(0, ftruncate(fd, 1024 * 1024));
	(void)close(fd);
	fd = open("rt-fh-src", O_CREAT | O_RDWR, 0644);
	ATF_REQUIRE(fd != -1);
	(void)close(fd);
	a.have_fh = getfh("rt-fh-src", &a.fh) == 0;
	ATF_CHECK_MSG(a.have_fh, "row not taken: getfh: %s", strerror(errno));
	len = 0;
	a.have_binmisc = sysctlbyname(IBE_SYSCTL_NAME_LIST, NULL, &len, NULL,
	    0) == 0;
	ATF_CHECK_MSG(a.have_binmisc, "row not taken: imgact_binmisc is not "
	    "loaded");

	dqt_init(&c);
	dqt_attach_spawn(&c, &ch, child_round5, &a);
	memset(&r, 0, sizeof(r));
	dqt_attach_collect(&ch, &r, sizeof(r));
	if (r.mdattach.rv == -2)
		ATF_CHECK_MSG(false, "row not taken: no /dev/mdctl (%s)",
		    strerror(r.mdattach.err));
	else {
		ATF_CHECK_EQ(-1, r.mdattach.rv);
		ATF_CHECK_EQ_MSG(EPERM, r.mdattach.err, "md vnode attach: %s",
		    strerror(r.mdattach.err));
	}
	if (a.have_binmisc) {
		ATF_CHECK_EQ(-1, r.binmisc.rv);
		ATF_CHECK_EQ_MSG(EPERM, r.binmisc.err, "binmisc add: %s",
		    strerror(r.binmisc.err));
	}
	ATF_CHECK_EQ(-1, r.unmount.rv);
	/* Before C18 ENOENT: no fallback after a PASS. */
	ATF_CHECK_EQ_MSG(EINVAL, r.unmount.err, "unmount: %s",
	    strerror(r.unmount.err));
	if (a.have_fh) {
		ATF_CHECK_EQ_MSG(0, r.fhlink.rv, "fhlink: %s",
		    strerror(r.fhlink.err));
		i = dqt_find_resolve(&c, "rt-fh-link", DQ_ROP_LINK, 0);
		ATF_CHECK_MSG(i != -1, "fhlink posted no LINK");
		if (i != -1) {
			dqt_resolve_at(&c, i, &rs);
			ATF_CHECK_EQ(DQ_RCLASS_USER, rs.cls);
		}
		ATF_CHECK_EQ(0, access("rt-fh-link", F_OK));
	}
	dqt_fini(&c);
}

/*
 * Consult-ahead (swapon): the path is consulted before the swap code looks
 * it up; if a sibling thread changes the path bytes, or the working
 * directory a relative path starts from, between the consultation and
 * the use, the call fails with EIO and nothing is added.
 */
#define	AH_MD_SAVED	"rt-ahead-md.unit"

static char ah_path[64];

struct ah_arg {
	struct dqt_sync	 s;
	int		 chdir_variant;	/* else rewrite the bytes */
	char		 md[32];	/* mdN */
};

static void *
ah_sibling(void *arg)
{
	struct ah_arg *a = arg;

	if (dqt_sync_wait(a->s.tochild[0], 4 * DQT_WAIT_MS)) {
		if (a->chdir_variant)
			(void)chdir("/");
		else
			(void)strlcpy(ah_path, "/dev/null", sizeof(ah_path));
		dqt_sync_post(a->s.toparent[1]);
	}
	return (NULL);
}

static void
child_ahead(void *arg, void *result)
{
	struct ah_arg *a = arg;
	struct one_res *r = result;
	pthread_t thr;

	if (a->chdir_variant) {
		if (chdir("/dev") != 0)
			_exit(4);
		(void)strlcpy(ah_path, a->md, sizeof(ah_path));
	} else
		(void)snprintf(ah_path, sizeof(ah_path), "/dev/%s", a->md);
	if (pthread_create(&thr, NULL, ah_sibling, a) != 0)
		_exit(5);
	r->r[0].rv = swapon(ah_path);
	r->r[0].err = r->r[0].rv == -1 ? errno : 0;
	(void)pthread_join(thr, NULL);
	if (r->r[0].rv == 0) {
		char p[64];

		(void)snprintf(p, sizeof(p), "/dev/%s", a->md);
		(void)swapoff(p, 0);
	}
}

static bool
swap_has(const char *md)
{
	char cmd[128], out[256];

	(void)snprintf(cmd, sizeof(cmd), "swapctl -l 2>/dev/null | grep -w %s",
	    md);
	return (run_cmd(cmd, out, sizeof(out)) == 0 && out[0] != '\0');
}

ATF_TC_WITH_CLEANUP(swapon_consult_ahead);
ATF_TC_HEAD(swapon_consult_ahead, tc)
{
	atf_tc_set_md_var(tc, "descr", "swapon's path consulted ahead: a "
	    "sibling thread that rewrites the path bytes, or changes the "
	    "working directory of a relative path, while the controller holds "
	    "the consultation makes swapon fail with EIO, nothing added");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "60");
}
ATF_TC_BODY(swapon_consult_ahead, tc)
{
	struct dqt_ctl c;
	struct dqt_achild ch;
	struct ah_arg a;
	struct one_res r;
	char out[64];
	FILE *fp;
	int fd, k;

	fd = open("rt-ahead-swap", O_CREAT | O_RDWR, 0600);
	ATF_REQUIRE(fd != -1);
	ATF_REQUIRE_EQ(0, ftruncate(fd, 8 * 1024 * 1024));
	(void)close(fd);
	if (run_cmd("mdconfig -a -t vnode -f rt-ahead-swap 2>/dev/null", out,
	    sizeof(out)) != 0 || strncmp(out, "md", 2) != 0)
		atf_tc_fail("no md device");
	fp = fopen(AH_MD_SAVED, "w");
	if (fp != NULL) {
		(void)fprintf(fp, "%s\n", out);
		(void)fclose(fp);
	}
	for (k = 0; k < 2; k++) {
		memset(&a, 0, sizeof(a));
		a.chdir_variant = k;
		(void)strlcpy(a.md, out, sizeof(a.md));
		dqt_sync_init(&a.s);
		dqt_init(&c);
		dqt_resolve_hold(&c, a.md, 0);
		dqt_attach_spawn(&c, &ch, child_ahead, &a);
		ATF_REQUIRE(dqt_wait_held(&c, 1, DQT_WAIT_MS));
		dqt_sync_post(a.s.tochild[1]);
		ATF_REQUIRE(dqt_sync_wait(a.s.toparent[0], DQT_WAIT_MS));
		dqt_resolve_hold(&c, "", 0);
		ATF_REQUIRE_EQ(0, dq_reply_resolve_pass(c.q, dqt_held_id(&c,
		    0)));
		memset(&r, 0, sizeof(r));
		dqt_attach_collect(&ch, &r, sizeof(r));
		ATF_CHECK_EQ_MSG(-1, r.r[0].rv, "%s variant: swapon succeeded",
		    k ? "chdir" : "rewrite");
		ATF_CHECK_EQ_MSG(EIO, r.r[0].err, "%s variant: %s",
		    k ? "chdir" : "rewrite", strerror(r.r[0].err));
		ATF_CHECK_MSG(!swap_has(a.md), "%s added as swap", a.md);
		dqt_fini(&c);
	}
}
ATF_TC_CLEANUP(swapon_consult_ahead, tc)
{
	char unit[32], cmd[128];
	FILE *fp;

	fp = fopen(AH_MD_SAVED, "r");
	if (fp == NULL)
		return;
	if (fscanf(fp, "%31s", unit) == 1) {
		(void)snprintf(cmd, sizeof(cmd), "swapoff /dev/%s 2>/dev/null; "
		    "mdconfig -d -u %s", unit, unit);
		(void)system(cmd);
	}
	(void)fclose(fp);
}

static void
child_unmount_refused(void *arg __unused, void *result)
{
	struct one_res *r = result;

	r->r[0].rv = unmount("rt-umnt", 0);
	r->r[0].err = r->r[0].rv == -1 ? errno : 0;
}

ATF_TC_WITH_CLEANUP(unmount_refused);
ATF_TC_HEAD(unmount_refused, tc)
{
	atf_tc_set_md_var(tc, "descr", "a controller refusing an unmount's "
	    "path (EACCES) keeps the file system mounted: no fallback to the "
	    "mount-on name bypasses the answer");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(unmount_refused, tc)
{
	struct dqt_ctl c;
	struct dqt_achild ch;
	struct one_res r;
	struct statfs sfs;
	char out[128];

	ATF_REQUIRE_EQ(0, mkdir("rt-umnt", 0755));
	if (run_cmd("mount -t tmpfs tmpfs rt-umnt 2>&1", out, sizeof(out)) != 0)
		atf_tc_fail("no tmpfs: %s", out);
	dqt_init(&c);
	dqt_resolve_fail(&c, "rt-umnt", EACCES);
	dqt_attach_spawn(&c, &ch, child_unmount_refused, NULL);
	memset(&r, 0, sizeof(r));
	dqt_attach_collect(&ch, &r, sizeof(r));
	ATF_CHECK_EQ(-1, r.r[0].rv);
	ATF_CHECK_EQ_MSG(EACCES, r.r[0].err, "unmount: %s",
	    strerror(r.r[0].err));
	ATF_REQUIRE_EQ(0, statfs("rt-umnt", &sfs));
	ATF_CHECK_STREQ("tmpfs", sfs.f_fstypename);
	ATF_CHECK(dqt_count_resolve(&c, "rt-umnt", 0) >= 1);
	dqt_fini(&c);
}
ATF_TC_CLEANUP(unmount_refused, tc)
{

	(void)system("umount -f rt-umnt 2>/dev/null");
}

static char umfb_path[PATH_MAX];

static void
child_unmount_fallback(void *arg __unused, void *result)
{
	struct one_res *r = result;

	r->r[0].rv = unmount(umfb_path, 0);
	r->r[0].err = r->r[0].rv == -1 ? errno : 0;
}

ATF_TC_WITH_CLEANUP(unmount_literal_fallback);
ATF_TC_HEAD(unmount_literal_fallback, tc)
{
	atf_tc_set_md_var(tc, "descr", "after a PASS, an unmount whose path "
	    "no longer resolves (its parent renamed) falls back to the "
	    "literal mount-on name, as for any caller (C18, D207); before "
	    "C18 it failed ENOENT");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(unmount_literal_fallback, tc)
{
	struct dqt_ctl c;
	struct dqt_achild ch;
	struct one_res r;
	struct statfs sfs;
	char cwd[PATH_MAX], out[128];

	ATF_REQUIRE_EQ(0, mkdir("rt-p", 0755));
	ATF_REQUIRE_EQ(0, mkdir("rt-p/m", 0755));
	if (run_cmd("mount -t tmpfs tmpfs rt-p/m 2>&1", out, sizeof(out)) != 0)
		atf_tc_fail("no tmpfs: %s", out);
	ATF_REQUIRE(getcwd(cwd, sizeof(cwd)) != NULL);
	snprintf(umfb_path, sizeof(umfb_path), "%s/rt-p/m", cwd);
	/* The mount-on name stays rt-p/m; the path now fails ENOENT. */
	ATF_REQUIRE_EQ(0, rename("rt-p", "rt-q"));
	dqt_init(&c);
	dqt_attach_spawn(&c, &ch, child_unmount_fallback, NULL);
	memset(&r, 0, sizeof(r));
	dqt_attach_collect(&ch, &r, sizeof(r));
	ATF_CHECK_EQ_MSG(0, r.r[0].rv, "unmount: %s", strerror(r.r[0].err));
	ATF_REQUIRE_EQ(0, statfs("rt-q/m", &sfs));
	ATF_CHECK_MSG(strcmp(sfs.f_fstypename, "tmpfs") != 0, "rt-q/m is "
	    "still the tmpfs");
	ATF_CHECK(dqt_count_resolve(&c, "rt-p/m", 0) >= 1);
	dqt_fini(&c);
}
ATF_TC_CLEANUP(unmount_literal_fallback, tc)
{

	(void)system("umount -f rt-q/m 2>/dev/null; umount -f rt-p/m "
	    "2>/dev/null");
}

static void
child_link_again(void *arg __unused, void *result)
{
	struct one_res *r = result;

	r->r[0].rv = link("rt-lagain-src", "rt-lagain-dst");
	r->r[0].err = r->r[0].rv == -1 ? errno : 0;
}

ATF_TC(link_eagain_eio);
ATF_TC_HEAD(link_eagain_eio, tc)
{
	atf_tc_set_md_var(tc, "descr", "an EAGAIN answer to link (which "
	    "loops on EAGAIN internally) reaches the caller as EIO after "
	    "exactly one event");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "60");
}
ATF_TC_BODY(link_eagain_eio, tc)
{
	struct dqt_ctl c;
	struct dqt_achild ch;
	struct one_res r;
	int fd;

	fd = open("rt-lagain-src", O_CREAT | O_WRONLY, 0644);
	ATF_REQUIRE(fd != -1);
	(void)close(fd);
	dqt_init(&c);
	dqt_resolve_fail(&c, "rt-lagain", EAGAIN);
	dqt_attach_spawn(&c, &ch, child_link_again, NULL);
	memset(&r, 0, sizeof(r));
	dqt_attach_collect(&ch, &r, sizeof(r));
	ATF_CHECK_EQ(-1, r.r[0].rv);
	ATF_CHECK_EQ_MSG(EIO, r.r[0].err, "link: %s", strerror(r.r[0].err));
	ATF_CHECK_EQ(1, dqt_count_resolve(&c, "rt-lagain", DQ_ROP_LINK));
	ATF_CHECK_EQ(-1, access("rt-lagain-dst", F_OK));
	dqt_fini(&c);
}

/*
 * Pins taken before the standing rules (dq-standing-decisions §9.1): what
 * an attached process's lookups post, and the statistics.  A queue that
 * installs no rule posts exactly as before; dq_standing_test covers the
 * ioctls.
 */
#define	EVERY_N		8

static void
child_every(void *arg, void *result)
{
	const char *path = arg;
	struct one_res *r = result;
	struct stat sb;
	int i, bad;

	bad = 0;
	for (i = 0; i < EVERY_N; i++)
		if (stat(path, &sb) != 0)
			bad++;
	r->r[0].rv = bad;
}

ATF_TC(every_lookup_posts);
ATF_TC_HEAD(every_lookup_posts, tc)
{
	atf_tc_set_md_var(tc, "descr", "each of N stat(2) calls of one "
	    "absolute path posts its own RESOLVE event, start REAL_ROOT with "
	    "no start hint, and counts in ds2_resolves: nothing outlives the "
	    "system call that consulted");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(every_lookup_posts, tc)
{
	struct dqt_resolve_seen rs;
	struct dqt_ctl c;
	struct dqt_achild ch;
	struct one_res r;
	struct dq_stats2 st;
	char cwd[PATH_MAX], path[PATH_MAX];
	int fd, i, n;

	ATF_REQUIRE(getcwd(cwd, sizeof(cwd)) != NULL);
	snprintf(path, sizeof(path), "%s/rt-every", cwd);
	fd = open(path, O_CREAT | O_WRONLY, 0644);
	ATF_REQUIRE(fd != -1);
	(void)close(fd);
	dqt_init(&c);
	dqt_attach_spawn(&c, &ch, child_every, path);
	memset(&r, 0, sizeof(r));
	dqt_attach_collect(&ch, &r, sizeof(r));
	ATF_CHECK_EQ_MSG(0, r.r[0].rv, "%ld stat calls failed", r.r[0].rv);
	ATF_CHECK_EQ(EVERY_N, dqt_count_resolve(&c, "rt-every", DQ_ROP_STAT));
	n = 0;
	for (i = dqt_find_resolve(&c, "rt-every", DQ_ROP_STAT, 0); i != -1;
	    i = dqt_find_resolve(&c, "rt-every", DQ_ROP_STAT, i + 1)) {
		dqt_resolve_at(&c, i, &rs);
		ATF_CHECK_STREQ(path, rs.path);
		ATF_CHECK_EQ(DQ_START_REAL_ROOT, rs.start_kind);
		ATF_CHECK((rs.rflags & (DQ_RF_STARTPATH_VALID |
		    DQ_RF_SYMLINK_RESTART)) == 0);
		ATF_CHECK_STREQ("", rs.startpath);
		n++;
	}
	ATF_CHECK_EQ(EVERY_N, n);
	dqt_stats2(&c, &st);
	ATF_CHECK_MSG(st.ds2_resolves >= EVERY_N, "ds2_resolves %ju",
	    (uintmax_t)st.ds2_resolves);
	ATF_CHECK_MSG(st.ds2_resolve_pass >= EVERY_N, "ds2_resolve_pass %ju",
	    (uintmax_t)st.ds2_resolve_pass);
	dqt_fini(&c);
}

static void
child_some_lookups(void *arg __unused, void *result)
{
	struct one_res *r = result;
	struct stat sb;

	r->r[0].rv = stat("/bin/sh", &sb);
	r->r[1].rv = stat("rt-missing", &sb);
}

/*
 * With no rule installed the standing counters and every reserved word
 * read 0, on a fresh queue and after attached lookups, all of which post
 * (review 2 N1; the struct grew by one reserved line, 2026-11-19).
 */
static void
check_stats2_zero(const struct dq_stats2 *st, const char *when)
{

	u_int i;

	/* No answer here is outside the structure rules (rev 8 2.4). */
	ATF_CHECK_EQ_MSG(0, st->ds2_abi_data, "%s: abi_data %ju",
	    when, (uintmax_t)st->ds2_abi_data);
	ATF_CHECK_EQ_MSG(0, st->ds2_implied_failed, "%s: implied_failed %ju",
	    when, (uintmax_t)st->ds2_implied_failed);
	ATF_CHECK_EQ_MSG(0, st->ds2_reserved_notes, "%s: reserved_notes %ju",
	    when, (uintmax_t)st->ds2_reserved_notes);
	/* A gauge: nothing waits on a quota here. */
	ATF_CHECK_EQ_MSG(0, st->ds2_quota_waiters, "%s: quota_waiters %ju",
	    when, (uintmax_t)st->ds2_quota_waiters);
	for (i = 0; i < nitems(st->ds2_reserved); i++)
		ATF_CHECK_EQ_MSG(0, st->ds2_reserved[i], "%s: reserved[%u] %ju",
		    when, i, (uintmax_t)st->ds2_reserved[i]);
	ATF_CHECK_EQ_MSG(0, st->ds2_standing_pass, "%s: standing pass %ju",
	    when, (uintmax_t)st->ds2_standing_pass);
	ATF_CHECK_EQ_MSG(0, st->ds2_standing_deny, "%s: standing deny %ju",
	    when, (uintmax_t)st->ds2_standing_deny);
}

ATF_TC(stats2_reserved_zero);
ATF_TC_HEAD(stats2_reserved_zero, tc)
{
	atf_tc_set_md_var(tc, "descr", "struct dq_stats2 is 400 bytes; with "
	    "no standing rule its standing counters and its reserved words "
	    "read 0 on a fresh queue and after attached lookups");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(stats2_reserved_zero, tc)
{
	struct dqt_ctl c;
	struct dqt_achild ch;
	struct one_res r;
	struct dq_stats2 st;

	ATF_REQUIRE_EQ(400, sizeof(struct dq_stats2));
	ATF_REQUIRE_EQ(DQ_STATS2_RESERVED, nitems(st.ds2_reserved));
	ATF_REQUIRE_EQ(5, DQ_STATS2_RESERVED);	/* 50 words, 45 used */
	dqt_init(&c);
	dqt_stats2(&c, &st);
	ATF_CHECK_EQ(sizeof(st), st.ds2_size);
	check_stats2_zero(&st, "fresh");
	dqt_attach_spawn(&c, &ch, child_some_lookups, NULL);
	memset(&r, 0, sizeof(r));
	dqt_attach_collect(&ch, &r, sizeof(r));
	dqt_stats2(&c, &st);
	ATF_CHECK(st.ds2_resolves >= 2);
	check_stats2_zero(&st, "after lookups");
	dqt_fini(&c);
}

/*
 * The deadline-0 matrix for consultations (rev 8 3.5 B1, owed by C8;
 * round 2 R2-0), with kern.dq.default_deadline_ms = 0: a requester's own
 * lookup waits with no deadline, held by the controller, while the
 * process goes away or its main thread leaves:
 * - exit_sibling: thread B calls _exit: the process exits, one INTERRUPT;
 * - sigkill: killed, one INTERRUPT;
 * - pthread_exit_main: the process lives on; the consultation is
 *   answered PASS and the call completes with no INTERRUPT.
 * Sites: stat (DQ_ROP_STAT), rename (DQ_ROP_RENAME, a mutation) and
 * socket (DQ_ROP_SOCKET).  The case timeout is the hang detector.
 */
enum c0_site { C0_STAT, C0_RENAME, C0_SOCKET };
enum c0_end { C0_EXIT_SIBLING, C0_SIGKILL, C0_PTHREAD_EXIT_MAIN };
#define	C0_EXIT		7	/* exit_sibling's status: no result sent */

struct c0_arg {
	enum c0_site	 site;
	enum c0_end	 end;
	int		 go[2];
	int		 gone[2];
	pthread_t	 main;
};

static int
c0_call(const struct c0_arg *a)
{
	struct stat sb;
	int fd;

	switch (a->site) {
	case C0_STAT:
		return (stat("c0-stat", &sb) == 0 ? 0 : errno);
	case C0_RENAME:
		return (rename("c0-ren-a", "c0-ren-b") == 0 ? 0 : errno);
	case C0_SOCKET:
		fd = socket(AF_INET, SOCK_DGRAM, 0);
		return (fd >= 0 ? 0 : errno);
	}
	return (EINVAL);
}

static void *
c0_waiter(void *arg)
{
	struct c0_arg *a = arg;
	int error;

	error = c0_call(a);
	if (a->end == C0_PTHREAD_EXIT_MAIN)
		_exit(error == 0 ? C0_EXIT : 10);
	return (NULL);
}

static void *
c0_joiner(void *arg)
{
	struct c0_arg *a = arg;

	(void)pthread_join(a->main, NULL);
	(void)write(a->gone[1], "x", 1);
	return (NULL);
}

static void
child_c0(void *arg, void *result __unused)
{
	struct c0_arg *a = arg;
	pthread_t thr, joiner;
	char ch;

	if (pthread_create(&thr, NULL, c0_waiter, a) != 0)
		_exit(3);
	if (a->end == C0_PTHREAD_EXIT_MAIN) {
		a->main = pthread_self();
		if (pthread_create(&joiner, NULL, c0_joiner, a) != 0)
			_exit(3);
	}
	if (read(a->go[0], &ch, 1) != 1)
		_exit(4);
	if (a->end == C0_PTHREAD_EXIT_MAIN)
		pthread_exit(NULL);
	_exit(C0_EXIT);
}

static void
c0_case(enum c0_site site, enum c0_end end)
{
	struct dqt_ctl c;
	struct dqt_achild ch;
	struct c0_arg a;
	int fd, status;
	char b;

	if (site != C0_SOCKET) {
		fd = open(site == C0_STAT ? "c0-stat" : "c0-ren-a",
		    O_CREAT | O_WRONLY, 0644);
		ATF_REQUIRE(fd != -1);
		(void)close(fd);
	}
	dqt_sysctl_save_set_uint(DEFAULT_DEADLINE, 0);
	dqt_init(&c);
	if (site == C0_SOCKET)
		dqt_resolve_hold(&c, NULL, DQ_ROP_SOCKET);
	else
		dqt_resolve_hold(&c, site == C0_STAT ? "c0-stat" : "c0-ren",
		    0);
	memset(&a, 0, sizeof(a));
	a.site = site;
	a.end = end;
	ATF_REQUIRE_EQ(0, pipe(a.go));
	ATF_REQUIRE_EQ(0, pipe(a.gone));
	dqt_attach_spawn(&c, &ch, child_c0, &a);
	ATF_REQUIRE(dqt_wait_held(&c, 1, DQT_WAIT_MS));
	dqt_resolve_hold(&c, "", 0);
	switch (end) {
	case C0_EXIT_SIBLING:
		ATF_REQUIRE_EQ(1, write(a.go[1], "g", 1));
		status = dqt_attach_wait(&ch, NULL, 0);
		ATF_CHECK_MSG(WIFEXITED(status) &&
		    WEXITSTATUS(status) == C0_EXIT, "status %#x", status);
		ATF_CHECK(dqt_wait_interrupts(&c, 1, DQT_WAIT_MS));
		break;
	case C0_SIGKILL:
		ATF_REQUIRE_EQ(0, pdkill(ch.pd, SIGKILL));
		status = dqt_attach_wait(&ch, NULL, 0);
		ATF_CHECK_MSG(WIFSIGNALED(status) &&
		    WTERMSIG(status) == SIGKILL, "status %#x", status);
		ATF_CHECK(dqt_wait_interrupts(&c, 1, DQT_WAIT_MS));
		break;
	case C0_PTHREAD_EXIT_MAIN:
		ATF_REQUIRE_EQ(1, write(a.go[1], "g", 1));
		ATF_REQUIRE_EQ(1, read(a.gone[0], &b, 1));
		ATF_REQUIRE_EQ(0, dq_reply_resolve_pass(c.q,
		    dqt_held_id(&c, 0)));
		status = dqt_attach_wait(&ch, NULL, 0);
		ATF_CHECK_MSG(WIFEXITED(status) &&
		    WEXITSTATUS(status) == C0_EXIT,
		    "the waiting call failed or the process died: status %#x",
		    status);
		dqt_fence(&c);
		dqt_lock(&c);
		ATF_CHECK_EQ(0, c.ninterrupted);
		dqt_unlock(&c);
		break;
	}
	(void)close(a.go[0]);
	(void)close(a.go[1]);
	(void)close(a.gone[0]);
	(void)close(a.gone[1]);
	dqt_fini(&c);
	ATF_REQUIRE(dqt_sysctl_restore(DEFAULT_DEADLINE));
}

#define	C0_TC(name, site, end)						\
ATF_TC_WITH_CLEANUP(name);						\
ATF_TC_HEAD(name, tc)							\
{									\
	atf_tc_set_md_var(tc, "descr", "deadline-0 matrix: a " #site	\
	    " consultation waiting with no deadline, ended by " #end	\
	    " (rev 8 3.5)");						\
	atf_tc_set_md_var(tc, "require.user", "root");			\
	atf_tc_set_md_var(tc, "timeout", "60");				\
}									\
ATF_TC_BODY(name, tc)							\
{									\
	c0_case(site, end);						\
}									\
ATF_TC_CLEANUP(name, tc)						\
{									\
	(void)dqt_sysctl_restore(DEFAULT_DEADLINE);			\
}

C0_TC(stat_deadline0_exit_sibling, C0_STAT, C0_EXIT_SIBLING)
C0_TC(stat_deadline0_sigkill, C0_STAT, C0_SIGKILL)
C0_TC(stat_deadline0_pthread_exit_main, C0_STAT, C0_PTHREAD_EXIT_MAIN)
C0_TC(rename_deadline0_exit_sibling, C0_RENAME, C0_EXIT_SIBLING)
C0_TC(rename_deadline0_sigkill, C0_RENAME, C0_SIGKILL)
C0_TC(rename_deadline0_pthread_exit_main, C0_RENAME, C0_PTHREAD_EXIT_MAIN)
C0_TC(socket_deadline0_exit_sibling, C0_SOCKET, C0_EXIT_SIBLING)
C0_TC(socket_deadline0_sigkill, C0_SOCKET, C0_SIGKILL)
C0_TC(socket_deadline0_pthread_exit_main, C0_SOCKET, C0_PTHREAD_EXIT_MAIN)

/*
 * The boundary restart of a consultation in the default mode (issue
 * 2026-11-24 ... stop-all-proc (e)): thread A's socket(2) or
 * socketpair(2) consultation is held; thread B's execve(2) of a missing
 * image single-threads the process to the user boundary and then fails.
 * A's consultation is asked before anything is done, so it is given up
 * (INTERRUPT) and the call restarted: it is consulted again, answered
 * PASS and succeeds.  With signal set, a SIGUSR1 (caught, no SA_RESTART)
 * is pending on the process when the boundary aborts A's wait: B and the
 * main thread block it, and A's wait blocks every signal, so the two are
 * seen at the same wake.  The restart stands (ERESTART always restarts),
 * the handler runs once, and the call succeeds: no EINTR without a
 * failed wait of the caller's own.
 */
struct cbnd_arg {
	int		 pair;		/* socketpair, else socket */
	int		 signal;
	int		 go[2];
};

struct cbnd_res {
	struct dqt_rr	 call;
	struct dqt_rr	 exec;
	int		 handled;
};

static volatile sig_atomic_t cbnd_handled;
static struct cbnd_res *cbnd_r;
static struct cbnd_arg *cbnd_a;

static void
cbnd_on_usr1(int sig __unused)
{

	cbnd_handled++;
}

static void *
cbnd_caller(void *arg __unused)
{
	int sv[2];

	if (cbnd_a->pair)
		DQT_RR(cbnd_r->call, socketpair(AF_UNIX, SOCK_STREAM, 0, sv));
	else
		DQT_RR(cbnd_r->call, socket(AF_INET, SOCK_DGRAM, 0));
	return (NULL);
}

static void
child_bnd(void *arg, void *result)
{
	struct sigaction sa;
	sigset_t set;
	pthread_t thr;
	char ch;

	cbnd_a = arg;
	cbnd_r = result;
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = cbnd_on_usr1;
	(void)sigaction(SIGUSR1, &sa, NULL);
	if (pthread_create(&thr, NULL, cbnd_caller, NULL) != 0)
		_exit(3);
	/* Only A may take the signal (after its wait). */
	sigemptyset(&set);
	sigaddset(&set, SIGUSR1);
	(void)pthread_sigmask(SIG_BLOCK, &set, NULL);
	if (read(cbnd_a->go[0], &ch, 1) != 1)
		_exit(4);
	DQT_RR(cbnd_r->exec, execl("/nonexistent/dq_resolve_test", "x",
	    (char *)NULL));
	(void)pthread_join(thr, NULL);
	cbnd_r->handled = cbnd_handled;
}

static void
cbnd_case(int pair, int sig)
{
	struct dqt_ctl c;
	struct dqt_achild ch;
	struct cbnd_arg a;
	struct cbnd_res r;
	uint32_t op;

	op = pair ? DQ_ROP_SOCKETPAIR : DQ_ROP_SOCKET;
	dqt_init(&c);
	dqt_resolve_hold(&c, NULL, op);
	memset(&a, 0, sizeof(a));
	a.pair = pair;
	a.signal = sig;
	ATF_REQUIRE_EQ(0, pipe(a.go));
	dqt_attach_spawn(&c, &ch, child_bnd, &a);
	ATF_REQUIRE(dqt_wait_held(&c, 1, DQT_WAIT_MS));
	/* The restarted consultation is answered at once. */
	dqt_resolve_hold(&c, NULL, 0);
	if (sig)
		ATF_REQUIRE_EQ(0, pdkill(ch.pd, SIGUSR1));
	ATF_REQUIRE_EQ(1, write(a.go[1], "g", 1));
	memset(&r, 0, sizeof(r));
	dqt_attach_collect(&ch, &r, sizeof(r));
	ATF_CHECK_MSG(r.call.rv >= 0, "the call: %s (the boundary failed a "
	    "consultation that is asked before anything is done)",
	    strerror(r.call.err));
	ATF_CHECK_EQ(-1, r.exec.rv);
	ATF_CHECK_EQ(ENOENT, r.exec.err);
	ATF_CHECK_EQ(sig ? 1 : 0, r.handled);
	ATF_CHECK(dqt_wait_interrupts(&c, 1, DQT_WAIT_MS));
	ATF_CHECK_EQ(2, dqt_count_resolve(&c, "", op));
	(void)close(a.go[0]);
	(void)close(a.go[1]);
	dqt_fini(&c);
}

ATF_TC(boundary_socket_restarts);
ATF_TC_HEAD(boundary_socket_restarts, tc)
{
	atf_tc_set_md_var(tc, "descr", "default mode: a sibling's failing "
	    "execve gives up a held socket(2) consultation and restarts the "
	    "call, which is consulted again and succeeds");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "60");
}
ATF_TC_BODY(boundary_socket_restarts, tc)
{

	cbnd_case(0, 0);
}

ATF_TC(boundary_socketpair_restarts);
ATF_TC_HEAD(boundary_socketpair_restarts, tc)
{
	atf_tc_set_md_var(tc, "descr", "default mode: as "
	    "boundary_socket_restarts for socketpair(2)");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "60");
}
ATF_TC_BODY(boundary_socketpair_restarts, tc)
{

	cbnd_case(1, 0);
}

ATF_TC(boundary_and_signal_one_wake);
ATF_TC_HEAD(boundary_and_signal_one_wake, tc)
{
	atf_tc_set_md_var(tc, "descr", "default mode: a caught signal "
	    "without SA_RESTART pending when a sibling's execve aborts a held "
	    "socket(2) consultation: the call restarts and succeeds, the "
	    "handler runs once, no EINTR");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "60");
}
ATF_TC_BODY(boundary_and_signal_one_wake, tc)
{

	cbnd_case(0, 1);
}

/*
 * The start hint is relative to the process's root (D131), so a start
 * outside that root has none (Q15, issue 2026-11-17 dq-startpath-hint):
 * vn_fullpath stops at the global root as well, and the global path of a
 * directory opened before chroot(2), or of a working directory chroot
 * leaves behind, reads like a path under the new root.  A start under the
 * new root keeps its hint, relative to that root.
 */
struct outroot_res {
	struct dqt_rr	 r[6];
};

static void
child_outside_root(void *arg __unused, void *result)
{
	struct outroot_res *r = result;
	struct stat sb;
	int d, d2;

	DQT_RR(r->r[0], open("rso-outside", O_RDONLY | O_DIRECTORY));
	d = (int)r->r[0].rv;
	DQT_RR(r->r[1], chroot("rso-newroot"));
	if (d >= 0)
		DQT_RR(r->r[2], fstatat(d, "rso-of", &sb, 0));
	/* The working directory stays outside: chroot does not chdir. */
	DQT_RR(r->r[3], stat("rso-cf", &sb));
	DQT_RR(r->r[4], open("/rso-inside", O_RDONLY | O_DIRECTORY));
	d2 = (int)r->r[4].rv;
	if (d2 >= 0)
		DQT_RR(r->r[5], fstatat(d2, "rso-if", &sb, 0));
}

/* The STAT of exactly path from a start of kind. */
static void
outroot_find(struct dqt_ctl *c, const char *path, uint32_t kind,
    struct dqt_resolve_seen *rs)
    __requires_unlocked(c->mtx)
{
	int i;

	for (i = dqt_find_resolve(c, path, DQ_ROP_STAT, 0); i != -1;
	    i = dqt_find_resolve(c, path, DQ_ROP_STAT, i + 1)) {
		dqt_resolve_at(c, i, rs);
		if (rs->start_kind == kind && strcmp(rs->path, path) == 0)
			return;
	}
	atf_tc_fail("no STAT of %s from start kind %u", path, kind);
}

static void
outroot_touch(const char *path)
{
	int fd;

	fd = open(path, O_CREAT | O_WRONLY, 0644);
	ATF_REQUIRE_MSG(fd >= 0, "%s: %s", path, strerror(errno));
	(void)close(fd);
}

ATF_TC(startpath_outside_root_invalid);
ATF_TC_HEAD(startpath_outside_root_invalid, tc)
{
	atf_tc_set_md_var(tc, "descr", "a start outside the process's root "
	    "(a directory descriptor opened before chroot, the working "
	    "directory chroot left behind) carries no start hint: "
	    "DQ_RF_STARTPATH_VALID clear; a start under the new root keeps "
	    "its hint, relative to that root (Q15)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(startpath_outside_root_invalid, tc)
{
	struct dqt_resolve_seen rs;
	struct dqt_ctl c;
	struct dqt_achild ch;
	struct outroot_res r;
	int k;

	ATF_REQUIRE_EQ(0, mkdir("rso-outside", 0755));
	ATF_REQUIRE_EQ(0, mkdir("rso-newroot", 0755));
	ATF_REQUIRE_EQ(0, mkdir("rso-newroot/rso-inside", 0755));
	outroot_touch("rso-outside/rso-of");
	outroot_touch("rso-cf");
	outroot_touch("rso-newroot/rso-inside/rso-if");
	dqt_init(&c);
	dqt_attach_spawn(&c, &ch, child_outside_root, NULL);
	memset(&r, 0, sizeof(r));
	dqt_attach_collect(&ch, &r, sizeof(r));
	for (k = 0; k < 6; k++)
		ATF_REQUIRE_EQ_MSG(0, r.r[k].err, "step %d: %s", k,
		    strerror(r.r[k].err));

	/* The descriptor opened before chroot. */
	outroot_find(&c, "rso-of", DQ_START_REAL_DIRFD, &rs);
	ATF_CHECK_MSG((rs.rflags & DQ_RF_STARTPATH_VALID) == 0,
	    "outside dirfd: hint \"%s\" marked valid", rs.startpath);
	ATF_CHECK_STREQ("", rs.startpath);

	/* The working directory, outside the new root. */
	outroot_find(&c, "rso-cf", DQ_START_REAL_CWD, &rs);
	ATF_CHECK_MSG((rs.rflags & DQ_RF_STARTPATH_VALID) == 0,
	    "outside cwd: hint \"%s\" marked valid", rs.startpath);
	ATF_CHECK_STREQ("", rs.startpath);

	/* A directory under the new root: relative to it. */
	outroot_find(&c, "rso-if", DQ_START_REAL_DIRFD, &rs);
	ATF_CHECK((rs.rflags & DQ_RF_STARTPATH_VALID) != 0);
	ATF_CHECK_STREQ("/rso-inside", rs.startpath);
	dqt_fini(&c);
}

/*
 * D149, as amended: a lookup that creates nothing has done nothing when a
 * signal ends any of its consultations, so SA_RESTART restarts the call
 * whichever consultation it lands in, not only the first.  The second
 * consultation here is the re-consultation of a relative symbolic link's
 * target (start REAL_SYMDIR) in a FIFO open without O_CREAT; the signal
 * lands while the controller holds it.  Issue
 * 2026-11-19-dqpass-fifo-open-sa-restart-eintr.
 *
 * What "the call restarts" means is what SA_RESTART means everywhere
 * else: ERESTART leaves the kernel, the handler runs, and the system call
 * is executed again from the user boundary (dq.4, Interruption: "the call
 * restarts (SA_RESTART) and posts again ... A restart copies the path in
 * again").  The re-executed open is a new intent: the link is posted
 * again (its PASS lives in the old intent, not across system calls) and
 * so is its target, 2 and 2, with exactly one INTERRUPT (the held target)
 * and no reply to a withdrawn event.  A restart inside namei cannot stand
 * in for it: the signal that ended the wait stays pending (TDA_SIG is
 * cleared only at the user boundary, ast_handler), so a restarted
 * catching wait ends at once (sleepq_check_ast_sc_locked ->
 * sig_ast_needsigchk) and the lookup spins, posting and withdrawing the
 * target's consultation, until a controller reply happens to land inside
 * one abort window.  On failure every recorded consultation goes to
 * stderr: dqt_count_resolve's value, the INTERRUPTs, the failed replies
 * and the kernel's own counters, so one guest run says which it was.
 *
 * The handler-first case pins the order the user sees: the handler
 * rewrites the path buffer the child passed to open(2), so the restarted
 * call opens the new bytes (a link to a regular file), as a plain
 * open(2) restarted by SA_RESTART does; a lookup restarted inside the
 * kernel would open the old bytes (the FIFO) before the handler ran.
 */
static char rs2_path[32];

static void
on_usr1_rs2(int sig __unused)
{

	/* The bytes a restarted call copies in again. */
	memcpy(rs2_path, "rt-rs2-m", sizeof("rt-rs2-m"));
}

static void
child_restart_second(void *arg, void *result)
{
	struct one_res *r = result;
	struct sigaction sa;
	struct stat sb;
	int fd;

	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = arg != NULL ? on_usr1_rs2 : on_usr1;
	sa.sa_flags = SA_RESTART;
	(void)sigemptyset(&sa.sa_mask);
	if (sigaction(SIGUSR1, &sa, NULL) != 0)
		_exit(70);
	memcpy(rs2_path, "rt-rs2-l", sizeof("rt-rs2-l"));
	/* Non-blocking: once restarted, the open completes without a peer. */
	DQT_RR(r->r[0], open(rs2_path, O_RDONLY | O_NONBLOCK));
	fd = (int)r->r[0].rv;
	if (fd >= 0) {
		/* r[1]: the opened object's type (S_IFMT bits). */
		DQT_RR(r->r[1], fstat(fd, &sb));
		if (r->r[1].rv == 0)
			r->r[1].rv = (long)(sb.st_mode & S_IFMT);
		(void)close(fd);
	}
}

/*
 * Everything the controller saw and the kernel counted, to stderr.
 * dqt_count_resolve alone reports no value, and a spinning restart is
 * told from a missing one only by the records.
 */
static void
rs2_dump(struct dqt_ctl *c, const char *why)
    __requires_unlocked(c->mtx)
{
	struct dq_stats2 st;
	int i;

	fprintf(stderr, "%s: recorded RESOLVEs:\n", why);
	dqt_lock(c);
	for (i = 0; i < c->nrs; i++)
		fprintf(stderr, "  [%d] id %ju op %u class %u start %u "
		    "rflags %#x path \"%s\" path2 \"%s\" startpath \"%s\"\n",
		    i, (uintmax_t)c->rs[i].id, c->rs[i].op, c->rs[i].cls,
		    c->rs[i].start_kind, c->rs[i].rflags, c->rs[i].path,
		    c->rs[i].path2, c->rs[i].startpath);
	fprintf(stderr, "  %d INTERRUPT(s):", c->ninterrupted);
	for (i = 0; i < c->ninterrupted && i < DQT_MAX_INTERRUPTS; i++)
		fprintf(stderr, " %ju", (uintmax_t)c->interrupted[i]);
	fprintf(stderr, "\n  %d held, %u failed replies (last errno %d)\n",
	    c->nheld, c->reply_failures, c->last_reply_errno);
	dqt_unlock(c);
	if (dq_get_stats2(c->q, &st) == 0)
		fprintf(stderr, "  kernel: resolves %ju, resolve_pass %ju, "
		    "events posted %ju, delivered %ju, interrupts %ju, "
		    "replies %ju, late replies %ju, failclosed %ju\n",
		    (uintmax_t)st.ds2_resolves, (uintmax_t)st.ds2_resolve_pass,
		    (uintmax_t)st.ds2_events_posted,
		    (uintmax_t)st.ds2_events_delivered,
		    (uintmax_t)st.ds2_interrupts, (uintmax_t)st.ds2_replies,
		    (uintmax_t)st.ds2_late_replies,
		    (uintmax_t)st.ds2_resolve_failclosed);
	else
		fprintf(stderr, "  dq_get_stats2: %s\n", strerror(errno));
}

/*
 * Run one restart case: hold the target's consultation, let the child
 * reach it, clear the hold, signal.  Afterwards: one INTERRUPT naming the
 * held id, no failed reply, and the counts the caller expects, with the
 * dump on any failure.
 */
struct rs2_want {
	const char	*why;
	void		*arg;		/* child_restart_second's arg */
	long		 rv_ok;		/* open: 1 succeeds, else -1 */
	int		 err;		/* its errno when rv_ok is -1 */
	long		 type;		/* S_IF* of the opened object */
	const char	*names[4];	/* consulted names, "" ends */
	int		 counts[4];	/* their expected record counts */
};

static void
rs2_run(struct dqt_ctl *c, const struct rs2_want *w)
    __requires_unlocked(c->mtx)
{
	struct dqt_resolve_seen rs;
	struct dqt_achild ch;
	struct one_res r;
	uint64_t id, intr0;
	unsigned nfail;
	int counts[4], i, nint, nheld;
	bool ok;

	ATF_REQUIRE_EQ(0, dq_queue_set_flags(c->q, DQ_QF_INTR, 0, NULL));
	/* Only the target's consultation names the FIFO: the second one. */
	dqt_resolve_hold(c, "rt-rs2-fifo", 0);
	dqt_attach_spawn(c, &ch, child_restart_second, w->arg);
	ATF_REQUIRE(dqt_wait_held(c, 1, DQT_WAIT_MS));
	dqt_resolve_hold(c, "", 0);
	id = dqt_held_id(c, 0);
	ATF_REQUIRE(dqt_find_resolve(c, "rt-rs2-l", DQ_ROP_OPEN, 0) != -1);
	i = dqt_find_resolve(c, "rt-rs2-fifo", DQ_ROP_OPEN, 0);
	ATF_REQUIRE(i != -1);
	dqt_resolve_at(c, i, &rs);
	ATF_REQUIRE_EQ(id, rs.id);
	ATF_REQUIRE_EQ(DQ_START_REAL_SYMDIR, rs.start_kind);
	ATF_REQUIRE_EQ(0, pdkill(ch.pd, SIGUSR1));
	memset(&r, 0, sizeof(r));
	dqt_attach_collect(&ch, &r, sizeof(r));
	ATF_CHECK(dqt_wait_interrupts(c, 1, DQT_WAIT_MS));

	for (i = 0; i < 4 && w->names[i][0] != '\0'; i++)
		counts[i] = dqt_count_resolve(c, w->names[i], DQ_ROP_OPEN);
	dqt_lock(c);
	nint = c->ninterrupted;
	intr0 = nint > 0 ? c->interrupted[0] : 0;
	nheld = c->nheld;
	nfail = c->reply_failures;
	dqt_unlock(c);
	ok = (w->rv_ok > 0 ? r.r[0].rv >= 0 && r.r[1].rv == w->type :
	    r.r[0].rv == -1 && r.r[0].err == w->err) &&
	    nint == 1 && intr0 == id && nheld == 1 && nfail == 0;
	for (i = 0; i < 4 && w->names[i][0] != '\0'; i++)
		ok = ok && counts[i] == w->counts[i];
	if (!ok)
		rs2_dump(c, w->why);
	if (w->rv_ok > 0) {
		ATF_CHECK_MSG(r.r[0].rv >= 0, "%s: open: %s (the call did "
		    "not restart)", w->why, strerror(r.r[0].err));
		if (r.r[0].rv >= 0)
			ATF_CHECK_EQ_MSG(w->type, r.r[1].rv, "%s: opened "
			    "S_IFMT %#lo, want %#lo (the restarted call "
			    "copied the path in before the handler ran)",
			    w->why, r.r[1].rv, w->type);
	} else {
		ATF_CHECK_EQ_MSG(-1, r.r[0].rv, "%s: open succeeded", w->why);
		ATF_CHECK_EQ_MSG(w->err, r.r[0].err, "%s: open: %s", w->why,
		    strerror(r.r[0].err));
	}
	ATF_CHECK_EQ_MSG(1, nint, "%s: %d INTERRUPTs, want the held "
	    "target's alone (more: the restarted lookup posted and withdrew "
	    "again inside the kernel)", w->why, nint);
	ATF_CHECK_EQ_MSG(id, intr0, "%s: INTERRUPT names %ju, the held "
	    "target is %ju", w->why, (uintmax_t)intr0, (uintmax_t)id);
	ATF_CHECK_EQ_MSG(1, nheld, "%s: %d held events, want the target "
	    "alone", w->why, nheld);
	ATF_CHECK_EQ_MSG(0, nfail, "%s: %u replies failed (a reply to an "
	    "event the requester had withdrawn)", w->why, nfail);
	for (i = 0; i < 4 && w->names[i][0] != '\0'; i++)
		ATF_CHECK_EQ_MSG(w->counts[i], counts[i], "%s: \"%s\" "
		    "consulted %d times, want %d", w->why, w->names[i],
		    counts[i], w->counts[i]);
}

ATF_TC(restart_second_consult);
ATF_TC_HEAD(restart_second_consult, tc)
{
	atf_tc_set_md_var(tc, "descr", "DQ_QF_INTR: an SA_RESTART signal "
	    "during the second consultation of a FIFO open (its relative "
	    "symbolic link's target) restarts the call, which then succeeds; "
	    "the lookup creates nothing, so it is not failed with EINTR "
	    "(D149 as amended).  The restart is the system call's, from the "
	    "user boundary (dq.4: the call restarts and posts again): a new "
	    "intent posts the link and its target again, 2 and 2, after one "
	    "INTERRUPT for the held target and with no failed reply.  A "
	    "restart inside namei cannot be that: the signal stays pending "
	    "until the user boundary, so the restarted wait ends at once and "
	    "the lookup spins until a reply lands by chance");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(restart_second_consult, tc)
{
	static const struct rs2_want w = {
		.why = "restart_second_consult",
		.arg = NULL,
		.rv_ok = 1,
		.type = S_IFIFO,
		.names = { "rt-rs2-l", "rt-rs2-fifo", "", "" },
		.counts = { 2, 2, 0, 0 },
	};
	struct dqt_ctl c;

	ATF_REQUIRE_EQ(0, mkfifo("rt-rs2-fifo", 0644));
	ATF_REQUIRE_EQ(0, symlink("rt-rs2-fifo", "rt-rs2-l"));
	dqt_init(&c);
	rs2_run(&c, &w);
	dqt_fini(&c);
}

ATF_TC(restart_second_consult_handler_first);
ATF_TC_HEAD(restart_second_consult_handler_first, tc)
{
	atf_tc_set_md_var(tc, "descr", "the SA_RESTART handler runs before "
	    "the restarted call: it rewrites the path buffer from the FIFO's "
	    "link to a regular file's link, and the restarted open copies the "
	    "new bytes in (dq.4: a restart copies the path in again) and "
	    "opens the regular file; the old link and the FIFO were "
	    "consulted once each, the new link and the file once each.  A "
	    "lookup restarted inside the kernel would open the FIFO before "
	    "the handler ran: a difference from every SA_RESTART restart");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(restart_second_consult_handler_first, tc)
{
	static int handler_first = 1;
	static const struct rs2_want w = {
		.why = "restart_second_consult_handler_first",
		.arg = &handler_first,
		.rv_ok = 1,
		.type = S_IFREG,
		.names = { "rt-rs2-l", "rt-rs2-fifo", "rt-rs2-m",
		    "rt-rs2-file" },
		.counts = { 1, 1, 1, 1 },
	};
	struct dqt_ctl c;
	int fd;

	ATF_REQUIRE_EQ(0, mkfifo("rt-rs2-fifo", 0644));
	ATF_REQUIRE_EQ(0, symlink("rt-rs2-fifo", "rt-rs2-l"));
	fd = open("rt-rs2-file", O_CREAT | O_WRONLY, 0644);
	ATF_REQUIRE(fd != -1);
	(void)close(fd);
	ATF_REQUIRE_EQ(0, symlink("rt-rs2-file", "rt-rs2-m"));
	dqt_init(&c);
	rs2_run(&c, &w);
	dqt_fini(&c);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, families);
	ATF_TP_ADD_TC(tp, errno_answers);
	ATF_TP_ADD_TC(tp, reply_validation);
	ATF_TP_ADD_TC(tp, deadline_eio);
	ATF_TP_ADD_TC(tp, controller_exit_fails_closed);
	ATF_TP_ADD_TC(tp, signal_lookup_uninterruptible);
	ATF_TP_ADD_TC(tp, signal_lookup_intr);
	ATF_TP_ADD_TC(tp, signal_mutation_intr);
	ATF_TP_ADD_TC(tp, boundary_mutation_intr);
	ATF_TP_ADD_TC(tp, path_swap_reconsults);
	ATF_TP_ADD_TC(tp, depth_full_waits);
	ATF_TP_ADD_TC(tp, i5_no_new_privileges);
	ATF_TP_ADD_TC(tp, two_path_calls);
	ATF_TP_ADD_TC(tp, slot_revalidation);
	ATF_TP_ADD_TC(tp, kernel_consumer_rows);
	ATF_TP_ADD_TC(tp, mount_anon_attached_refused);
	ATF_TP_ADD_TC(tp, mount_anon_nullfs_served_lowerfd);
	ATF_TP_ADD_TC(tp, kernel_consumer_quotaon);
	ATF_TP_ADD_TC(tp, attached_kernel_paths);
	ATF_TP_ADD_TC(tp, swapon_consult_ahead);
	ATF_TP_ADD_TC(tp, unmount_refused);
	ATF_TP_ADD_TC(tp, unmount_literal_fallback);
	ATF_TP_ADD_TC(tp, link_eagain_eio);
	ATF_TP_ADD_TC(tp, every_lookup_posts);
	ATF_TP_ADD_TC(tp, stats2_reserved_zero);
	ATF_TP_ADD_TC(tp, stat_deadline0_exit_sibling);
	ATF_TP_ADD_TC(tp, stat_deadline0_sigkill);
	ATF_TP_ADD_TC(tp, stat_deadline0_pthread_exit_main);
	ATF_TP_ADD_TC(tp, rename_deadline0_exit_sibling);
	ATF_TP_ADD_TC(tp, rename_deadline0_sigkill);
	ATF_TP_ADD_TC(tp, rename_deadline0_pthread_exit_main);
	ATF_TP_ADD_TC(tp, socket_deadline0_exit_sibling);
	ATF_TP_ADD_TC(tp, socket_deadline0_sigkill);
	ATF_TP_ADD_TC(tp, socket_deadline0_pthread_exit_main);
	ATF_TP_ADD_TC(tp, boundary_socket_restarts);
	ATF_TP_ADD_TC(tp, boundary_socketpair_restarts);
	ATF_TP_ADD_TC(tp, boundary_and_signal_one_wake);
	ATF_TP_ADD_TC(tp, startpath_outside_root_invalid);
	ATF_TP_ADD_TC(tp, restart_second_consult);
	ATF_TP_ADD_TC(tp, restart_second_consult_handler_first);
	return (atf_no_error());
}
