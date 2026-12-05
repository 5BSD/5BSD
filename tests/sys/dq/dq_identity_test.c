/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * The presented identity: everything fstat(2), fstatfs(2), fpathconf(2),
 * F_KINFO, procstat and the /dev/fd links answer about a served file comes
 * from the identity the controller minted, and must equal what the real
 * file whose identity it is answered when the identity was taken.  None of
 * these operations posts an event, so they run in the controller process
 * itself (plan section 3 rule 7: the EDEADLK scan is only in operations
 * that post).
 */

#include <sys/param.h>
#include <sys/event.h>
#include <sys/mac.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/user.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <libutil.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define	DQ_WANT_PC_NAMES
#include "dqt_tree.h"

#define	DATA_LEN	8192

static unsigned char data[DATA_LEN];
static char oracle_path[DQT_PATH_MAX];

/* The snapshot the identity was built from: the served answers must equal it. */
struct snapshot {
	struct stat	 st;
	struct statfs	 sfs;
	long		 pc_value[DQ_PC_NCOUNT];
	int		 pc_errno[DQ_PC_NCOUNT];
};

static void
take_snapshot(int fd, struct snapshot *snap)
{
	int i;

	ATF_REQUIRE_EQ(0, fstat(fd, &snap->st));
	ATF_REQUIRE_EQ(0, fstatfs(fd, &snap->sfs));
	for (i = 0; i < DQ_PC_NCOUNT; i++) {
		errno = 0;
		snap->pc_value[i] = fpathconf(fd, dq_pc_names[i]);
		snap->pc_errno[i] = snap->pc_value[i] == -1 ? errno : 0;
	}
}

/*
 * The identity is built from the same stat/statfs/pathconf calls the
 * snapshot records, in the same order, so the two agree exactly.
 */
static struct dqt_object *
mint_snapshot(struct dqt_ctl *c, int oracle, struct snapshot *snap,
    const struct dq_policy *pol)
{
	struct dq_ident_file *ident;
	struct dq_policy defpol;
	struct dqt_object *o;

	take_snapshot(oracle, snap);
	ident = calloc(1, sizeof(*ident));
	ATF_REQUIRE(ident != NULL);
	ATF_REQUIRE_EQ(0, dq_ident_from_stat(ident, oracle_path, &snap->st,
	    &snap->sfs, oracle));
	if (pol == NULL) {
		dq_policy_default(&defpol);
		pol = &defpol;
	}
	o = dqt_mint_ident(c, ident, pol, data, sizeof(data));
	free(ident);
	return (o);
}

ATF_TC(fstat_fields);
ATF_TC_HEAD(fstat_fields, tc)
{
	atf_tc_set_md_var(tc, "descr", "fstat(2) of a served file answers "
	    "every field of the presented identity");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(fstat_fields, tc)
{
	struct dqt_ctl c;
	struct snapshot snap;
	struct dqt_object *o;
	struct stat st;
	int oracle;

	dqt_fill(data, sizeof(data), 1);
	oracle = dqt_make_oracle("oracle", data, sizeof(data), oracle_path,
	    sizeof(oracle_path));
	dqt_init(&c);
	o = mint_snapshot(&c, oracle, &snap, NULL);

	ATF_REQUIRE_EQ(0, fstat(o->fd, &st));
	dqt_check_stat_eq(&st, &snap.st);
	ATF_CHECK(S_ISREG(st.st_mode));
	/* No GETATTR event was asked for: the identity answered locally. */
	dqt_lock(&c);
	ATF_CHECK_EQ(0, c.events[DQ_OP_GETATTR]);
	dqt_unlock(&c);
	dqt_fini(&c);
	(void)close(oracle);
}

ATF_TC(fstatfs_fields);
ATF_TC_HEAD(fstatfs_fields, tc)
{
	atf_tc_set_md_var(tc, "descr", "fstatfs(2) of a served file answers "
	    "the presented statfs, f_version forced, unfiltered (D87)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(fstatfs_fields, tc)
{
	struct dqt_ctl c;
	struct snapshot snap;
	struct dqt_object *o;
	struct statfs sfs;
	int oracle;

	dqt_fill(data, sizeof(data), 2);
	oracle = dqt_make_oracle("oracle", data, sizeof(data), oracle_path,
	    sizeof(oracle_path));
	dqt_init(&c);
	o = mint_snapshot(&c, oracle, &snap, NULL);

	ATF_REQUIRE_EQ(0, fstatfs(o->fd, &sfs));
	/*
	 * D87: the identity's statfs is presented as minted; no mount exists
	 * for prison_enforce_statfs to filter, so a jailed requester would
	 * see the controller's view.  Outside a jail the two are the same.
	 */
	dqt_check_statfs_eq(&sfs, &snap.sfs);
	dqt_fini(&c);
	(void)close(oracle);
}

ATF_TC(fpathconf_names);
ATF_TC_HEAD(fpathconf_names, tc)
{
	atf_tc_set_md_var(tc, "descr", "fpathconf(2) answers every name the "
	    "real file answered and refuses the rest with EINVAL");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(fpathconf_names, tc)
{
	/* Names a regular file never answers: outside dq_pc_names[]. */
	static const int unknown_names[] = { 11, 13, 19, 20, 22, 52, 56, 58,
	    71, 100 };
	struct dqt_ctl c;
	struct snapshot snap;
	struct dqt_object *o;
	long value;
	size_t j;
	int err, i, oracle;

	dqt_fill(data, sizeof(data), 3);
	oracle = dqt_make_oracle("oracle", data, sizeof(data), oracle_path,
	    sizeof(oracle_path));
	dqt_init(&c);
	o = mint_snapshot(&c, oracle, &snap, NULL);

	for (i = 0; i < DQ_PC_NCOUNT; i++) {
		errno = 0;
		value = fpathconf(o->fd, dq_pc_names[i]);
		err = value == -1 ? errno : 0;
		ATF_CHECK_EQ_MSG(snap.pc_value[i], value,
		    "_PC_ %d: served %ld oracle %ld", dq_pc_names[i], value,
		    snap.pc_value[i]);
		ATF_CHECK_EQ_MSG(snap.pc_errno[i], err,
		    "_PC_ %d: served errno %d oracle errno %d",
		    dq_pc_names[i], err, snap.pc_errno[i]);
	}
	/* _PC_ASYNC_IO is answered before dispatch for every descriptor. */
	ATF_CHECK_EQ(_POSIX_ASYNCHRONOUS_IO, fpathconf(o->fd, _PC_ASYNC_IO));
	for (j = 0; j < nitems(unknown_names); j++) {
		errno = 0;
		ATF_CHECK_EQ(-1, fpathconf(o->fd, unknown_names[j]));
		ATF_CHECK_EQ_MSG(EINVAL, errno, "name %d: errno %d",
		    unknown_names[j], errno);
	}
	dqt_fini(&c);
	(void)close(oracle);
}

ATF_TC(kinfo_file);
ATF_TC_HEAD(kinfo_file, tc)
{
	atf_tc_set_md_var(tc, "descr", "F_KINFO and kinfo_getfile(3) (what "
	    "procstat -f reads) describe a served file as the presented vnode");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(kinfo_file, tc)
{
	struct dqt_ctl c;
	struct snapshot snap;
	struct dqt_object *o;
	struct kinfo_file kif, *files;
	int cnt, i, oracle;
	bool found;

	dqt_fill(data, sizeof(data), 4);
	oracle = dqt_make_oracle("oracle", data, sizeof(data), oracle_path,
	    sizeof(oracle_path));
	dqt_init(&c);
	o = mint_snapshot(&c, oracle, &snap, NULL);

	memset(&kif, 0, sizeof(kif));
	kif.kf_structsize = sizeof(kif);
	ATF_REQUIRE_EQ(0, fcntl(o->fd, F_KINFO, &kif));
	ATF_CHECK_EQ(KF_TYPE_VNODE, kif.kf_type);
	ATF_CHECK_EQ(KF_VTYPE_VREG, kif.kf_un.kf_file.kf_file_type);
	ATF_CHECK_STREQ(oracle_path, kif.kf_path);
	ATF_CHECK_EQ(snap.st.st_dev, kif.kf_un.kf_file.kf_file_fsid);
	ATF_CHECK_EQ((uint32_t)snap.st.st_dev,
	    kif.kf_un.kf_file.kf_file_fsid_freebsd11);
	ATF_CHECK_EQ(snap.st.st_ino, kif.kf_un.kf_file.kf_file_fileid);
	ATF_CHECK_EQ(snap.st.st_mode, kif.kf_un.kf_file.kf_file_mode);
	ATF_CHECK_EQ((uint64_t)snap.st.st_size, kif.kf_un.kf_file.kf_file_size);
	ATF_CHECK_EQ(snap.st.st_rdev, kif.kf_un.kf_file.kf_file_rdev);
	ATF_CHECK_EQ(snap.st.st_nlink, kif.kf_un.kf_file.kf_file_nlink);
	/* The generic layer reports the open mode: read-only. */
	ATF_CHECK((kif.kf_flags & KF_FLAG_READ) != 0);
	ATF_CHECK((kif.kf_flags & KF_FLAG_WRITE) == 0);

	/* The process-wide table procstat -f prints lists the same path. */
	files = kinfo_getfile(getpid(), &cnt);
	ATF_REQUIRE(files != NULL);
	found = false;
	for (i = 0; i < cnt; i++) {
		if (files[i].kf_fd == o->fd) {
			found = true;
			ATF_CHECK_EQ(KF_TYPE_VNODE, files[i].kf_type);
			ATF_CHECK_STREQ(oracle_path, files[i].kf_path);
			ATF_CHECK_EQ(snap.st.st_ino,
			    files[i].kf_un.kf_file.kf_file_fileid);
		}
	}
	ATF_CHECK(found);
	free(files);
	dqt_fini(&c);
	(void)close(oracle);
}

ATF_TC_WITH_CLEANUP(devfd_links);
ATF_TC_HEAD(devfd_links, tc)
{
	atf_tc_set_md_var(tc, "descr", "readlink and realpath of an fdescfs "
	    "fd link name the presented path (fdescfs asks fo_fill_kinfo)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(devfd_links, tc)
{
	struct dqt_ctl c;
	struct snapshot snap;
	struct dqt_object *o;
	char link[PATH_MAX], target[PATH_MAX], resolved[PATH_MAX];
	ssize_t n;
	int oracle;

	/*
	 * A private fdescfs instance in the work directory (the guest may not
	 * mount one on /dev/fd).  A plain mount presents VCHR nodes, which
	 * readlink(2) refuses (kern_readlink_vp: VLNK or VV_READLINK); the
	 * rdlnk option makes them VLNK, so readlink answers and namei follows
	 * the link, which is what realpath(3) relies on.
	 */
	dqt_mount_fdesc("rdlnk");
	dqt_fill(data, sizeof(data), 5);
	oracle = dqt_make_oracle("oracle", data, sizeof(data), oracle_path,
	    sizeof(oracle_path));
	dqt_init(&c);
	o = mint_snapshot(&c, oracle, &snap, NULL);

	snprintf(link, sizeof(link), "%s/%d", DQT_FDESC_DIR, o->fd);
	n = readlink(link, target, sizeof(target) - 1);
	ATF_REQUIRE_MSG(n > 0, "readlink %s: %s", link, strerror(errno));
	target[n] = '\0';
	ATF_CHECK_STREQ(oracle_path, target);
	/* namei follows the link to the real file the identity names. */
	ATF_REQUIRE_MSG(realpath(link, resolved) != NULL, "realpath %s: %s",
	    link, strerror(errno));
	ATF_CHECK_STREQ(oracle_path, resolved);
	dqt_fini(&c);
	(void)close(oracle);
}
ATF_TC_CLEANUP(devfd_links, tc)
{
	dqt_umount_fdesc();
}

ATF_TC(mac_get_fd);
ATF_TC_HEAD(mac_get_fd, tc)
{
	atf_tc_set_md_var(tc, "descr", "__mac_get_fd on a served file");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(mac_get_fd, tc)
{
	struct dqt_ctl c;
	struct snapshot snap;
	struct dqt_object *o;
	mac_t label;
	int oracle, real, real_errno, served;

	dqt_fill(data, sizeof(data), 6);
	oracle = dqt_make_oracle("oracle", data, sizeof(data), oracle_path,
	    sizeof(oracle_path));
	dqt_init(&c);
	o = mint_snapshot(&c, oracle, &snap, NULL);

	ATF_REQUIRE_MSG(mac_prepare_file_label(&label) == 0,
	    "mac_prepare_file_label: %s", strerror(errno));
	/*
	 * Stage 1a: __mac_get_fd dispatches on f_type and has no DTYPE_DQ
	 * arm (mac_syscalls.c), so a served file answers the default EINVAL
	 * where a real file answers its vnode label (design D22 asks for an
	 * empty label; recorded as a stage 1a difference).
	 */
	errno = 0;
	ATF_CHECK_EQ(-1, mac_get_fd(o->fd, label));
	ATF_CHECK_EQ(EINVAL, errno);
	/* The oracle: the real file answers its label. */
	errno = 0;
	real = mac_get_fd(oracle, label);
	real_errno = errno;
	served = mac_get_fd(o->fd, label);
	mac_free(label);
	dqt_fini(&c);
	(void)close(oracle);
	/*
	 * Not the real file's answer: a difference, not a pass.  Should the
	 * kernel close it, this reports an unexpected pass and the pin above
	 * fails, and both are updated together.
	 */
	atf_tc_expect_fail("stage 1a difference: __mac_get_fd has no "
	    "DTYPE_DQ arm, a served file answers EINVAL");
	ATF_CHECK_EQ_MSG(real, served, "real %d (errno %d), served %d", real,
	    real_errno, served);
}

ATF_TC(getfl_no_served_bit);
ATF_TC_HEAD(getfl_no_served_bit, tc)
{
	atf_tc_set_md_var(tc, "descr", "F_GETFL of a served file equals a "
	    "read-only real file's: no served bit exists in f_flag (I13)");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(getfl_no_served_bit, tc)
{
	struct dqt_ctl c;
	struct snapshot snap;
	struct dqt_object *o;
	int oflags, sflags, oracle;

	dqt_fill(data, sizeof(data), 7);
	oracle = dqt_make_oracle("oracle", data, sizeof(data), oracle_path,
	    sizeof(oracle_path));
	dqt_init(&c);
	o = mint_snapshot(&c, oracle, &snap, NULL);

	sflags = fcntl(o->fd, F_GETFL);
	oflags = fcntl(oracle, F_GETFL);
	ATF_REQUIRE(sflags != -1 && oflags != -1);
	ATF_CHECK_EQ(oflags, sflags);
	ATF_CHECK_EQ(O_RDONLY, sflags & O_ACCMODE);
	/* The minted descriptor is close-on-exec and not close-on-fork. */
	ATF_CHECK_EQ(FD_CLOEXEC, fcntl(o->fd, F_GETFD) & (FD_CLOEXEC | FD_CLOFORK));
	dqt_fini(&c);
	(void)close(oracle);
}

ATF_TC(setident_changes_stat);
ATF_TC_HEAD(setident_changes_stat, tc)
{
	atf_tc_set_md_var(tc, "descr", "DQ_IOC_SETIDENT replaces what fstat "
	    "answers and fires NOTE_ATTRIB");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(setident_changes_stat, tc)
{
	struct dqt_ctl c;
	struct snapshot snap;
	struct dqt_object *o;
	struct dq_ident_file *ident;
	struct kevent kev;
	struct timespec zero = { 0, 0 };
	struct stat st;
	int kq, oracle;

	dqt_fill(data, sizeof(data), 8);
	oracle = dqt_make_oracle("oracle", data, sizeof(data), oracle_path,
	    sizeof(oracle_path));
	dqt_init(&c);
	o = mint_snapshot(&c, oracle, &snap, NULL);

	kq = kqueue();
	ATF_REQUIRE(kq != -1);
	EV_SET(&kev, o->fd, EVFILT_VNODE, EV_ADD | EV_CLEAR,
	    NOTE_ATTRIB | NOTE_REVOKE, 0, NULL);
	ATF_REQUIRE_EQ(0, kevent(kq, &kev, 1, NULL, 0, NULL));
	ATF_CHECK_EQ(0, kevent(kq, NULL, 0, &kev, 1, &zero));

	ident = calloc(1, sizeof(*ident));
	ATF_REQUIRE(ident != NULL);
	*ident = o->ident;
	ident->di_size = 12345;
	ident->di_mtime.tv_sec += 1000;
	ident->di_mtime.tv_nsec = 7;
	ident->di_mode = S_IFREG | 0600;
	ident->di_nlink = 3;
	ATF_REQUIRE_MSG(dq_set_ident(c.q, o->id, ident) == 0,
	    "DQ_IOC_SETIDENT: %s", strerror(errno));

	ATF_REQUIRE_EQ(0, fstat(o->fd, &st));
	ATF_CHECK_EQ(12345, st.st_size);
	ATF_CHECK_EQ(snap.st.st_mtim.tv_sec + 1000, st.st_mtim.tv_sec);
	ATF_CHECK_EQ(7, st.st_mtim.tv_nsec);
	ATF_CHECK_EQ(S_IFREG | 0600, st.st_mode);
	ATF_CHECK_EQ(3, st.st_nlink);
	/* The rest is unchanged. */
	ATF_CHECK_EQ(snap.st.st_ino, st.st_ino);
	ATF_CHECK_EQ(snap.st.st_dev, st.st_dev);

	ATF_REQUIRE_EQ(1, kevent(kq, NULL, 0, &kev, 1, &zero));
	ATF_CHECK_EQ(EVFILT_VNODE, kev.filter);
	ATF_CHECK((kev.fflags & NOTE_ATTRIB) != 0);
	ATF_CHECK((kev.fflags & NOTE_REVOKE) == 0);
	ATF_CHECK((kev.flags & EV_EOF) == 0);

	/* A refused identity leaves the presented one in place. */
	ident->di_mode = S_IFDIR | 0755;
	errno = 0;
	ATF_CHECK_EQ(-1, dq_set_ident(c.q, o->id, ident));
	ATF_CHECK_EQ(EINVAL, errno);
	ATF_REQUIRE_EQ(0, fstat(o->fd, &st));
	ATF_CHECK_EQ(S_IFREG | 0600, st.st_mode);

	free(ident);
	(void)close(kq);
	dqt_fini(&c);
	(void)close(oracle);
}

/*
 * T-R01: _PC_ASYNC_IO is answered before any served code for fpathconf
 * (kern_fpathconf) and for pathconf of a name answered ATTR
 * (dqres_ident_pathconf): both equal the real file's answer.
 */
static void
pathconf_async_fn(void *arg __unused, void *out)
{
	long *r = out;

	errno = 0;
	r[0] = pathconf("/a", _PC_ASYNC_IO);
	r[1] = r[0] == -1 ? errno : 0;
}

ATF_TC(pathconf_async_io_agree);
ATF_TC_HEAD(pathconf_async_io_agree, tc)
{
	atf_tc_set_md_var(tc, "descr", "_PC_ASYNC_IO: fpathconf of a served "
	    "file, pathconf of a served name and the real file agree (T-R01)");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "120");
}
ATF_TC_BODY(pathconf_async_io_agree, tc)
{
	struct dqt_ctl c;
	struct snapshot snap;
	struct dqt_object *o;
	struct dqt_tree s;
	long r[2];
	int oracle;

	dqt_fill(data, sizeof(data), 9);
	oracle = dqt_make_oracle("oracle", data, sizeof(data), oracle_path,
	    sizeof(oracle_path));
	dqt_init(&c);
	o = mint_snapshot(&c, oracle, &snap, NULL);
	ATF_CHECK_EQ(_POSIX_ASYNCHRONOUS_IO, fpathconf(oracle, _PC_ASYNC_IO));
	ATF_CHECK_EQ(_POSIX_ASYNCHRONOUS_IO, pathconf(oracle_path,
	    _PC_ASYNC_IO));
	ATF_CHECK_EQ(_POSIX_ASYNCHRONOUS_IO, fpathconf(o->fd, _PC_ASYNC_IO));
	dqt_fini(&c);
	(void)close(oracle);

	dqt_tree_make("t");
	dqt_tree_start(&s, "t", DQ_TREE_F_ROOT);
	memset(r, 0, sizeof(r));
	dqt_require_exit0(dqt_tree_child(&s, s.sroot, s.sroot, pathconf_async_fn,
	    NULL, r, sizeof(r)), "child");
	ATF_CHECK_EQ_MSG(_POSIX_ASYNCHRONOUS_IO, r[0], "pathconf /a: %ld "
	    "errno %ld", r[0], r[1]);
	dqt_tree_stop(&s);
}

/*
 * T-A01: st_gen.  A vnode answers it only to a credential with
 * PRIV_VFS_GENERATION (vn_stat); the uid-1001 child below has none.
 */
struct gen_res {
	int		 err[4];
	uint64_t	 gen[4];
};

struct gen_arg {
	int	served;
	int	real;
};

static void
gen_fstat_fn(void *argp, void *out)
{
	struct gen_arg *a = argp;
	struct gen_res *r = out;
	struct stat st;

	if (setuid(1001) != 0) {
		r->err[0] = r->err[1] = errno;
		return;
	}
	r->err[0] = DQT_ERRNO_OF(fstat(a->served, &st));
	r->gen[0] = r->err[0] == 0 ? st.st_gen : 0;
	r->err[1] = DQT_ERRNO_OF(fstat(a->real, &st));
	r->gen[1] = r->err[1] == 0 ? st.st_gen : 0;
}

/* Under the served root, as uid 1001: stat of a name (ATTR) and fstat. */
static void
gen_tree_fn(void *arg __unused, void *out)
{
	struct gen_res *r = out;
	struct stat st;
	int fd;

	r->err[2] = DQT_ERRNO_OF(stat("/a", &st));
	r->gen[2] = r->err[2] == 0 ? st.st_gen : 0;
	fd = open("/a", O_RDONLY);
	r->err[3] = fd < 0 ? errno : DQT_ERRNO_OF(fstat(fd, &st));
	r->gen[3] = r->err[3] == 0 ? st.st_gen : 0;
	if (fd >= 0)
		(void)close(fd);
}

ATF_TC(stat_gen_unpriv);
ATF_TC_HEAD(stat_gen_unpriv, tc)
{
	atf_tc_set_md_var(tc, "descr", "st_gen of a served file and of a "
	    "served name for a caller without PRIV_VFS_GENERATION (T-A01)");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "120");
}
ATF_TC_BODY(stat_gen_unpriv, tc)
{
	struct dqt_ctl c;
	struct snapshot snap;
	struct dqt_object *o;
	struct gen_arg a;
	struct gen_res r;
	struct stat st;
	struct dqt_tree s;
	char path[PATH_MAX];
	int oracle;

	dqt_fill(data, sizeof(data), 10);
	oracle = dqt_make_oracle("oracle", data, sizeof(data), oracle_path,
	    sizeof(oracle_path));
	dqt_init(&c);
	o = mint_snapshot(&c, oracle, &snap, NULL);
	/* A generation of 0 would make every row below vacuous. */
	ATF_REQUIRE_MSG(snap.st.st_gen != 0, "the work directory's file "
	    "system reports no generation");
	/* Root: both answer it. */
	ATF_REQUIRE_EQ(0, fstat(o->fd, &st));
	ATF_CHECK_EQ(snap.st.st_gen, st.st_gen);
	memset(&r, 0, sizeof(r));
	a.served = o->fd;
	a.real = oracle;
	dqt_run_child(gen_fstat_fn, &a, &r, sizeof(r));
	ATF_CHECK_EQ(0, r.err[0]);
	ATF_CHECK_EQ(0, r.err[1]);
	ATF_CHECK_EQ_MSG(0, r.gen[1], "real file: st_gen %ju for uid 1001",
	    (uintmax_t)r.gen[1]);
	/* As vn_stat: no generation without PRIV_VFS_GENERATION. */
	ATF_CHECK_EQ_MSG(0, r.gen[0], "served fstat: st_gen %ju",
	    (uintmax_t)r.gen[0]);
	dqt_fini(&c);
	(void)close(oracle);

	dqt_tree_make("t");
	ATF_REQUIRE(realpath("t/a", path) != NULL);
	ATF_REQUIRE_EQ(0, stat(path, &st));
	ATF_REQUIRE(st.st_gen != 0);
	dqt_tree_start(&s, "t", DQ_TREE_F_ROOT);
	memset(&r, 0, sizeof(r));
	dqt_require_exit0(dqt_tree_child_uid(&s, s.sroot, s.sroot, 1001,
	    gen_tree_fn, NULL, &r, sizeof(r)), "child");
	ATF_CHECK_EQ(0, r.err[2]);
	ATF_CHECK_EQ(0, r.err[3]);
	/* Neither the name nor the descriptor shows it (one routine). */
	ATF_CHECK_EQ_MSG(0, r.gen[2], "served stat: st_gen %ju",
	    (uintmax_t)r.gen[2]);
	ATF_CHECK_EQ_MSG(0, r.gen[3], "served fstat: st_gen %ju",
	    (uintmax_t)r.gen[3]);
	dqt_tree_stop(&s);
}

/*
 * Audit 2026-12-02 1g: msdosfs takes a regular file's st_ino from the
 * position of its directory entry (msdosfs_getattr), which a rename moves
 * (msdosfs_rename), so fstat(2) of an open FAT file shows a new st_ino
 * after a rename.  A served file backed by one does the same: the GETATTR
 * answer with the new st_ino is applied (N3 keeps st_dev, st_gen and the
 * file system id fixed, not st_ino).
 */
#define	MSDOS_UNIT	"msdos.unit"

struct fstat_res {
	long		 rv;
	int		 err;
	struct stat	 st;
};

static void
child_fstat(void *arg, void *result)
{
	struct fstat_res *r = result;

	r->rv = fstat(*(int *)arg, &r->st);
	r->err = r->rv == -1 ? errno : 0;
}

static void
msdos_cmd(const char *cmd, char *out, size_t outlen)
{
	FILE *fp;
	size_t n;
	int status;

	fp = popen(cmd, "r");
	ATF_REQUIRE_MSG(fp != NULL, "%s: %s", cmd, strerror(errno));
	n = fread(out, 1, outlen - 1, fp);
	out[n] = '\0';
	while (n > 0 && (out[n - 1] == '\n' || out[n - 1] == ' '))
		out[--n] = '\0';
	/* One line: an ATF reason is one. */
	for (; n > 0; n--)
		if (out[n - 1] == '\n')
			out[n - 1] = ' ';
	status = pclose(fp);
	ATF_REQUIRE_MSG(status == 0, "%s: status %d: %s", cmd, status, out);
}

/* An 8 MB FAT12 file system on a malloc md(4), mounted on "fat". */
static void
msdos_mount(void)
{
	char unit[64], cmd[256], out[256];
	FILE *fp;

	msdos_cmd("mdconfig -a -t malloc -s 8m", unit, sizeof(unit));
	ATF_REQUIRE(strncmp(unit, "md", 2) == 0);
	fp = fopen(MSDOS_UNIT, "w");
	ATF_REQUIRE(fp != NULL);
	(void)fprintf(fp, "%s\n", unit);
	(void)fclose(fp);
	(void)snprintf(cmd, sizeof(cmd), "newfs_msdos -F 12 /dev/%s 2>&1",
	    unit);
	msdos_cmd(cmd, out, sizeof(out));
	ATF_REQUIRE(mkdir("fat", 0755) == 0);
	(void)snprintf(cmd, sizeof(cmd), "mount -t msdosfs /dev/%s fat 2>&1",
	    unit);
	msdos_cmd(cmd, out, sizeof(out));
}

static void
msdos_cleanup(void)
{
	char unit[64], cmd[128];
	FILE *fp;

	(void)system("umount -f fat 2>/dev/null");
	fp = fopen(MSDOS_UNIT, "r");
	if (fp == NULL)
		return;
	if (fscanf(fp, "%63s", unit) == 1) {
		(void)snprintf(cmd, sizeof(cmd), "mdconfig -d -u %s", unit);
		(void)system(cmd);
	}
	(void)fclose(fp);
}

/* Create fat/<name> with a few bytes; its descriptor, open O_RDWR. */
static int
msdos_file(const char *cwd, const char *name, char *path, size_t pathlen)
{
	int fd;

	(void)snprintf(path, pathlen, "%s/fat/%s", cwd, name);
	fd = open(path, O_CREAT | O_RDWR, 0644);
	ATF_REQUIRE_MSG(fd != -1, "%s: %s", path, strerror(errno));
	ATF_REQUIRE_EQ(4, pwrite(fd, "fat\n", 4, 0));
	return (fd);
}

/* Rename fat/<from> to fat/<to>, requiring that st_ino moved with it. */
static void
msdos_rename(int backing, const char *from, const char *to, ino_t *oldino,
    ino_t *newino)
{
	char a[64], b[64];
	struct stat st0, st1;

	ATF_REQUIRE_EQ(0, fstat(backing, &st0));
	(void)snprintf(a, sizeof(a), "fat/%s", from);
	(void)snprintf(b, sizeof(b), "fat/%s", to);
	ATF_REQUIRE_EQ(0, rename(a, b));
	ATF_REQUIRE_EQ(0, fstat(backing, &st1));
	ATF_REQUIRE_MSG(st1.st_ino != st0.st_ino, "msdosfs kept st_ino %ju "
	    "across the rename: the case proves nothing",
	    (uintmax_t)st0.st_ino);
	*oldino = st0.st_ino;
	*newino = st1.st_ino;
}

ATF_TC_WITH_CLEANUP(msdosfs_rename_ino);
ATF_TC_HEAD(msdosfs_rename_ino, tc)
{
	atf_tc_set_md_var(tc, "descr", "a served file backed by an msdosfs "
	    "file, renamed while open, still fstats (GETATTR), with the new "
	    "st_ino msdosfs gives it, as the real file does (audit 2026-12-02 "
	    "1g)");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.progs", "mdconfig newfs_msdos");
}
ATF_TC_BODY(msdosfs_rename_ino, tc)
{
	struct dqt_ctl c;
	struct dqt_object *o;
	struct dq_policy pol;
	struct fstat_res r;
	char path[PATH_MAX], cwd[PATH_MAX];
	ino_t ino0, ino1;
	int backing, fd;

	ATF_REQUIRE(getcwd(cwd, sizeof(cwd)) != NULL);
	msdos_mount();
	backing = msdos_file(cwd, "a", path, sizeof(path));

	dqt_init(&c);
	dqt_policy_write(&pol);
	pol.dp_events |= DQ_EVENTS_GETATTR;
	o = dqt_mint_backing(&c, backing, path, &pol, DQ_MINT_F_WRITE);
	fd = o->fd;
	memset(&r, 0, sizeof(r));
	dqt_run_child(child_fstat, &fd, &r, sizeof(r));
	ATF_REQUIRE_EQ_MSG(0, r.rv, "fstat before: %s", strerror(r.err));

	/* Another name in the directory, then the rename to a new entry. */
	ATF_REQUIRE(close(open("fat/b", O_CREAT | O_WRONLY, 0644)) == 0);
	msdos_rename(backing, "a", "c", &ino0, &ino1);
	ATF_CHECK_EQ(ino0, r.st.st_ino);
	memset(&r, 0, sizeof(r));
	dqt_run_child(child_fstat, &fd, &r, sizeof(r));
	ATF_CHECK_EQ_MSG(0, r.rv, "fstat after the rename: %s",
	    strerror(r.err));
	ATF_CHECK_EQ_MSG(ino1, r.st.st_ino, "served st_ino %ju, the "
	    "file's %ju", (uintmax_t)r.st.st_ino, (uintmax_t)ino1);
	dqt_fini(&c);
	(void)close(backing);
}
ATF_TC_CLEANUP(msdosfs_rename_ino, tc)
{

	msdos_cleanup();
}

/*
 * Review 1 F1 of the 2026-12-02 audit fix (B4): POSIX locks are the
 * process's on the file, and FreeBSD releases them at the process's close
 * of any descriptor of it.  On msdosfs a rename gives an open file a new
 * st_ino; the served object that learns it (fstat, GETATTR) moves to the
 * new key, where another object of the same file may already be, and the
 * lock marks must follow in both directions:
 *   round 0: the lock is taken through B (minted at the new st_ino); A
 *            moves onto B's key, and A's close releases the lock;
 *   round 1: the lock is taken through A before it moves; B's close
 *            releases it.
 * The close in the child is not the last (the test holds every
 * descriptor), as for any close(2): the UNLOCK_ALL is posted at close.
 */
struct pm_arg {
	struct dqt_sync	 s;
	int		 lockfd, statfd, closefd;
};

struct pm_res {
	struct dqt_rr	 lock, stat, close;
	pid_t		 pid;
};

static void
child_lock_move_close(void *arg, void *result)
{
	struct pm_arg *a = arg;
	struct pm_res *r = result;
	struct flock fl;
	struct stat st;

	r->pid = getpid();
	memset(&fl, 0, sizeof(fl));
	fl.l_type = F_WRLCK;
	fl.l_whence = SEEK_SET;
	fl.l_len = 2;
	DQT_RR(r->lock, fcntl(a->lockfd, F_SETLK, &fl));
	DQT_RR(r->stat, fstat(a->statfd, &st));
	DQT_RR(r->close, close(a->closefd));
	dqt_sync_post(a->s.toparent[1]);
	(void)dqt_sync_wait(a->s.tochild[0], 4 * DQT_WAIT_MS);
}

static int
pm_posix_unlocks(struct dqt_ctl *c, const struct dqt_object *o, pid_t pid)
    __requires_unlocked(c->mtx)
{
	int i, n;

	dqt_lock(c);
	for (i = n = 0; i < o->nunlocks; i++)
		if (o->unlocks[i].dua_kind == DQ_LOCK_POSIX &&
		    o->unlocks[i].dua_owner == (uint64_t)pid)
			n++;
	dqt_unlock(c);
	return (n);
}

ATF_TC_WITH_CLEANUP(msdosfs_rename_posix_marks);
ATF_TC_HEAD(msdosfs_rename_posix_marks, tc)
{
	atf_tc_set_md_var(tc, "descr", "an msdosfs-backed object that moves "
	    "to the new st_ino of its renamed file (fstat, GETATTR) shares "
	    "POSIX lock marks with the objects already there, both ways: the "
	    "process's close of either releases its locks (UNLOCK_ALL), as "
	    "FreeBSD's close(2) does (audit fix review 1 F1, B4)");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.progs", "mdconfig newfs_msdos");
}
ATF_TC_BODY(msdosfs_rename_posix_marks, tc)
{
	static const char *const names[2][2] = { { "a0", "c0" },
	    { "a1", "c1" } };
	static const unsigned char fat[4] = { 'f', 'a', 't', '\n' };
	struct dqt_ctl c;
	struct dqt_object *oa, *ob, *closed;
	struct dqt_child ch;
	struct dq_ident_file *id;
	struct dq_policy pol;
	struct pm_arg a;
	struct pm_res r;
	struct stat sb;
	struct statfs sfs;
	char path[PATH_MAX], cwd[PATH_MAX];
	ino_t ino0, ino1;
	int ba, bb, round;

	ATF_REQUIRE(getcwd(cwd, sizeof(cwd)) != NULL);
	msdos_mount();
	id = calloc(1, sizeof(*id));
	ATF_REQUIRE(id != NULL);
	dqt_init(&c);
	for (round = 0; round < 2; round++) {
		ba = msdos_file(cwd, names[round][0], path, sizeof(path));
		/*
		 * Served from memory with the backing file's identity: the
		 * harness answers GETATTR from its copy (refreshed below, as
		 * a controller refreshes it from its backing file) and grants
		 * the locks.  libdq's lock manager cannot serve an msdosfs
		 * backing (OFD locks need VFCF_OFDLOCKS; recorded).
		 */
		dqt_ident_of(ba, path, id, &sb, &sfs);
		dqt_policy_write(&pol);
		pol.dp_events |= DQ_EVENTS_GETATTR;
		oa = dqt_mint_ident_flags(&c, id, &pol, DQ_MINT_F_WRITE, fat,
		    sizeof(fat));
		msdos_rename(ba, names[round][0], names[round][1], &ino0,
		    &ino1);
		ATF_CHECK_EQ(ino0, (ino_t)oa->ident.di_ino);
		/* B: the renamed file opened again, at its new st_ino. */
		(void)snprintf(path, sizeof(path), "%s/fat/%s", cwd,
		    names[round][1]);
		bb = open(path, O_RDWR);
		ATF_REQUIRE(bb != -1);
		dqt_ident_of(bb, path, id, &sb, &sfs);
		ATF_CHECK_EQ(ino1, (ino_t)id->di_ino);
		dqt_policy_write(&pol);
		ob = dqt_mint_ident_flags(&c, id, &pol, DQ_MINT_F_WRITE, fat,
		    sizeof(fat));
		dqt_lock(&c);
		oa->ident.di_ino = ino1;	/* A's next GETATTR answer */
		oa->grant_locks = true;
		ob->grant_locks = true;
		dqt_unlock(&c);

		memset(&a, 0, sizeof(a));
		dqt_sync_init(&a.s);
		a.lockfd = round == 0 ? ob->fd : oa->fd;
		a.statfd = oa->fd;
		a.closefd = round == 0 ? oa->fd : ob->fd;
		closed = round == 0 ? oa : ob;
		dqt_spawn(&ch, child_lock_move_close, &a);
		ATF_REQUIRE(dqt_sync_wait(a.s.toparent[0], 4 * DQT_WAIT_MS));
		/* Every record the child's close posted has been read. */
		dqt_fence(&c);
		memset(&r, 0, sizeof(r));
		dqt_sync_post(a.s.tochild[1]);
		dqt_collect(&ch, &r, sizeof(r));
		ATF_CHECK_EQ_MSG(0, r.lock.rv, "round %d: F_SETLK: %s", round,
		    strerror(r.lock.err));
		ATF_CHECK_EQ_MSG(0, r.stat.rv, "round %d: fstat: %s", round,
		    strerror(r.stat.err));
		ATF_CHECK_EQ(0, r.close.rv);
		ATF_CHECK_EQ_MSG(1, pm_posix_unlocks(&c, closed, r.pid),
		    "round %d: the close through %s posted no POSIX UNLOCK_ALL: "
		    "the lock taken through %s outlives it", round,
		    round == 0 ? "A (moved)" : "B", round == 0 ? "B" : "A");
		(void)close(bb);
		(void)close(ba);
	}
	free(id);
	dqt_fini(&c);
}
ATF_TC_CLEANUP(msdosfs_rename_posix_marks, tc)
{

	msdos_cleanup();
}

/*
 * Review 1 F2 of the 2026-12-02 audit fix: st_ino follows the generation
 * rule as the other attributes do.  Two fstat(2)s of an msdosfs-backed
 * object around a rename: the first is answered before the rename (the old
 * st_ino) and parked before its apply (debug.dq.getattr_apply_pause), the
 * second answered after it (the new st_ino) and applied.  When the first
 * is then applied, the object keeps the new st_ino (and its index key);
 * F_KINFO, which reads the presented identity without an event, shows it.
 */
ATF_TC_WITH_CLEANUP(msdosfs_stale_getattr_ino);
ATF_TC_HEAD(msdosfs_stale_getattr_ino, tc)
{
	atf_tc_set_md_var(tc, "descr", "a GETATTR answered before an msdosfs "
	    "rename and applied after a newer one does not take st_ino back "
	    "(audit fix review 1 F2)");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.progs", "mdconfig newfs_msdos");
}
ATF_TC_BODY(msdosfs_stale_getattr_ino, tc)
{
	struct dqt_ctl c;
	struct dqt_object *o;
	struct dqt_child ch;
	struct dq_policy pol;
	struct fstat_res r0, r1;
	struct kinfo_file kif;
	char path[PATH_MAX], cwd[PATH_MAX];
	ino_t ino0, ino1;
	int backing, fd;

	dqt_require_fault_knob(DQT_HOOK_GETATTR_APPLY);
	ATF_REQUIRE(getcwd(cwd, sizeof(cwd)) != NULL);
	msdos_mount();
	backing = msdos_file(cwd, "a", path, sizeof(path));
	dqt_init(&c);
	dqt_policy_write(&pol);
	pol.dp_events |= DQ_EVENTS_GETATTR;
	o = dqt_mint_backing(&c, backing, path, &pol, DQ_MINT_F_WRITE);
	fd = o->fd;

	/* The first fstat: answered now, parked before its apply. */
	dqt_hook_arm(DQT_HOOK_GETATTR_APPLY, 1);
	dqt_spawn(&ch, child_fstat, &fd);
	ATF_REQUIRE_MSG(dqt_hook_wait(DQT_HOOK_GETATTR_APPLY, 1, DQT_WAIT_MS),
	    "the first fstat never reached its apply");
	ATF_REQUIRE(close(open("fat/b", O_CREAT | O_WRONLY, 0644)) == 0);
	msdos_rename(backing, "a", "c", &ino0, &ino1);
	/* The second: answered after the rename and applied first. */
	memset(&r1, 0, sizeof(r1));
	dqt_run_child(child_fstat, &fd, &r1, sizeof(r1));
	ATF_CHECK_EQ_MSG(0, r1.rv, "second fstat: %s", strerror(r1.err));
	ATF_CHECK_EQ(ino1, r1.st.st_ino);
	dqt_hook_release(DQT_HOOK_GETATTR_APPLY);
	memset(&r0, 0, sizeof(r0));
	dqt_collect(&ch, &r0, sizeof(r0));
	ATF_CHECK_EQ_MSG(0, r0.rv, "first fstat: %s", strerror(r0.err));

	memset(&kif, 0, sizeof(kif));
	kif.kf_structsize = sizeof(kif);
	ATF_REQUIRE_EQ(0, fcntl(fd, F_KINFO, &kif));
	ATF_CHECK_EQ_MSG((uint64_t)ino1, kif.kf_un.kf_file.kf_file_fileid,
	    "presented st_ino %ju after the older answer was applied, the "
	    "file's %ju (before the rename %ju)",
	    (uintmax_t)kif.kf_un.kf_file.kf_file_fileid, (uintmax_t)ino1,
	    (uintmax_t)ino0);
	dqt_fini(&c);
	(void)close(backing);
}
ATF_TC_CLEANUP(msdosfs_stale_getattr_ino, tc)
{

	dqt_hooks_cleanup();
	msdos_cleanup();
}

/*
 * libdq's lock manager over a backing whose file system takes no OFD
 * locks (msdosfs; issue 2026-12-03-libdq-lock-manager-no-ofd-backing-
 * eopnotsupp).  FreeBSD's msdosfs takes POSIX locks: a process locks a
 * range, another process's F_SETLK on it is EAGAIN, and after the holder
 * unlocks it is granted.  Served from an msdosfs backing by dq_serve_file
 * with a lock state, the same; libdq takes them on a stand-in file.
 */
struct bl_arg {
	struct dqt_sync	 s;
	int		 fd;
};

static int
bl_setlk(int fd, short type)
{
	struct flock fl;

	memset(&fl, 0, sizeof(fl));
	fl.l_type = type;
	fl.l_whence = SEEK_SET;
	fl.l_len = 2;
	return (fcntl(fd, F_SETLK, &fl) == 0 ? 0 : errno);
}

static void
child_bl_holder(void *arg, void *result)
{
	struct bl_arg *a = arg;
	int *r = result;

	r[0] = bl_setlk(a->fd, F_WRLCK);
	dqt_sync_post(a->s.toparent[1]);
	(void)dqt_sync_wait(a->s.tochild[0], 4 * DQT_WAIT_MS);
	r[1] = bl_setlk(a->fd, F_UNLCK);
	dqt_sync_post(a->s.toparent[1]);
	(void)dqt_sync_wait(a->s.tochild[0], 4 * DQT_WAIT_MS);
}

static void
child_bl_probe(void *arg, void *result)
{
	int *r = result;

	*r = bl_setlk(*(int *)arg, F_WRLCK);
}

ATF_TC_WITH_CLEANUP(msdosfs_backing_locks);
ATF_TC_HEAD(msdosfs_backing_locks, tc)
{
	atf_tc_set_md_var(tc, "descr", "a served file backed by an msdosfs "
	    "file takes POSIX locks as msdosfs does: held, another process's "
	    "F_SETLK is EAGAIN; released, it is granted (libdq's lock manager "
	    "without OFD locks on the backing)");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.progs", "mdconfig newfs_msdos");
}
ATF_TC_BODY(msdosfs_backing_locks, tc)
{
	struct dqt_ctl c;
	struct dqt_object *o;
	struct dqt_child ch;
	struct bl_arg a;
	char path[PATH_MAX], cwd[PATH_MAX];
	int backing, held[2], probe;

	ATF_REQUIRE(getcwd(cwd, sizeof(cwd)) != NULL);
	msdos_mount();
	backing = msdos_file(cwd, "a", path, sizeof(path));
	dqt_init(&c);
	o = dqt_mint_backing(&c, backing, path, NULL, DQ_MINT_F_WRITE);
	memset(&a, 0, sizeof(a));
	dqt_sync_init(&a.s);
	a.fd = o->fd;
	memset(held, 0, sizeof(held));
	dqt_spawn(&ch, child_bl_holder, &a);
	ATF_REQUIRE(dqt_sync_wait(a.s.toparent[0], 4 * DQT_WAIT_MS));
	probe = -1;
	dqt_run_child(child_bl_probe, &a.fd, &probe, sizeof(probe));
	ATF_CHECK_EQ_MSG(EAGAIN, probe, "another process's F_SETLK while "
	    "held: %s", strerror(probe));
	dqt_sync_post(a.s.tochild[1]);
	ATF_REQUIRE(dqt_sync_wait(a.s.toparent[0], 4 * DQT_WAIT_MS));
	probe = -1;
	dqt_run_child(child_bl_probe, &a.fd, &probe, sizeof(probe));
	ATF_CHECK_EQ_MSG(0, probe, "another process's F_SETLK after the "
	    "unlock: %s", strerror(probe));
	dqt_sync_post(a.s.tochild[1]);
	dqt_collect(&ch, held, sizeof(held));
	ATF_CHECK_EQ_MSG(0, held[0], "the holder's F_SETLK: %s",
	    strerror(held[0]));
	ATF_CHECK_EQ_MSG(0, held[1], "the holder's unlock: %s",
	    strerror(held[1]));
	dqt_fini(&c);
	(void)close(backing);
}
ATF_TC_CLEANUP(msdosfs_backing_locks, tc)
{

	msdos_cleanup();
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, fstat_fields);
	ATF_TP_ADD_TC(tp, fstatfs_fields);
	ATF_TP_ADD_TC(tp, fpathconf_names);
	ATF_TP_ADD_TC(tp, kinfo_file);
	ATF_TP_ADD_TC(tp, devfd_links);
	ATF_TP_ADD_TC(tp, mac_get_fd);
	ATF_TP_ADD_TC(tp, getfl_no_served_bit);
	ATF_TP_ADD_TC(tp, setident_changes_stat);
	ATF_TP_ADD_TC(tp, pathconf_async_io_agree);
	ATF_TP_ADD_TC(tp, stat_gen_unpriv);
	ATF_TP_ADD_TC(tp, msdosfs_rename_ino);
	ATF_TP_ADD_TC(tp, msdosfs_rename_posix_marks);
	ATF_TP_ADD_TC(tp, msdosfs_stale_getattr_ino);
	ATF_TP_ADD_TC(tp, msdosfs_backing_locks);
	return (atf_no_error());
}
