/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * DescriptorQueue transparency round 2, C20 (ux-9, D208): extended
 * attributes and ACLs of a served object.  Under DQ_EVENTS_EXTATTR and
 * DQ_EVENTS_ACL the descriptor forms are EXTATTR and ACL events, after the
 * kernel's own checks on the presented identity; without them they stay
 * EOPNOTSUPP (today's answer, pinned here as a regression row).  The
 * presented statfs may claim MNT_ACLS or MNT_NFS4ACLS only with
 * DQ_EVENTS_ACL (MINT and SETIDENT refuse it otherwise, DQ_REASON_ACLS).
 * A reply is checked against its event: a malformed one is EINVAL to the
 * controller and the event stays in flight.  The path forms through a
 * served root are the served-tree cases (tree_xattr_oracle).  DQ_EVENTS_ACL
 * itself is refused (DQ_REASON_ACLEVENTS, acl_events_refused) until the
 * kernel can enforce presented ACLs; the ACL cases admit it with a test
 * kernel knob (ACL_KNOB below).
 */

#define	_ACL_PRIVATE		/* struct acl for the hostile ACL replies */
#include <sys/param.h>
#include <sys/acl.h>
#include <sys/extattr.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/sysctl.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <libdq.h>

#include "dqt.h"
#include "dqt_tree.h"

#define	DQ_TC_HEAD_BODY(name)						\
	ATF_TC_HEAD(name, tc)						\
	{								\
		atf_tc_set_md_var(tc, "require.user", "root");		\
		atf_tc_set_md_var(tc, "timeout", "120");		\
	}
#define	DQ_TC(name)	ATF_TC(name); DQ_TC_HEAD_BODY(name)

#define	NOBODY		65534
#define	VALUE		"served-value"
/*
 * DQ_EVENTS_ACL is refused by policy validation until presented ACLs
 * exist (C20 re-check 1 R1-1); the cases of the ACL event machinery run
 * on a test kernel whose knob admits it (options DQ_FAULT_INJECTION), and
 * restore it in their cleanup.
 */
#define	ACL_KNOB	"debug.dq.admit_acl_events"
#define	DQ_TC_ACL(name)	ATF_TC_WITH_CLEANUP(name); DQ_TC_HEAD_BODY(name) \
	ATF_TC_CLEANUP(name, tc) { (void)dqt_sysctl_restore(ACL_KNOB); }

static void
acl_admit(void)
{

	dqt_require_fault_knob(ACL_KNOB);
	dqt_sysctl_save_set_int(ACL_KNOB, 1);
}

/* A backing file with one user attribute, served with these events. */
static struct dqt_object *
xa_fixture(struct dqt_ctl *c, uint32_t events, char *path, int *backingp)
{
	struct dq_policy pol;
	int fd;

	fd = dqt_make_rw("backing", "data\n", 5, path, DQT_PATH_MAX);
	ATF_REQUIRE_MSG(extattr_set_fd(fd, EXTATTR_NAMESPACE_USER, "u1",
	    VALUE, strlen(VALUE)) == (ssize_t)strlen(VALUE),
	    "extattr_set_fd on the backing file: %s", strerror(errno));
	dqt_init(c);
	dqt_policy_write(&pol);
	pol.dp_events |= events;
	*backingp = fd;
	return (dqt_mint_backing(c, fd, path, &pol, DQ_MINT_F_WRITE));
}

/*
 * Without the event bits (and today): every extended attribute and ACL
 * call on a served descriptor is EOPNOTSUPP, and nothing is posted.
 */
struct deflt_arg {
	int	fd;
};

static void
deflt_fn(void *argp, int *r)
{
	struct deflt_arg *a = argp;
	struct acl acl;
	char buf[64];

	memset(&acl, 0, sizeof(acl));
	acl.acl_maxcnt = ACL_MAX_ENTRIES;
	r[0] = DQT_ERRNO_OF(extattr_get_fd(a->fd, EXTATTR_NAMESPACE_USER,
	    "u1", buf, sizeof(buf)));
	r[1] = DQT_ERRNO_OF(extattr_set_fd(a->fd, EXTATTR_NAMESPACE_USER,
	    "u2", "x", 1));
	r[2] = DQT_ERRNO_OF(extattr_delete_fd(a->fd, EXTATTR_NAMESPACE_USER,
	    "u1"));
	r[3] = DQT_ERRNO_OF(extattr_list_fd(a->fd, EXTATTR_NAMESPACE_USER,
	    buf, sizeof(buf)));
	r[4] = DQT_ERRNO_OF(__acl_get_fd(a->fd, ACL_TYPE_ACCESS, &acl));
	r[5] = DQT_ERRNO_OF(__acl_aclcheck_fd(a->fd, ACL_TYPE_NFS4, &acl));
}

DQ_TC(extattr_default_eopnotsupp);
ATF_TC_BODY(extattr_default_eopnotsupp, tc)
{
	struct dqt_ctl c;
	struct dqt_object *o;
	struct deflt_arg a;
	char path[DQT_PATH_MAX];
	int r[6], backing, i;

	o = xa_fixture(&c, 0, path, &backing);
	a.fd = o->fd;
	dqt_run_ints(c.q, deflt_fn, &a, r, nitems(r), (uid_t)-1, true);
	for (i = 0; i < (int)nitems(r); i++)
		DQT_CHECK_ERRNO(EOPNOTSUPP, r[i], "call");
	ATF_CHECK_EQ(0, dqt_events(&c, DQ_OP_EXTATTR));
	ATF_CHECK_EQ(0, dqt_events(&c, DQ_OP_ACL));
	dqt_fini(&c);
	(void)close(backing);
}

/*
 * extattr_get_served (plan R2-11): the value, its size, and the list come
 * from the controller (here the backing file through dq_serve_file); a
 * buffer shorter than the value gets what the backing file system gives.
 * Before C20 every call was EOPNOTSUPP.
 */
struct get_res {
	ssize_t	size, got, list;
	int	err[3];
	char	value[64];
	char	names[64];
};

static void
get_fn(void *argp, void *out)
{
	struct deflt_arg *a = argp;
	struct get_res *g = out;

	g->size = extattr_get_fd(a->fd, EXTATTR_NAMESPACE_USER, "u1", NULL, 0);
	g->err[0] = g->size < 0 ? errno : 0;
	g->got = extattr_get_fd(a->fd, EXTATTR_NAMESPACE_USER, "u1",
	    g->value, sizeof(g->value));
	g->err[1] = g->got < 0 ? errno : 0;
	g->list = extattr_list_fd(a->fd, EXTATTR_NAMESPACE_USER, g->names,
	    sizeof(g->names));
	g->err[2] = g->list < 0 ? errno : 0;
}

DQ_TC(extattr_get_served);
ATF_TC_BODY(extattr_get_served, tc)
{
	struct dqt_ctl c;
	struct dqt_object *o;
	struct deflt_arg a;
	struct get_res g;
	char path[DQT_PATH_MAX], names[64];
	ssize_t list;
	int backing;

	o = xa_fixture(&c, DQ_EVENTS_EXTATTR, path, &backing);
	list = extattr_list_fd(backing, EXTATTR_NAMESPACE_USER, names,
	    sizeof(names));
	ATF_REQUIRE(list > 0);
	a.fd = o->fd;
	memset(&g, 0, sizeof(g));
	dqt_run_child(get_fn, &a, &g, sizeof(g));
	DQT_CHECK_ERRNO(0, g.err[0], "size query");
	DQT_CHECK_ERRNO(0, g.err[1], "get");
	DQT_CHECK_ERRNO(0, g.err[2], "list");
	ATF_CHECK_EQ((ssize_t)strlen(VALUE), g.size);
	ATF_CHECK_EQ((ssize_t)strlen(VALUE), g.got);
	ATF_CHECK(g.got > 0 && memcmp(g.value, VALUE, strlen(VALUE)) == 0);
	ATF_CHECK_EQ(list, g.list);
	ATF_CHECK(g.list == list && memcmp(g.names, names, list) == 0);
	ATF_CHECK_EQ(3, dqt_events(&c, DQ_OP_EXTATTR));
	dqt_fini(&c);
	(void)close(backing);
}

/*
 * A SET and a DELETE reach the backing file; each stamps the change time
 * of the presented identity, as vop_setextattr_post's file system does
 * (the identity is pushed with a change time of 1 s first, so any stamp
 * moves it).
 */
struct set_res {
	ssize_t		set;
	int		err[4];
	struct stat	before, after;
};

static void
set_fn(void *argp, void *out)
{
	struct deflt_arg *a = argp;
	struct set_res *s = out;
	char buf[8];

	s->err[0] = DQT_ERRNO_OF(fstat(a->fd, &s->before));
	s->set = extattr_set_fd(a->fd, EXTATTR_NAMESPACE_USER, "u2", "xyz", 3);
	s->err[1] = s->set < 0 ? errno : 0;
	s->err[2] = DQT_ERRNO_OF(extattr_delete_fd(a->fd,
	    EXTATTR_NAMESPACE_USER, "u1"));
	s->err[3] = DQT_ERRNO_OF(extattr_get_fd(a->fd, EXTATTR_NAMESPACE_USER,
	    "u1", buf, sizeof(buf)));
	(void)fstat(a->fd, &s->after);
}

DQ_TC(extattr_set_delete_served);
ATF_TC_BODY(extattr_set_delete_served, tc)
{
	struct dqt_ctl c;
	struct dqt_object *o;
	struct deflt_arg a;
	struct set_res s;
	struct dq_ident_file id;
	char path[DQT_PATH_MAX], buf[8];
	ssize_t n;
	int backing;

	o = xa_fixture(&c, DQ_EVENTS_EXTATTR, path, &backing);
	id = o->ident;
	id.di_ctime.tv_sec = 1;
	id.di_ctime.tv_nsec = 0;
	ATF_REQUIRE_MSG(dq_set_ident(c.q, o->id, &id) == 0, "SETIDENT: %s",
	    strerror(errno));
	a.fd = o->fd;
	memset(&s, 0, sizeof(s));
	dqt_run_child(set_fn, &a, &s, sizeof(s));
	DQT_CHECK_ERRNO(0, s.err[0], "fstat before");
	DQT_CHECK_ERRNO(0, s.err[1], "set");
	ATF_CHECK_EQ(3, s.set);
	DQT_CHECK_ERRNO(0, s.err[2], "delete");
	DQT_CHECK_ERRNO(ENOATTR, s.err[3], "get after delete");
	ATF_CHECK_EQ_MSG(1, s.before.st_ctim.tv_sec, "pushed change time %jd",
	    (intmax_t)s.before.st_ctim.tv_sec);
	ATF_CHECK_MSG(s.after.st_ctim.tv_sec > 1,
	    "the change time did not move");
	n = extattr_get_fd(backing, EXTATTR_NAMESPACE_USER, "u2", buf,
	    sizeof(buf));
	ATF_CHECK_EQ(3, n);
	ATF_CHECK(n == 3 && memcmp(buf, "xyz", 3) == 0);
	DQT_CHECK_ERRNO(ENOATTR, DQT_ERRNO_OF(extattr_get_fd(backing,
	    EXTATTR_NAMESPACE_USER, "u1", NULL, 0)), "backing u1");
	dqt_fini(&c);
	(void)close(backing);
}

/*
 * The kernel's checks come before any event (ffs's order and
 * extattr_check_cred(9)'s rule on the presented identity): a user
 * attribute of a file the requester cannot read, a system attribute
 * without PRIV_VFS_EXTATTR_SYSTEM, an unknown namespace, an empty name
 * to set, and a change on a read-only presented file system.
 */
static void
checks_nobody_fn(void *argp, int *r)
{
	struct deflt_arg *a = argp;
	char buf[8];

	r[0] = DQT_ERRNO_OF(extattr_get_fd(a->fd, EXTATTR_NAMESPACE_USER,
	    "u1", buf, sizeof(buf)));
	r[1] = DQT_ERRNO_OF(extattr_get_fd(a->fd, EXTATTR_NAMESPACE_SYSTEM,
	    "s", buf, sizeof(buf)));
	r[2] = DQT_ERRNO_OF(extattr_set_fd(a->fd, EXTATTR_NAMESPACE_USER,
	    "u3", "v", 1));
}

static void
checks_root_fn(void *argp, int *r)
{
	struct deflt_arg *a = argp;
	char buf[8];

	r[0] = DQT_ERRNO_OF(extattr_get_fd(a->fd, 7, "u1", buf, sizeof(buf)));
	r[1] = DQT_ERRNO_OF(extattr_set_fd(a->fd, EXTATTR_NAMESPACE_USER, "",
	    "v", 1));
	r[2] = DQT_ERRNO_OF(extattr_delete_fd(a->fd, EXTATTR_NAMESPACE_USER,
	    ""));
}

static void
checks_rofs_fn(void *argp, int *r)
{
	struct deflt_arg *a = argp;

	r[0] = DQT_ERRNO_OF(extattr_set_fd(a->fd, EXTATTR_NAMESPACE_USER,
	    "u4", "v", 1));
	r[1] = DQT_ERRNO_OF(extattr_delete_fd(a->fd, EXTATTR_NAMESPACE_USER,
	    "u1"));
}

DQ_TC(extattr_kernel_checks);
ATF_TC_BODY(extattr_kernel_checks, tc)
{
	struct dqt_ctl c;
	struct dqt_object *o;
	struct dq_ident_file id;
	struct deflt_arg a;
	char path[DQT_PATH_MAX];
	int r[3], backing;

	o = xa_fixture(&c, DQ_EVENTS_EXTATTR, path, &backing);
	/* Owner root, 0600: nobody can read or write it. */
	ATF_REQUIRE_EQ(0, fchmod(backing, 0600));
	id = o->ident;
	id.di_mode = (id.di_mode & S_IFMT) | 0600;
	id.di_uid = 0;
	ATF_REQUIRE_MSG(dq_set_ident(c.q, o->id, &id) == 0, "SETIDENT: %s",
	    strerror(errno));
	a.fd = o->fd;
	dqt_run_ints(c.q, checks_nobody_fn, &a, r, nitems(r), NOBODY, false);
	DQT_CHECK_ERRNO(EACCES, r[0], "user get, no read permission");
	DQT_CHECK_ERRNO(EPERM, r[1], "system get, unprivileged");
	DQT_CHECK_ERRNO(EACCES, r[2], "user set, no write permission");
	dqt_run_ints(c.q, checks_root_fn, &a, r, nitems(r), (uid_t)-1, false);
	DQT_CHECK_ERRNO(EPERM, r[0], "unknown namespace");
	DQT_CHECK_ERRNO(EINVAL, r[1], "set, empty name");
	DQT_CHECK_ERRNO(EINVAL, r[2], "delete, empty name");
	id.di_statfs.ds_flags |= MNT_RDONLY;
	ATF_REQUIRE_MSG(dq_set_ident(c.q, o->id, &id) == 0, "SETIDENT: %s",
	    strerror(errno));
	dqt_run_ints(c.q, checks_rofs_fn, &a, r, 2, (uid_t)-1, false);
	DQT_CHECK_ERRNO(EROFS, r[0], "set, read-only");
	DQT_CHECK_ERRNO(EROFS, r[1], "delete, read-only");
	ATF_CHECK_EQ_MSG(0, dqt_events(&c, DQ_OP_EXTATTR),
	    "a refused call was posted");
	dqt_fini(&c);
	(void)close(backing);
}

/*
 * A reply is checked against its event: a GET's value longer than the
 * request, a size-only answer with bytes, a list with an empty or
 * overlong entry, a SET answered with a body are EINVAL to the controller
 * and leave the event in flight; the requester gets the valid answer
 * that follows.
 */
static void
hostile_get_fn(void *argp, void *out)
{
	struct deflt_arg *a = argp;
	struct get_res *g = out;

	g->got = extattr_get_fd(a->fd, EXTATTR_NAMESPACE_USER, "u1",
	    g->value, 4);
	g->err[0] = g->got < 0 ? errno : 0;
}

static void
hostile_list_fn(void *argp, void *out)
{
	struct deflt_arg *a = argp;
	struct get_res *g = out;

	g->list = extattr_list_fd(a->fd, EXTATTR_NAMESPACE_USER, g->names,
	    sizeof(g->names));
	g->err[0] = g->list < 0 ? errno : 0;
}

static void
hostile_set_fn(void *argp, void *out)
{
	struct deflt_arg *a = argp;
	struct get_res *g = out;

	g->size = extattr_set_fd(a->fd, EXTATTR_NAMESPACE_USER, "u9", "v", 1);
	g->err[0] = g->size < 0 ? errno : 0;
}

static uint64_t
hold_one(struct dqt_ctl *c, int i)
{

	ATF_REQUIRE_MSG(dqt_wait_held(c, i + 1, DQT_WAIT_MS),
	    "the EXTATTR event was not held");
	return (dqt_held_id(c, i));
}

static void
xreply(struct dqt_ctl *c, uint64_t id, uint64_t size, const void *data,
    size_t len, int want)
{
	struct {
		struct dq_extattr_reply	xr;
		char			data[32];
	} r;

	ATF_REQUIRE(len <= sizeof(r.data));
	memset(&r, 0, sizeof(r));
	r.xr.dxar_size = size;
	memcpy(r.data, data, len);
	DQT_CHECK_ERRNO(want, DQT_ERRNO_OF(dq_reply(c->q, id, 0, &r,
	    sizeof(r.xr) + len)), "reply");
}

DQ_TC(extattr_reply_validated);
ATF_TC_BODY(extattr_reply_validated, tc)
{
	struct dqt_ctl c;
	struct dqt_object *o;
	struct dqt_child ch;
	struct deflt_arg a;
	struct get_res g;
	char path[DQT_PATH_MAX];
	uint64_t id;
	int backing;

	o = xa_fixture(&c, DQ_EVENTS_EXTATTR, path, &backing);
	a.fd = o->fd;
	dqt_hold(&c, true);

	/* GET of 4 bytes. */
	dqt_spawn(&ch, hostile_get_fn, &a);
	id = hold_one(&c, 0);
	xreply(&c, id, 5, "abcde", 5, EINVAL);		/* past dxa_len */
	xreply(&c, id, 4, "abc", 3, EINVAL);		/* size != bytes */
	xreply(&c, id, 3, "abc", 3, 0);
	memset(&g, 0, sizeof(g));
	dqt_collect(&ch, &g, sizeof(g));
	DQT_CHECK_ERRNO(0, g.err[0], "get");
	ATF_CHECK_EQ(3, g.got);
	ATF_CHECK(memcmp(g.value, "abc", 3) == 0);

	/* LIST: entries of 1..NAME_MAX bytes filling the answer. */
	dqt_spawn(&ch, hostile_list_fn, &a);
	id = hold_one(&c, 1);
	xreply(&c, id, 3, "\0ab", 3, EINVAL);		/* an empty entry */
	xreply(&c, id, 3, "\003ab", 3, EINVAL);		/* past the end */
	xreply(&c, id, 3, "\002a\0", 3, EINVAL);	/* a NUL in a name */
	xreply(&c, id, 3, "\002ab", 3, 0);
	memset(&g, 0, sizeof(g));
	dqt_collect(&ch, &g, sizeof(g));
	DQT_CHECK_ERRNO(0, g.err[0], "list");
	ATF_CHECK_EQ(3, g.list);
	ATF_CHECK(memcmp(g.names, "\002ab", 3) == 0);

	/* SET: an errno, no body. */
	dqt_spawn(&ch, hostile_set_fn, &a);
	id = hold_one(&c, 2);
	xreply(&c, id, 0, "", 0, EINVAL);
	DQT_CHECK_ERRNO(0, DQT_ERRNO_OF(dq_reply(c.q, id, 0, NULL, 0)),
	    "set reply");
	memset(&g, 0, sizeof(g));
	dqt_collect(&ch, &g, sizeof(g));
	DQT_CHECK_ERRNO(0, g.err[0], "set");
	ATF_CHECK_EQ(1, g.size);

	dqt_hold(&c, false);
	dqt_fini(&c);
	(void)close(backing);
}

/*
 * acl_events_refused (re-check 1 R1-1): a policy with DQ_EVENTS_ACL is
 * EINVAL (DQ_REASON_ACLEVENTS) at MINT while the knob is off, the only
 * state of a kernel without it; DQ_EVENTS_EXTATTR alone mints.  Red
 * with the kernel of 3ed3cd11135, which admitted the bit.
 */
DQ_TC_ACL(acl_events_refused);
ATF_TC_BODY(acl_events_refused, tc)
{
	struct dqt_ctl c;
	struct dqt_object *o;
	struct dq_policy pol;
	char path[DQT_PATH_MAX];
	uint64_t oid;
	size_t len;
	int backing, fd, reason;

	len = sizeof(int);
	if (sysctlbyname(ACL_KNOB, NULL, &len, NULL, 0) == 0)
		dqt_sysctl_save_set_int(ACL_KNOB, 0);
	o = xa_fixture(&c, DQ_EVENTS_EXTATTR, path, &backing);
	dqt_policy_write(&pol);
	pol.dp_events |= DQ_EVENTS_ACL;
	reason = DQ_REASON_NONE;
	DQT_CHECK_ERRNO(EINVAL, DQT_ERRNO_OF(dq_mint_file_flags(c.q,
	    &o->ident, &pol, 0, &oid, &fd, &reason)), "MINT with DQ_EVENTS_ACL");
	ATF_CHECK_EQ(DQ_REASON_ACLEVENTS, reason);
	dqt_fini(&c);
	(void)close(backing);
}

/*
 * The consistency rule (D208): an identity that claims MNT_ACLS or
 * MNT_NFS4ACLS is refused at MINT and at SETIDENT unless the policy has
 * DQ_EVENTS_ACL.
 */
DQ_TC_ACL(acl_flags_need_acl_events);
ATF_TC_BODY(acl_flags_need_acl_events, tc)
{
	struct dqt_ctl c;
	struct dqt_object *o;
	struct dq_ident_file id;
	struct dq_policy pol;
	char path[DQT_PATH_MAX];
	uint64_t oid;
	int backing, fd, reason;

	acl_admit();
	o = xa_fixture(&c, 0, path, &backing);
	id = o->ident;
	ATF_REQUIRE_EQ(0, id.di_statfs.ds_flags & (MNT_ACLS | MNT_NFS4ACLS));
	id.di_statfs.ds_flags |= MNT_NFS4ACLS;
	DQT_CHECK_ERRNO(EINVAL, DQT_ERRNO_OF(dq_set_ident(c.q, o->id, &id)),
	    "SETIDENT claiming NFSv4 ACLs without DQ_EVENTS_ACL");
	dq_policy_default(&pol);
	reason = DQ_REASON_NONE;
	DQT_CHECK_ERRNO(EINVAL, DQT_ERRNO_OF(dq_mint_file_flags(c.q, &id, &pol,
	    0, &oid, &fd, &reason)), "MINT claiming NFSv4 ACLs");
	ATF_CHECK_EQ(DQ_REASON_ACLS, reason);
	id.di_statfs.ds_flags &= ~(uint64_t)MNT_NFS4ACLS;
	id.di_statfs.ds_flags |= MNT_ACLS;
	reason = DQ_REASON_NONE;
	DQT_CHECK_ERRNO(EINVAL, DQT_ERRNO_OF(dq_mint_file_flags(c.q, &id, &pol,
	    0, &oid, &fd, &reason)), "MINT claiming POSIX.1e ACLs");
	ATF_CHECK_EQ(DQ_REASON_ACLS, reason);
	pol.dp_events |= DQ_EVENTS_ACL;
	reason = DQ_REASON_NONE;
	ATF_CHECK_MSG(dq_mint_file_flags(c.q, &id, &pol, 0, &oid, &fd,
	    &reason) == 0, "MINT with DQ_EVENTS_ACL: %s (reason %d)",
	    strerror(errno), reason);
	dqt_fini(&c);
	(void)close(backing);
}

/*
 * acl_get_served (plan R2-11): an object presented on a file system with
 * NFSv4 ACLs answers __acl_get_fd(2) with the controller's ACL, checked
 * by acl_nfs4_check(9) first (an empty one is EINVAL to the controller);
 * a POSIX.1e type there is EINVAL with no event; a SET of an NFSv4 ACL
 * sets the presented mode from it, as ufs does.  Before C20 every call
 * was EOPNOTSUPP.
 */
static void
acl_build(struct acl *a, uint32_t ownerperm)
{

	memset(a, 0, sizeof(*a));
	a->acl_maxcnt = ACL_MAX_ENTRIES;
	a->acl_cnt = 3;
	a->acl_entry[0].ae_tag = ACL_USER_OBJ;
	a->acl_entry[0].ae_id = ACL_UNDEFINED_ID;
	a->acl_entry[0].ae_perm = ownerperm;
	a->acl_entry[0].ae_entry_type = ACL_ENTRY_TYPE_ALLOW;
	a->acl_entry[1].ae_tag = ACL_GROUP_OBJ;
	a->acl_entry[1].ae_id = ACL_UNDEFINED_ID;
	a->acl_entry[1].ae_perm = ACL_READ_DATA;
	a->acl_entry[1].ae_entry_type = ACL_ENTRY_TYPE_ALLOW;
	a->acl_entry[2].ae_tag = ACL_EVERYONE;
	a->acl_entry[2].ae_id = ACL_UNDEFINED_ID;
	a->acl_entry[2].ae_perm = ACL_READ_DATA;
	a->acl_entry[2].ae_entry_type = ACL_ENTRY_TYPE_ALLOW;
}

struct acl_res {
	int		err[4];
	struct acl	got;
	struct stat	st;
};

static void
acl_get_fn(void *argp, void *out)
{
	struct deflt_arg *a = argp;
	struct acl_res *r = out;
	struct acl tmp;

	memset(&tmp, 0, sizeof(tmp));
	tmp.acl_maxcnt = ACL_MAX_ENTRIES;
	r->err[0] = DQT_ERRNO_OF(__acl_get_fd(a->fd, ACL_TYPE_ACCESS, &tmp));
	r->got.acl_maxcnt = ACL_MAX_ENTRIES;
	r->err[1] = DQT_ERRNO_OF(__acl_get_fd(a->fd, ACL_TYPE_NFS4, &r->got));
}

static void
acl_set_fn(void *argp, void *out)
{
	struct deflt_arg *a = argp;
	struct acl_res *r = out;
	struct acl set;

	acl_build(&set, ACL_READ_DATA | ACL_WRITE_DATA | ACL_EXECUTE);
	r->err[0] = DQT_ERRNO_OF(__acl_set_fd(a->fd, ACL_TYPE_NFS4, &set));
	r->err[1] = DQT_ERRNO_OF(fstat(a->fd, &r->st));
}

DQ_TC_ACL(acl_get_served);
ATF_TC_BODY(acl_get_served, tc)
{
	struct dqt_ctl c;
	struct dqt_object *o;
	struct dqt_child ch;
	struct dq_ident_file id;
	struct deflt_arg a;
	struct acl_res r;
	struct acl ans;
	char path[DQT_PATH_MAX];
	uint64_t eid;
	int backing;

	acl_admit();
	o = xa_fixture(&c, DQ_EVENTS_ACL, path, &backing);
	id = o->ident;
	id.di_statfs.ds_flags |= MNT_NFS4ACLS;
	id.di_mode = (id.di_mode & S_IFMT) | 0644;
	id.di_uid = 0;
	ATF_REQUIRE_MSG(dq_set_ident(c.q, o->id, &id) == 0, "SETIDENT: %s",
	    strerror(errno));
	a.fd = o->fd;
	dqt_hold(&c, true);

	dqt_spawn_typed(&ch, acl_get_fn, &a, struct acl_res);
	eid = hold_one(&c, 0);
	memset(&ans, 0, sizeof(ans));
	ans.acl_maxcnt = ACL_MAX_ENTRIES;	/* no entry: not an ACL */
	DQT_CHECK_ERRNO(EINVAL, DQT_ERRNO_OF(dq_reply(c.q, eid, 0, &ans,
	    sizeof(ans))), "empty NFSv4 ACL");
	acl_build(&ans, ACL_READ_DATA | ACL_WRITE_DATA);
	ans.acl_maxcnt = 0;
	DQT_CHECK_ERRNO(EINVAL, DQT_ERRNO_OF(dq_reply(c.q, eid, 0, &ans,
	    sizeof(ans))), "acl_maxcnt");
	ans.acl_maxcnt = ACL_MAX_ENTRIES;
	DQT_CHECK_ERRNO(0, DQT_ERRNO_OF(dq_reply(c.q, eid, 0, &ans,
	    sizeof(ans))), "valid ACL");
	memset(&r, 0, sizeof(r));
	dqt_collect(&ch, &r, sizeof(r));
	DQT_CHECK_ERRNO(EINVAL, r.err[0], "POSIX.1e type on NFSv4 ACLs");
	DQT_CHECK_ERRNO(0, r.err[1], "NFSv4 get");
	ATF_CHECK_EQ(3, r.got.acl_cnt);
	ATF_CHECK_EQ(ans.acl_entry[0].ae_perm, r.got.acl_entry[0].ae_perm);
	ATF_CHECK_EQ_MSG(1, dqt_events(&c, DQ_OP_ACL),
	    "the POSIX.1e request was posted");

	dqt_spawn_typed(&ch, acl_set_fn, &a, struct acl_res);
	eid = hold_one(&c, 1);
	DQT_CHECK_ERRNO(0, DQT_ERRNO_OF(dq_reply(c.q, eid, 0, NULL, 0)),
	    "set reply");
	memset(&r, 0, sizeof(r));
	dqt_collect(&ch, &r, sizeof(r));
	DQT_CHECK_ERRNO(0, r.err[0], "NFSv4 set");
	/* owner rwx, group r, everyone@ r: 0744. */
	ATF_CHECK_EQ_MSG(0744, r.st.st_mode & ALLPERMS, "mode %o after set",
	    r.st.st_mode & ALLPERMS);

	dqt_hold(&c, false);
	dqt_fini(&c);
	(void)close(backing);
}

/*
 * tree_xattr_oracle: under a served root the path forms (answered FD by
 * dq_serve_tree, then the object's events) and the descriptor forms give
 * what the same calls give on the real tree; also a directory, a missing
 * name, a symbolic link's own attribute and the system namespace as root
 * (ACLs are not served: tree_acl_not_presented).  Before C20
 * dq_serve_tree answered the path forms EOPNOTSUPP (dqtree.expected
 * find_xattr rows).
 */
#define	XO_MAX	4096

struct xo {
	char	buf[XO_MAX];
	size_t	len;
};

static void
xo_emit(struct xo *o, const char *what, ssize_t n, const void *data)
{
	const unsigned char *p = data;
	ssize_t i;
	int w;

	w = snprintf(o->buf + o->len, sizeof(o->buf) - o->len, "%s %zd",
	    what, n < 0 ? -(ssize_t)errno : n);
	if (w > 0)
		o->len = MIN(o->len + (size_t)w, sizeof(o->buf) - 1);
	for (i = 0; data != NULL && i < n; i++) {
		w = snprintf(o->buf + o->len, sizeof(o->buf) - o->len, " %02x",
		    p[i]);
		if (w > 0)
			o->len = MIN(o->len + (size_t)w, sizeof(o->buf) - 1);
	}
	w = snprintf(o->buf + o->len, sizeof(o->buf) - o->len, "\n");
	if (w > 0)
		o->len = MIN(o->len + (size_t)w, sizeof(o->buf) - 1);
}

/* The script, from a cwd at the top of the tree ("." here). */
static void
xo_script(struct xo *o)
{
	char buf[128];
	ssize_t n;
	int fd;

	n = extattr_set_file("a", EXTATTR_NAMESPACE_USER, "p1", "path", 4);
	xo_emit(o, "set_file a p1", n, NULL);
	n = extattr_get_file("a", EXTATTR_NAMESPACE_USER, "p1", NULL, 0);
	xo_emit(o, "size_file a p1", n, NULL);
	n = extattr_get_file("a", EXTATTR_NAMESPACE_USER, "p1", buf,
	    sizeof(buf));
	xo_emit(o, "get_file a p1", n, buf);
	n = extattr_get_link("a", EXTATTR_NAMESPACE_USER, "p1", buf,
	    sizeof(buf));
	xo_emit(o, "get_link a p1", n, buf);
	n = extattr_get_file("l", EXTATTR_NAMESPACE_USER, "p1", buf,
	    sizeof(buf));
	xo_emit(o, "get_file l p1 (followed)", n, buf);
	/* A symbolic link's own attribute (dq_serve_tree: its O_PATH file). */
	n = extattr_set_link("l", EXTATTR_NAMESPACE_USER, "s1", "lnk", 3);
	xo_emit(o, "set_link l s1", n, NULL);
	n = extattr_get_link("l", EXTATTR_NAMESPACE_USER, "s1", buf,
	    sizeof(buf));
	xo_emit(o, "get_link l s1", n, buf);
	n = extattr_get_file("l", EXTATTR_NAMESPACE_USER, "s1", buf,
	    sizeof(buf));
	xo_emit(o, "get_file l s1 (the target's)", n, NULL);
	n = extattr_delete_link("l", EXTATTR_NAMESPACE_USER, "s1");
	xo_emit(o, "delete_link l s1", n, NULL);
	n = extattr_list_file("a", EXTATTR_NAMESPACE_USER, buf, sizeof(buf));
	xo_emit(o, "list_file a", n, buf);
	n = extattr_list_file("a", EXTATTR_NAMESPACE_USER, NULL, 0);
	xo_emit(o, "list_size a", n, NULL);
	n = extattr_get_file("a", EXTATTR_NAMESPACE_SYSTEM, "none", buf,
	    sizeof(buf));
	xo_emit(o, "get_file a system none", n, NULL);
	n = extattr_get_file("nope", EXTATTR_NAMESPACE_USER, "p1", buf,
	    sizeof(buf));
	xo_emit(o, "get_file nope", n, NULL);
	n = extattr_set_file("d", EXTATTR_NAMESPACE_USER, "dd", "1", 1);
	xo_emit(o, "set_file d dd", n, NULL);
	n = extattr_get_file("d", EXTATTR_NAMESPACE_USER, "dd", buf,
	    sizeof(buf));
	xo_emit(o, "get_file d dd", n, buf);
	n = extattr_delete_file("d", EXTATTR_NAMESPACE_USER, "dd");
	xo_emit(o, "delete_file d dd", n, NULL);
	fd = open("d/f", O_RDONLY);
	xo_emit(o, "open d/f", fd, NULL);
	if (fd >= 0) {
		n = extattr_set_fd(fd, EXTATTR_NAMESPACE_USER, "f1", "fd", 2);
		xo_emit(o, "set_fd d/f f1", n, NULL);
		n = extattr_get_fd(fd, EXTATTR_NAMESPACE_USER, "f1", buf, 1);
		xo_emit(o, "get_fd d/f f1 short", n, buf);
		n = extattr_list_fd(fd, EXTATTR_NAMESPACE_USER, buf,
		    sizeof(buf));
		xo_emit(o, "list_fd d/f", n, buf);
		n = extattr_delete_fd(fd, EXTATTR_NAMESPACE_USER, "f1");
		xo_emit(o, "delete_fd d/f f1", n, NULL);
		n = extattr_delete_fd(fd, EXTATTR_NAMESPACE_USER, "f1");
		xo_emit(o, "delete_fd d/f f1 again", n, NULL);
		(void)close(fd);
	}
	n = extattr_delete_file("a", EXTATTR_NAMESPACE_USER, "p1");
	xo_emit(o, "delete_file a p1", n, NULL);
	n = extattr_get_file("a", EXTATTR_NAMESPACE_USER, "p1", NULL, 0);
	xo_emit(o, "size_file a p1 after", n, NULL);
}

static void
xo_fn(void *arg __unused, void *out)
{

	xo_script(out);
}

DQT_TREE_TC(tree_xattr_oracle);
ATF_TC_BODY(tree_xattr_oracle, tc)
{
	struct dqt_tree s;
	struct xo *real, *served;
	int here, ofd;

	dqt_tree_make("t");
	dqt_tree_make("oracle");
	real = calloc(1, sizeof(*real));
	served = calloc(1, sizeof(*served));
	ATF_REQUIRE(real != NULL && served != NULL);
	here = open(".", O_RDONLY | O_DIRECTORY);
	ofd = open("oracle", O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(here >= 0 && ofd >= 0);
	ATF_REQUIRE_EQ(0, fchdir(ofd));
	xo_script(real);
	ATF_REQUIRE_EQ(0, fchdir(here));
	dqt_tree_start(&s, "t", DQ_TREE_F_ROOT | DQ_TREE_F_WRITE);
	dqt_require_exit0(dqt_tree_child(&s, s.sroot, s.sroot, xo_fn, NULL,
	    served, sizeof(*served)), "child");
	dqt_tree_stop(&s);
	ATF_REQUIRE_MSG(real->len < XO_MAX - 1 && served->len < XO_MAX - 1,
	    "a transcript was truncated: raise XO_MAX");
	if (strcmp(real->buf, served->buf) != 0) {
		printf("--- real\n%s--- served\n%s", real->buf, served->buf);
		atf_tc_fail("the served transcript differs from the real one");
	}
	(void)close(ofd);
	(void)close(here);
	free(real);
	free(served);
}

/*
 * tree_acl_not_presented (C20 review 1 H1): dq_serve_tree serves no ACLs,
 * since no served access check would evaluate one, so through the tree
 * an ACL set (of either kind) and get are EOPNOTSUPP and statfs and
 * pathconf say the file system has none, whatever the backing file
 * system offers.  Red where the backing has ACLs (a ZFS root, or UFS
 * mounted with acls/nfsv4acls), with C20's first libdq_tree.c
 * (4f8f9fc3920), which presented and served them; on a backing without
 * ACLs it holds on every version.
 */
struct aclh_res {
	int	err[6];
	long	pc[2];
	uint64_t flags;
};

static void
aclh_fn(void *arg __unused, void *out)
{
	struct aclh_res *r = out;
	struct statfs sfs;
	acl_t acl;

	acl = acl_from_text("owner@:rwxp::allow,everyone@:r::allow");
	r->err[0] = acl == NULL ? errno : DQT_ERRNO_OF(acl_set_file("/a",
	    ACL_TYPE_NFS4, acl));
	if (acl != NULL)
		acl_free(acl);
	acl = acl_from_text("u::rw-,g::r--,o::---");
	r->err[1] = acl == NULL ? errno : DQT_ERRNO_OF(acl_set_file("/a",
	    ACL_TYPE_ACCESS, acl));
	if (acl != NULL)
		acl_free(acl);
	acl = acl_get_file("/a", ACL_TYPE_NFS4);
	r->err[2] = acl == NULL ? errno : 0;
	if (acl != NULL)
		acl_free(acl);
	r->err[3] = DQT_ERRNO_OF(statfs("/a", &sfs));
	r->flags = sfs.f_flags & (MNT_ACLS | MNT_NFS4ACLS);
	errno = 0;
	r->pc[0] = pathconf("/a", _PC_ACL_NFS4);
	r->err[4] = errno;
	errno = 0;
	r->pc[1] = pathconf("/a", _PC_ACL_EXTENDED);
	r->err[5] = errno;
}

DQT_TREE_TC(tree_acl_not_presented);
ATF_TC_BODY(tree_acl_not_presented, tc)
{
	struct dqt_tree s;
	struct aclh_res r;
	struct statfs sfs;

	dqt_tree_make("t");
	ATF_REQUIRE_EQ(0, statfs("t/a", &sfs));
	printf("backing ACL flags %#jx\n", (uintmax_t)(sfs.f_flags &
	    (MNT_ACLS | MNT_NFS4ACLS)));
	dqt_tree_start(&s, "t", DQ_TREE_F_ROOT | DQ_TREE_F_WRITE);
	memset(&r, 0, sizeof(r));
	dqt_require_exit0(dqt_tree_child(&s, s.sroot, s.sroot, aclh_fn, NULL,
	    &r, sizeof(r)), "child");
	dqt_tree_stop(&s);
	DQT_CHECK_ERRNO(EOPNOTSUPP, r.err[0], "NFSv4 ACL set");
	DQT_CHECK_ERRNO(EOPNOTSUPP, r.err[1], "POSIX.1e ACL set");
	DQT_CHECK_ERRNO(EOPNOTSUPP, r.err[2], "NFSv4 ACL get");
	DQT_CHECK_ERRNO(0, r.err[3], "statfs");
	ATF_CHECK_EQ_MSG(0, r.flags, "served statfs ACL flags %#jx",
	    (uintmax_t)r.flags);
	ATF_CHECK_EQ_MSG(0, r.pc[0], "_PC_ACL_NFS4 %ld (errno %d)", r.pc[0],
	    r.err[4]);
	ATF_CHECK_EQ_MSG(0, r.pc[1], "_PC_ACL_EXTENDED %ld (errno %d)",
	    r.pc[1], r.err[5]);
}

/*
 * acl_default_get_file (review 1 L3): a GET of a POSIX.1e default ACL of
 * a non-directory is EINVAL before anything is posted, as ufs_get_oldacl
 * refuses it.
 */
static void
acld_fn(void *argp, int *r)
{
	struct deflt_arg *a = argp;
	struct acl acl;

	memset(&acl, 0, sizeof(acl));
	acl.acl_maxcnt = ACL_MAX_ENTRIES;
	r[0] = DQT_ERRNO_OF(__acl_get_fd(a->fd, ACL_TYPE_DEFAULT, &acl));
}

DQ_TC_ACL(acl_default_get_file);
ATF_TC_BODY(acl_default_get_file, tc)
{
	struct dqt_ctl c;
	struct dqt_object *o;
	struct dq_ident_file id;
	struct deflt_arg a;
	char path[DQT_PATH_MAX];
	int r[1], backing;

	acl_admit();
	o = xa_fixture(&c, DQ_EVENTS_ACL, path, &backing);
	id = o->ident;
	id.di_statfs.ds_flags |= MNT_ACLS;
	ATF_REQUIRE_MSG(dq_set_ident(c.q, o->id, &id) == 0, "SETIDENT: %s",
	    strerror(errno));
	a.fd = o->fd;
	dqt_run_ints(c.q, acld_fn, &a, r, nitems(r), (uid_t)-1, false);
	DQT_CHECK_ERRNO(EINVAL, r[0], "default ACL of a file");
	ATF_CHECK_EQ_MSG(0, dqt_events(&c, DQ_OP_ACL),
	    "the default-ACL GET was posted");
	dqt_fini(&c);
	(void)close(backing);
}

/*
 * A tree served without DQ_TREE_F_WRITE is a read-only file system to its
 * attribute changes (EROFS), while reads still answer.
 */
static void
ro_fn(void *arg __unused, void *out)
{
	int *r = out;
	char buf[8];

	r[0] = DQT_ERRNO_OF(extattr_set_file("/a", EXTATTR_NAMESPACE_USER,
	    "x", "v", 1));
	r[1] = DQT_ERRNO_OF(extattr_get_file("/a", EXTATTR_NAMESPACE_USER,
	    "ro", buf, sizeof(buf)));
}

DQT_TREE_TC(tree_xattr_readonly);
ATF_TC_BODY(tree_xattr_readonly, tc)
{
	struct dqt_tree s;
	int r[2];

	dqt_tree_make("t");
	ATF_REQUIRE_EQ(2, extattr_set_file("t/a", EXTATTR_NAMESPACE_USER,
	    "ro", "ok", 2));
	dqt_tree_start(&s, "t", DQ_TREE_F_ROOT);
	memset(r, 0, sizeof(r));
	dqt_require_exit0(dqt_tree_child(&s, s.sroot, s.sroot, ro_fn, NULL,
	    r, sizeof(r)), "child");
	dqt_tree_stop(&s);
	DQT_CHECK_ERRNO(EROFS, r[0], "set in a read-only tree");
	DQT_CHECK_ERRNO(0, r[1], "get in a read-only tree");
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, extattr_default_eopnotsupp);
	ATF_TP_ADD_TC(tp, extattr_get_served);
	ATF_TP_ADD_TC(tp, extattr_set_delete_served);
	ATF_TP_ADD_TC(tp, extattr_kernel_checks);
	ATF_TP_ADD_TC(tp, extattr_reply_validated);
	ATF_TP_ADD_TC(tp, acl_events_refused);
	ATF_TP_ADD_TC(tp, acl_flags_need_acl_events);
	ATF_TP_ADD_TC(tp, acl_get_served);
	ATF_TP_ADD_TC(tp, tree_xattr_oracle);
	ATF_TP_ADD_TC(tp, tree_acl_not_presented);
	ATF_TP_ADD_TC(tp, acl_default_get_file);
	ATF_TP_ADD_TC(tp, tree_xattr_readonly);
	return (atf_no_error());
}
