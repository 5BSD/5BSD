/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * kqueue notes (D100, B7): the kernel raises EVFILT_VNODE notes on a served
 * object's own operations as the VOP post hooks do (READ, WRITE/EXTEND,
 * ATTRIB, REVOKE), NOTE_OPEN and NOTE_CLOSE/CLOSE_WRITE on the other objects
 * of the same identity (di_dev, di_ino) on the same queue, and the
 * controller pushes the rest with DQ_IOC_PUSH.  The watcher is a kqueue in
 * the controller process (registering posts nothing); the operations run in
 * forked requesters.
 */

#include <sys/param.h>
#include <sys/event.h>
#include <sys/filio.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "dqt_tree.h"

#define	DATA_LEN	4096

static unsigned char data[DATA_LEN];
static char path[DQT_PATH_MAX];

#define	ALL_NOTES	(NOTE_DELETE | NOTE_WRITE | NOTE_EXTEND | NOTE_ATTRIB | \
	NOTE_LINK | NOTE_RENAME | NOTE_REVOKE | NOTE_OPEN | NOTE_CLOSE | \
	NOTE_CLOSE_WRITE | NOTE_READ)

static int
watch(int fd)
{
	struct kevent kev;
	int kq;

	kq = kqueue();
	ATF_REQUIRE(kq != -1);
	EV_SET(&kev, fd, EVFILT_VNODE, EV_ADD | EV_CLEAR, ALL_NOTES, 0, NULL);
	ATF_REQUIRE_EQ(0, kevent(kq, &kev, 1, NULL, 0, NULL));
	return (kq);
}

/* The notes that arrived within ms, accumulated. */
static u_int
notes(int kq, int ms)
{
	struct kevent kev;
	struct timespec ts;
	u_int got;

	got = 0;
	ts.tv_sec = ms / 1000;
	ts.tv_nsec = (ms % 1000) * 1000000L;
	while (kevent(kq, NULL, 0, &kev, 1, &ts) == 1) {
		got |= kev.fflags;
		ts.tv_sec = 0;
		ts.tv_nsec = 50 * 1000000L;
	}
	return (got);
}

/*
 * Nothing arrived but the fence: a note pushed to o now.  The kqueue is
 * EV_CLEAR and accumulates; a note raised before the push is reported
 * with it.
 */
static u_int
notes_fenced(int kq, struct dqt_ctl *c, struct dqt_object *o)
{

	ATF_REQUIRE_EQ(0, dq_push_vnode_note(c->q, o->id, NOTE_ATTRIB));
	return (notes(kq, 500));
}

static int backing;

static struct dqt_object *
setup(struct dqt_ctl *c, unsigned seed)
{

	dqt_fill(data, sizeof(data), seed);
	backing = dqt_make_rw("backing", data, sizeof(data), path,
	    sizeof(path));
	dqt_init(c);
	return (dqt_mint_backing(c, backing, path, NULL, DQ_MINT_F_WRITE));
}

static void
teardown(struct dqt_ctl *c)
{

	dqt_fini(c);
	(void)close(backing);
}

enum op { OP_READ, OP_WRITE_IN, OP_WRITE_EXTEND, OP_FCHMOD, OP_TRUNCATE,
    OP_FALLOCATE, OP_FSPACECTL };

struct op_arg {
	int		 fd;
	enum op		 op;
};

static void
child_op(void *arg, void *result)
{
	struct op_arg *a = arg;
	struct dqt_rr *r = result;
	struct spacectl_range rq;
	char buf[16];

	memset(buf, 'n', sizeof(buf));
	switch (a->op) {
	case OP_READ:
		r->rv = pread(a->fd, buf, sizeof(buf), 0);
		break;
	case OP_WRITE_IN:
		r->rv = pwrite(a->fd, buf, sizeof(buf), 0);
		break;
	case OP_WRITE_EXTEND:
		r->rv = pwrite(a->fd, buf, sizeof(buf), DATA_LEN * 4);
		break;
	case OP_FCHMOD:
		r->rv = fchmod(a->fd, 0600);
		break;
	case OP_TRUNCATE:
		r->rv = ftruncate(a->fd, 10);
		break;
	case OP_FALLOCATE:
		r->err = posix_fallocate(a->fd, 0, DATA_LEN * 8);
		r->rv = r->err == 0 ? 0 : -1;
		return;
	case OP_FSPACECTL:
		rq.r_offset = 0;
		rq.r_len = 16;
		r->rv = fspacectl(a->fd, SPACECTL_DEALLOC, &rq, 0, NULL);
		break;
	}
	r->err = r->rv == -1 ? errno : 0;
}

static u_int
run_op(struct dqt_object *o, int kq, enum op op, struct dqt_rr *r)
{
	struct op_arg a;

	a.fd = o->fd;
	a.op = op;
	memset(r, 0, sizeof(*r));
	dqt_run_child(child_op, &a, r, sizeof(*r));
	return (notes(kq, 500));
}

ATF_TC(kernel_raised);
ATF_TC_HEAD(kernel_raised, tc)
{
	atf_tc_set_md_var(tc, "descr", "READ raises NOTE_READ; a write inside "
	    "the file NOTE_WRITE, past it NOTE_WRITE|NOTE_EXTEND; fchmod and "
	    "ftruncate NOTE_ATTRIB; a growing fallocate NOTE_WRITE|EXTEND; "
	    "fspacectl NOTE_WRITE; SETIDENT NOTE_ATTRIB; revoke NOTE_REVOKE "
	    "with EV_EOF");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(kernel_raised, tc)
{
	struct dqt_ctl c;
	struct dqt_object *o;
	struct dqt_rr r;
	struct kevent kev;
	struct timespec ts = { 1, 0 };
	u_int got;
	int kq;

	o = setup(&c, 1);
	kq = watch(o->fd);
	ATF_CHECK_EQ(NOTE_READ, run_op(o, kq, OP_READ, &r));
	ATF_CHECK_EQ(NOTE_WRITE, run_op(o, kq, OP_WRITE_IN, &r));
	ATF_CHECK_EQ(NOTE_WRITE | NOTE_EXTEND,
	    run_op(o, kq, OP_WRITE_EXTEND, &r));
	got = run_op(o, kq, OP_FCHMOD, &r);
	ATF_CHECK((got & NOTE_ATTRIB) != 0);
	got = run_op(o, kq, OP_TRUNCATE, &r);
	ATF_CHECK((got & NOTE_ATTRIB) != 0);
	got = run_op(o, kq, OP_FALLOCATE, &r);
	if (r.rv == 0)
		ATF_CHECK_EQ(NOTE_WRITE | NOTE_EXTEND, got & ~NOTE_ATTRIB);
	else
		ATF_CHECK_EQ(0, got & (NOTE_WRITE | NOTE_EXTEND));
	got = run_op(o, kq, OP_FSPACECTL, &r);
	if (r.rv == 0)
		ATF_CHECK((got & NOTE_WRITE) != 0);
	ATF_REQUIRE_EQ(0, dq_set_ident(c.q, o->id, &o->ident));
	ATF_CHECK_EQ(NOTE_ATTRIB, notes(kq, 500));
	ATF_REQUIRE_EQ(0, dq_revoke(c.q, o->id));
	ATF_REQUIRE_EQ(1, kevent(kq, NULL, 0, &kev, 1, &ts));
	ATF_CHECK((kev.fflags & NOTE_REVOKE) != 0);
	ATF_CHECK((kev.flags & EV_EOF) != 0);
	(void)close(kq);
	teardown(&c);
}

ATF_TC(siblings);
ATF_TC_HEAD(siblings, tc)
{
	atf_tc_set_md_var(tc, "descr", "NOTE_OPEN at a mint and NOTE_CLOSE / "
	    "NOTE_CLOSE_WRITE (by the closing descriptor's FWRITE) at a last "
	    "close reach the other objects of the same (di_dev, di_ino) on the "
	    "same queue, and nothing else: not another identity, not another "
	    "queue");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(siblings, tc)
{
	struct dqt_ctl c, c2;
	struct dqt_object *o, *ro, *rw, *other, *far;
	struct dq_ident_file *id;
	struct dq_policy pol;
	int kq;

	o = setup(&c, 2);
	kq = watch(o->fd);
	dqt_policy_write(&pol);
	ro = dqt_mint_ident(&c, &o->ident, &pol, data, sizeof(data));
	ATF_CHECK_EQ(NOTE_OPEN, notes(kq, 500));
	(void)close(ro->fd);
	ro->fd = -1;
	ATF_CHECK_EQ(NOTE_CLOSE, notes(kq, 500));
	rw = dqt_mint_ident_flags(&c, &o->ident, &pol, DQ_MINT_F_WRITE, data,
	    sizeof(data));
	ATF_CHECK_EQ(NOTE_OPEN, notes(kq, 500));
	(void)close(rw->fd);
	rw->fd = -1;
	ATF_CHECK_EQ(NOTE_CLOSE_WRITE, notes(kq, 500));

	/* Another identity on the same queue: nothing. */
	id = calloc(1, sizeof(*id));
	ATF_REQUIRE(id != NULL);
	*id = o->ident;
	id->di_ino++;
	other = dqt_mint_ident(&c, id, &pol, data, sizeof(data));
	(void)close(other->fd);
	other->fd = -1;
	ATF_CHECK_EQ(NOTE_ATTRIB, notes_fenced(kq, &c, o));
	/* The same identity on another queue: nothing. */
	dqt_init(&c2);
	far = dqt_mint_ident(&c2, &o->ident, &pol, data, sizeof(data));
	(void)close(far->fd);
	far->fd = -1;
	ATF_CHECK_EQ(NOTE_ATTRIB, notes_fenced(kq, &c, o));
	dqt_fini(&c2);
	free(id);
	(void)close(kq);
	teardown(&c);
}

ATF_TC(pushed);
ATF_TC_HEAD(pushed, tc)
{
	atf_tc_set_md_var(tc, "descr", "DQ_IOC_PUSH NOTIFY_VNODE raises each "
	    "accepted note (DELETE, WRITE, EXTEND, ATTRIB, LINK, RENAME, OPEN, "
	    "CLOSE, CLOSE_WRITE, READ) and a combination; ds2_pushes counts "
	    "them");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(pushed, tc)
{
	static const u_int each[] = { NOTE_DELETE, NOTE_WRITE, NOTE_EXTEND,
	    NOTE_ATTRIB, NOTE_LINK, NOTE_RENAME, NOTE_OPEN, NOTE_CLOSE,
	    NOTE_CLOSE_WRITE, NOTE_READ, NOTE_WRITE | NOTE_EXTEND };
	struct dqt_ctl c;
	struct dqt_object *o;
	struct dq_stats2 st;
	size_t i;
	int kq;

	o = setup(&c, 3);
	kq = watch(o->fd);
	for (i = 0; i < nitems(each); i++) {
		ATF_REQUIRE_MSG(dq_push_vnode_note(c.q, o->id, each[i]) == 0,
		    "push %#x: %s", each[i], strerror(errno));
		ATF_CHECK_EQ_MSG(each[i], notes(kq, 300), "note %#x", each[i]);
	}
	dqt_stats2(&c, &st);
	ATF_CHECK_EQ(nitems(each), st.ds2_pushes);
	/* Nothing reached the controller as an event. */
	dqt_lock(&c);
	ATF_CHECK_EQ(0, c.records);
	dqt_unlock(&c);
	(void)close(kq);
	teardown(&c);
}

ATF_TC(push_refusals);
ATF_TC_HEAD(push_refusals, tc)
{
	atf_tc_set_md_var(tc, "descr", "DQ_IOC_PUSH refuses note 0, "
	    "NOTE_REVOKE (the REVOKE ioctl's), an unknown bit, a wrong "
	    "version, nonzero padding and an unknown or 1b-ii op with EINVAL, "
	    "an unknown object with ESRCH; none is counted");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(push_refusals, tc)
{
	struct dqt_ctl c;
	struct dqt_object *o;
	struct dq_push_args pa;
	struct dq_stats2 st;
	int kq;

	o = setup(&c, 4);
	kq = watch(o->fd);
	DQT_CHECK_REFUSED(dq_push_vnode_note(c.q, o->id, 0), EINVAL);
	DQT_CHECK_REFUSED(dq_push_vnode_note(c.q, o->id, NOTE_REVOKE), EINVAL);
	DQT_CHECK_REFUSED(dq_push_vnode_note(c.q, o->id, NOTE_WRITE | NOTE_REVOKE),
	    EINVAL);
	DQT_CHECK_REFUSED(dq_push_vnode_note(c.q, o->id, 0x80000000u), EINVAL);
	DQT_CHECK_REFUSED(dq_push_vnode_note(c.q, o->id + 1000, NOTE_WRITE), ESRCH);
	memset(&pa, 0, sizeof(pa));
	pa.dp_version = DQ_API_VERSION + 1;
	pa.dp_op = DQ_PUSH_NOTIFY_VNODE;
	pa.dp_object = o->id;
	pa.dp_note = NOTE_WRITE;
	DQT_CHECK_REFUSED(ioctl(c.q, DQ_IOC_PUSH, &pa), EINVAL);
	pa.dp_version = DQ_API_VERSION;
	pa.dp_pad0 = 1;
	DQT_CHECK_REFUSED(ioctl(c.q, DQ_IOC_PUSH, &pa), EINVAL);
	pa.dp_pad0 = 0;
	pa.dp_op = DQ_PUSH_INVALIDATE;
	DQT_CHECK_REFUSED(ioctl(c.q, DQ_IOC_PUSH, &pa), EINVAL);
	pa.dp_op = 99;
	DQT_CHECK_REFUSED(ioctl(c.q, DQ_IOC_PUSH, &pa), EINVAL);
#undef REFUSED
	ATF_CHECK_EQ(NOTE_ATTRIB, notes_fenced(kq, &c, o));
	dqt_stats2(&c, &st);
	ATF_CHECK_EQ(1, st.ds2_pushes);		/* the fence's */
	/* An observer cannot push: its ioctl set is the stats commands. */
	{
		int obs = dq_mint_observer(c.q, 0);

		ATF_REQUIRE(obs != -1);
		errno = 0;
		ATF_CHECK_EQ(-1, dq_push_vnode_note(obs, o->id, NOTE_WRITE));
		ATF_CHECK_EQ(ENOTCAPABLE, errno);
		(void)close(obs);
	}
	(void)close(kq);
	teardown(&c);
}


/*
 * C9: a mapping that outlives the last close does not delay NOTE_CLOSE:
 * the sibling's note arrives after the close and before the munmap, as the
 * real file's does (vn_close1 raises it at the last close of the open
 * file).
 */
struct mapclose_arg {
	struct dqt_sync	 s;
	int		 sfd;
	char		 opath[DQT_PATH_MAX];
};

static void
child_mapclose(void *arg, void *result __unused)
{
	struct mapclose_arg *a = arg;
	unsigned char *p, *q;
	int ofd;

	ofd = open(a->opath, O_RDWR);
	if (ofd == -1)
		_exit(3);
	p = mmap(NULL, DATA_LEN, PROT_READ, MAP_SHARED, a->sfd, 0);
	q = mmap(NULL, DATA_LEN, PROT_READ, MAP_SHARED, ofd, 0);
	if (p == MAP_FAILED || q == MAP_FAILED)
		_exit(4);
	(void)dqt_touch(p, false, 0, NULL);
	(void)dqt_touch(q, false, 0, NULL);
	if (close(a->sfd) != 0 || close(ofd) != 0)
		_exit(5);
	dqt_sync_post(a->s.toparent[1]);
	if (!dqt_sync_wait(a->s.tochild[0], 4 * DQT_WAIT_MS))
		_exit(6);
	(void)munmap(p, DATA_LEN);
	(void)munmap(q, DATA_LEN);
}

/* The notes that arrived until want did, or ms passed. */
static u_int
notes_until(int kq, u_int want, int ms)
{
	struct kevent kev;
	struct timespec ts;
	u_int got;

	got = 0;
	ts.tv_sec = ms / 1000;
	ts.tv_nsec = (ms % 1000) * 1000000L;
	while ((got & want) != want &&
	    kevent(kq, NULL, 0, &kev, 1, &ts) == 1)
		got |= kev.fflags;
	return (got);
}

ATF_TC(note_close_while_mapped);
ATF_TC_HEAD(note_close_while_mapped, tc)
{
	atf_tc_set_md_var(tc, "descr", "C9: a sibling's kqueue gets "
	    "NOTE_CLOSE_WRITE at the last close of a writable descriptor whose "
	    "mapping is still live, before the munmap, as the real file's "
	    "kqueue does");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(note_close_while_mapped, tc)
{
	struct dqt_ctl c;
	struct dqt_object *o, *rw;
	struct mapclose_arg a;
	struct dqt_child ch;
	struct dq_policy pol;
	char opath[DQT_PATH_MAX];
	u_int sgot, ogot;
	int dummy, kq, okq, oracle, ofd;

	o = setup(&c, 5);
	oracle = dqt_make_rw("oracle", data, sizeof(data), opath,
	    sizeof(opath));
	kq = watch(o->fd);
	ofd = open(opath, O_RDONLY);
	ATF_REQUIRE(ofd != -1);
	okq = watch(ofd);
	dqt_policy_write(&pol);
	rw = dqt_mint_backing(&c, backing, path, &pol, DQ_MINT_F_WRITE);
	ATF_CHECK_EQ(NOTE_OPEN, notes_until(kq, NOTE_OPEN, DQT_WAIT_MS));
	memset(&a, 0, sizeof(a));
	dqt_sync_init(&a.s);
	a.sfd = rw->fd;
	(void)strlcpy(a.opath, opath, sizeof(a.opath));
	dqt_spawn(&ch, child_mapclose, &a);
	/* The requester holds the last descriptor of rw's open file. */
	ATF_REQUIRE_EQ(0, close(rw->fd));
	rw->fd = -1;
	ATF_REQUIRE(dqt_sync_wait(a.s.toparent[0], 4 * DQT_WAIT_MS));
	/* Closed, both mappings live. */
	ogot = notes_until(okq, NOTE_CLOSE_WRITE, DQT_WAIT_MS);
	sgot = notes_until(kq, NOTE_CLOSE_WRITE, DQT_WAIT_MS);
	ATF_CHECK_MSG((ogot & NOTE_CLOSE_WRITE) != 0, "the real file: notes "
	    "%#x", ogot);
	ATF_CHECK_MSG((sgot & NOTE_CLOSE_WRITE) != 0, "the served sibling: "
	    "notes %#x before the munmap: NOTE_CLOSE_WRITE waits for the "
	    "last munmap (N9)", sgot);
	dqt_sync_post(a.s.tochild[1]);
	dqt_collect(&ch, &dummy, sizeof(dummy));
	(void)close(okq);
	(void)close(ofd);
	(void)close(oracle);
	(void)close(kq);
	teardown(&c);
}
/*
 * T-A03 (C10, D243): a write through one open of a served file is seen
 * through another open of it, as through two descriptors of one vnode:
 * the other's SEEK_END, FIONREAD, EVFILT_READ data and EVFILT_VNODE notes.
 * The control is a plain file opened twice.
 */
enum sibview { SV_SEEK_END, SV_FIONREAD, SV_KQREAD, SV_NOTE_WRITE };

struct sibwrite_res {
	off_t		 seek_end;
	int		 fionread;
	intptr_t	 kqdata;
	u_int		 notes;
};

static void
sibling_write_view(int writer, int other, enum sibview view,
    struct sibwrite_res *res)
{
	struct op_arg a;
	struct dqt_rr r;
	struct kevent kev;
	struct timespec ts;
	int kq;

	memset(res, 0, sizeof(*res));
	kq = -1;
	if (view == SV_KQREAD) {
		kq = kqueue();
		ATF_REQUIRE(kq != -1);
		EV_SET(&kev, other, EVFILT_READ, EV_ADD | EV_CLEAR, 0, 0, NULL);
		ATF_REQUIRE_EQ(0, kevent(kq, &kev, 1, NULL, 0, NULL));
		/* The registration reports the data before the write. */
		ts.tv_sec = 0;
		ts.tv_nsec = 0;
		(void)kevent(kq, NULL, 0, &kev, 1, &ts);
	} else if (view == SV_NOTE_WRITE)
		kq = watch(other);
	a.fd = writer;
	a.op = OP_WRITE_EXTEND;
	memset(&r, 0, sizeof(r));
	dqt_run_child(child_op, &a, &r, sizeof(r));
	ATF_REQUIRE_MSG(r.rv == 16, "the write: %s", strerror(r.err));
	switch (view) {
	case SV_SEEK_END:
		res->seek_end = lseek(other, 0, SEEK_END);
		ATF_REQUIRE(lseek(other, 0, SEEK_SET) == 0);
		break;
	case SV_FIONREAD:
		ATF_REQUIRE_EQ(0, ioctl(other, FIONREAD, &res->fionread));
		break;
	case SV_KQREAD:
		ts.tv_sec = 1;
		ts.tv_nsec = 0;
		if (kevent(kq, NULL, 0, &kev, 1, &ts) == 1)
			res->kqdata = kev.data;
		else
			res->kqdata = -1;
		break;
	case SV_NOTE_WRITE:
		res->notes = notes(kq, 500);
		break;
	}
	if (kq != -1)
		(void)close(kq);
}

static void
sibling_write_case(enum sibview view, unsigned seed)
{
	struct sibwrite_res sres, cres;
	struct dqt_ctl c;
	struct dqt_object *o, *b;
	char opath[DQT_PATH_MAX];
	int oracle, o1, o2;

	o = setup(&c, seed);
	b = dqt_mint_backing(&c, backing, path, NULL, DQ_MINT_F_WRITE);
	oracle = dqt_make_rw("oracle", data, sizeof(data), opath,
	    sizeof(opath));
	o1 = open(opath, O_RDWR);
	o2 = open(opath, O_RDWR);
	ATF_REQUIRE(o1 != -1 && o2 != -1);
	sibling_write_view(o1, o2, view, &cres);
	sibling_write_view(o->fd, b->fd, view, &sres);
	switch (view) {
	case SV_SEEK_END:
		ATF_REQUIRE_EQ(DATA_LEN * 4 + 16, cres.seek_end);
		ATF_CHECK_EQ_MSG(cres.seek_end, sres.seek_end, "the sibling's "
		    "SEEK_END %jd", (intmax_t)sres.seek_end);
		break;
	case SV_FIONREAD:
		ATF_REQUIRE_EQ(DATA_LEN * 4 + 16, cres.fionread);
		ATF_CHECK_EQ_MSG(cres.fionread, sres.fionread, "the sibling's "
		    "FIONREAD %d", sres.fionread);
		break;
	case SV_KQREAD:
		ATF_REQUIRE_EQ(DATA_LEN * 4 + 16, cres.kqdata);
		ATF_CHECK_EQ_MSG(cres.kqdata, sres.kqdata, "the sibling's "
		    "EVFILT_READ data %jd", (intmax_t)sres.kqdata);
		break;
	case SV_NOTE_WRITE:
		ATF_REQUIRE_EQ(NOTE_WRITE | NOTE_EXTEND, cres.notes);
		ATF_CHECK_EQ_MSG(cres.notes, sres.notes, "the sibling's notes "
		    "%#x", sres.notes);
		break;
	}
	(void)close(o1);
	(void)close(o2);
	(void)close(oracle);
	teardown(&c);
}

ATF_TC(sibling_write_seek_end);
ATF_TC_HEAD(sibling_write_seek_end, tc)
{
	atf_tc_set_md_var(tc, "descr", "T-A03 (C10): after an extending write "
	    "through one open, another open's lseek(SEEK_END) is the new end, "
	    "as on a vnode");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(sibling_write_seek_end, tc)
{

	sibling_write_case(SV_SEEK_END, 6);
}

ATF_TC(sibling_write_fionread);
ATF_TC_HEAD(sibling_write_fionread, tc)
{
	atf_tc_set_md_var(tc, "descr", "T-A03 (C10): after an extending write "
	    "through one open, another open's FIONREAD counts the new bytes");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(sibling_write_fionread, tc)
{

	sibling_write_case(SV_FIONREAD, 7);
}

ATF_TC(sibling_write_kqread);
ATF_TC_HEAD(sibling_write_kqread, tc)
{
	atf_tc_set_md_var(tc, "descr", "T-A03 (C10): an extending write "
	    "through one open fires another open's EVFILT_READ with the new "
	    "data count");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(sibling_write_kqread, tc)
{

	sibling_write_case(SV_KQREAD, 8);
}

ATF_TC(sibling_write_note_write);
ATF_TC_HEAD(sibling_write_note_write, tc)
{
	atf_tc_set_md_var(tc, "descr", "T-A03 (C10): an extending write "
	    "through one open raises NOTE_WRITE|NOTE_EXTEND on another open's "
	    "EVFILT_VNODE knote");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(sibling_write_note_write, tc)
{

	sibling_write_case(SV_NOTE_WRITE, 9);
}

/*
 * ux-5 (D198): the notes the kernel raises on a served directory at an OK
 * answer, as FreeBSD's vop post hooks raise them on the parent: NOTE_WRITE
 * for a created or removed entry, NOTE_WRITE|NOTE_LINK for a directory,
 * when the name is one component of the served start (A3).  A hook in the
 * controller performs the operation on the backing tree and answers OK
 * itself, so no controller push adds a note: what the watcher of the
 * served root sees is the kernel's.  An FD answer that created its file
 * comes from dq_serve_tree, which pushes none either.  The oracle is a
 * plain directory with the same entries, watched the same way.
 */
static const char *
rel_of(const char *p)
{

	while (*p == '/')
		p++;
	return (*p == '\0' ? "." : p);
}

static int
ok_hook(struct dqt_tree *s, const struct dq_event *ev,
    const struct dq_resolve_body *rb, const char *rpath)
{
	const struct dq_resolve_body *rb2;
	const struct dq_setattr_body *sb;
	const char *p1, *p2, *sp, *sp2;
	int r;

	switch (rb->drs_op) {
	case DQ_ROP_MKDIR:
	case DQ_ROP_MKFIFO:
	case DQ_ROP_SYMLINK:
	case DQ_ROP_UNLINK:
	case DQ_ROP_RMDIR:
	case DQ_ROP_RENAME:
	case DQ_ROP_LINK:
		break;
	default:
		return (0);
	}
	if (dq_event_resolve_ext(ev, &rb2, &p1, &p2, &sp, &sp2, &sb) != 0)
		return (0);
	(void)rpath;
	switch (rb->drs_op) {
	case DQ_ROP_MKDIR:
		r = mkdirat(s->bfd, rel_of(p1), rb->drs_cmode);
		break;
	case DQ_ROP_MKFIFO:
		r = mkfifoat(s->bfd, rel_of(p1), rb->drs_cmode);
		break;
	case DQ_ROP_SYMLINK:
		r = symlinkat(p2, s->bfd, rel_of(p1));
		break;
	case DQ_ROP_UNLINK:
		r = unlinkat(s->bfd, rel_of(p1), 0);
		break;
	case DQ_ROP_RMDIR:
		r = unlinkat(s->bfd, rel_of(p1), AT_REMOVEDIR);
		break;
	case DQ_ROP_RENAME:
		r = renameat(s->bfd, rel_of(p1), s->bfd, rel_of(p2));
		break;
	default:	/* DQ_ROP_LINK */
		r = linkat(s->bfd, rel_of(p1), s->bfd, rel_of(p2), 0);
		break;
	}
	if (r != 0)
		(void)dq_reply_resolve_errno(s->q, ev->de_id, errno);
	else
		(void)dq_reply_resolve_ok(s->q, ev->de_id);
	return (1);
}

enum dop { D_CREATE, D_MKDIR, D_RMDIR, D_SYMLINK, D_MKFIFO, D_LINK,
    D_RENAME, D_UNLINK };

struct dop_arg {
	enum dop	 op;
	char		 a[64], b[64];
	int		 dfd;		/* -1: AT_FDCWD (the served cwd) */
};

static void
dop_run(const struct dop_arg *a, struct dqt_rr *r)
{
	int d, fd;

	d = a->dfd == -1 ? AT_FDCWD : a->dfd;
	errno = 0;
	switch (a->op) {
	case D_CREATE:
		fd = openat(d, a->a, O_CREAT | O_EXCL | O_WRONLY, 0644);
		r->rv = fd;
		if (fd >= 0)
			(void)close(fd);
		break;
	case D_MKDIR:
		r->rv = mkdirat(d, a->a, 0755);
		break;
	case D_RMDIR:
		r->rv = unlinkat(d, a->a, AT_REMOVEDIR);
		break;
	case D_SYMLINK:
		r->rv = symlinkat(a->b, d, a->a);
		break;
	case D_MKFIFO:
		r->rv = mkfifoat(d, a->a, 0644);
		break;
	case D_LINK:
		r->rv = linkat(d, a->a, d, a->b, 0);
		break;
	case D_RENAME:
		r->rv = renameat(d, a->a, d, a->b);
		break;
	case D_UNLINK:
		r->rv = unlinkat(d, a->a, 0);
		break;
	}
	r->err = r->rv == -1 ? errno : 0;
}

static void
dop_child(void *arg, void *out)
{

	dop_run(arg, out);
}

/*
 * One operation from the served cwd (the served root) and the same from
 * the oracle directory: equal results, and the notes each directory's
 * watcher saw.
 */
static void
dop_pair(struct dqt_tree *s, int skq, int odir, int okq, enum dop op,
    const char *a, const char *b, const char *oa)
{
	struct dop_arg da;
	struct dqt_rr sr, or;
	u_int sgot, ogot;

	memset(&da, 0, sizeof(da));
	da.op = op;
	(void)strlcpy(da.a, oa != NULL ? oa : a, sizeof(da.a));
	if (b != NULL)
		(void)strlcpy(da.b, b, sizeof(da.b));
	da.dfd = odir;
	memset(&or, 0, sizeof(or));
	dop_run(&da, &or);
	ogot = notes(okq, 300);
	(void)strlcpy(da.a, a, sizeof(da.a));
	da.dfd = -1;
	memset(&sr, 0, sizeof(sr));
	dqt_require_exit0(dqt_tree_child(s, s->sroot, s->sroot, dop_child,
	    &da, &sr, sizeof(sr)), "the served operation");
	sgot = notes(skq, 300);
	ATF_CHECK_EQ_MSG(or.rv == -1 ? -1 : 0, sr.rv == -1 ? -1 : 0,
	    "op %d %s: served %ld/%d, oracle %ld/%d", op, a, sr.rv, sr.err,
	    or.rv, or.err);
	ATF_CHECK_EQ_MSG(or.err, sr.err, "op %d %s: errno", op, a);
	ATF_CHECK_EQ_MSG(ogot, sgot, "op %d %s: the served directory's notes "
	    "%#x, the oracle's %#x", op, a, sgot, ogot);
}

static void
dir_setup(struct dqt_tree *s, int *skqp, int *odirp, int *okqp)
{

	dqt_tree_make("t");
	dqt_tree_make("o");
	dqt_tree_start(s, "t", DQ_TREE_F_ROOT | DQ_TREE_F_WRITE);
	s->hook = ok_hook;
	*skqp = watch(s->sroot);
	*odirp = open("o", O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(*odirp != -1);
	*okqp = watch(*odirp);
}

static void
dir_teardown(struct dqt_tree *s, int skq, int odir, int okq)
{

	(void)close(skq);
	(void)close(okq);
	(void)close(odir);
	dqt_tree_stop(s);
}

DQT_TREE_TC(dir_notes_single_component);
ATF_TC_BODY(dir_notes_single_component, tc)
{
	struct dqt_tree s;
	int skq, odir, okq;

	dir_setup(&s, &skq, &odir, &okq);
	dop_pair(&s, skq, odir, okq, D_MKDIR, "x", NULL, NULL);
	dop_pair(&s, skq, odir, okq, D_RMDIR, "x", NULL, NULL);
	dop_pair(&s, skq, odir, okq, D_SYMLINK, "s", "a", NULL);
	dop_pair(&s, skq, odir, okq, D_MKFIFO, "p", NULL, NULL);
	dop_pair(&s, skq, odir, okq, D_LINK, "a", "h", NULL);
	dop_pair(&s, skq, odir, okq, D_RENAME, "h", "r", NULL);
	dop_pair(&s, skq, odir, okq, D_UNLINK, "r", NULL, NULL);
	dop_pair(&s, skq, odir, okq, D_UNLINK, "s", NULL, NULL);
	dir_teardown(&s, skq, odir, okq);
}

DQT_TREE_TC(single_component_shapes);
ATF_TC_BODY(single_component_shapes, tc)
{
	struct dqt_tree s;
	int skq, odir, okq;

	dir_setup(&s, &skq, &odir, &okq);
	dop_pair(&s, skq, odir, okq, D_MKDIR, "x1", NULL, NULL);
	dop_pair(&s, skq, odir, okq, D_MKDIR, "x2/", NULL, NULL);
	dop_pair(&s, skq, odir, okq, D_MKDIR, "./x3", NULL, NULL);
	dop_pair(&s, skq, odir, okq, D_MKDIR, ".//./x4//", NULL, NULL);
	/* Deeper than one component: the note is d's, not the root's. */
	dop_pair(&s, skq, odir, okq, D_MKDIR, "d/x5", NULL, NULL);
	/* Absolute from a served root: the root's own entry. */
	dop_pair(&s, skq, odir, okq, D_MKDIR, "/x6", NULL, "x6");
	dir_teardown(&s, skq, odir, okq);
}

DQT_TREE_TC(created_fd_note);
ATF_TC_BODY(created_fd_note, tc)
{
	struct dqt_tree s;
	int skq, odir, okq;

	dir_setup(&s, &skq, &odir, &okq);
	dop_pair(&s, skq, odir, okq, D_CREATE, "new", NULL, NULL);
	/* An existing file opened again creates nothing. */
	dop_pair(&s, skq, odir, okq, D_CREATE, "new", NULL, NULL);
	dir_teardown(&s, skq, odir, okq);
}

DQT_TREE_TC(no_note_on_error);
ATF_TC_BODY(no_note_on_error, tc)
{
	struct dqt_tree s;
	int skq, odir, okq;

	dir_setup(&s, &skq, &odir, &okq);
	dop_pair(&s, skq, odir, okq, D_MKDIR, "d", NULL, NULL);
	dop_pair(&s, skq, odir, okq, D_UNLINK, "nope", NULL, NULL);
	dop_pair(&s, skq, odir, okq, D_RMDIR, "d", NULL, NULL);
	dop_pair(&s, skq, odir, okq, D_RENAME, "nope", "x", NULL);
	dir_teardown(&s, skq, odir, okq);
}

/*
 * DQ_PUSH_NOTIFY_IDENT (D198): every object of the identity, no other.  The
 * push is made by hand (its last two words are the identity), so the pins
 * build against a kernel without it, which refuses the op with EINVAL.
 */
#ifndef DQ_PUSH_NOTIFY_IDENT
#define	DQ_PUSH_NOTIFY_IDENT	3
#endif
static int
push_ident(int q, uint64_t object, uint64_t dev, uint64_t ino, uint32_t note)
{
	struct dq_push_args pa;

	memset(&pa, 0, sizeof(pa));
	pa.dp_version = DQ_API_VERSION;
	pa.dp_op = DQ_PUSH_NOTIFY_IDENT;
	pa.dp_object = object;
	pa.dp_note = note;
	pa.dp_offset = dev;	/* dp_dev */
	pa.dp_len = ino;	/* dp_ino */
	return (ioctl(q, DQ_IOC_PUSH, &pa));
}

ATF_TC(ident_push_hits_all_siblings);
ATF_TC_HEAD(ident_push_hits_all_siblings, tc)
{
	atf_tc_set_md_var(tc, "descr", "ux-5 (D198): DQ_PUSH_NOTIFY_IDENT "
	    "raises its note on every object of the identity on the queue and "
	    "on no other identity's");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(ident_push_hits_all_siblings, tc)
{
	struct dqt_ctl c;
	struct dqt_object *o, *b, *other;
	struct dq_ident_file *id;
	struct dq_policy pol;
	int kq, bkq, xkq;

	o = setup(&c, 30);
	dqt_policy_write(&pol);
	b = dqt_mint_ident(&c, &o->ident, &pol, data, sizeof(data));
	id = calloc(1, sizeof(*id));
	ATF_REQUIRE(id != NULL);
	*id = o->ident;
	id->di_ino++;
	other = dqt_mint_ident(&c, id, &pol, data, sizeof(data));
	kq = watch(o->fd);
	bkq = watch(b->fd);
	xkq = watch(other->fd);
	(void)notes(kq, 100);
	ATF_REQUIRE_MSG(push_ident(c.q, 0, o->ident.di_dev,
	    o->ident.di_ino, NOTE_DELETE | NOTE_LINK) == 0, "push: %s",
	    strerror(errno));
	ATF_CHECK_EQ(NOTE_DELETE | NOTE_LINK, notes(kq, 500));
	ATF_CHECK_EQ(NOTE_DELETE | NOTE_LINK, notes(bkq, 500));
	ATF_CHECK_EQ(0, notes(xkq, 300));
	free(id);
	(void)close(kq);
	(void)close(bkq);
	(void)close(xkq);
	teardown(&c);
}

ATF_TC(ident_push_validation);
ATF_TC_HEAD(ident_push_validation, tc)
{
	atf_tc_set_md_var(tc, "descr", "ux-5 (D198): DQ_PUSH_NOTIFY_IDENT "
	    "refuses note 0, NOTE_REVOKE, an unknown bit and a non-zero "
	    "dp_object with EINVAL; an identity with no object is no error");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(ident_push_validation, tc)
{
	struct dqt_ctl c;
	struct dqt_object *o;

	o = setup(&c, 31);
	/* Accepted at all: then each refusal is the op's own. */
	ATF_REQUIRE_MSG(push_ident(c.q, 0, o->ident.di_dev, o->ident.di_ino,
	    NOTE_WRITE) == 0, "DQ_PUSH_NOTIFY_IDENT: %s", strerror(errno));
	DQT_CHECK_REFUSED(push_ident(c.q, 0, o->ident.di_dev,
	    o->ident.di_ino, 0), EINVAL);
	DQT_CHECK_REFUSED(push_ident(c.q, 0, o->ident.di_dev,
	    o->ident.di_ino, NOTE_REVOKE), EINVAL);
	DQT_CHECK_REFUSED(push_ident(c.q, 0, o->ident.di_dev,
	    o->ident.di_ino, 0x80000000u), EINVAL);
	DQT_CHECK_REFUSED(push_ident(c.q, o->id, o->ident.di_dev,
	    o->ident.di_ino, NOTE_WRITE), EINVAL);
	ATF_CHECK_EQ(0, push_ident(c.q, 0, o->ident.di_dev,
	    o->ident.di_ino + 1000, NOTE_WRITE));
	teardown(&c);
}

/*
 * T-A04 (D198): funlinkat(2) naming a served descriptor of the file
 * raises NOTE_DELETE on it, as vop_remove_post raises it on the vnode.
 */
struct funl_res {
	struct dqt_rr	 r;
	u_int		 notes;
};

static void
funl_child(void *arg, void *out)
{
	struct funl_res *res = out;
	struct kevent kev;
	int fd, kq;

	(void)arg;
	fd = open("a", O_RDONLY);
	if (fd == -1) {
		res->r.rv = -1;
		res->r.err = errno;
		return;
	}
	kq = kqueue();
	EV_SET(&kev, fd, EVFILT_VNODE, EV_ADD | EV_CLEAR, NOTE_DELETE, 0,
	    NULL);
	if (kq == -1 || kevent(kq, &kev, 1, NULL, 0, NULL) != 0) {
		res->r.rv = -1;
		res->r.err = errno;
		return;
	}
	DQT_RR(res->r, funlinkat(AT_FDCWD, "a", fd, 0));
	res->notes = notes(kq, 1000);
	(void)close(kq);
	(void)close(fd);
}

DQT_TREE_TC(funlinkat_fd_delete);
ATF_TC_BODY(funlinkat_fd_delete, tc)
{
	struct funl_res sres, ores;
	struct dqt_tree s;
	int cwd;

	dqt_tree_make("t");
	dqt_tree_make("o");
	dqt_tree_start(&s, "t", DQ_TREE_F_ROOT | DQ_TREE_F_WRITE);
	s.hook = ok_hook;
	cwd = open(".", O_RDONLY | O_DIRECTORY);
	ATF_REQUIRE(cwd != -1 && chdir("o") == 0);
	memset(&ores, 0, sizeof(ores));
	funl_child(NULL, &ores);
	ATF_REQUIRE(fchdir(cwd) == 0);
	(void)close(cwd);
	ATF_REQUIRE_EQ_MSG(0, ores.r.rv, "oracle funlinkat: %s",
	    strerror(ores.r.err));
	ATF_REQUIRE_EQ(NOTE_DELETE, ores.notes);
	memset(&sres, 0, sizeof(sres));
	dqt_require_exit0(dqt_tree_child(&s, s.sroot, s.sroot, funl_child,
	    NULL, &sres, sizeof(sres)), "the served funlinkat");
	ATF_CHECK_EQ_MSG(0, sres.r.rv, "served funlinkat: %s",
	    strerror(sres.r.err));
	ATF_CHECK_EQ_MSG(NOTE_DELETE, sres.notes, "the served file's notes "
	    "%#x", sres.notes);
	dqt_tree_stop(&s);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, kernel_raised);
	ATF_TP_ADD_TC(tp, siblings);
	ATF_TP_ADD_TC(tp, pushed);
	ATF_TP_ADD_TC(tp, push_refusals);
	ATF_TP_ADD_TC(tp, note_close_while_mapped);
	ATF_TP_ADD_TC(tp, sibling_write_seek_end);
	ATF_TP_ADD_TC(tp, sibling_write_fionread);
	ATF_TP_ADD_TC(tp, sibling_write_kqread);
	ATF_TP_ADD_TC(tp, sibling_write_note_write);
	ATF_TP_ADD_TC(tp, dir_notes_single_component);
	ATF_TP_ADD_TC(tp, single_component_shapes);
	ATF_TP_ADD_TC(tp, created_fd_note);
	ATF_TP_ADD_TC(tp, no_note_on_error);
	ATF_TP_ADD_TC(tp, ident_push_hits_all_siblings);
	ATF_TP_ADD_TC(tp, ident_push_validation);
	ATF_TP_ADD_TC(tp, funlinkat_fd_delete);
	return (atf_no_error());
}
