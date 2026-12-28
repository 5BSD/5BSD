/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * A read of an AUTH event drops the client's lock to copy the event out.  In
 * that window another thread of the client can answer the event, or its
 * deadline can pass.  The read must still copy the event it took, and when
 * the copy fails it must queue the event again only if nobody has completed
 * it.
 *
 * The test kernel's hold point debug.mac_capability.test_issuer_oes_read_hold
 * parks a read in the window.  Nothing is timed: the event is completed while
 * the read is parked, and the exit of the process that waited for the answer
 * shows that the kernel's own references to the event are gone.  Cases that
 * park a read need a test kernel and say so elsewhere.
 *
 * A copy fails because the buffer is mapped PROT_NONE.
 *
 * The last cases need no test kernel.  An AUTH event answered after a failed
 * read showed its ID is not delivered again, and a NOTIFY event whose copy
 * fails is queued again: a read returns the events it copied before it, or,
 * if the failed copy wrote part of the event (a read into several buffers),
 * fails and reports the events before it as lost.
 */

#include <sys/param.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/procdesc.h>
#include <sys/sysctl.h>
#include <sys/uio.h>
#include <sys/wait.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "test_common.h"

#define	READ_HOLD	"debug.mac_capability.test_issuer_oes_read_hold"
#define	TARGET		"auth_read_target"

/*
 * What a read that faults after the start of the event still copies out.  It
 * names the event, which stays queued, before anything has answered it.
 */
#define	HEAD_LEN	512
_Static_assert(offsetof(oes_message_t, em_process) +
    offsetof(oes_process_t, ep_pid) + sizeof(pid_t) <= HEAD_LEN,
    "HEAD_LEN covers the event's id and process");
_Static_assert(HEAD_LEN < sizeof(oes_message_t), "every event is longer");

struct head {
	union {
		uint8_t		raw[HEAD_LEN];
		uint64_t	align;
	};
};

/* A child that opens TARGET once and exits 0 if the open was allowed. */
struct opener {
	pid_t		pid;
	int		pd;	/* closing it kills the child */
};

struct reader {
	int		fd;
	uint32_t	deadline_ms;	/* first to try; 0: the default */
	void		*buf;
	size_t		len;
	ssize_t		n;
	int		error;
};

static uint8_t *rw_page;		/* followed by PROT_NONE pages */
static uint8_t *none_buf;

static int
read_hold(int v)
{

	return (sysctlbyname(READ_HOLD, NULL, NULL, &v, sizeof(v)));
}

static void
require_read_hold(void)
{
	size_t len;
	int v;

	len = sizeof(v);
	if (sysctlbyname(READ_HOLD, &v, &len, NULL, 0) == 0)
		return;
	/* Any other error is a test kernel whose hold does not work. */
	ATF_REQUIRE_EQ_MSG(errno, ENOENT, "%s: %s", READ_HOLD,
	    strerror(errno));
	atf_tc_skip("DEFERRED_STACK_TIER: no %s (test kernels only)",
	    READ_HOLD);
}

static void
setup(void)
{
	size_t len, page;
	int f;

	page = getpagesize();
	len = roundup2(OES_MSG_MAX_SIZE, page);
	rw_page = mmap(NULL, page + len,
	    PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
	ATF_REQUIRE(rw_page != MAP_FAILED);
	none_buf = rw_page + page;
	ATF_REQUIRE(mprotect(none_buf, len, PROT_NONE) == 0);
	f = open(TARGET, O_RDWR | O_CREAT, 0600);
	ATF_REQUIRE(f >= 0);
	close(f);
}

/* An AUTH client for this process's descendants' opens. */
static int
open_client(void)
{
	oes_event_type_t ev = OES_EVENT_AUTH_OPEN;
	int fd;

	fd = test_open_oes();
	ATF_REQUIRE_MSG(fd >= 0, "%s: %s", OES_DEVICE_PATH, strerror(errno));
	ATF_REQUIRE(test_set_descendants_scope(fd) == 0);
	ATF_REQUIRE(test_set_mode(fd, OES_MODE_AUTH) == 0);
	ATF_REQUIRE(test_subscribe(fd, &ev, 1, OES_SUB_REPLACE) == 0);
	return (fd);
}

static void
limit_deadline(int fd, uint32_t ms)
{
	struct oes_event_deadline_args args;

	memset(&args, 0, sizeof(args));
	args.oeda_event = OES_EVENT_AUTH_OPEN;
	args.oeda_milliseconds = ms;
	ATF_REQUIRE_MSG(ioctl(fd, OES_IOC_SET_DEADLINE_MAX, &args) == 0,
	    "OES_IOC_SET_DEADLINE_MAX: %s", strerror(errno));
}

/*
 * An opener that waits for release_opener() before it opens TARGET, for a
 * caller that must not fork later: a fork can abort another thread's sleep.
 */
static struct opener
start_gated_opener(int *gatep)
{
	struct opener o;
	int gate[2];
	char c;

	ATF_REQUIRE(pipe2(gate, O_CLOEXEC) == 0);
	o.pid = pdfork(&o.pd, PD_CLOEXEC);
	ATF_REQUIRE(o.pid >= 0);
	if (o.pid == 0) {
		/* Without the write end, the end of the test ends the read. */
		if (dup2(gate[0], STDERR_FILENO + 1) == -1)
			_exit(2);
		closefrom(STDERR_FILENO + 2);
		if (read(STDERR_FILENO + 1, &c, 1) != 1)
			_exit(2);
		_exit(open(TARGET, O_RDONLY) >= 0 ? 0 : 1);
	}
	close(gate[0]);
	*gatep = gate[1];
	return (o);
}

static void
release_opener(int gate)
{

	ATF_REQUIRE_EQ(write(gate, "", 1), 1);
	close(gate);
}

static struct opener
start_opener(void)
{
	struct opener o;

	o.pid = pdfork(&o.pd, PD_CLOEXEC);
	ATF_REQUIRE(o.pid >= 0);
	if (o.pid == 0) {
		/* Only the test's own process keeps its clients open. */
		closefrom(STDERR_FILENO + 1);
		_exit(open(TARGET, O_RDONLY) >= 0 ? 0 : 1);
	}
	return (o);
}

/*
 * Wait until the client has an event to read.  False: the opener exited
 * first, its event having expired unread.
 */
static bool
wait_queued(int fd, const struct opener *o)
{
	struct pollfd pfd[2] = {
		{ .fd = fd, .events = POLLIN },
		{ .fd = o->pd },
	};

	ATF_REQUIRE_MSG(poll(pfd, 2, OES_TEST_DEADLINE_MS) > 0,
	    "no event became readable");
	return ((pfd[0].revents & POLLIN) != 0);
}

static int
opener_status(const struct opener *o)
{
	int status;

	ATF_REQUIRE(waitpid(o->pid, &status, 0) == o->pid);
	ATF_REQUIRE(WIFEXITED(status));
	close(o->pd);
	return (WEXITSTATUS(status));
}

static void
answer(int fd, uint64_t id)
{
	oes_response_t resp;

	memset(&resp, 0, sizeof(resp));
	resp.er_id = id;
	resp.er_result = OES_AUTH_ALLOW;
	ATF_REQUIRE_MSG(write(fd, &resp, sizeof(resp)) ==
	    (ssize_t)sizeof(resp), "answer: %s", strerror(errno));
}

/*
 * A read whose buffer turns inaccessible after HEAD_LEN bytes.  Returns the
 * read's errno; EFAULT leaves the event queued and its start in *h.
 */
static int
read_head(int fd, struct head *h)
{
	uint8_t *p;

	p = none_buf - HEAD_LEN;
	memset(p, 0, HEAD_LEN);
	if (read(fd, p, OES_MSG_MAX_SIZE) >= 0)
		return (0);
	memcpy(h->raw, p, HEAD_LEN);
	return (errno);
}

static const oes_message_t *
head_msg(const struct head *h)
{

	/* Only the fields within HEAD_LEN may be used. */
	return ((const oes_message_t *)(const void *)h->raw);
}

static void
require_read(int fd, test_msg_buf *buf, pid_t pid)
{
	ssize_t n;

	n = read(fd, buf->raw, sizeof(buf->raw));
	ATF_REQUIRE_MSG(n >= (ssize_t)sizeof(buf->msg), "read: %zd, %s", n,
	    n < 0 ? strerror(errno) : "short");
	ATF_REQUIRE_EQ_MSG(buf->msg.em_process.ep_pid, pid,
	    "event of process %d, expected %d",
	    (int)buf->msg.em_process.ep_pid, (int)pid);
}

static void
require_empty(int fd)
{
	test_msg_buf buf;
	ssize_t n;

	n = read(fd, buf.raw, sizeof(buf.raw));
	ATF_REQUIRE_MSG(n == -1, "the completed event was queued again: "
	    "read %zd bytes, id %ju", n, (uintmax_t)buf.msg.em_id);
	ATF_REQUIRE_EQ_MSG(errno, EAGAIN, "read: %s", strerror(errno));
}

/* The client still gets, and answers, the next event. */
static void
require_next_event(int fd)
{
	test_msg_buf buf;
	struct opener o;

	o = start_opener();
	ATF_REQUIRE(wait_queued(fd, &o));
	require_read(fd, &buf, o.pid);
	answer(fd, buf.msg.em_id);
	ATF_REQUIRE_EQ(opener_status(&o), 0);
}

static void *
reader_main(void *arg)
{
	struct reader *r = arg;

	r->n = read(r->fd, r->buf, r->len);
	r->error = r->n < 0 ? errno : 0;
	/* Ends the wait for a park, should this read not have parked. */
	(void)read_hold(0);
	return (NULL);
}

/*
 * Start an opener and park the read of its event into buf.  The start of the
 * event is in *h.
 *
 * A slow guest can see the event expire before its read has parked.  A case
 * that waits for the deadline starts with a short one and doubles it with
 * another opener each time that happens, up to the default deadline, which a
 * longer limit does not raise.
 */
static struct opener
park_read(struct reader *r, pthread_t *td, struct head *h)
{
	struct opener o;
	uint32_t ms;
	int error;

	for (ms = r->deadline_ms;; ms = MIN(ms * 2, OES_DEFAULT_DEADLINE_MS)) {
		if (ms != 0)
			limit_deadline(r->fd, ms);
		o = start_opener();
		error = wait_queued(r->fd, &o) ? read_head(r->fd, h) : EAGAIN;
		if (error == EFAULT) {
			ATF_REQUIRE_EQ(head_msg(h)->em_process.ep_pid, o.pid);
			ATF_REQUIRE_MSG(read_hold(1) == 0, "%s: %s", READ_HOLD,
			    strerror(errno));
			ATF_REQUIRE(pthread_create(td, NULL, reader_main,
			    r) == 0);
			if (read_hold(2) == 0)
				return (o);
			ATF_REQUIRE_EQ_MSG(errno, ENOENT,
			    "waiting for the park: %s", strerror(errno));
			ATF_REQUIRE(pthread_join(*td, NULL) == 0);
			error = r->error;
		}
		ATF_REQUIRE_EQ_MSG(error, EAGAIN, "the read did not park: %s",
		    strerror(error));
		(void)opener_status(&o);
		ATF_REQUIRE_MSG(ms != 0 && ms < OES_DEFAULT_DEADLINE_MS,
		    "the event expired before its read parked, with the "
		    "default deadline of %d ms", OES_DEFAULT_DEADLINE_MS);
	}
}

static void
finish_read(pthread_t td)
{

	ATF_REQUIRE(read_hold(0) == 0);
	ATF_REQUIRE(pthread_join(td, NULL) == 0);
}

/* The parked read returned the whole event it had taken. */
static void
require_intact(const struct reader *r, const struct head *h)
{
	const oes_message_t *msg = r->buf;

	ATF_REQUIRE_MSG(r->n >= 0, "parked read: %s", strerror(r->error));
	ATF_REQUIRE_EQ_MSG(r->n, (ssize_t)head_msg(h)->em_size,
	    "parked read returned %zd bytes of an event of %u", r->n,
	    head_msg(h)->em_size);
	ATF_REQUIRE_MSG(memcmp(msg, h->raw, HEAD_LEN) == 0,
	    "the event changed during the copy: id %#jx, expected %#jx",
	    (uintmax_t)msg->em_id, (uintmax_t)head_msg(h)->em_id);
}

#define	READ_HOLD_TC(_name, _descr)					\
ATF_TC_WITH_CLEANUP(_name);						\
ATF_TC_HEAD(_name, tc)							\
{									\
	atf_tc_set_md_var(tc, "descr", _descr);				\
	atf_tc_set_md_var(tc, "require.user", "root");			\
}									\
ATF_TC_CLEANUP(_name, tc)						\
{									\
	/* The hold also ends with the process that armed it. */	\
	(void)read_hold(0);						\
}

READ_HOLD_TC(answered_during_copy,
    "A read returns its event intact when it is answered during the copy")
ATF_TC_BODY(answered_during_copy, tc)
{
	static test_msg_buf buf;
	struct reader r;
	struct head h;
	pthread_t td;
	struct opener o;

	require_read_hold();
	setup();
	r = (struct reader){ .fd = open_client(), .buf = buf.raw,
	    .len = sizeof(buf.raw) };
	o = park_read(&r, &td, &h);
	answer(r.fd, head_msg(&h)->em_id);
	/* The open has returned, so its hook has let go of the event. */
	ATF_REQUIRE_EQ(opener_status(&o), 0);
	finish_read(td);
	require_intact(&r, &h);
	require_empty(r.fd);
	require_next_event(r.fd);
}

READ_HOLD_TC(expired_during_copy,
    "A read returns its event intact when its deadline passes in the copy")
ATF_TC_BODY(expired_during_copy, tc)
{
	static test_msg_buf buf;
	struct reader r;
	struct head h;
	pthread_t td;
	struct opener o;

	require_read_hold();
	setup();
	r = (struct reader){ .fd = open_client(), .buf = buf.raw,
	    .len = sizeof(buf.raw), .deadline_ms = OES_MIN_DEADLINE_MS };
	o = park_read(&r, &td, &h);
	/* Nobody answers: the open returns when the deadline has passed. */
	(void)opener_status(&o);
	finish_read(td);
	require_intact(&r, &h);
	require_empty(r.fd);
}

/*
 * A second client leaves the event unanswered, so the hook keeps its own
 * reference: here only the place on the list of delivered events is lost.
 */
READ_HOLD_TC(answered_during_failed_copy,
    "An event answered during a copy that fails is not queued again")
ATF_TC_BODY(answered_during_failed_copy, tc)
{
	static test_msg_buf buf;
	struct reader r;
	struct head h;
	pthread_t td;
	struct opener o;
	int other;

	require_read_hold();
	setup();
	other = open_client();
	r = (struct reader){ .fd = open_client(), .buf = none_buf,
	    .len = OES_MSG_MAX_SIZE };
	o = park_read(&r, &td, &h);
	answer(r.fd, head_msg(&h)->em_id);
	finish_read(td);
	ATF_REQUIRE_MSG(r.n == -1 && r.error == EFAULT,
	    "parked read: %zd, %s", r.n, strerror(r.error));
	require_empty(r.fd);

	ATF_REQUIRE(wait_queued(other, &o));
	require_read(other, &buf, o.pid);
	answer(other, buf.msg.em_id);
	ATF_REQUIRE_EQ(opener_status(&o), 0);
	close(other);
	require_next_event(r.fd);
}

READ_HOLD_TC(expired_during_failed_copy,
    "An event that expires during a copy that fails is not queued again")
ATF_TC_BODY(expired_during_failed_copy, tc)
{
	struct reader r;
	struct head h;
	pthread_t td;
	struct opener o;

	require_read_hold();
	setup();
	r = (struct reader){ .fd = open_client(), .buf = none_buf,
	    .len = OES_MSG_MAX_SIZE, .deadline_ms = OES_MIN_DEADLINE_MS };
	o = park_read(&r, &td, &h);
	(void)opener_status(&o);
	finish_read(td);
	ATF_REQUIRE_MSG(r.n == -1 && r.error == EFAULT,
	    "parked read: %zd, %s", r.n, strerror(r.error));
	require_empty(r.fd);
}

READ_HOLD_TC(failed_copy_keeps_order,
    "An unanswered event whose copy failed is read again before later ones")
ATF_TC_BODY(failed_copy_keeps_order, tc)
{
	static test_msg_buf buf;
	struct reader r;
	struct head h;
	pthread_t td;
	struct opener first, second;
	int gate;

	require_read_hold();
	setup();
	r = (struct reader){ .fd = open_client(), .buf = none_buf,
	    .len = OES_MSG_MAX_SIZE };
	second = start_gated_opener(&gate);
	first = park_read(&r, &td, &h);
	/* The parked read has emptied the queue: this waits for the second. */
	release_opener(gate);
	ATF_REQUIRE(wait_queued(r.fd, &second));
	finish_read(td);
	ATF_REQUIRE_MSG(r.n == -1 && r.error == EFAULT,
	    "parked read: %zd, %s", r.n, strerror(r.error));

	require_read(r.fd, &buf, first.pid);
	ATF_REQUIRE_EQ(buf.msg.em_id, head_msg(&h)->em_id);
	answer(r.fd, buf.msg.em_id);
	require_read(r.fd, &buf, second.pid);
	answer(r.fd, buf.msg.em_id);
	ATF_REQUIRE_EQ(opener_status(&first), 0);
	ATF_REQUIRE_EQ(opener_status(&second), 0);
	require_empty(r.fd);
}

ATF_TC(unread_event_stays_queued);
ATF_TC_HEAD(unread_event_stays_queued, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "A failed copy and a short buffer leave an AUTH event to be read");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(unread_event_stays_queued, tc)
{
	static test_msg_buf buf;
	struct head h;
	struct opener o;
	int fd;

	setup();
	fd = open_client();
	o = start_opener();
	ATF_REQUIRE(wait_queued(fd, &o));
	ATF_REQUIRE_EQ(read_head(fd, &h), EFAULT);
	ATF_REQUIRE(head_msg(&h)->em_size > sizeof(oes_message_t));
	ATF_REQUIRE_ERRNO(ENOBUFS,
	    read(fd, buf.raw, sizeof(oes_message_t)) == -1);
	require_read(fd, &buf, o.pid);
	ATF_REQUIRE_EQ(buf.msg.em_id, head_msg(&h)->em_id);
	answer(fd, buf.msg.em_id);
	ATF_REQUIRE_EQ(opener_status(&o), 0);
	require_empty(fd);
}

ATF_TC(answered_while_queued);
ATF_TC_HEAD(answered_while_queued, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "An AUTH event answered after a failed read is not delivered again");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(answered_while_queued, tc)
{
	struct head h;
	struct opener o;
	int fd;

	setup();
	fd = open_client();
	o = start_opener();
	ATF_REQUIRE(wait_queued(fd, &o));
	/* The event goes back on the queue; its ID is in h. */
	ATF_REQUIRE_EQ(read_head(fd, &h), EFAULT);
	ATF_REQUIRE_EQ(head_msg(&h)->em_process.ep_pid, o.pid);
	answer(fd, head_msg(&h)->em_id);
	ATF_REQUIRE_EQ(opener_status(&o), 0);
	require_empty(fd);
	require_next_event(fd);
}

/* A NOTIFY client for this process's descendants' opens. */
static int
open_notify_client(void)
{
	oes_event_type_t ev = OES_EVENT_NOTIFY_OPEN;
	int fd;

	fd = test_open_oes();
	ATF_REQUIRE_MSG(fd >= 0, "%s: %s", OES_DEVICE_PATH, strerror(errno));
	ATF_REQUIRE(test_set_descendants_scope(fd) == 0);
	ATF_REQUIRE(test_set_mode(fd, OES_MODE_NOTIFY) == 0);
	ATF_REQUIRE(test_subscribe(fd, &ev, 1, OES_SUB_REPLACE) == 0);
	return (fd);
}

/*
 * One NOTIFY_OPEN event per opener, queued when the opener has exited: the
 * opening thread queues it before open(2) returns (it is not deferred), and
 * the opener opens nothing else.  The test process opens nothing once its
 * client exists.
 */
static pid_t
queue_open(void)
{
	struct opener o;

	o = start_opener();
	ATF_REQUIRE_EQ(opener_status(&o), 0);
	return (o.pid);
}

/*
 * RW bytes of writable memory, at least, followed by inaccessible memory;
 * returns where the inaccessible memory starts.
 */
static uint8_t *
wide_fault_buf(size_t rw)
{
	size_t page, len;
	uint8_t *p;

	page = getpagesize();
	rw = roundup2(rw, page);
	len = roundup2(OES_MSG_MAX_SIZE, page);
	p = mmap(NULL, rw + len, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE,
	    -1, 0);
	ATF_REQUIRE(p != MAP_FAILED);
	ATF_REQUIRE(mprotect(p + rw, len, PROT_NONE) == 0);
	return (p + rw);
}

ATF_TC(notify_failed_copy_requeued);
ATF_TC_HEAD(notify_failed_copy_requeued, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "A NOTIFY event whose copy fails is read again, not lost");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(notify_failed_copy_requeued, tc)
{
	static test_msg_buf buf;
	pid_t pid;
	int fd;

	setup();
	fd = open_notify_client();
	pid = queue_open();
	ATF_REQUIRE_ERRNO(EFAULT, read(fd, none_buf, OES_MSG_MAX_SIZE) == -1);
	require_read(fd, &buf, pid);
	require_empty(fd);
}

/*
 * Every NOTIFY_OPEN event of these cases has the same size: the same opener
 * image opening the same path.  The first event read tells the size.
 */
static uint32_t
notify_size(int fd)
{
	static test_msg_buf buf;

	require_read(fd, &buf, queue_open());
	return (buf.msg.em_size);
}

ATF_TC(notify_failed_copy_returns_batch);
ATF_TC_HEAD(notify_failed_copy_returns_batch, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "A NOTIFY read returns the events copied before a failed copy");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(notify_failed_copy_returns_batch, tc)
{
	static test_msg_buf buf;
	uint8_t *none, *p;
	uint32_t size;
	pid_t first, second;
	ssize_t n;
	int fd;

	setup();
	fd = open_notify_client();
	size = notify_size(fd);
	none = wide_fault_buf(size);
	first = queue_open();
	second = queue_open();
	/* The first event ends where the memory does; the second faults. */
	p = none - size;
	n = read(fd, p, size + OES_MSG_MAX_SIZE);
	ATF_REQUIRE_MSG(n == (ssize_t)size, "read: %zd, %s; expected the "
	    "first event's %u bytes", n, n < 0 ? strerror(errno) : "", size);
	memcpy(buf.raw, p, size);
	ATF_REQUIRE_EQ(buf.msg.em_process.ep_pid, first);
	require_read(fd, &buf, second);
	require_empty(fd);
}

#define	PART_LEN	64	/* of the second event, in the first buffer */

ATF_TC(notify_failed_copy_part_written);
ATF_TC_HEAD(notify_failed_copy_part_written, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "A NOTIFY read that fails after writing part of an event reports "
	    "the events written before it as lost and keeps that event");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(notify_failed_copy_part_written, tc)
{
	static test_msg_buf buf;
	struct iovec iov[2];
	uint8_t *none, *p;
	uint32_t size;
	pid_t second;
	ssize_t n;
	int fd;

	setup();
	fd = open_notify_client();
	size = notify_size(fd);
	none = wide_fault_buf(size + PART_LEN);
	(void)queue_open();
	second = queue_open();
	/*
	 * The first buffer takes the first event and PART_LEN bytes of the
	 * second; the rest of the second faults in the second buffer.
	 */
	p = none - size - PART_LEN;
	iov[0].iov_base = p;
	iov[0].iov_len = size + PART_LEN;
	iov[1].iov_base = none;
	iov[1].iov_len = OES_MSG_MAX_SIZE;
	n = readv(fd, iov, 2);
	ATF_REQUIRE_MSG(n == -1 && errno == EFAULT, "readv: %zd, %s", n,
	    n < 0 ? strerror(errno) : "no error");
	n = read(fd, buf.raw, sizeof(buf.raw));
	ATF_REQUIRE_MSG(n >= (ssize_t)sizeof(buf.msg), "read: %zd, %s", n,
	    n < 0 ? strerror(errno) : "short");
	ATF_REQUIRE_EQ_MSG(buf.msg.em_event, OES_EVENT_NOTIFY_LOST,
	    "event %#x, expected the loss marker", buf.msg.em_event);
	ATF_REQUIRE_EQ_MSG(buf.msg.em_event_data.lost.el_queue, 1,
	    "%ju events lost at the queue, expected 1",
	    (uintmax_t)buf.msg.em_event_data.lost.el_queue);
	require_read(fd, &buf, second);
	require_empty(fd);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, answered_during_copy);
	ATF_TP_ADD_TC(tp, expired_during_copy);
	ATF_TP_ADD_TC(tp, answered_during_failed_copy);
	ATF_TP_ADD_TC(tp, expired_during_failed_copy);
	ATF_TP_ADD_TC(tp, failed_copy_keeps_order);
	ATF_TP_ADD_TC(tp, unread_event_stays_queued);
	ATF_TP_ADD_TC(tp, answered_while_queued);
	ATF_TP_ADD_TC(tp, notify_failed_copy_requeued);
	ATF_TP_ADD_TC(tp, notify_failed_copy_returns_batch);
	ATF_TP_ADD_TC(tp, notify_failed_copy_part_written);
	return (atf_no_error());
}
