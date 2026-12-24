/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * R1 pin (kernel-identity-and-coalitions.md 3.2): an OES message carries,
 * in the area appended after em_event_data (em_process_tokens,
 * em_target_tokens), the audit tokens of a process record's responsible
 * process and of its parent, and ep_responsible_pid is the responsible
 * process's pid, as kinfo_proc's ki_rpid.  Before R1 the message had no
 * tokens (OES_PROCESS_AUDIT_TOKENS undefined) and ep_responsible_pid was
 * the responsible coalition's leader.
 */

#include <sys/param.h>
#include <sys/jail.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>

#include <atf-c.h>
#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "test_common.h"
#include "responsibility_pins.h"

#ifdef OES_PROCESS_AUDIT_TOKENS
static void
kinfo_get(pid_t pid, struct kinfo_proc *kp)
{
	size_t len;
	int mib[4];

	mib[0] = CTL_KERN;
	mib[1] = KERN_PROC;
	mib[2] = KERN_PROC_PID;
	mib[3] = pid;
	len = sizeof(*kp);
	ATF_REQUIRE_EQ_MSG(0, sysctl(mib, nitems(mib), kp, &len, NULL, 0),
	    "kern.proc.pid.%d: %s", (int)pid, strerror(errno));
	ATF_REQUIRE_EQ(sizeof(*kp), len);
}
#endif

ATF_TC(responsible_token_in_exec_event);
ATF_TC_HEAD(responsible_token_in_exec_event, tc)
{
	atf_tc_set_md_var(tc, "descr", "An exec event's target carries its "
	    "responsible process's and its parent's audit tokens, and the "
	    "responsible process's pid");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(responsible_token_in_exec_event, tc)
{
#ifndef OES_PROCESS_AUDIT_TOKENS
	atf_tc_fail("the OES message carries no audit tokens "
	    "(OES_PROCESS_AUDIT_TOKENS: kernel-identity R1)");
#else
	oes_event_type_t events[] = { OES_EVENT_NOTIFY_EXEC };
	oes_message_t *msg;
	const oes_process_t *ep;
	const oes_process_tokens_t *tk;
	struct kinfo_proc kp;
	audit_token_t me;
	int fd, gate[2], status;
	pid_t pid;
	char c;

	msg = malloc(OES_MSG_MAX_SIZE);
	ATF_REQUIRE(msg != NULL);
	ATF_REQUIRE_EQ(0, pin_audit_token_get(-1, 0, 0, &me));
	fd = test_open_oes();
	ATF_REQUIRE_MSG(fd >= 0, "open /dev/oes: %s", strerror(errno));
	ATF_REQUIRE(test_set_descendants_scope(fd) == 0);
	ATF_REQUIRE(test_set_mode(fd, OES_MODE_NOTIFY) == 0);
	ATF_REQUIRE(test_subscribe(fd, events, nitems(events),
	    OES_SUB_REPLACE) == 0);

	ATF_REQUIRE(pipe(gate) == 0);
	pid = fork();
	ATF_REQUIRE(pid != -1);
	if (pid == 0) {
		(void)close(gate[1]);
		if (read(gate[0], &c, 1) != 1)
			_exit(2);
		execl("/usr/bin/true", "true", (char *)NULL);
		_exit(2);
	}
	(void)close(gate[0]);
	kinfo_get(pid, &kp);
	ATF_REQUIRE(KP_R_UNIQUEID(&kp) != 0);
	ATF_REQUIRE_EQ(1, write(gate[1], "x", 1));
	ATF_REQUIRE_EQ_MSG(0, test_wait_event_pid_full(fd, pid,
	    OES_EVENT_NOTIFY_EXEC, OES_TEST_DEADLINE_MS, msg),
	    "no exec event of %d", (int)pid);
	ATF_REQUIRE(oes_message_has_tokens(msg));
	ep = &msg->em_event_data.exec.target;
	tk = &msg->em_target_tokens;
	ATF_CHECK_EQ(pid, ep->ep_pid);
	ATF_CHECK_EQ(kp.ki_rpid, ep->ep_responsible_pid);
	ATF_CHECK_EQ(kp.ki_rpid, audit_token_to_pid(tk->et_responsible));
	ATF_CHECK_EQ(KP_R_UNIQUEID(&kp),
	    audit_token_to_uniqueid(tk->et_responsible));
	ATF_CHECK_EQ(KP_R_EXECGEN(&kp),
	    audit_token_to_execgen(tk->et_responsible));
	/* The exec'ing process is em_process too, with the same tokens. */
	ATF_CHECK_EQ(audit_token_to_uniqueid(tk->et_responsible),
	    audit_token_to_uniqueid(msg->em_process_tokens.et_responsible));
	/*
	 * The parent (this process) is known (ep_ppid): its token must be
	 * there unless the record says its lock was busy
	 * (OES_PROC_META_PARENT_TOKEN_UNAVAILABLE), when it is zero.  A
	 * kernel that never fills it fails here.
	 */
	ATF_REQUIRE_EQ(getpid(), ep->ep_ppid);
	if ((ep->ep_meta_flags & OES_PROC_META_PARENT_TOKEN_UNAVAILABLE) !=
	    0) {
		ATF_CHECK_EQ(0, audit_token_to_uniqueid(tk->et_parent));
	} else {
		ATF_CHECK_EQ(getpid(), audit_token_to_pid(tk->et_parent));
		ATF_CHECK_EQ(audit_token_to_uniqueid(me),
		    audit_token_to_uniqueid(tk->et_parent));
		ATF_CHECK_EQ(audit_token_to_execgen(me),
		    audit_token_to_execgen(tk->et_parent));
	}
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	ATF_CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	(void)close(fd);
	free(msg);
#endif
}

/*
 * The subject record made without the process lock.  OES only tries for the
 * lock; the failpoint makes the try fail for one pid.
 */
#define FALLBACK_KNOB	"debug.mac_capability.test_issuer_oes_trylock_fail"
#define FALLBACK_OWNED	"oes-failpoint-owned"	/* this case armed it */

/*
 * The subject's ids.  All differ, from each other and from the 0 of a field
 * nothing filled, so a check names the field that is wrong.
 */
#define SUBJECT_UID	62001
#define SUBJECT_RUID	62002
#define SUBJECT_SUID	62003
#define SUBJECT_GID	62011
#define SUBJECT_RGID	62012
#define SUBJECT_SGID	62013
#define SUBJECT_GROUP	62014
/* The process whose event ends the subject's events; no client mutes it. */
#define FENCE_UID	62021
#define FENCE_GID	62022

/* What a record made without the process lock cannot have. */
#define FALLBACK_MARKS	(OES_PROC_META_PATH_UNAVAILABLE |		\
    OES_PROC_META_CWD_UNAVAILABLE | OES_PROC_META_PARENT_UNAVAILABLE |	\
    OES_PROC_META_PARENT_TOKEN_UNAVAILABLE |				\
    OES_PROC_META_SESSION_UNAVAILABLE)

struct gated_child {
	pid_t	pid;
	int	gate;		/* a byte here lets it act */
	int	jid;
};

static void
fallback_knob_claim(void)
{
	size_t len;
	int fd, value;

	len = sizeof(value);
	if (sysctlbyname(FALLBACK_KNOB, &value, &len, NULL, 0) != 0) {
		if (errno == ENOENT)
			atf_tc_skip("DEFERRED_TEST_KERNEL_TIER: "
			    FALLBACK_KNOB " absent");
		atf_tc_fail("read " FALLBACK_KNOB ": %s", strerror(errno));
	}
	ATF_REQUIRE_EQ_MSG(0, value, FALLBACK_KNOB " is in use by pid %d",
	    value);
	fd = open(FALLBACK_OWNED, O_CREAT | O_EXCL | O_WRONLY, 0600);
	ATF_REQUIRE_MSG(fd >= 0, "create %s: %s", FALLBACK_OWNED,
	    strerror(errno));
	ATF_REQUIRE(close(fd) == 0);
}

static void
fallback_knob_set(int value)
{

	ATF_REQUIRE_MSG(sysctlbyname(FALLBACK_KNOB, NULL, NULL, &value,
	    sizeof(value)) == 0, "set " FALLBACK_KNOB " to %d: %s", value,
	    strerror(errno));
}

static void
fallback_cleanup(void)
{
	size_t len;
	int off, value;

	if (access(FALLBACK_OWNED, F_OK) != 0)
		return;
	off = 0;
	value = -1;
	len = sizeof(value);
	if (sysctlbyname(FALLBACK_KNOB, &value, &len, &off,
	    sizeof(off)) != 0)
		err(1, FALLBACK_KNOB " is left at %d; OES records of the "
		    "process with that pid have no parent, session or path "
		    "until it is set to 0", value);
}

/* Enter a jail of its own, which goes away with the process. */
static int
enter_jail(void)
{
	struct iovec iov[4];
	char name[32];

	snprintf(name, sizeof(name), "oes_fallback_%d", (int)getpid());
	iov[0].iov_base = __DECONST(char *, "name");
	iov[0].iov_len = sizeof("name");
	iov[1].iov_base = name;
	iov[1].iov_len = strlen(name) + 1;
	iov[2].iov_base = __DECONST(char *, "path");
	iov[2].iov_len = sizeof("path");
	iov[3].iov_base = __DECONST(char *, "/");
	iov[3].iov_len = sizeof("/");
	return (jail_set(iov, nitems(iov), JAIL_CREATE | JAIL_ATTACH));
}

/*
 * A child that takes its ids, says so, and on a byte from the gate makes one
 * socket or, with a path, one open(2) of it.
 */
static void
gated_child_start(struct gated_child *ch, bool subject, const char *path)
{
	gid_t group;
	int fd, gate[2], jid, ready[2];
	char c;

	ATF_REQUIRE(pipe(gate) == 0);
	ATF_REQUIRE(pipe(ready) == 0);
	ch->pid = fork();
	ATF_REQUIRE(ch->pid >= 0);
	if (ch->pid == 0) {
		close(gate[1]);
		close(ready[0]);
		group = subject ? SUBJECT_GROUP : FENCE_GID;
		jid = 0;
		if (subject && (jid = enter_jail()) <= 0)
			_exit(2);
		if (setgroups(1, &group) != 0)
			_exit(3);
		if (subject) {
			if (setresgid(SUBJECT_RGID, SUBJECT_GID,
			    SUBJECT_SGID) != 0 ||
			    setresuid(SUBJECT_RUID, SUBJECT_UID,
			    SUBJECT_SUID) != 0)
				_exit(4);
		} else if (setgid(FENCE_GID) != 0 || setuid(FENCE_UID) != 0)
			_exit(4);
		if (write(ready[1], &jid, sizeof(jid)) != sizeof(jid))
			_exit(5);
		if (read(gate[0], &c, 1) != 1)
			_exit(6);
		fd = path != NULL ? open(path, O_RDONLY) :
		    socket(AF_UNIX, SOCK_STREAM, 0);
		_exit(fd >= 0 ? 0 : 7);
	}
	close(gate[0]);
	close(ready[1]);
	ch->gate = gate[1];
	ATF_REQUIRE_EQ_MSG((ssize_t)sizeof(ch->jid),
	    read(ready[0], &ch->jid, sizeof(ch->jid)),
	    "child %d could not take its ids", (int)ch->pid);
	close(ready[0]);
}

static void
gated_child_run(struct gated_child *ch)
{
	int status;

	ATF_REQUIRE(write(ch->gate, "x", 1) == 1);
	close(ch->gate);
	ATF_REQUIRE_EQ(ch->pid, waitpid(ch->pid, &status, 0));
	ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "child %d: status %#x", (int)ch->pid, status);
}

static int
fallback_client(oes_event_type_t event)
{
	int fd;

	fd = test_open_oes();
	ATF_REQUIRE_MSG(fd >= 0, "open /dev/oes: %s", strerror(errno));
	ATF_REQUIRE(test_set_descendants_scope(fd) == 0);
	ATF_REQUIRE(test_set_mode(fd, OES_MODE_NOTIFY) == 0);
	ATF_REQUIRE(test_subscribe(fd, &event, 1, OES_SUB_REPLACE) == 0);
	return (fd);
}

/*
 * The record has the running thread's credential, as the locked record has,
 * and marks what only the lock could have given it.
 */
static void
subject_fallback_case(const char *path)
{
	static const audit_token_t zero_token;
	oes_event_type_t event;
	struct gated_child subject;
	test_msg_buf buffer;
	oes_message_t *msg = &buffer.msg;
	const oes_process_t *ep = &msg->em_process;
	struct stat sb;
	au_id_t auid;
	bool found;
	int fd, i;

	fallback_knob_claim();
	event = path != NULL ? OES_EVENT_NOTIFY_OPEN :
	    OES_EVENT_NOTIFY_SOCKET_CREATE;
	fd = fallback_client(event);
	gated_child_start(&subject, true, path);
	fallback_knob_set(subject.pid);
	gated_child_run(&subject);
	fallback_knob_set(0);

	ATF_REQUIRE_EQ_MSG(0, test_wait_event_pid_full(fd, subject.pid, event,
	    OES_TEST_DEADLINE_MS, msg), "no event %u from subject %d", event,
	    (int)subject.pid);
	if (path != NULL) {
		ATF_REQUIRE(stat(path, &sb) == 0);
		ATF_REQUIRE_EQ((uint64_t)sb.st_ino,
		    msg->em_event_data.open.file.ef_ino);
		ATF_REQUIRE_EQ((uint64_t)sb.st_dev,
		    msg->em_event_data.open.file.ef_dev);
	} else {
		ATF_REQUIRE_EQ(AF_UNIX,
		    msg->em_event_data.socket_create.domain);
		ATF_REQUIRE_EQ(SOCK_STREAM,
		    msg->em_event_data.socket_create.type);
	}

	ATF_CHECK_EQ_MSG(FALLBACK_MARKS, ep->ep_meta_flags & FALLBACK_MARKS,
	    "missing unavailable marks: got %#x, need %#x", ep->ep_meta_flags,
	    FALLBACK_MARKS);
	ATF_REQUIRE(oes_message_has_tokens(msg));
	ATF_CHECK(memcmp(&msg->em_process_tokens.et_parent, &zero_token,
	    sizeof(zero_token)) == 0);
	ATF_CHECK(memcmp(&msg->em_process_tokens.et_responsible, &zero_token,
	    sizeof(zero_token)) == 0);

	ATF_CHECK_EQ_MSG(0, ep->ep_meta_flags &
	    OES_PROC_META_CREDENTIALS_UNAVAILABLE,
	    "the running thread's credential is marked unavailable");
	ATF_CHECK_EQ(SUBJECT_UID, ep->ep_uid);
	ATF_CHECK_EQ(SUBJECT_RUID, ep->ep_ruid);
	ATF_CHECK_EQ(SUBJECT_SUID, ep->ep_suid);
	ATF_CHECK_EQ(SUBJECT_GID, ep->ep_gid);
	ATF_CHECK_EQ(SUBJECT_RGID, ep->ep_rgid);
	ATF_CHECK_EQ(SUBJECT_SGID, ep->ep_sgid);
	found = false;
	for (i = 0; i < MIN((int)ep->ep_ngroups, (int)nitems(ep->ep_groups));
	    i++)
		found = found || ep->ep_groups[i] == SUBJECT_GROUP;
	ATF_CHECK_MSG(found, "group %d is not among the %d reported",
	    SUBJECT_GROUP, ep->ep_ngroups);
	ATF_CHECK_EQ(subject.jid, ep->ep_jid);
	ATF_CHECK((ep->ep_flags & EP_FLAG_JAILED) != 0);
	ATF_CHECK((ep->ep_meta_flags & OES_PROC_META_JAIL_FULLNAME) != 0);
	ATF_REQUIRE(getauid(&auid) == 0);
	ATF_CHECK_EQ_MSG(auid, ep->ep_auid, "audit id %u, want %u",
	    ep->ep_auid, auid);
	ATF_CHECK_EQ(EP_ABI_FREEBSD, ep->ep_abi);
	ATF_CHECK((ep->ep_flags & EP_FLAG_LINUX) == 0);
	close(fd);
}

ATF_TC_WITH_CLEANUP(subject_fallback_open);
ATF_TC_HEAD(subject_fallback_open, tc)
{
	atf_tc_set_md_var(tc, "descr", "An open's subject record made without "
	    "the process lock has the subject's credential and marks what is "
	    "missing");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "60");
}
ATF_TC_BODY(subject_fallback_open, tc)
{

	/* Readable by the subject, which the work directory may not be. */
	subject_fallback_case("/etc/passwd");
}
ATF_TC_CLEANUP(subject_fallback_open, tc)
{

	fallback_cleanup();
}

ATF_TC_WITH_CLEANUP(subject_fallback_socket);
ATF_TC_HEAD(subject_fallback_socket, tc)
{
	atf_tc_set_md_var(tc, "descr", "The same for a socket event, which is "
	    "delivered later from the deferred queue");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "60");
}
ATF_TC_BODY(subject_fallback_socket, tc)
{

	subject_fallback_case(NULL);
}
ATF_TC_CLEANUP(subject_fallback_socket, tc)
{

	fallback_cleanup();
}

/*
 * A deferred event is matched against uid and gid mutes by its record's
 * ids, so a record made without the lock must have the subject's: a mute of
 * the subject applies to it and a mute of root does not.
 */
ATF_TC_WITH_CLEANUP(subject_fallback_id_mutes);
ATF_TC_HEAD(subject_fallback_id_mutes, tc)
{
	atf_tc_set_md_var(tc, "descr", "UID and GID mutes match the subject's "
	    "own ids in a deferred event whose record was made without the "
	    "process lock");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "60");
}
ATF_TC_BODY(subject_fallback_id_mutes, tc)
{
	static const struct {
		const char	*what;
		u_long		 mute;
		uint32_t	 id;
		int		 events;	/* the subject's, wanted */
	} clients[] = {
		{ "no mute",		0,		  0,		1 },
		{ "subject's uid",	OES_IOC_MUTE_UID, SUBJECT_UID,	0 },
		{ "subject's gid",	OES_IOC_MUTE_GID, SUBJECT_GID,	0 },
		{ "uid 0",		OES_IOC_MUTE_UID, 0,		1 },
		{ "gid 0",		OES_IOC_MUTE_GID, 0,		1 },
	};
	struct oes_mute_uid_args uid_args;
	struct oes_mute_gid_args gid_args;
	struct gated_child fence, subject;
	test_msg_buf buffer;
	oes_message_t *msg = &buffer.msg;
	int events, fds[nitems(clients)], error;
	u_int i;

	fallback_knob_claim();
	for (i = 0; i < nitems(clients); i++) {
		fds[i] = fallback_client(OES_EVENT_NOTIFY_SOCKET_CREATE);
		if (clients[i].mute == OES_IOC_MUTE_UID) {
			memset(&uid_args, 0, sizeof(uid_args));
			uid_args.emu_uid = clients[i].id;
			error = ioctl(fds[i], OES_IOC_MUTE_UID, &uid_args);
		} else if (clients[i].mute == OES_IOC_MUTE_GID) {
			memset(&gid_args, 0, sizeof(gid_args));
			gid_args.emg_gid = clients[i].id;
			error = ioctl(fds[i], OES_IOC_MUTE_GID, &gid_args);
		} else
			error = 0;
		ATF_REQUIRE_MSG(error == 0, "mute %s: %s", clients[i].what,
		    strerror(errno));
	}
	gated_child_start(&subject, true, NULL);
	gated_child_start(&fence, false, NULL);

	fallback_knob_set(subject.pid);
	gated_child_run(&subject);
	fallback_knob_set(0);
	/*
	 * Deferred events are delivered in the order they were made, so a
	 * client that has the fence's event has any it gets of the subject's.
	 */
	gated_child_run(&fence);

	for (i = 0; i < nitems(clients); i++) {
		events = 0;
		for (;;) {
			ATF_REQUIRE_MSG(test_wait_event(fds[i], msg,
			    OES_TEST_DEADLINE_MS) == 0,
			    "%s: the fence event did not arrive",
			    clients[i].what);
			if (msg->em_event != OES_EVENT_NOTIFY_SOCKET_CREATE)
				continue;
			if (msg->em_process.ep_pid == fence.pid)
				break;
			if (msg->em_process.ep_pid != subject.pid)
				continue;
			ATF_REQUIRE_MSG((msg->em_process.ep_meta_flags &
			    OES_PROC_META_PATH_UNAVAILABLE) != 0,
			    "the record was made with the process lock");
			events++;
		}
		ATF_CHECK_EQ_MSG(clients[i].events, events,
		    "client with %s: %d events of the subject, want %d",
		    clients[i].what, events, clients[i].events);
		close(fds[i]);
	}
}
ATF_TC_CLEANUP(subject_fallback_id_mutes, tc)
{

	fallback_cleanup();
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, responsible_token_in_exec_event);
	ATF_TP_ADD_TC(tp, subject_fallback_open);
	ATF_TP_ADD_TC(tp, subject_fallback_socket);
	ATF_TP_ADD_TC(tp, subject_fallback_id_mutes);
	return (atf_no_error());
}
