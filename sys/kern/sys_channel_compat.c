/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * The transition shim (channel-ipc-promotion.md 6 S2 and 13; deleted in
 * S5).  From S2 mac_capability_channel_create(2), Capsule and SwitchBoard
 * make channel(4) ends; until the libraries move to the native calls (S3)
 * those ends answer the mac_capability(4) channel ioctls here, with the
 * results a mac_capability "channel" instance gives on dev: user-chosen
 * tokens, CHANNEL_CALL with its waiter and its ring of timed-out tokens,
 * EPIPE for a send on a dead pair, a depth of queue_depth + tx_limit
 * messages and no byte bound (13.3), the credential trailer and the
 * process and authority stamps, GETINFO's values, the one-way REVOKE_*
 * latches, TERMINATE and MINT_INSTANCE.  A binding (cap_process(2)
 * CAP_AUTH_BIND) is checked by the MAC hooks at the entry of every command,
 * as dev checks it at the entry of every ioctl.  Capsicum: the commands are
 * reached through ioctl(2), so CAP_IOCTL and the descriptor's ioctl list
 * apply, as on dev (13, D-S2.6).
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/channel.h>
#include <sys/channelvar.h>
#include <sys/fcntl.h>
#include <sys/file.h>
#include <sys/proc.h>
#include <sys/time.h>
#include <sys/ucred.h>

#include <bsm/audit_token.h>
#include <dev/mac_capability/mac_capability_ioctl.h>
#include <kern/sys_channel_compat.h>
#include <security/mac/mac_framework.h>

/* The fd spec and fd info layouts are the native ones (one copyin each). */
CTASSERT(sizeof(struct mac_capability_fd_spec) == sizeof(struct chan_fdspec));
CTASSERT(sizeof(struct mac_capability_fd_info) == sizeof(struct chan_fdinfo));
CTASSERT(MAC_CAPABILITY_FD_TYPE_CHANNEL == CHAN_FD_TYPE_CHANNEL);
CTASSERT(MAC_CAPABILITY_FD_TYPE_OTHER == CHAN_FD_TYPE_OTHER);
CTASSERT(MAC_CAPABILITY_FD_SPEC_LOCK_INHERIT == CHAN_FD_LOCK_INHERIT);
CTASSERT(MAC_CAPABILITY_FD_RIGHTS_ALL == CHAN_FD_RIGHTS_ALL);
CTASSERT(MAC_CAPABILITY_FD_RIGHTS_EXACT == CHAN_FD_RIGHTS_EXACT);
CTASSERT(MAC_CAPABILITY_MAX_MSG == CHAN_MAX_MSG);
CTASSERT(MAC_CAPABILITY_MAX_FDS == CHAN_MAX_FDS);
CTASSERT(MAC_CAPABILITY_CALL_CANCELLED == CHAN_COMPAT_CANCELLED);

bool
chan_compat_ioctl_cmd(u_long com)
{
	switch (com) {
	case MAC_CAPABILITY_SENDMSG:
	case MAC_CAPABILITY_SENDMSG_V2:
	case MAC_CAPABILITY_RECVMSG:
	case MAC_CAPABILITY_RECVMSG_V2:
	case MAC_CAPABILITY_RECVMSG_V3:
	case MAC_CAPABILITY_RECVMSG_V4:
	case MAC_CAPABILITY_CHANNEL_CALL:
	case MAC_CAPABILITY_CALL:
	case MAC_CAPABILITY_GETINFO:
	case MAC_CAPABILITY_REVOKE_SEND:
	case MAC_CAPABILITY_REVOKE_RECV:
	case MAC_CAPABILITY_REVOKE_CALL:
	case MAC_CAPABILITY_REVOKE_MINT:
	case MAC_CAPABILITY_TERMINATE:
	case MAC_CAPABILITY_MINT_INSTANCE:
		return (true);
	default:
		return (false);
	}
}

/* As dev's mac_capability_abs_deadline(). */
static sbintime_t
chan_compat_abs_deadline(uint32_t low, uint32_t high)
{
	struct timespec ts;
	uint64_t ns;

	ns = (uint64_t)high << 32 | low;
	ts.tv_sec = (time_t)(ns / 1000000000);
	ts.tv_nsec = (long)(ns % 1000000000);
	/* An absolute deadline of 0 would mean "none" to a sleep. */
	return (ns == 0 ? 1 : tstosbt_sat(ts));
}

static bool
chan_compat_restricted(struct chan_end *ce, u_int rf)
{
	return ((atomic_load_int(&ce->ce_compat.cce_restrict) & rf) != 0);
}

/*
 * SENDMSG and SENDMSG_V2 after the flags of the command were checked:
 * dev's mac_capability_instance_sendmsg_wait() and do_sendmsg(), in order.
 */
static int
chan_compat_sendmsg(struct thread *td, struct chan_end *ce,
    struct mac_capability_sendmsg_args *a,
    const struct mac_capability_fd_spec *specs, uint32_t flags)
{
	struct chan_compat_send cs;
	sbintime_t sbt;

	sbt = 0;
	if ((flags & MAC_CAPABILITY_SEND_F_DEADLINE) != 0) {
		if ((flags & MAC_CAPABILITY_SEND_F_WAIT) == 0)
			return (EINVAL);
		sbt = chan_compat_abs_deadline(a->_reserved[0],
		    a->_reserved[1]);
		a->_reserved[0] = a->_reserved[1] = 0;
	}
	if (a->flags != 0 || (a->_reserved[0] | a->_reserved[1] |
	    a->_reserved[2] | a->_reserved[3]) != 0)
		return (EINVAL);
	if (chan_compat_dead(ce))
		return (EPIPE);
	if (a->payload_len > MAC_CAPABILITY_MAX_MSG)
		return (EMSGSIZE);
	if (a->nfds > MAC_CAPABILITY_MAX_FDS)
		return (EINVAL);
	memset(&cs, 0, sizeof(cs));
	cs.ccsd_msg.cm_data = __DECONST(void *, a->payload);
	cs.ccsd_msg.cm_len = a->payload_len;
	cs.ccsd_msg.cm_fds = __DECONST(int *, a->fds);
	cs.ccsd_msg.cm_nfds = a->nfds;
	cs.ccsd_msg.cm_fdspec = (const struct chan_fdspec *)specs;
	cs.ccsd_msg.cm_token = a->reply_token;
	cs.ccsd_flags =
	    ((flags & MAC_CAPABILITY_SEND_F_MOVE) != 0 ? CHAN_MOVE : 0) |
	    ((flags & MAC_CAPABILITY_SEND_F_LOCK_INHERIT) != 0 ?
	    CHAN_LOCK_INHERIT : 0);
	cs.ccsd_wait = (flags & MAC_CAPABILITY_SEND_F_WAIT) != 0;
	cs.ccsd_sbt = sbt;
	return (chan_compat_send(td, ce, -1, &cs));
}

/*
 * The fields of dev's receive for the message taken: badge (the sending
 * end), token, credential trailer and, when asked, the process and
 * authority stamps.  A message a native chan_send(2) sent has no compat
 * stamp: what its audit token holds is reported, the rest zero.  The
 * responsible process is the stamp's for both (cs_responsible).
 */
static void
chan_compat_report(const struct chan_recv_out *ro,
    struct mac_capability_recvmsg_args *a,
    struct mac_capability_process_stamp *process,
    struct cap_authority_stamp *authority, bool empty)
{
	const struct chan_compat_stamp *ccs = &ro->cro_compat;
	const audit_token_t *tok = &ro->cro_stamp.cs_token;
	const audit_token_t *rtok = &ro->cro_stamp.cs_responsible;

	a->badge = ro->cro_stamp.cs_end;
	memset(&a->trailer, 0, sizeof(a->trailer));
	if (ro->cro_have_compat) {
		a->reply_token = ccs->ccs_token;
		a->trailer.uid = ccs->ccs_uid;
		a->trailer.gid = ccs->ccs_gid;
		a->trailer.prison_id = ccs->ccs_prison_id;
		a->trailer.abi = ccs->ccs_abi;
	} else {
		a->reply_token = 0;
		a->trailer.uid = audit_token_to_euid(tok);
		a->trailer.gid = audit_token_to_egid(tok);
		a->trailer.prison_id = audit_token_to_jid(tok);
		a->trailer.abi = ro->cro_stamp.cs_abi;
	}
	a->trailer.imageid = audit_token_to_imageid(tok);
	if (process != NULL) {
		memset(process, 0, sizeof(*process));
		if (ro->cro_have_compat)
			process->pid = ccs->ccs_pid;
		else
			process->pid = audit_token_to_pid(tok);
		process->uniqueid = audit_token_to_uniqueid(tok);
		process->responsible_uniqueid = audit_token_to_uniqueid(rtok);
		process->responsible_pid = audit_token_to_pid(rtok);
	}
	if (authority != NULL)
		*authority = ro->cro_stamp.cs_authority;
	a->flags = MAC_CAPABILITY_RECV_F_STATUS |
	    (empty ? MAC_CAPABILITY_RECV_F_EMPTY : 0);
}

/* dev's mac_capability_instance_do_recvmsg(). */
static int
chan_compat_recvmsg(struct thread *td, struct file *fp, struct chan_end *ce,
    struct mac_capability_recvmsg_args *a,
    struct mac_capability_process_stamp *process,
    struct cap_authority_stamp *authority,
    struct mac_capability_fd_info *uinfo)
{
	struct chan_recv_out ro;
	struct chan_msg m;
	sbintime_t sbt;
	uint32_t wait_ms;
	bool absolute, wait;
	int error;

	wait = (a->flags & MAC_CAPABILITY_RECV_F_WAIT) != 0;
	absolute = (a->flags & MAC_CAPABILITY_RECV_F_DEADLINE) != 0;
	wait_ms = a->_reserved[0];
	if ((a->flags & ~(MAC_CAPABILITY_RECV_F_WAIT |
	    MAC_CAPABILITY_RECV_F_DEADLINE)) != 0 || (absolute && !wait) ||
	    (!wait && wait_ms != 0) ||
	    ((absolute ? 0 : a->_reserved[1]) | a->_reserved[2] |
	    a->_reserved[3]) != 0)
		return (EINVAL);
	if (absolute)
		sbt = chan_compat_abs_deadline(a->_reserved[0],
		    a->_reserved[1]);
	else
		sbt = wait && wait_ms != 0 &&
		    wait_ms != MAC_CAPABILITY_RECV_WAIT_FOREVER ?
		    sbinuptime() + (sbintime_t)wait_ms * SBT_1MS : 0;
	memset(&m, 0, sizeof(m));
	m.cm_data = a->payload;
	m.cm_len = a->payload_len;
	m.cm_fds = a->fds;
	m.cm_nfds = a->nfds;
	m.cm_fdinfo = (struct chan_fdinfo *)uinfo;
	/* dev's EAGAIN: non-blocking without RECV_F_WAIT, or a zero wait. */
	error = chan_compat_recv(td, ce, &m,
	    !(((fp->f_flag & FNONBLOCK) != 0 && !wait) ||
	    (wait && !absolute && wait_ms == 0)), sbt, &ro);
	if (error != 0)
		return (error);
	a->payload_len = m.cm_len;
	a->nfds = m.cm_nfds;
	chan_compat_report(&ro, a, process, authority, ro.cro_empty);
	return (0);
}

/* dev's mac_capability_instance_do_channel_call(). */
static int
chan_compat_channel_call(struct thread *td, struct chan_end *ce,
    struct mac_capability_channel_call_args *args)
{
	struct mac_capability_recvmsg_args *reply;
	struct mac_capability_sendmsg_args *msg;
	struct chan_compat_send cs;
	struct chan_recv_out ro;
	struct chan_msg rep;
	uint32_t send_flags;
	int error;

	reply = &args->reply.v3.message;
	msg = &args->request.message;
	bzero(&args->reply.v3.process, sizeof(args->reply.v3.process));
	bzero(&args->reply.v3.authority, sizeof(args->reply.v3.authority));
	if (chan_compat_restricted(ce,
	    CHAN_COMPAT_RF_NO_SEND | CHAN_COMPAT_RF_NO_RECV))
		return (EACCES);
	send_flags = msg->flags;
	if (args->flags != 0 || (args->_reserved[0] | args->_reserved[1] |
	    args->_reserved[2] | args->_reserved[3]) != 0 ||
	    (send_flags & ~(MAC_CAPABILITY_SEND_F_MOVE |
	    MAC_CAPABILITY_SEND_F_LOCK_INHERIT)) != 0 ||
	    (args->request._reserved2[0] | args->request._reserved2[1]) != 0 ||
	    (args->reply._reserved2[0] | args->reply._reserved2[1]) != 0 ||
	    reply->flags != 0 || (reply->_reserved[0] | reply->_reserved[1] |
	    reply->_reserved[2] | reply->_reserved[3]) != 0 ||
	    msg->reply_token == 0)
		return (EINVAL);
	if ((msg->_reserved[0] | msg->_reserved[1] | msg->_reserved[2] |
	    msg->_reserved[3]) != 0)
		return (EINVAL);
	if (msg->payload_len > MAC_CAPABILITY_MAX_MSG)
		return (EMSGSIZE);
	if (msg->nfds > MAC_CAPABILITY_MAX_FDS)
		return (EINVAL);
	memset(&cs, 0, sizeof(cs));
	cs.ccsd_msg.cm_data = __DECONST(void *, msg->payload);
	cs.ccsd_msg.cm_len = msg->payload_len;
	cs.ccsd_msg.cm_fds = __DECONST(int *, msg->fds);
	cs.ccsd_msg.cm_nfds = msg->nfds;
	cs.ccsd_msg.cm_fdspec =
	    (const struct chan_fdspec *)args->request.fd_specs;
	cs.ccsd_msg.cm_token = msg->reply_token;
	cs.ccsd_flags =
	    ((send_flags & MAC_CAPABILITY_SEND_F_MOVE) != 0 ? CHAN_MOVE : 0) |
	    ((send_flags & MAC_CAPABILITY_SEND_F_LOCK_INHERIT) != 0 ?
	    CHAN_LOCK_INHERIT : 0);
	cs.ccsd_wait = false;
	memset(&rep, 0, sizeof(rep));
	rep.cm_data = reply->payload;
	rep.cm_len = reply->payload_len;
	rep.cm_fds = reply->fds;
	rep.cm_nfds = reply->nfds;
	rep.cm_fdinfo = (struct chan_fdinfo *)args->reply.fd_info;
	error = chan_compat_call(td, ce, -1, &cs, &rep, args->timeout_ms == 0,
	    args->timeout_ms != MAC_CAPABILITY_RECV_WAIT_FOREVER ?
	    sbinuptime() + (sbintime_t)args->timeout_ms * SBT_1MS : 0, &ro);
	if (error != 0)
		return (error);
	reply->payload_len = rep.cm_len;
	reply->nfds = rep.cm_nfds;
	chan_compat_report(&ro, reply, &args->reply.v3.process,
	    &args->reply.v3.authority, ro.cro_empty);
	return (0);
}

/* dev's GETINFO of a "channel" instance. */
static void
chan_compat_getinfo(struct chan_end *ce, struct mac_capability_info_args *info)
{
	const struct chan_compat_ops *ops;

	ops = chan_compat_get_ops();
	memset(info, 0, sizeof(*info));
	strlcpy(info->name, "channel", sizeof(info->name));
	info->msg_limit = MAC_CAPABILITY_MAX_MSG;
	info->queue_depth = ops->cco_queue_depth;
	info->tx_limit = ops->cco_tx_limit;
	info->features = MAC_CAPABILITY_INFO_F_SENDMSG |
	    MAC_CAPABILITY_INFO_F_RECVMSG | MAC_CAPABILITY_INFO_F_KQUEUE |
	    MAC_CAPABILITY_INFO_F_CHANNEL_CALL;
	info->max_fds = MAC_CAPABILITY_MAX_FDS;
	info->badge = ce->ce_id;
}

#ifdef MAC
/*
 * The policy's word on the command, at its entry, as dev checks a binding
 * at the entry of every ioctl (13, D-S2.1).
 */
static int
chan_compat_check(struct thread *td, struct chan_end *ce, u_long com,
    void *data)
{
	struct ucred *cred = td->td_ucred;
	int error;

	switch (com) {
	case MAC_CAPABILITY_SENDMSG:
		return (mac_chan_check_send(cred, ce,
		    ((struct mac_capability_sendmsg_args *)data)->nfds));
	case MAC_CAPABILITY_SENDMSG_V2:
		return (mac_chan_check_send(cred, ce,
		    ((struct mac_capability_sendmsg_v2_args *)data)->message.nfds));
	case MAC_CAPABILITY_RECVMSG:
	case MAC_CAPABILITY_RECVMSG_V2:
	case MAC_CAPABILITY_RECVMSG_V3:
	case MAC_CAPABILITY_RECVMSG_V4:
		return (mac_chan_check_recv(cred, ce));
	case MAC_CAPABILITY_CHANNEL_CALL:
		error = mac_chan_check_send(cred, ce,
		    ((struct mac_capability_channel_call_args *)data)->
		    request.message.nfds);
		if (error == 0)
			error = mac_chan_check_recv(cred, ce);
		return (error);
	default:
		return (mac_chan_check_ctl(cred, ce));
	}
}
#endif

int
chan_compat_ioctl(struct file *fp, struct chan_end *ce, u_long com,
    void *data, struct thread *td)
{
	const struct chan_compat_ops *ops;
#ifdef MAC
	int error;
#endif

	ops = chan_compat_get_ops();
	if (ops == NULL)
		return (ENOTTY);
#ifdef MAC
	error = chan_compat_check(td, ce, com, data);
	if (error != 0)
		return (error);
#endif
	switch (com) {
	case MAC_CAPABILITY_SENDMSG: {
		struct mac_capability_sendmsg_args message;
		uint32_t flags;

		if (chan_compat_restricted(ce, CHAN_COMPAT_RF_NO_SEND))
			return (EACCES);
		message = *(struct mac_capability_sendmsg_args *)data;
		if ((message.flags & ~(MAC_CAPABILITY_SEND_F_WAIT |
		    MAC_CAPABILITY_SEND_F_DEADLINE)) != 0)
			return (EINVAL);
		flags = message.flags;
		message.flags = 0;
		return (chan_compat_sendmsg(td, ce, &message, NULL, flags));
	}
	case MAC_CAPABILITY_SENDMSG_V2: {
		struct mac_capability_sendmsg_v2_args *args = data;
		struct mac_capability_sendmsg_args message;
		uint32_t flags;

		if (chan_compat_restricted(ce, CHAN_COMPAT_RF_NO_SEND))
			return (EACCES);
		flags = args->message.flags;
		if ((flags & ~(MAC_CAPABILITY_SEND_F_MOVE |
		    MAC_CAPABILITY_SEND_F_LOCK_INHERIT |
		    MAC_CAPABILITY_SEND_F_WAIT |
		    MAC_CAPABILITY_SEND_F_DEADLINE)) != 0 ||
		    (args->_reserved2[0] | args->_reserved2[1]) != 0)
			return (EINVAL);
		message = args->message;
		message.flags = 0;
		return (chan_compat_sendmsg(td, ce, &message, args->fd_specs,
		    flags));
	}
	case MAC_CAPABILITY_RECVMSG:
		if (chan_compat_restricted(ce, CHAN_COMPAT_RF_NO_RECV))
			return (EACCES);
		return (chan_compat_recvmsg(td, fp, ce, data, NULL, NULL,
		    NULL));
	case MAC_CAPABILITY_RECVMSG_V2: {
		struct mac_capability_recvmsg_v2_args *args = data;

		bzero(&args->process, sizeof(args->process));
		if (chan_compat_restricted(ce, CHAN_COMPAT_RF_NO_RECV))
			return (EACCES);
		return (chan_compat_recvmsg(td, fp, ce, &args->message,
		    &args->process, NULL, NULL));
	}
	case MAC_CAPABILITY_RECVMSG_V3: {
		struct mac_capability_recvmsg_v3_args *args = data;

		bzero(&args->process, sizeof(args->process));
		bzero(&args->authority, sizeof(args->authority));
		if (chan_compat_restricted(ce, CHAN_COMPAT_RF_NO_RECV))
			return (EACCES);
		return (chan_compat_recvmsg(td, fp, ce, &args->message,
		    &args->process, &args->authority, NULL));
	}
	case MAC_CAPABILITY_RECVMSG_V4: {
		struct mac_capability_recvmsg_v4_args *args = data;

		bzero(&args->v3.process, sizeof(args->v3.process));
		bzero(&args->v3.authority, sizeof(args->v3.authority));
		if (chan_compat_restricted(ce, CHAN_COMPAT_RF_NO_RECV))
			return (EACCES);
		if ((args->_reserved2[0] | args->_reserved2[1]) != 0)
			return (EINVAL);
		return (chan_compat_recvmsg(td, fp, ce, &args->v3.message,
		    &args->v3.process, &args->v3.authority, args->fd_info));
	}
	case MAC_CAPABILITY_CHANNEL_CALL:
		return (chan_compat_channel_call(td, ce, data));
	case MAC_CAPABILITY_CALL: {
		struct mac_capability_call_args *ca = data;

		/* The channel service has no synchronous CALL. */
		if (chan_compat_restricted(ce, CHAN_COMPAT_RF_NO_CALL))
			return (EACCES);
		if ((ca->flags & ~(MAC_CAPABILITY_CALL_F_CLOEXEC |
		    MAC_CAPABILITY_CALL_F_CLOFORK)) != 0 ||
		    (ca->_reserved[0] | ca->_reserved[1]) != 0)
			return (EINVAL);
		return (EOPNOTSUPP);
	}
	case MAC_CAPABILITY_GETINFO:
		chan_compat_getinfo(ce, data);
		return (0);
	case MAC_CAPABILITY_REVOKE_SEND:
		atomic_set_int(&ce->ce_compat.cce_restrict,
		    CHAN_COMPAT_RF_NO_SEND);
		return (0);
	case MAC_CAPABILITY_REVOKE_RECV:
		atomic_set_int(&ce->ce_compat.cce_restrict,
		    CHAN_COMPAT_RF_NO_RECV);
		return (0);
	case MAC_CAPABILITY_REVOKE_CALL:
		atomic_set_int(&ce->ce_compat.cce_restrict,
		    CHAN_COMPAT_RF_NO_CALL);
		return (0);
	case MAC_CAPABILITY_REVOKE_MINT:
		atomic_set_int(&ce->ce_compat.cce_restrict,
		    CHAN_COMPAT_RF_NO_MINT);
		return (0);
	case MAC_CAPABILITY_TERMINATE:
		chan_compat_terminate(td, ce);
		return (0);
	case MAC_CAPABILITY_MINT_INSTANCE: {
		struct mac_capability_mint_instance_args *ma = data;

		if (ma->flags != 0 || (ma->_reserved[0] | ma->_reserved[1]) != 0)
			return (EINVAL);
		if (chan_compat_restricted(ce, CHAN_COMPAT_RF_NO_MINT))
			return (EACCES);
		return (ops->cco_mint(td, &ma->fd));
	}
	default:
		return (ENOTTY);
	}
}
