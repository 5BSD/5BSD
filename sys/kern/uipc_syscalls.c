/*-
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Copyright (c) 1982, 1986, 1989, 1990, 1993
 *	The Regents of the University of California.  All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the University nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

#include <sys/cdefs.h>
#include "opt_capsicum.h"
#include "opt_dq.h"
#include "opt_inet.h"
#include "opt_inet6.h"
#include "opt_ktrace.h"

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/capsicum.h>
#include <sys/domain.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/mutex.h>
#include <sys/sysproto.h>
#include <sys/malloc.h>
#include <sys/filedesc.h>
#include <sys/jaildesc.h>
#include <sys/priv.h>
#include <sys/sdt.h>
#include <sys/proc.h>
#include <sys/filio.h>
#include <sys/jail.h>
#include <sys/mbuf.h>
#include <sys/protosw.h>
#include <sys/rwlock.h>
#include <sys/socket.h>
#include <sys/socketvar.h>
#include <sys/syscallsubr.h>
#ifdef COMPAT_43
#include <sys/sysent.h>
#endif
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/unpcb.h>
#ifdef KTRACE
#include <sys/ktrace.h>
#endif
#include <sys/dqres.h>

#include <dev/dq/dq.h>

#include <net/route.h>
#include <net/vnet.h>
#include <net/vnet_desc.h>
#include <netlink/netlink.h>

#include <security/audit/audit.h>
#include <security/mac/mac_framework.h>

SDT_PROVIDER_DECLARE(jaildesc);
SDT_PROBE_DEFINE4(jaildesc, , , socket__start, "pid_t", "int", "int", "int");
SDT_PROBE_DEFINE3(jaildesc, , , socket__reserved, "pid_t", "int", "int");
SDT_PROBE_DEFINE6(jaildesc, , , socket__done, "pid_t", "int", "int", "int", "int", "int");

static int sendit(struct thread *td, int s, struct msghdr *mp, int flags);
static int recvit(struct thread *td, int s, struct msghdr *mp, void *namelenp);

static int accept1(struct thread *td, int s, struct sockaddr *uname,
		   socklen_t *anamelen, int flags);
static int sockargs(struct mbuf **, char *, socklen_t, int);

/*
 * Convert a user file descriptor to a kernel file entry and check if required
 * capability rights are present.
 * If required copy of current set of capability rights is returned.
 * A reference on the file entry is held upon returning.
 */
int
getsock_cap(struct thread *td, int fd, const cap_rights_t *rightsp,
    struct file **fpp, struct filecaps *havecapsp)
{
	struct file *fp;
	int error;

	error = fget_cap(td, fd, rightsp, NULL, &fp, havecapsp);
	if (__predict_false(error != 0))
		return (error);
	if (__predict_false(fp->f_type != DTYPE_SOCKET)) {
		fdrop(fp, td);
		if (havecapsp != NULL)
			filecaps_free(havecapsp);
		return (ENOTSOCK);
	}
	*fpp = fp;
	return (0);
}

int
getsock(struct thread *td, int fd, const cap_rights_t *rightsp,
    struct file **fpp)
{
	struct file *fp;
	int error;

	error = fget_unlocked(td, fd, rightsp, &fp);
	if (__predict_false(error != 0))
		return (error);
	if (__predict_false(fp->f_type != DTYPE_SOCKET)) {
		fdrop(fp, td);
		return (ENOTSOCK);
	}
	*fpp = fp;
	return (0);
}

/*
 * System call interface to the socket abstraction.
 */
#if defined(COMPAT_43)
#define COMPAT_OLDSOCK
#endif

int
sys_socket(struct thread *td, struct socket_args *uap)
{

	return (kern_socket(td, uap->domain, uap->type, uap->protocol));
}

/*
 * socket(2) and socketpair(2) of an attached process (DescriptorQueue,
 * design 11, D139, D155) are consulted after the protocol lookup, the
 * capability-mode test and the jail's address-family test (socreate's own
 * order), and before any descriptor slot exists, so a refusal posts
 * nothing and the controller never sees a slot it could observe.  Errors
 * keep upstream's precedence: socket(2) takes its slot before socreate, so
 * a table without room (fdroom) is EMFILE before anything else, as
 * upstream's falloc would be; socketpair(2) creates both sockets before
 * its slots, so its room test follows the lookup and jail tests.  A
 * process that is not attached takes upstream's code unchanged.
 *
 * For a protosw whose pr_protocol is 0 the caller's protocol number is
 * posted as given and not validated: for raw IP it is the IP protocol the
 * socket uses; for AF_UNIX and PF_ROUTE the socket ignores it (SO_PROTOCOL
 * reports 0).  A protocol module can unregister during the wait, so the
 * protocol is found again after a PASS and must be the one consulted, with
 * the same type and posted protocol; the capability-mode and jail tests
 * are repeated without a second ktrcapfail record.
 */
#define	SOCKET_DQ_PROTOCOL(prp, protocol)				\
	((prp)->pr_protocol != 0 ? (prp)->pr_protocol : (protocol))

/*
 * An attached process's checks before the consultation, in socreate's
 * order and with its errors: the protocol lookup and capability-mode test
 * (socreate_find), the jail's family test, then, for socketpair(2), room
 * for nfds descriptors (socket(2) tests its room first and passes 0).
 */
static int
socket_dq_find(struct thread *td, int domain, int type, int protocol,
    int nfds, struct protosw **prpp)
{
	struct protosw *prp;
	int error;

	error = socreate_find(domain, type, protocol, td, &prp);
	if (error != 0)
		return (error);
	if (prison_check_af(td->td_ucred, prp->pr_domain->dom_family) != 0)
		return (EPROTONOSUPPORT);
	if (nfds != 0) {
		error = fdroom(td, nfds);
		if (error != 0)
			return (error);
	}
	*prpp = prp;
	return (0);
}

/* After a PASS: the same protosw, and its tests again. */
static int
socket_dq_refind(struct thread *td, int domain, int type, int protocol,
    struct protosw *prp, int posted)
{
	struct protosw *nprp;

	nprp = pffindproto(domain, type, protocol);
	if (nprp != prp || nprp->pr_type != type ||
	    SOCKET_DQ_PROTOCOL(nprp, protocol) != posted)
		return (EPROTONOSUPPORT);
	if ((nprp->pr_flags & PR_CAPATTACH) == 0 && IN_CAPABILITY_MODE(td))
		return (ECAPMODE);
	if (prison_check_af(td->td_ucred, nprp->pr_domain->dom_family) != 0)
		return (EPROTONOSUPPORT);
	return (0);
}

int
kern_socket(struct thread *td, int domain, int type, int protocol)
{
	struct protosw *prp;
	struct socket *so;
	struct file *fp;
	int fd, error, oflag, fflag;
	bool dq;

	AUDIT_ARG_SOCKET(domain, type, protocol);

	oflag = 0;
	fflag = 0;
	if ((type & SOCK_CLOEXEC) != 0) {
		type &= ~SOCK_CLOEXEC;
		oflag |= O_CLOEXEC;
	}
	if ((type & SOCK_CLOFORK) != 0) {
		type &= ~SOCK_CLOFORK;
		oflag |= O_CLOFORK;
	}
	if ((type & SOCK_NONBLOCK) != 0) {
		type &= ~SOCK_NONBLOCK;
		fflag |= FNONBLOCK;
	}
#ifdef MAC
	error = mac_socket_check_create(td->td_ucred, domain, type, protocol);
	if (error != 0)
		return (error);
#endif
	/*
	 * Attached (D155, D209): the file first, as falloc would make it
	 * upstream: ENFILE (_falloc_noinstall), then EMFILE (fdroom), so a
	 * process at either limit posts nothing; then socreate's checks
	 * and the consultation; the slot is taken only after a PASS.
	 */
	dq = DQRES_ATTACHED_TD(td);
	prp = NULL;
	if (dq) {
		error = _falloc_noinstall(td, &fp, 2);
		if (error != 0)
			return (error);
		error = fdroom(td, 1);
		if (error == 0)
			error = socket_dq_find(td, domain, type, protocol, 0,
			    &prp);
		if (error == 0)
			error = dqres_consult_socket(td, DQ_ROP_SOCKET, domain,
			    type, SOCKET_DQ_PROTOCOL(prp, protocol));
		if (error == 0)
			error = socket_dq_refind(td, domain, type, protocol, prp,
			    SOCKET_DQ_PROTOCOL(prp, protocol));
		if (error == 0)
			error = finstall_refed(td, fp, &fd, oflag, NULL);
		if (error != 0) {
			falloc_abort(td, fp);
			return (error);
		}
	} else {
		error = falloc(td, &fp, &fd, oflag);
		if (error != 0)
			return (error);
	}
	/* An extra reference on `fp' has been held for us by falloc(). */
	if (dq)
		error = socreate_proto(prp, domain, &so, type, protocol,
		    td->td_ucred, td);
	else
		error = socreate(domain, &so, type, protocol, td->td_ucred, td);
	if (error != 0) {
		fdclose(td, fp, fd);
	} else {
		finit(fp, FREAD | FWRITE | fflag, DTYPE_SOCKET, so, &socketops);
		if ((fflag & FNONBLOCK) != 0)
			(void) fo_ioctl(fp, FIONBIO, &fflag, td->td_ucred, td);
		td->td_retval[0] = fd;
	}
	fdrop(fp, td);
	return (error);
}

/* Check binding policy with a stable jail tree.  A short user reference
 * reserves an admitted creation against an empty-jail dq bind; it is held
 * only after any dq consultation and is released after installation. */
static int
jail_socket_check_jail(struct prison *pr, struct thread *td, bool reserve)
{
	int error;

	sx_slock(&allprison_lock);
	if (!prison_isalive(pr))
		error = ENOENT;
	else if ((pr->pr_flags & PR_VNET) == 0)
		error = EINVAL;
	else if (pr != td->td_ucred->cr_prison &&
	    !prison_ischild(td->td_ucred->cr_prison, pr))
		error = EPERM;
	else
		error = dqres_jail_socket_check(pr, td);
	if (error == 0 && reserve)
		prison_proc_hold(pr);
	sx_sunlock(&allprison_lock);
	return (error);
}

/*
 * Create a socket in a prison's owned VNET, selected through either a jail
 * descriptor or a VNET descriptor.  Jail descriptors require their minter
 * credential's attach authority; a VNET descriptor's VNR_SOCKET right is
 * the authority.  The identity-checked snapshot supplies the entry's
 * Boundary state and transfer ceiling.
 */
int
kern_jail_socket(struct thread *td, int jfd, int domain, int type,
    int protocol)
{
	struct fdinstall_prop prop = { 0 };
	struct filecaps caps = { 0 }, xcaps = { 0 };
	struct file *jfp, *fp;
	struct prison *pr, *oldpr;
	struct protosw *prp, *nprp;
	struct socket *so;
	struct ucred *cred, *oldcred;
	cap_rights_t rights;
	uint8_t fdflags;
	int fd, error, oflag, fflag, posted;
	int jid __sdt_used;
	bool dq, isvnet, reserved;

	jfp = fp = NULL;
	pr = NULL;
	cred = NULL;
	reserved = false;
	jid = 0;
	fd = -1;
	AUDIT_ARG_FD(jfd);
	AUDIT_ARG_SOCKET(domain, type, protocol);
	SDT_PROBE4(jaildesc, , , socket__start, td->td_proc->p_pid,
	    jfd, domain, type);
	oflag = fflag = 0;
	if ((type & SOCK_CLOEXEC) != 0) {
		type &= ~SOCK_CLOEXEC;
		oflag |= O_CLOEXEC;
	}
	if ((type & SOCK_CLOFORK) != 0) {
		type &= ~SOCK_CLOFORK;
		oflag |= O_CLOFORK;
	}
	if ((type & SOCK_NONBLOCK) != 0) {
		type &= ~SOCK_NONBLOCK;
		fflag |= FNONBLOCK;
	}
	/* Look up the object first; check its type-specific authority below. */
	cap_rights_init(&rights);
	error = fget(td, jfd, &rights, &jfp);
	if (error != 0)
		goto out;
	isvnet = false;
#ifdef VIMAGE
	if (jfp->f_type == DTYPE_VNET) {
		isvnet = true;
		cap_rights_init(&rights, CAP_IOCTL);
		error = fdprop_reopen_snapshot(td->td_proc->p_fd, jfd, jfp,
		    &rights, &prop, &caps, &xcaps, &fdflags);
		if (error == 0)
			error = vnetdesc_get_prison(jfp, VNR_SOCKET, &pr);
	} else
#endif
	{
		cap_rights_init(&rights, CAP_JAIL_SOCKET);
		error = fdprop_reopen_snapshot(td->td_proc->p_fd, jfd, jfp,
		    &rights, &prop, &caps, &xcaps, &fdflags);
		if (error == 0)
			error = jaildesc_get_prison(jfp, &pr);
	}
	if (error != 0)
		goto out;
	jid = pr->pr_id;
	if (!filecaps_full(&xcaps))
		prop.fip_xfer_state = CAP_XFER_NONE;
	error = isvnet ? 0 : priv_check_cred(jfp->f_cred, PRIV_JAIL_ATTACH);
#ifdef MAC
	if (error == 0)
		error = mac_prison_check_attach(td->td_ucred, pr);
#endif
	if (error != 0)
		goto out;
	error = jail_socket_check_jail(pr, td, false);
	if (error != 0)
		goto out;
	if (domain != AF_INET && domain != AF_INET6 && domain != AF_NETLINK) {
		error = EAFNOSUPPORT;
		goto out;
	}
	/*
	 * The caller's own credential re-homed, as socket(2) would use it: it
	 * is never a descriptor mint credential (crdup() leaves
	 * CRED_FLAG_DESCMINT clear), whichever descriptor named the prison.
	 */
	cred = crdup(td->td_ucred);
	KASSERT((cred->cr_flags & CRED_FLAG_DESCMINT) == 0,
	    ("%s: jail_socket credential %p is marked", __func__, cred));
	oldpr = cred->cr_prison;
	prison_hold(pr);
	cred->cr_prison = pr;
	prison_free(oldpr);
#ifdef MAC
	error = mac_socket_check_create(cred, domain, type, protocol);
	if (error != 0)
		goto out;
#endif
	error = socreate_find_flags(domain, type, protocol, td,
	    SOCREATE_F_NOCAPMODE, &prp);
	if (error != 0)
		goto out;
	if (prison_check_af(cred, prp->pr_domain->dom_family) != 0) {
		error = EPROTONOSUPPORT;
		goto out;
	}
	error = fdroom(td, 1);
	if (error != 0)
		goto out;
	dq = DQRES_ATTACHED_TD(td);
	if (dq) {
		posted = SOCKET_DQ_PROTOCOL(prp, protocol);
		error = dqres_consult_socket(td, DQ_ROP_SOCKET, domain, type,
		    posted);
		if (error != 0)
			goto out;
		nprp = pffindproto(domain, type, protocol);
		if (nprp != prp || nprp->pr_type != type ||
		    SOCKET_DQ_PROTOCOL(nprp, protocol) != posted ||
		    prison_check_af(cred, nprp->pr_domain->dom_family) != 0) {
			error = EPROTONOSUPPORT;
			goto out;
		}
	}
#if defined(DEV_DQ) && defined(DQ_FAULT_INJECTION)
	dq_faultinj_jail_socket_park(1);
#endif
	error = jail_socket_check_jail(pr, td, true);
	if (error != 0)
		goto out;
	reserved = true;
	SDT_PROBE3(jaildesc, , , socket__reserved, td->td_proc->p_pid,
	    jfd, jid);
#if defined(DEV_DQ) && defined(DQ_FAULT_INJECTION)
	dq_faultinj_jail_socket_park(2);
#endif
	error = falloc_noinstall(td, &fp);
	if (error != 0)
		goto out;
	oldcred = td->td_ucred;
	td->td_ucred = cred;
	error = socreate_proto_fib(prp, domain, &so, type, protocol, cred, td,
	    RT_DEFAULT_FIB, 0);
	td->td_ucred = oldcred;
	if (error != 0)
		goto out;
	crfree(fp->f_cred);
	fp->f_cred = crhold(cred);
	finit(fp, FREAD | FWRITE | fflag, DTYPE_SOCKET, so, &socketops);
	if ((fflag & FNONBLOCK) != 0)
		(void)fo_ioctl(fp, FIONBIO, &fflag, cred, td);
	error = finstall_refed_prop(td, fp, &fd, oflag, NULL, &prop);
	if (error == 0) {
		fp = NULL;
		td->td_retval[0] = fd;
	}
out:
	if (fp != NULL)
		fdrop(fp, td);
	if (reserved)
		prison_proc_free(pr);
	if (cred != NULL)
		crfree(cred);
	if (pr != NULL)
		prison_free(pr);
	if (jfp != NULL)
		fdrop(jfp, td);
	filecaps_free(&caps);
	filecaps_free(&xcaps);
	SDT_PROBE6(jaildesc, , , socket__done, td->td_proc->p_pid,
	    jfd, jid, domain, error == 0 ? fd : -1, error);
	return (error);
}

int
sys_jail_socket(struct thread *td, struct jail_socket_args *uap)
{

	return (kern_jail_socket(td, uap->jfd, uap->domain, uap->type,
	    uap->protocol));
}

int
sys_bind(struct thread *td, struct bind_args *uap)
{
	struct sockaddr *sa;
	int error;

	error = getsockaddr(&sa, uap->name, uap->namelen);
	if (error == 0) {
		error = kern_bindat(td, AT_FDCWD, uap->s, sa);
		free(sa, M_SONAME);
	}
	return (error);
}

int
kern_bindat(struct thread *td, int dirfd, int fd, struct sockaddr *sa)
{
	struct dq_intent dqi;
	struct socket *so;
	struct file *fp;
	int error;
	bool dq;

	if (dirfd == AT_FDCWD) {
		if (CAP_TRACING(td))
			ktrcapfail(CAPFAIL_NAMEI, "AT_FDCWD");
		if (IN_CAPABILITY_MODE(td))
			return (ECAPMODE);
	}

	AUDIT_ARG_FD(fd);
	AUDIT_ARG_SOCKADDR(td, dirfd, sa);
	/* An AF_UNIX name of an attached process (design 11, BIND). */
	error = dqres_consult_sun(td, &dqi, DQ_ROP_BIND, dirfd, sa, &dq);
	if (error != 0)
		return (error);
	error = getsock(td, fd, &cap_bind_rights, &fp);
	if (error != 0) {
		if (dq)
			dq_intent_leave(td, &dqi);
		return (error);
	}
	so = fp->f_data;
#ifdef KTRACE
	if (KTRPOINT(td, KTR_STRUCT))
		ktrsockaddr(sa);
#endif
#ifdef MAC
	error = mac_socket_check_bind(td->td_ucred, so, sa);
	if (error != 0)
		goto done;
#endif
	if (dirfd == AT_FDCWD)
		error = sobind(so, sa, td);
	else
		error = sobindat(dirfd, so, sa, td);
#ifdef MAC
done:
#endif
	if (dq)
		dq_intent_leave(td, &dqi);
	fdrop(fp, td);
	return (error);
}

int
sys_bindat(struct thread *td, struct bindat_args *uap)
{
	struct sockaddr *sa;
	int error;

	error = getsockaddr(&sa, uap->name, uap->namelen);
	if (error == 0) {
		error = kern_bindat(td, uap->fd, uap->s, sa);
		free(sa, M_SONAME);
	}
	return (error);
}

int
sys_listen(struct thread *td, struct listen_args *uap)
{

	return (kern_listen(td, uap->s, uap->backlog));
}

int
kern_listen(struct thread *td, int s, int backlog)
{
	struct socket *so;
	struct file *fp;
	int error;

	AUDIT_ARG_FD(s);
	error = getsock(td, s, &cap_listen_rights, &fp);
	if (error == 0) {
		so = fp->f_data;
#ifdef MAC
		error = mac_socket_check_listen(td->td_ucred, so);
		if (error == 0)
#endif
			error = solisten(so, backlog, td);
		fdrop(fp, td);
	}
	return (error);
}

/*
 * accept1()
 */
static int
accept1(struct thread *td, int s, struct sockaddr *uname, socklen_t *anamelen,
    int flags)
{
	struct sockaddr_storage ss = { .ss_len = sizeof(ss) };
	socklen_t addrlen;
	struct file *fp;
	int error;

	if (uname != NULL) {
		error = copyin(anamelen, &addrlen, sizeof(addrlen));
		if (error != 0)
			return (error);
	}

	error = kern_accept4(td, s, (struct sockaddr *)&ss, flags, &fp);

	if (error != 0)
		return (error);

#ifdef COMPAT_OLDSOCK
	if (SV_PROC_FLAG(td->td_proc, SV_AOUT) &&
	    (flags & ACCEPT4_COMPAT) != 0)
		((struct osockaddr *)&ss)->sa_family = ss.ss_family;
#endif
	if (uname != NULL) {
		addrlen = min(ss.ss_len, addrlen);
		error = copyout(&ss, uname, addrlen);
		if (error == 0) {
			addrlen = ss.ss_len;
			error = copyout(&addrlen, anamelen, sizeof(addrlen));
		}
	}
	if (error != 0)
		fdclose(td, fp, td->td_retval[0]);
	fdrop(fp, td);

	return (error);
}

int
kern_accept(struct thread *td, int s, struct sockaddr *sa, struct file **fp)
{
	return (kern_accept4(td, s, sa, ACCEPT4_INHERIT, fp));
}

int
kern_accept4(struct thread *td, int s, struct sockaddr *sa, int flags,
    struct file **fp)
{
	struct file *headfp, *nfp = NULL;
	struct socket *head, *so;
	struct filecaps fcaps;
	u_int fflag;
	pid_t pgid;
	int error, fd, tmp;

	AUDIT_ARG_FD(s);
	error = getsock_cap(td, s, &cap_accept_rights,
	    &headfp, &fcaps);
	if (error != 0)
		return (error);
	fflag = atomic_load_int(&headfp->f_flag);
	head = headfp->f_data;
	if (!SOLISTENING(head)) {
		error = EINVAL;
		goto done;
	}
#ifdef MAC
	error = mac_socket_check_accept(td->td_ucred, head);
	if (error != 0)
		goto done;
#endif
	error = falloc_caps(td, &nfp, &fd,
	    ((flags & SOCK_CLOEXEC) != 0 ? O_CLOEXEC : 0) |
	    ((flags & SOCK_CLOFORK) != 0 ? O_CLOFORK : 0), &fcaps);
	if (error != 0)
		goto done;
	SOCK_LOCK(head);
	if (!SOLISTENING(head)) {
		SOCK_UNLOCK(head);
		error = EINVAL;
		goto noconnection;
	}

	error = solisten_dequeue(head, &so, flags);
	if (error != 0)
		goto noconnection;

	/* An extra reference on `nfp' has been held for us by falloc(). */
	td->td_retval[0] = fd;

	/* Connection has been removed from the listen queue. */
	KNOTE_UNLOCKED(&head->so_rdsel.si_note, 0);

	if (flags & ACCEPT4_INHERIT) {
		pgid = fgetown(&head->so_sigio);
		if (pgid != 0)
			fsetown(pgid, &so->so_sigio);
	} else {
		fflag &= ~(FNONBLOCK | FASYNC);
		if (flags & SOCK_NONBLOCK)
			fflag |= FNONBLOCK;
	}

	finit(nfp, fflag, DTYPE_SOCKET, so, &socketops);
	/* Sync socket nonblocking/async state with file flags */
	tmp = fflag & FNONBLOCK;
	(void) fo_ioctl(nfp, FIONBIO, &tmp, td->td_ucred, td);
	tmp = fflag & FASYNC;
	(void) fo_ioctl(nfp, FIOASYNC, &tmp, td->td_ucred, td);

	if ((error = soaccept(so, sa)) == 0) {
		AUDIT_ARG_SOCKADDR(td, AT_FDCWD, sa);
#ifdef KTRACE
		if (KTRPOINT(td, KTR_STRUCT))
			ktrsockaddr(sa);
#endif
	}
noconnection:
	/*
	 * close the new descriptor, assuming someone hasn't ripped it
	 * out from under us.
	 */
	if (error != 0)
		fdclose(td, nfp, fd);

	/*
	 * Release explicitly held references before returning.  We return
	 * a reference on nfp to the caller on success if they request it.
	 */
done:
	if (nfp == NULL)
		filecaps_free(&fcaps);
	if (fp != NULL) {
		if (error == 0) {
			*fp = nfp;
			nfp = NULL;
		} else
			*fp = NULL;
	}
	if (nfp != NULL)
		fdrop(nfp, td);
	fdrop(headfp, td);
	return (error);
}

int
sys_accept(struct thread *td, struct accept_args *uap)
{

	return (accept1(td, uap->s, uap->name, uap->anamelen, ACCEPT4_INHERIT));
}

int
sys_accept4(struct thread *td, struct accept4_args *uap)
{

	if ((uap->flags & ~(SOCK_CLOEXEC | SOCK_CLOFORK | SOCK_NONBLOCK)) != 0)
		return (EINVAL);

	return (accept1(td, uap->s, uap->name, uap->anamelen, uap->flags));
}

#ifdef COMPAT_OLDSOCK
int
oaccept(struct thread *td, struct oaccept_args *uap)
{

	return (accept1(td, uap->s, uap->name, uap->anamelen,
	    ACCEPT4_INHERIT | ACCEPT4_COMPAT));
}
#endif /* COMPAT_OLDSOCK */

int
sys_connect(struct thread *td, struct connect_args *uap)
{
	struct sockaddr *sa;
	int error;

	error = getsockaddr(&sa, uap->name, uap->namelen);
	if (error == 0) {
		error = kern_connectat(td, AT_FDCWD, uap->s, sa);
		free(sa, M_SONAME);
	}
	return (error);
}

int
kern_connectat(struct thread *td, int dirfd, int fd, struct sockaddr *sa)
{
	struct dq_intent dqi;
	struct socket *so;
	struct file *fp;
	int error;
	bool dq;

	if (dirfd == AT_FDCWD) {
		if (CAP_TRACING(td))
			ktrcapfail(CAPFAIL_NAMEI, "AT_FDCWD");
		if (IN_CAPABILITY_MODE(td))
			return (ECAPMODE);
	}

	AUDIT_ARG_FD(fd);
	AUDIT_ARG_SOCKADDR(td, dirfd, sa);
	/* An AF_UNIX name of an attached process (design 11, CONNECT). */
	error = dqres_consult_sun(td, &dqi, DQ_ROP_CONNECT, dirfd, sa, &dq);
	if (error != 0)
		return (error);
	error = getsock(td, fd, &cap_connect_rights, &fp);
	if (error != 0) {
		if (dq)
			dq_intent_leave(td, &dqi);
		return (error);
	}
	so = fp->f_data;
	if (so->so_state & SS_ISCONNECTING) {
		error = EALREADY;
		goto done1;
	}
#ifdef KTRACE
	if (KTRPOINT(td, KTR_STRUCT))
		ktrsockaddr(sa);
#endif
#ifdef MAC
	error = mac_socket_check_connect(td->td_ucred, so, sa);
	if (error != 0)
		goto bad;
#endif
	error = soconnectat(dirfd, so, sa, td);
	if (dq) {
		/* The protocol's lookup has run. */
		dq_intent_leave(td, &dqi);
		dq = false;
	}
	if (error != 0)
		goto bad;
	if ((so->so_state & SS_NBIO) && (so->so_state & SS_ISCONNECTING)) {
		error = EINPROGRESS;
		goto done1;
	}
	SOCK_LOCK(so);
	while ((so->so_state & SS_ISCONNECTING) && so->so_error == 0) {
		error = msleep(&so->so_timeo, &so->so_lock, PSOCK | PCATCH,
		    "connec", 0);
		if (error != 0)
			break;
	}
	if (error == 0) {
		error = so->so_error;
		so->so_error = 0;
	}
	SOCK_UNLOCK(so);
bad:
	if (error == ERESTART)
		error = EINTR;
done1:
	if (dq)
		dq_intent_leave(td, &dqi);
	fdrop(fp, td);
	return (error);
}

int
sys_connectat(struct thread *td, struct connectat_args *uap)
{
	struct sockaddr *sa;
	int error;

	error = getsockaddr(&sa, uap->name, uap->namelen);
	if (error == 0) {
		error = kern_connectat(td, uap->fd, uap->s, sa);
		free(sa, M_SONAME);
	}
	return (error);
}

int
kern_socketpair(struct thread *td, int domain, int type, int protocol,
    int *rsv)
{
	struct protosw *prp;
	struct file *fp1, *fp2;
	struct socket *so1, *so2;
	int fd, error, oflag, fflag;

	AUDIT_ARG_SOCKET(domain, type, protocol);

	oflag = 0;
	fflag = 0;
	if ((type & SOCK_CLOEXEC) != 0) {
		type &= ~SOCK_CLOEXEC;
		oflag |= O_CLOEXEC;
	}
	if ((type & SOCK_CLOFORK) != 0) {
		type &= ~SOCK_CLOFORK;
		oflag |= O_CLOFORK;
	}
	if ((type & SOCK_NONBLOCK) != 0) {
		type &= ~SOCK_NONBLOCK;
		fflag |= FNONBLOCK;
	}
#ifdef MAC
	/* We might want to have a separate check for socket pairs. */
	error = mac_socket_check_create(td->td_ucred, domain, type,
	    protocol);
	if (error != 0)
		return (error);
#endif
	/*
	 * Attached (D155): socreate's checks, room for both descriptors, one
	 * consultation for the pair, then the sockets; upstream's order of
	 * errors (socreate before falloc) is kept.
	 */
	if (DQRES_ATTACHED_TD(td)) {
		error = socket_dq_find(td, domain, type, protocol, 2, &prp);
		if (error == 0)
			error = dqres_consult_socket(td, DQ_ROP_SOCKETPAIR,
			    domain, type, SOCKET_DQ_PROTOCOL(prp, protocol));
		if (error == 0)
			error = socket_dq_refind(td, domain, type, protocol, prp,
			    SOCKET_DQ_PROTOCOL(prp, protocol));
		if (error != 0)
			return (error);
		error = socreate_proto(prp, domain, &so1, type, protocol,
		    td->td_ucred, td);
		if (error != 0)
			return (error);
#ifdef KTRACE
		/* Upstream's second socreate records its own capfail. */
		if ((prp->pr_flags & PR_CAPATTACH) == 0 && CAP_TRACING(td))
			ktrcapfail(CAPFAIL_PROTO, &protocol);
#endif
		error = socreate_proto(prp, domain, &so2, type, protocol,
		    td->td_ucred, td);
		if (error != 0)
			goto free1;
	} else {
		error = socreate(domain, &so1, type, protocol, td->td_ucred,
		    td);
		if (error != 0)
			return (error);
		error = socreate(domain, &so2, type, protocol, td->td_ucred,
		    td);
		if (error != 0)
			goto free1;
	}
	/* On success extra reference to `fp1' and 'fp2' is set by falloc. */
	error = falloc(td, &fp1, &fd, oflag);
	if (error != 0)
		goto free2;
	rsv[0] = fd;
	fp1->f_data = so1;	/* so1 already has ref count */
	error = falloc(td, &fp2, &fd, oflag);
	if (error != 0)
		goto free3;
	fp2->f_data = so2;	/* so2 already has ref count */
	rsv[1] = fd;
	error = soconnect2(so1, so2);
	if (error != 0)
		goto free4;
	if (type == SOCK_DGRAM) {
		/*
		 * Datagram socket connection is asymmetric.
		 */
		 error = soconnect2(so2, so1);
		 if (error != 0)
			goto free4;
	}
	if (domain == AF_UNIX) {
		struct unpcb *unp, *unp2;
		unp = sotounpcb(so1);
		unp2 = sotounpcb(so2);
		/* 
		 * No need to lock the unps, because the sockets are brand-new.
		 * No other threads can be using them yet
		 */
		unp_copy_peercred(td, unp, unp2, unp);
	}
	finit(fp1, FREAD | FWRITE | fflag, DTYPE_SOCKET, fp1->f_data,
	    &socketops);
	finit(fp2, FREAD | FWRITE | fflag, DTYPE_SOCKET, fp2->f_data,
	    &socketops);
	if ((fflag & FNONBLOCK) != 0) {
		(void) fo_ioctl(fp1, FIONBIO, &fflag, td->td_ucred, td);
		(void) fo_ioctl(fp2, FIONBIO, &fflag, td->td_ucred, td);
	}
	fdrop(fp1, td);
	fdrop(fp2, td);
	return (0);
free4:
	fdclose(td, fp2, rsv[1]);
	fdrop(fp2, td);
free3:
	fdclose(td, fp1, rsv[0]);
	fdrop(fp1, td);
free2:
	if (so2 != NULL)
		(void)soclose(so2);
free1:
	if (so1 != NULL)
		(void)soclose(so1);
	return (error);
}

int
sys_socketpair(struct thread *td, struct socketpair_args *uap)
{
	int error, sv[2];

	error = kern_socketpair(td, uap->domain, uap->type,
	    uap->protocol, sv);
	if (error != 0)
		return (error);
	error = copyout(sv, uap->rsv, 2 * sizeof(int));
	if (error != 0) {
		(void)kern_close(td, sv[0]);
		(void)kern_close(td, sv[1]);
	}
	return (error);
}

static int
sendit(struct thread *td, int s, struct msghdr *mp, int flags)
{
	struct mbuf *control;
	struct sockaddr *to;
	int error;

	if (mp->msg_name != NULL) {
		error = getsockaddr(&to, mp->msg_name, mp->msg_namelen);
		if (error != 0) {
			to = NULL;
			goto bad;
		}
		mp->msg_name = to;
		if (CAP_TRACING(td))
			ktrcapfail(CAPFAIL_SOCKADDR, mp->msg_name);
		if (IN_CAPABILITY_MODE(td)) {
			error = ECAPMODE;
			goto bad;
		}
	} else {
		to = NULL;
	}

	if (mp->msg_control) {
		if (mp->msg_controllen < sizeof(struct cmsghdr)
#ifdef COMPAT_OLDSOCK
		    && (mp->msg_flags != MSG_COMPAT ||
		    !SV_PROC_FLAG(td->td_proc, SV_AOUT))
#endif
		) {
			error = EINVAL;
			goto bad;
		}
		error = sockargs(&control, mp->msg_control,
		    mp->msg_controllen, MT_CONTROL);
		if (error != 0)
			goto bad;
#ifdef COMPAT_OLDSOCK
		if (mp->msg_flags == MSG_COMPAT &&
		    SV_PROC_FLAG(td->td_proc, SV_AOUT)) {
			struct cmsghdr *cm;

			M_PREPEND(control, sizeof(*cm), M_WAITOK);
			cm = mtod(control, struct cmsghdr *);
			cm->cmsg_len = control->m_len;
			cm->cmsg_level = SOL_SOCKET;
			cm->cmsg_type = SCM_RIGHTS;
		}
#endif
	} else {
		control = NULL;
	}

	error = kern_sendit(td, s, mp, flags, control, UIO_USERSPACE);

bad:
	free(to, M_SONAME);
	return (error);
}

int
kern_sendit(struct thread *td, int s, struct msghdr *mp, int flags,
    struct mbuf *control, enum uio_seg segflg)
{
	struct file *fp;
	struct uio auio;
	struct iovec *iov;
	struct socket *so;
	struct dq_intent dqi;
	const cap_rights_t *rights;
#ifdef KTRACE
	struct uio *ktruio = NULL;
#endif
	ssize_t len;
	int i, error;
	bool dq;

	AUDIT_ARG_FD(s);
	rights = &cap_send_rights;
	if (mp->msg_name != NULL) {
		AUDIT_ARG_SOCKADDR(td, AT_FDCWD, mp->msg_name);
		rights = &cap_send_connect_rights;
	}
	/*
	 * A datagram send to an AF_UNIX name connects to it implicitly:
	 * consulted here, before SOCK_IO_SEND_LOCK is taken, so the wait
	 * holds no lock (expected count 0); the protocol's lookup under that
	 * lock is only checked against the content slot.  Capability mode
	 * refuses the AT_FDCWD lookup later, without an event.
	 */
	dq = false;
	if (mp->msg_name != NULL && !IN_CAPABILITY_MODE(td)) {
		error = dqres_consult_sun(td, &dqi, DQ_ROP_CONNECT, AT_FDCWD,
		    mp->msg_name, &dq);
		if (error != 0) {
			m_freem(control);
			return (error);
		}
	}
	error = getsock(td, s, rights, &fp);
	if (error != 0) {
		if (dq)
			dq_intent_leave(td, &dqi);
		m_freem(control);
		return (error);
	}
	so = (struct socket *)fp->f_data;
#ifdef KTRACE
	if (mp->msg_name != NULL && KTRPOINT(td, KTR_STRUCT))
		ktrsockaddr(mp->msg_name);
#endif
#ifdef MAC
	if (mp->msg_name != NULL) {
		error = mac_socket_check_connect(td->td_ucred, so,
		    mp->msg_name);
		if (error != 0) {
			m_freem(control);
			goto bad;
		}
	}
	error = mac_socket_check_send(td->td_ucred, so);
	if (error != 0) {
		m_freem(control);
		goto bad;
	}
#endif

	auio.uio_iov = mp->msg_iov;
	auio.uio_iovcnt = mp->msg_iovlen;
	auio.uio_segflg = segflg;
	auio.uio_rw = UIO_WRITE;
	auio.uio_td = td;
	auio.uio_offset = 0;			/* XXX */
	auio.uio_resid = 0;
	iov = mp->msg_iov;
	for (i = 0; i < mp->msg_iovlen; i++, iov++) {
		if ((auio.uio_resid += iov->iov_len) < 0) {
			error = EINVAL;
			m_freem(control);
			goto bad;
		}
	}
#ifdef KTRACE
	if (KTRPOINT(td, KTR_GENIO))
		ktruio = cloneuio(&auio);
#endif
	len = auio.uio_resid;
	error = sousrsend(so, mp->msg_name, &auio, control, flags, NULL);
	if (error == 0)
		td->td_retval[0] = len - auio.uio_resid;
#ifdef KTRACE
	if (ktruio != NULL) {
		if (error == 0)
			ktruio->uio_resid = td->td_retval[0];
		ktrgenio(s, UIO_WRITE, ktruio, error);
	}
#endif
bad:
	if (dq)
		dq_intent_leave(td, &dqi);
	fdrop(fp, td);
	return (error);
}

int
sys_sendto(struct thread *td, struct sendto_args *uap)
{
	struct msghdr msg;
	struct iovec aiov;

	msg.msg_name = __DECONST(void *, uap->to);
	msg.msg_namelen = uap->tolen;
	msg.msg_iov = &aiov;
	msg.msg_iovlen = 1;
	msg.msg_control = 0;
#ifdef COMPAT_OLDSOCK
	if (SV_PROC_FLAG(td->td_proc, SV_AOUT))
		msg.msg_flags = 0;
#endif
	aiov.iov_base = __DECONST(void *, uap->buf);
	aiov.iov_len = uap->len;
	return (sendit(td, uap->s, &msg, uap->flags));
}

#ifdef COMPAT_OLDSOCK
int
osend(struct thread *td, struct osend_args *uap)
{
	struct msghdr msg;
	struct iovec aiov;

	msg.msg_name = 0;
	msg.msg_namelen = 0;
	msg.msg_iov = &aiov;
	msg.msg_iovlen = 1;
	aiov.iov_base = __DECONST(void *, uap->buf);
	aiov.iov_len = uap->len;
	msg.msg_control = 0;
	msg.msg_flags = 0;
	return (sendit(td, uap->s, &msg, uap->flags));
}

int
osendmsg(struct thread *td, struct osendmsg_args *uap)
{
	struct msghdr msg;
	struct iovec *iov;
	int error;

	error = copyin(uap->msg, &msg, sizeof (struct omsghdr));
	if (error != 0)
		return (error);
	error = copyiniov(msg.msg_iov, msg.msg_iovlen, &iov, EMSGSIZE);
	if (error != 0)
		return (error);
	msg.msg_iov = iov;
	msg.msg_flags = MSG_COMPAT;
	error = sendit(td, uap->s, &msg, uap->flags);
	free(iov, M_IOV);
	return (error);
}
#endif

int
sys_sendmsg(struct thread *td, struct sendmsg_args *uap)
{
	struct msghdr msg;
	struct iovec *iov;
	int error;

	error = copyin(uap->msg, &msg, sizeof (msg));
	if (error != 0)
		return (error);
	error = copyiniov(msg.msg_iov, msg.msg_iovlen, &iov, EMSGSIZE);
	if (error != 0)
		return (error);
	msg.msg_iov = iov;
#ifdef COMPAT_OLDSOCK
	if (SV_PROC_FLAG(td->td_proc, SV_AOUT))
		msg.msg_flags = 0;
#endif
	error = sendit(td, uap->s, &msg, uap->flags);
	free(iov, M_IOV);
	return (error);
}

int
kern_recvit(struct thread *td, int s, struct msghdr *mp, enum uio_seg fromseg,
    struct mbuf **controlp)
{
	struct uio auio;
	struct iovec *iov;
	struct mbuf *control, *m;
	caddr_t ctlbuf;
	struct file *fp;
	struct socket *so;
	struct sockaddr *fromsa = NULL;
#ifdef KTRACE
	struct uio *ktruio = NULL;
#endif
	ssize_t len;
	int error, i;

	if (controlp != NULL)
		*controlp = NULL;

	AUDIT_ARG_FD(s);
	error = getsock(td, s, &cap_recv_rights, &fp);
	if (error != 0)
		return (error);
	so = fp->f_data;
#ifdef MAC
	error = mac_socket_check_receive(td->td_ucred, so);
	if (error != 0) {
		fdrop(fp, td);
		return (error);
	}
#endif

	auio.uio_iov = mp->msg_iov;
	auio.uio_iovcnt = mp->msg_iovlen;
	auio.uio_segflg = UIO_USERSPACE;
	auio.uio_rw = UIO_READ;
	auio.uio_td = td;
	auio.uio_offset = 0;			/* XXX */
	auio.uio_resid = 0;
	iov = mp->msg_iov;
	for (i = 0; i < mp->msg_iovlen; i++, iov++) {
		if ((auio.uio_resid += iov->iov_len) < 0) {
			fdrop(fp, td);
			return (EINVAL);
		}
	}
#ifdef KTRACE
	if (KTRPOINT(td, KTR_GENIO))
		ktruio = cloneuio(&auio);
#endif
	control = NULL;
	len = auio.uio_resid;
	error = soreceive(so, &fromsa, &auio, NULL,
	    (mp->msg_control || controlp) ? &control : NULL,
	    &mp->msg_flags);
	if (error != 0) {
		if (auio.uio_resid != len && (error == ERESTART ||
		    error == EINTR || error == EWOULDBLOCK))
			error = 0;
	}
	if (fromsa != NULL)
		AUDIT_ARG_SOCKADDR(td, AT_FDCWD, fromsa);
#ifdef KTRACE
	if (ktruio != NULL) {
		/* MSG_TRUNC can trigger underflow of uio_resid. */
		ktruio->uio_resid = MIN(len - auio.uio_resid, len);
		ktrgenio(s, UIO_READ, ktruio, error);
	}
#endif
	if (error != 0)
		goto out;
	td->td_retval[0] = len - auio.uio_resid;
	if (mp->msg_name) {
		len = mp->msg_namelen;
		if (len <= 0 || fromsa == NULL)
			len = 0;
		else {
			/* save sa_len before it is destroyed by MSG_COMPAT */
			len = MIN(len, fromsa->sa_len);
#ifdef COMPAT_OLDSOCK
			if ((mp->msg_flags & MSG_COMPAT) != 0 &&
			    SV_PROC_FLAG(td->td_proc, SV_AOUT))
				((struct osockaddr *)fromsa)->sa_family =
				    fromsa->sa_family;
#endif
			if (fromseg == UIO_USERSPACE) {
				error = copyout(fromsa, mp->msg_name,
				    (unsigned)len);
				if (error != 0)
					goto out;
			} else
				bcopy(fromsa, mp->msg_name, len);
		}
		mp->msg_namelen = len;
	}
	if (mp->msg_control && controlp == NULL) {
#ifdef COMPAT_OLDSOCK
		/*
		 * We assume that old recvmsg calls won't receive access
		 * rights and other control info, esp. as control info
		 * is always optional and those options didn't exist in 4.3.
		 * If we receive rights, trim the cmsghdr; anything else
		 * is tossed.
		 */
		if (control && (mp->msg_flags & MSG_COMPAT) != 0 &&
		    SV_PROC_FLAG(td->td_proc, SV_AOUT)) {
			if (mtod(control, struct cmsghdr *)->cmsg_level !=
			    SOL_SOCKET ||
			    mtod(control, struct cmsghdr *)->cmsg_type !=
			    SCM_RIGHTS) {
				mp->msg_controllen = 0;
				goto out;
			}
			control->m_len -= sizeof (struct cmsghdr);
			control->m_data += sizeof (struct cmsghdr);
		}
#endif
		ctlbuf = mp->msg_control;
		len = mp->msg_controllen;
		mp->msg_controllen = 0;
		for (m = control; m != NULL && len >= m->m_len; m = m->m_next) {
			if ((error = copyout(mtod(m, caddr_t), ctlbuf,
			    m->m_len)) != 0)
				goto out;

			ctlbuf += m->m_len;
			len -= m->m_len;
			mp->msg_controllen += m->m_len;
		}
		if (m != NULL) {
			mp->msg_flags |= MSG_CTRUNC;
			m_dispose_extcontrolm(m);
		}
	}
out:
	fdrop(fp, td);
#ifdef KTRACE
	if (fromsa && KTRPOINT(td, KTR_STRUCT))
		ktrsockaddr(fromsa);
#endif
	free(fromsa, M_SONAME);

	if (error == 0 && controlp != NULL)
		*controlp = control;
	else if (control != NULL) {
		if (error != 0)
			m_dispose_extcontrolm(control);
		m_freem(control);
	}

	return (error);
}

static int
recvit(struct thread *td, int s, struct msghdr *mp, void *namelenp)
{
	int error;

	error = kern_recvit(td, s, mp, UIO_USERSPACE, NULL);
	if (error != 0)
		return (error);
	if (namelenp != NULL) {
		error = copyout(&mp->msg_namelen, namelenp, sizeof (socklen_t));
#ifdef COMPAT_OLDSOCK
		if ((mp->msg_flags & MSG_COMPAT) != 0 &&
		    SV_PROC_FLAG(td->td_proc, SV_AOUT))
			error = 0;	/* old recvfrom didn't check */
#endif
	}
	return (error);
}

static int
kern_recvfrom(struct thread *td, int s, void *buf, size_t len, int flags,
    struct sockaddr *from, socklen_t *fromlenaddr)
{
	struct msghdr msg;
	struct iovec aiov;
	int error;

	if (fromlenaddr != NULL) {
		error = copyin(fromlenaddr, &msg.msg_namelen,
		    sizeof (msg.msg_namelen));
		if (error != 0)
			goto done2;
	} else {
		msg.msg_namelen = 0;
	}
	msg.msg_name = from;
	msg.msg_iov = &aiov;
	msg.msg_iovlen = 1;
	aiov.iov_base = buf;
	aiov.iov_len = len;
	msg.msg_control = 0;
	msg.msg_flags = flags;
	error = recvit(td, s, &msg, fromlenaddr);
done2:
	return (error);
}

int
sys_recvfrom(struct thread *td, struct recvfrom_args *uap)
{
	return (kern_recvfrom(td, uap->s, uap->buf, uap->len,
	    uap->flags, uap->from, uap->fromlenaddr));
}


#ifdef COMPAT_OLDSOCK
int
orecvfrom(struct thread *td, struct orecvfrom_args *uap)
{
	return (kern_recvfrom(td, uap->s, uap->buf, uap->len,
	    uap->flags | MSG_COMPAT, uap->from, uap->fromlenaddr));
}
#endif

#ifdef COMPAT_OLDSOCK
int
orecv(struct thread *td, struct orecv_args *uap)
{
	struct msghdr msg;
	struct iovec aiov;

	msg.msg_name = 0;
	msg.msg_namelen = 0;
	msg.msg_iov = &aiov;
	msg.msg_iovlen = 1;
	aiov.iov_base = uap->buf;
	aiov.iov_len = uap->len;
	msg.msg_control = 0;
	msg.msg_flags = uap->flags;
	return (recvit(td, uap->s, &msg, NULL));
}

/*
 * Old recvmsg.  This code takes advantage of the fact that the old msghdr
 * overlays the new one, missing only the flags, and with the (old) access
 * rights where the control fields are now.
 */
int
orecvmsg(struct thread *td, struct orecvmsg_args *uap)
{
	struct msghdr msg;
	struct iovec *iov;
	int error;

	error = copyin(uap->msg, &msg, sizeof (struct omsghdr));
	if (error != 0)
		return (error);
	error = copyiniov(msg.msg_iov, msg.msg_iovlen, &iov, EMSGSIZE);
	if (error != 0)
		return (error);
	msg.msg_flags = uap->flags | MSG_COMPAT;
	msg.msg_iov = iov;
	error = recvit(td, uap->s, &msg, &uap->msg->msg_namelen);
	if (msg.msg_controllen && error == 0)
		error = copyout(&msg.msg_controllen,
		    &uap->msg->msg_accrightslen, sizeof (int));
	free(iov, M_IOV);
	return (error);
}
#endif

int
sys_recvmsg(struct thread *td, struct recvmsg_args *uap)
{
	struct msghdr msg;
	struct iovec *uiov, *iov;
	int error;

	error = copyin(uap->msg, &msg, sizeof (msg));
	if (error != 0)
		return (error);
	error = copyiniov(msg.msg_iov, msg.msg_iovlen, &iov, EMSGSIZE);
	if (error != 0)
		return (error);
	msg.msg_flags = uap->flags;
#ifdef COMPAT_OLDSOCK
	if (SV_PROC_FLAG(td->td_proc, SV_AOUT))
		msg.msg_flags &= ~MSG_COMPAT;
#endif
	uiov = msg.msg_iov;
	msg.msg_iov = iov;
	error = recvit(td, uap->s, &msg, NULL);
	if (error == 0) {
		msg.msg_iov = uiov;
		error = copyout(&msg, uap->msg, sizeof(msg));
	}
	free(iov, M_IOV);
	return (error);
}

int
sys_shutdown(struct thread *td, struct shutdown_args *uap)
{

	return (kern_shutdown(td, uap->s, uap->how));
}

int
kern_shutdown(struct thread *td, int s, int how)
{
	struct socket *so;
	struct file *fp;
	int error;

	if (__predict_false(how < SHUT_RD || how > SHUT_RDWR))
		return (EINVAL);

	AUDIT_ARG_FD(s);
	error = getsock(td, s, &cap_shutdown_rights, &fp);
	if (error == 0) {
		so = fp->f_data;
		error = soshutdown(so, how);
		/*
		 * Previous versions did not return ENOTCONN, but 0 in
		 * case the socket was not connected. Some important
		 * programs like syslogd up to r279016, 2015-02-19,
		 * still depend on this behavior.
		 */
		if (error == ENOTCONN &&
		    td->td_proc->p_osrel < P_OSREL_SHUTDOWN_ENOTCONN)
			error = 0;
		fdrop(fp, td);
	}
	return (error);
}

int
sys_setsockopt(struct thread *td, struct setsockopt_args *uap)
{

	return (kern_setsockopt(td, uap->s, uap->level, uap->name,
	    uap->val, UIO_USERSPACE, uap->valsize));
}

int
kern_setsockopt(struct thread *td, int s, int level, int name,
    const void *val, enum uio_seg valseg, socklen_t valsize)
{
	struct socket *so;
	struct file *fp;
	struct filecaps fcaps;
	struct sockopt sopt;
	int error;

	if (val == NULL && valsize != 0)
		return (EFAULT);
	if ((int)valsize < 0)
		return (EINVAL);

	sopt.sopt_dir = SOPT_SET;
	sopt.sopt_level = level;
	sopt.sopt_name = name;
	sopt.sopt_val = __DECONST(void *, val);
	sopt.sopt_valsize = valsize;
	switch (valseg) {
	case UIO_USERSPACE:
		sopt.sopt_td = td;
		break;
	case UIO_SYSSPACE:
		sopt.sopt_td = NULL;
		break;
	default:
		panic("kern_setsockopt called with bad valseg");
	}

	AUDIT_ARG_FD(s);
	error = getsock_cap(td, s, &cap_setsockopt_rights, &fp,
	    &fcaps);
	if (error == 0) {
		sopt.sopt_rights = &fcaps.fc_rights;
		so = fp->f_data;
#ifdef MAC
		error = mac_socket_check_setsockopt(td->td_ucred, so, level,
		    name);
		if (error == 0)
#endif
		error = sosetopt(so, &sopt);
		fdrop(fp, td);
	}
	return(error);
}

int
sys_getsockopt(struct thread *td, struct getsockopt_args *uap)
{
	socklen_t valsize;
	int error;

	if (uap->val) {
		error = copyin(uap->avalsize, &valsize, sizeof (valsize));
		if (error != 0)
			return (error);
	}

	error = kern_getsockopt(td, uap->s, uap->level, uap->name,
	    uap->val, UIO_USERSPACE, &valsize);

	if (error == 0)
		error = copyout(&valsize, uap->avalsize, sizeof (valsize));
	return (error);
}

/*
 * Kernel version of getsockopt.
 * optval can be a userland or userspace. optlen is always a kernel pointer.
 */
int
kern_getsockopt(struct thread *td, int s, int level, int name, void *val,
    enum uio_seg valseg, socklen_t *valsize)
{
	struct socket *so;
	struct file *fp;
	struct filecaps fcaps;
	struct sockopt sopt;
	int error;

	if (val == NULL)
		*valsize = 0;
	if ((int)*valsize < 0)
		return (EINVAL);

	sopt.sopt_dir = SOPT_GET;
	sopt.sopt_level = level;
	sopt.sopt_name = name;
	sopt.sopt_val = val;
	sopt.sopt_valsize = (size_t)*valsize; /* checked non-negative above */
	switch (valseg) {
	case UIO_USERSPACE:
		sopt.sopt_td = td;
		break;
	case UIO_SYSSPACE:
		sopt.sopt_td = NULL;
		break;
	default:
		panic("kern_getsockopt called with bad valseg");
	}

	AUDIT_ARG_FD(s);
	error = getsock_cap(td, s, &cap_getsockopt_rights, &fp, &fcaps);
	if (error == 0) {
		sopt.sopt_rights = &fcaps.fc_rights;
		so = fp->f_data;
		error = sogetopt(so, &sopt);
		*valsize = sopt.sopt_valsize;
		fdrop(fp, td);
	}
	return (error);
}

static int
user_getsockname(struct thread *td, int fdes, struct sockaddr *asa,
    socklen_t *alen, bool compat)
{
	struct sockaddr_storage ss = { .ss_len = sizeof(ss) };
	socklen_t len;
	int error;

	error = copyin(alen, &len, sizeof(len));
	if (error != 0)
		return (error);

	error = kern_getsockname(td, fdes, (struct sockaddr *)&ss);
	if (error != 0)
		return (error);

#ifdef COMPAT_OLDSOCK
	if (compat && SV_PROC_FLAG(td->td_proc, SV_AOUT))
		((struct osockaddr *)&ss)->sa_family = ss.ss_family;
#endif
	len = min(ss.ss_len, len);
	error = copyout(&ss, asa, len);
	if (error == 0) {
		len = ss.ss_len;
		error = copyout(&len, alen, sizeof(len));
	}
	return (error);
}

int
kern_getsockname(struct thread *td, int fd, struct sockaddr *sa)
{
	struct socket *so;
	struct file *fp;
	int error;

	AUDIT_ARG_FD(fd);
	error = getsock(td, fd, &cap_getsockname_rights, &fp);
	if (error != 0)
		return (error);
	so = fp->f_data;
	error = sosockaddr(so, sa);
#ifdef KTRACE
	if (error == 0 && KTRPOINT(td, KTR_STRUCT))
		ktrsockaddr(sa);
#endif
	fdrop(fp, td);
	return (error);
}

int
sys_getsockname(struct thread *td, struct getsockname_args *uap)
{
	return (user_getsockname(td, uap->fdes, uap->asa, uap->alen, false));
}

#ifdef COMPAT_OLDSOCK
int
ogetsockname(struct thread *td, struct ogetsockname_args *uap)
{
	return (user_getsockname(td, uap->fdes, uap->asa, uap->alen, true));
}
#endif /* COMPAT_OLDSOCK */

static int
user_getpeername(struct thread *td, int fdes, struct sockaddr *asa,
    socklen_t *alen, bool compat)
{
	struct sockaddr_storage ss = { .ss_len = sizeof(ss) };
	socklen_t len;
	int error;

	error = copyin(alen, &len, sizeof (len));
	if (error != 0)
		return (error);

	error = kern_getpeername(td, fdes, (struct sockaddr *)&ss);
	if (error != 0)
		return (error);

#ifdef COMPAT_OLDSOCK
	if (compat && SV_PROC_FLAG(td->td_proc, SV_AOUT))
		((struct osockaddr *)&ss)->sa_family = ss.ss_family;
#endif
	len = min(ss.ss_len, len);
	error = copyout(&ss, asa, len);
	if (error == 0) {
		len = ss.ss_len;
		error = copyout(&len, alen, sizeof(len));
	}
	return (error);
}

int
kern_getpeername(struct thread *td, int fd, struct sockaddr *sa)
{
	struct socket *so;
	struct file *fp;
	int error;

	AUDIT_ARG_FD(fd);
	error = getsock(td, fd, &cap_getpeername_rights, &fp);
	if (error != 0)
		return (error);
	so = fp->f_data;
	if ((so->so_state & SS_ISCONNECTED) == 0) {
		error = ENOTCONN;
		goto done;
	}
	CURVNET_SET(so->so_vnet);
	error = sopeeraddr(so, sa);
	CURVNET_RESTORE();
#ifdef KTRACE
	if (error == 0 && KTRPOINT(td, KTR_STRUCT))
		ktrsockaddr(sa);
#endif
done:
	fdrop(fp, td);
	return (error);
}

int
sys_getpeername(struct thread *td, struct getpeername_args *uap)
{
	return (user_getpeername(td, uap->fdes, uap->asa, uap->alen, false));
}

#ifdef COMPAT_OLDSOCK
int
ogetpeername(struct thread *td, struct ogetpeername_args *uap)
{
	return (user_getpeername(td, uap->fdes, uap->asa, uap->alen, true));
}
#endif /* COMPAT_OLDSOCK */

static int
sockargs(struct mbuf **mp, char *buf, socklen_t buflen, int type)
{
	struct sockaddr *sa;
	struct mbuf *m;
	int error;

	if (buflen > MLEN) {
#ifdef COMPAT_OLDSOCK
		if (type == MT_SONAME && buflen <= 112 &&
		    SV_CURPROC_FLAG(SV_AOUT))
			buflen = MLEN;		/* unix domain compat. hack */
		else
#endif
			if (buflen > MCLBYTES)
				return (EMSGSIZE);
	}
	m = m_get2(buflen, M_WAITOK, type, 0);
	m->m_len = buflen;
	error = copyin(buf, mtod(m, void *), buflen);
	if (error != 0)
		(void) m_free(m);
	else {
		*mp = m;
		if (type == MT_SONAME) {
			sa = mtod(m, struct sockaddr *);

#if defined(COMPAT_OLDSOCK) && BYTE_ORDER != BIG_ENDIAN
			if (sa->sa_family == 0 && sa->sa_len < AF_MAX &&
			    SV_CURPROC_FLAG(SV_AOUT))
				sa->sa_family = sa->sa_len;
#endif
			sa->sa_len = buflen;
		}
	}
	return (error);
}

int
getsockaddr(struct sockaddr **namp, const struct sockaddr *uaddr, size_t len)
{
	struct sockaddr *sa;
	int error;

	if (len > SOCK_MAXADDRLEN)
		return (ENAMETOOLONG);
	if (len < offsetof(struct sockaddr, sa_data[0]))
		return (EINVAL);
	sa = malloc(len, M_SONAME, M_WAITOK);
	error = copyin(uaddr, sa, len);
	if (error != 0) {
		free(sa, M_SONAME);
	} else {
#if defined(COMPAT_OLDSOCK) && BYTE_ORDER != BIG_ENDIAN
		if (sa->sa_family == 0 && sa->sa_len < AF_MAX &&
		    SV_CURPROC_FLAG(SV_AOUT))
			sa->sa_family = sa->sa_len;
#endif
		sa->sa_len = len;
		*namp = sa;
	}
	return (error);
}

/*
 * Dispose of externalized rights from an SCM_RIGHTS message.  This function
 * should be used in error or truncation cases to avoid leaking file descriptors
 * into the recipient's (the current thread's) table.
 */
void
m_dispose_extcontrolm(struct mbuf *m)
{
	struct cmsghdr *cm;
	struct file *fp;
	struct thread *td;
	socklen_t clen, datalen;
	int error, fd, *fds, nfd;

	td = curthread;
	for (; m != NULL; m = m->m_next) {
		if (m->m_type != MT_EXTCONTROL)
			continue;
		cm = mtod(m, struct cmsghdr *);
		clen = m->m_len;
		while (clen > 0) {
			if (clen < sizeof(*cm))
				panic("%s: truncated mbuf %p", __func__, m);
			datalen = CMSG_SPACE(cm->cmsg_len - CMSG_SPACE(0));
			if (clen < datalen)
				panic("%s: truncated mbuf %p", __func__, m);

			if (cm->cmsg_level == SOL_SOCKET &&
			    cm->cmsg_type == SCM_RIGHTS) {
				fds = (int *)CMSG_DATA(cm);
				nfd = (cm->cmsg_len - CMSG_SPACE(0)) /
				    sizeof(int);

				while (nfd-- > 0) {
					fd = *fds++;
					error = fget(td, fd, &cap_no_rights,
					    &fp);
					if (error == 0) {
						fdclose(td, fp, fd);
						fdrop(fp, td);
					}
				}
			}
			clen -= datalen;
			cm = (struct cmsghdr *)((uint8_t *)cm + datalen);
		}
		m_chtype(m, MT_CONTROL);
	}
}
