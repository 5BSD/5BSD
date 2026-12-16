/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * libdq's overlay: the actor (confine-and-learning-mode.md 5.3.4).
 *
 * The actor runs with the session's credential, in the session's jail,
 * and holds nothing but what each call hands it.  It performs one *at
 * call on directories beneath upper and a single name, never following a
 * link (TO4), so the kernel decides the sticky rule, file flags,
 * permissions and the type checks exactly as it would for the program.
 * dq_overlay_actor_call() and dq_overlay_actor_serve() carry a mutation
 * over a SOCK_SEQPACKET socket, the descriptors by SCM_RIGHTS.
 */

#include <sys/param.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>

#include <sys/wait.h>

#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "libdq.h"

/* One name: a single component, never "." or "..". */
static bool
ovl_actor_name_ok(const char *name)
{

	return (name != NULL && name[0] != '\0' && strchr(name, '/') == NULL &&
	    strcmp(name, "..") != 0);
}

static int
ovl_actor_setattr(const struct dq_overlay_mut *m)
{
	const struct dq_setattr_body *sa = &m->m_setattr;
	struct timespec ts[2];
	struct stat st;
	const int fl = AT_SYMLINK_NOFOLLOW;

	if ((sa->dsa_mask & DQ_SETATTR_SIZE) != 0)
		return (EISDIR);	/* directories only come here */
	if ((sa->dsa_mask & (DQ_SETATTR_UID | DQ_SETATTR_GID)) != 0 &&
	    fchownat(m->m_dfd, m->m_name,
	    (sa->dsa_mask & DQ_SETATTR_UID) != 0 ? (uid_t)sa->dsa_uid :
	    (uid_t)-1, (sa->dsa_mask & DQ_SETATTR_GID) != 0 ?
	    (gid_t)sa->dsa_gid : (gid_t)-1, fl) != 0)
		return (errno);
	if ((sa->dsa_mask & DQ_SETATTR_MODE) != 0) {
		mode_t mode;

		if ((sa->dsa_mask & DQ_SETATTR_F_IMPLIED) != 0) {
			/* D195: clear the set-id bits of the mode as it is. */
			if (fstatat(m->m_dfd, m->m_name, &st, fl) != 0)
				return (errno);
			mode = st.st_mode & ALLPERMS & ~(S_ISUID | S_ISGID);
		} else
			mode = sa->dsa_mode & ALLPERMS;
		if (fchmodat(m->m_dfd, m->m_name, mode, fl) != 0)
			return (errno);
	}
	if ((sa->dsa_mask & (DQ_SETATTR_ATIME | DQ_SETATTR_MTIME)) != 0) {
		if ((sa->dsa_mask & DQ_SETATTR_F_UTIMES_NULL) != 0) {
			/* utimes(path, NULL): write access suffices. */
			if (utimensat(m->m_dfd, m->m_name, NULL, fl) != 0)
				return (errno);
		} else {
			ts[0].tv_sec = sa->dsa_atime.tv_sec;
			ts[0].tv_nsec = (sa->dsa_mask & DQ_SETATTR_ATIME) == 0 ?
			    UTIME_OMIT : (sa->dsa_mask &
			    DQ_SETATTR_ATIME_NOW) != 0 ? UTIME_NOW :
			    sa->dsa_atime.tv_nsec;
			ts[1].tv_sec = sa->dsa_mtime.tv_sec;
			ts[1].tv_nsec = (sa->dsa_mask & DQ_SETATTR_MTIME) == 0 ?
			    UTIME_OMIT : (sa->dsa_mask &
			    DQ_SETATTR_MTIME_NOW) != 0 ? UTIME_NOW :
			    sa->dsa_mtime.tv_nsec;
			if (utimensat(m->m_dfd, m->m_name, ts, fl) != 0)
				return (errno);
		}
	}
	/* Flags last: an immutable flag would refuse the rest. */
	if ((sa->dsa_mask & DQ_SETATTR_FLAGS) != 0 &&
	    chflagsat(m->m_dfd, m->m_name, sa->dsa_flags, fl) != 0)
		return (errno);
	return (0);
}

/*
 * The kernel's access verdict for the requester (5.3.3 step 1).  In a
 * root session a process may have taken another credential; the check
 * then runs in a child with it.
 */
static int
ovl_actor_access(const struct dq_overlay_mut *m)
{
	struct passwd *pw;
	gid_t *groups;
	int error, n, st;
	long ngmax;
	pid_t pid;

	if ((m->m_euid == geteuid() && m->m_egid == getegid()) ||
	    geteuid() != 0)
		return (faccessat(m->m_fd, "", m->m_access, AT_EMPTY_PATH |
		    AT_EACCESS) == 0 ? 0 : errno);
	pid = fork();
	if (pid < 0)
		return (errno);
	if (pid == 0) {
		ngmax = sysconf(_SC_NGROUPS_MAX) + 1;
		if ((groups = malloc((size_t)ngmax * sizeof(*groups))) == NULL)
			_exit(ENOMEM);
		n = (int)ngmax;
		pw = getpwuid(m->m_euid);
		if (pw == NULL || getgrouplist(pw->pw_name, m->m_egid, groups,
		    &n) != 0) {
			groups[0] = m->m_egid;
			n = 1;
		}
		if (setgroups(n, groups) != 0 || setgid(m->m_egid) != 0 ||
		    setuid(m->m_euid) != 0)
			_exit(EPERM);
		_exit(faccessat(m->m_fd, "", m->m_access, AT_EMPTY_PATH |
		    AT_EACCESS) == 0 ? 0 : errno);
	}
	while (waitpid(pid, &st, 0) < 0)
		if (errno != EINTR)
			return (errno);
	error = WIFEXITED(st) ? WEXITSTATUS(st) : EIO;
	return (error);
}

int
dq_overlay_actor_apply(const struct dq_overlay_mut *m)
{
	int r;

	if (m->m_op == DQ_OVERLAY_M_ACCESS)
		return (ovl_actor_access(m));
	if (!ovl_actor_name_ok(m->m_name) && !(m->m_op == DQ_ROP_SETATTR &&
	    m->m_name != NULL && strcmp(m->m_name, ".") == 0))
		return (EINVAL);
	if ((m->m_op == DQ_ROP_RENAME || m->m_op == DQ_ROP_LINK) &&
	    !ovl_actor_name_ok(m->m_name2))
		return (EINVAL);
	switch (m->m_op) {
	case DQ_ROP_MKDIR:
		r = mkdirat(m->m_dfd, m->m_name, m->m_mode & ALLPERMS);
		break;
	case DQ_ROP_MKNOD:
		r = mknodat(m->m_dfd, m->m_name, m->m_mode, m->m_dev);
		break;
	case DQ_ROP_MKFIFO:
		r = mkfifoat(m->m_dfd, m->m_name, m->m_mode & ALLPERMS);
		break;
	case DQ_ROP_SYMLINK:
		if (m->m_target == NULL)
			return (EINVAL);
		r = symlinkat(m->m_target, m->m_dfd, m->m_name);
		break;
	case DQ_ROP_UNLINK:
		r = unlinkat(m->m_dfd, m->m_name, 0);
		break;
	case DQ_ROP_RMDIR:
		r = unlinkat(m->m_dfd, m->m_name, AT_REMOVEDIR);
		break;
	case DQ_ROP_RENAME:
		r = renameat2(m->m_dfd, m->m_name, m->m_dfd2, m->m_name2,
		    m->m_flags);
		break;
	case DQ_ROP_LINK:
		r = linkat(m->m_dfd, m->m_name, m->m_dfd2, m->m_name2, 0);
		break;
	case DQ_ROP_SETATTR:
		return (ovl_actor_setattr(m));
	default:
		return (EINVAL);
	}
	return (r == 0 ? 0 : errno);
}

/*
 * The wire: a fixed header, the strings (each with its NUL: the names,
 * the symbolic link's target, the parents' paths below upper) and, for
 * the access check only, the lower node's descriptor; the reply is one
 * int32 errno.  Directories never travel as descriptors (libdq.h).
 */
struct ovl_actor_hdr {
	uint32_t	ah_op;
	uint32_t	ah_flags;
	uint32_t	ah_mode;
	int32_t		ah_access;
	uint64_t	ah_dev;
	uint32_t	ah_fd;		/* 1: the access check's node */
	uint32_t	ah_len[5];	/* name, name2, target, dpath, dpath2:
					   with the NUL; 0 for none */
	uint32_t	ah_euid;
	uint32_t	ah_egid;
	struct dq_setattr_body ah_setattr;
	uint64_t	ah_ph[2][3];	/* type, dev, ino */
};
#define	OVL_ACTOR_NSTR	5
#define	OVL_ACTOR_MAX	(sizeof(struct ovl_actor_hdr) +		\
	OVL_ACTOR_NSTR * PATH_MAX)

static size_t
ovl_actor_slen(const char *s)
{

	return (s == NULL ? 0 : strlen(s) + 1);
}

int
dq_overlay_actor_call(int sock, const struct dq_overlay_mut *m)
{
	const char *str[OVL_ACTOR_NSTR];
	struct ovl_actor_hdr h;
	struct msghdr msg;
	struct cmsghdr *cm;
	struct iovec iov[1 + OVL_ACTOR_NSTR];
	char cbuf[CMSG_SPACE(sizeof(int))];
	int i;
	int32_t reply;
	ssize_t n;

	memset(&h, 0, sizeof(h));
	h.ah_op = m->m_op;
	h.ah_flags = m->m_flags;
	h.ah_mode = m->m_mode;
	h.ah_access = m->m_access;
	h.ah_dev = (uint64_t)m->m_dev;
	h.ah_euid = m->m_euid;
	h.ah_egid = m->m_egid;
	h.ah_setattr = m->m_setattr;
	for (i = 0; i < 2; i++) {
		h.ah_ph[i][0] = m->m_placeholders[i].p_type;
		h.ah_ph[i][1] = (uint64_t)m->m_placeholders[i].p_dev;
		h.ah_ph[i][2] = (uint64_t)m->m_placeholders[i].p_ino;
	}
	str[0] = m->m_name;
	str[1] = m->m_name2;
	str[2] = m->m_target;
	str[3] = m->m_dpath;
	str[4] = m->m_dpath2;
	iov[0].iov_base = &h;
	iov[0].iov_len = sizeof(h);
	for (i = 0; i < OVL_ACTOR_NSTR; i++) {
		h.ah_len[i] = (uint32_t)ovl_actor_slen(str[i]);
		if (h.ah_len[i] > PATH_MAX)
			return (ENAMETOOLONG);
		iov[1 + i].iov_base = __DECONST(char *, str[i]);
		iov[1 + i].iov_len = h.ah_len[i];
	}
	memset(&msg, 0, sizeof(msg));
	msg.msg_iov = iov;
	msg.msg_iovlen = 1 + OVL_ACTOR_NSTR;
	if (m->m_op == DQ_OVERLAY_M_ACCESS && m->m_fd >= 0) {
		h.ah_fd = 1;
		memset(cbuf, 0, sizeof(cbuf));
		msg.msg_control = cbuf;
		msg.msg_controllen = sizeof(cbuf);
		cm = CMSG_FIRSTHDR(&msg);
		cm->cmsg_level = SOL_SOCKET;
		cm->cmsg_type = SCM_RIGHTS;
		cm->cmsg_len = CMSG_LEN(sizeof(int));
		memcpy(CMSG_DATA(cm), &m->m_fd, sizeof(int));
	}
	if (sendmsg(sock, &msg, MSG_NOSIGNAL) < 0)
		return (EIO);	/* the actor is gone: the session ends */
	n = recv(sock, &reply, sizeof(reply), 0);
	if (n != (ssize_t)sizeof(reply))
		return (EIO);
	return ((int)reply);
}

/*
 * A directory below upper by its path, one component at a time, none
 * followed if it is a link (as the controller opens it: ovl_upper_dir).
 */
static int
ovl_actor_dir(int upperfd, const char *path, int *dfdp)
{
	char name[NAME_MAX + 1];
	const char *s, *t;
	int fd, nfd;

	/*
	 * Search, not read (M3): an ancestor needs only search permission
	 * and the parent write and search, so a 0711 or 0733 directory
	 * works as on the real tree; such descriptors serve every *at call.
	 */
	fd = openat(upperfd, ".", O_SEARCH | O_DIRECTORY | O_CLOEXEC);
	for (s = path; fd >= 0 && *s != '\0'; s = t) {
		while (*s == '/')
			s++;
		if (*s == '\0')
			break;
		t = strchrnul(s, '/');
		if ((size_t)(t - s) > NAME_MAX ||
		    (t - s == 2 && s[0] == '.' && s[1] == '.')) {
			close(fd);
			return (EINVAL);
		}
		memcpy(name, s, t - s);
		name[t - s] = '\0';
		nfd = openat(fd, name, O_SEARCH | O_DIRECTORY | O_NOFOLLOW |
		    O_CLOEXEC);
		close(fd);
		fd = nfd;
	}
	*dfdp = fd;
	return (fd < 0 ? errno : 0);
}

int
dq_overlay_actor_serve(int sock, int upperfd)
{
	struct ovl_actor_hdr *h;
	struct dq_overlay_mut m;
	struct msghdr msg;
	struct cmsghdr *cm;
	struct iovec iov;
	char cbuf[CMSG_SPACE(sizeof(int))];
	const char *str[OVL_ACTOR_NSTR];
	unsigned char *buf;
	const char *p, *end;
	size_t total;
	int fd, i, error;
	int32_t reply;
	ssize_t n;

	if ((buf = malloc(OVL_ACTOR_MAX)) == NULL)
		return (ENOMEM);
	for (;;) {
		iov.iov_base = buf;
		iov.iov_len = OVL_ACTOR_MAX;
		memset(&msg, 0, sizeof(msg));
		msg.msg_iov = &iov;
		msg.msg_iovlen = 1;
		msg.msg_control = cbuf;
		msg.msg_controllen = sizeof(cbuf);
		n = recvmsg(sock, &msg, MSG_CMSG_CLOEXEC);
		if (n == 0) {
			free(buf);
			return (0);
		}
		if (n < 0) {
			if (errno == EINTR)
				continue;
			error = errno;
			free(buf);
			return (error);
		}
		fd = -1;
		for (cm = CMSG_FIRSTHDR(&msg); cm != NULL;
		    cm = CMSG_NXTHDR(&msg, cm))
			if (cm->cmsg_level == SOL_SOCKET &&
			    cm->cmsg_type == SCM_RIGHTS &&
			    cm->cmsg_len >= CMSG_LEN(sizeof(int)))
				memcpy(&fd, CMSG_DATA(cm), sizeof(int));
		h = (struct ovl_actor_hdr *)(void *)buf;
		error = 0;
		memset(&m, 0, sizeof(m));
		m.m_dfd = m.m_dfd2 = m.m_fd = -1;
		if ((size_t)n < sizeof(*h) || (msg.msg_flags & MSG_TRUNC) != 0 ||
		    (h->ah_fd != 0) != (fd >= 0))
			error = EINVAL;
		total = sizeof(*h);
		for (i = 0; error == 0 && i < OVL_ACTOR_NSTR; i++) {
			if (h->ah_len[i] > PATH_MAX)
				error = EINVAL;
			total += h->ah_len[i];
		}
		if (error == 0 && total != (size_t)n)
			error = EINVAL;
		/* Each string ends with its NUL, within the record. */
		p = (const char *)(h + 1);
		end = (const char *)buf + n;
		for (i = 0; error == 0 && i < OVL_ACTOR_NSTR; i++) {
			str[i] = NULL;
			if (h->ah_len[i] == 0)
				continue;
			if (p + h->ah_len[i] > end || p[h->ah_len[i] - 1] != '\0')
				error = EINVAL;
			str[i] = p;
			p += h->ah_len[i];
		}
		if (error == 0) {
			m.m_op = h->ah_op;
			m.m_flags = h->ah_flags;
			m.m_mode = (mode_t)h->ah_mode;
			m.m_access = h->ah_access;
			m.m_dev = (dev_t)h->ah_dev;
			m.m_euid = (uid_t)h->ah_euid;
			m.m_egid = (gid_t)h->ah_egid;
			m.m_setattr = h->ah_setattr;
			m.m_name = str[0];
			m.m_name2 = str[1];
			m.m_target = str[2];
			m.m_dpath = str[3];
			m.m_dpath2 = str[4];
			m.m_fd = fd;
			if (m.m_dpath != NULL)
				error = ovl_actor_dir(upperfd, m.m_dpath,
				    &m.m_dfd);
			if (error == 0 && m.m_dpath2 != NULL)
				error = ovl_actor_dir(upperfd, m.m_dpath2,
				    &m.m_dfd2);
		}
		if (error == 0)
			error = dq_overlay_actor_apply(&m);
		if (m.m_dfd >= 0)
			close(m.m_dfd);
		if (m.m_dfd2 >= 0)
			close(m.m_dfd2);
		if (fd >= 0)
			close(fd);
		reply = error;
		if (send(sock, &reply, sizeof(reply), MSG_NOSIGNAL) !=
		    (ssize_t)sizeof(reply)) {
			error = errno;
			free(buf);
			return (error);
		}
	}
}
