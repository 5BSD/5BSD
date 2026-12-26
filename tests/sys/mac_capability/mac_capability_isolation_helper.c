/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

#include <sys/types.h>
#include <sys/extattr.h>
#include <sys/mman.h>
#include <sys/event.h>
#include <sys/param.h>
#include <sys/ioctl.h>
#include <sys/jail.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/vsock.h>
#include <sys/wait.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/ip6.h>
#include <netinet/sctp.h>
#include <netinet/sctp_uio.h>
#include <netlink/netlink.h>

/* <netinet6/send.h> declares a kernel hook with these types. */
struct ifnet;
struct mbuf;
#include <netinet6/send.h>

#include <arpa/inet.h>

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <jail.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "mac_capability_ioctl.h"
#include "mac_capability_isolation_proto.h"

static int
fi_net_call(int svc, uint32_t op, int domain, int protocol, uint16_t port,
    uint8_t direction, const char *addr, uint8_t prefix)
{
	struct mac_capability_call_args ca;
	struct fi_net_request nr;
	struct fi_reply rpl;

	memset(&nr, 0, sizeof(nr));
	nr.op = op;
	nr.domain = domain;
	nr.protocol = protocol;
	if (port == 0) {
		nr.port_min = htons(0);
		nr.port_max = htons(UINT16_MAX);
	} else {
		nr.port_min = port;
		nr.port_max = port;
	}
	nr.direction = direction;
	nr.prefix = prefix;

	if (addr != NULL && strcmp(addr, "-") != 0) {
		if (domain == AF_INET) {
			struct in_addr in4;

			if (inet_pton(AF_INET, addr, &in4) != 1)
				return (-1);
			nr.addr[10] = 0xff;
			nr.addr[11] = 0xff;
			memcpy(&nr.addr[12], &in4, sizeof(in4));
		} else if (domain == AF_INET6) {
			struct in6_addr in6;

			if (inet_pton(AF_INET6, addr, &in6) != 1)
				return (-1);
			memcpy(nr.addr, &in6, sizeof(in6));
		} else {
			return (-1);
		}
	}

	memset(&ca, 0, sizeof(ca));
	ca.req = &nr;
	ca.req_len = sizeof(nr);
	ca.reply = &rpl;
	ca.reply_len = sizeof(rpl);
	return (ioctl(svc, MAC_CAPABILITY_CALL, &ca));
}

static int
fi_net_query(int svc, int domain, int protocol, uint16_t port_min,
    uint16_t port_max, uint8_t direction, uint32_t expected_flags)
{
	struct mac_capability_call_args ca;
	struct fi_net_request nr;
	struct fi_reply rpl;

	memset(&nr, 0, sizeof(nr));
	nr.op = FI_OP_QUERY_NET;
	nr.domain = domain;
	nr.protocol = protocol;
	nr.port_min = htons(port_min);
	nr.port_max = htons(port_max);
	nr.direction = direction;

	memset(&ca, 0, sizeof(ca));
	ca.req = &nr;
	ca.req_len = sizeof(nr);
	ca.reply = &rpl;
	ca.reply_len = sizeof(rpl);
	if (ioctl(svc, MAC_CAPABILITY_CALL, &ca) != 0)
		return (2);
	return (rpl.flags == expected_flags ? 0 : 1);
}

static int
fi_vsock_query(int svc, uint64_t cid, uint32_t port_min,
    uint32_t port_max, uint8_t direction, uint32_t expected_flags)
{
	struct mac_capability_call_args ca;
	struct fi_vsock_request vr;
	struct fi_reply rpl;

	memset(&vr, 0, sizeof(vr));
	vr.op = FI_OP_QUERY_VSOCK;
	vr.cid = cid;
	vr.port_min = port_min;
	vr.port_max = port_max;
	vr.direction = direction;

	memset(&ca, 0, sizeof(ca));
	ca.req = &vr;
	ca.req_len = sizeof(vr);
	ca.reply = &rpl;
	ca.reply_len = sizeof(rpl);
	if (ioctl(svc, MAC_CAPABILITY_CALL, &ca) != 0)
		return (2);
	return (rpl.flags == expected_flags ? 0 : 1);
}

static int
socket_create(int domain, int type, int protocol)
{
	int s;

	s = socket(domain, type, protocol);
	if (s >= 0) {
		close(s);
		return (0);
	}
	if (errno == EACCES || errno == EPERM)
		return (1);
	return (2);
}

static int
socket_connect(int domain, int type, int protocol, const char *addr,
    uint16_t port)
{
	struct sockaddr_in sin;
	int s, error;

	if (domain != AF_INET)
		return (2);

	s = socket(domain, type, protocol);
	if (s < 0) {
		if (errno == EACCES || errno == EPERM)
			return (1);
		return (2);
	}

	memset(&sin, 0, sizeof(sin));
	sin.sin_family = AF_INET;
	sin.sin_port = htons(port);
	if (inet_pton(AF_INET, addr, &sin.sin_addr) != 1) {
		close(s);
		return (2);
	}

	error = connect(s, (struct sockaddr *)&sin, sizeof(sin));
	close(s);
	if (error == 0)
		return (0);
	if (errno == EACCES || errno == EPERM)
		return (1);
	return (2);
}

static int
unix_socket_connect(const char *path)
{
	struct sockaddr_un sun;
	int s, error;

	s = socket(AF_UNIX, SOCK_STREAM, 0);
	if (s < 0) {
		if (errno == EACCES || errno == EPERM)
			return (1);
		return (2);
	}

	memset(&sun, 0, sizeof(sun));
	sun.sun_family = AF_UNIX;
	strlcpy(sun.sun_path, path, sizeof(sun.sun_path));

	error = connect(s, (struct sockaddr *)&sun, sizeof(sun));
	close(s);
	if (error == 0)
		return (0);
	if (errno == EACCES || errno == EPERM)
		return (1);
	return (2);
}

static int
fi_authorize(int token_fd)
{
	struct mac_capability_call_args ca;
	struct fi_request req;
	struct fi_reply rpl;

	memset(&req, 0, sizeof(req));
	req.op = FI_OP_AUTHORIZE;
	memset(&ca, 0, sizeof(ca));
	ca.req = &req;
	ca.req_len = sizeof(req);
	ca.reply = &rpl;
	ca.reply_len = sizeof(rpl);
	return (ioctl(token_fd, MAC_CAPABILITY_CALL, &ca));
}

/*
 * Return 0 when the vsock operation succeeds, 1 when MAC policy denies it,
 * and 2 when it reaches the protocol but fails for another reason (for
 * example, because no native provider is attached).  Both 0 and 2 prove
 * that the isolation hook allowed the operation.
 */
static int
vsock_access(uint64_t cid, uint32_t port, uint8_t direction)
{
	struct sockaddr_vm svm;
	int error, s;

	s = socket(AF_VSOCK, SOCK_STREAM, 0);
	if (s < 0) {
		if (errno == EACCES || errno == EPERM)
			return (1);
		return (2);
	}
	memset(&svm, 0, sizeof(svm));
	svm.svm_len = sizeof(svm);
	svm.svm_family = AF_VSOCK;
	svm.svm_cid = (uint32_t)cid;
	svm.svm_port = port;
	if (direction == FI_NET_BIND)
		error = bind(s, (struct sockaddr *)&svm, sizeof(svm));
	else if (direction == FI_NET_CONNECT)
		error = connect(s, (struct sockaddr *)&svm, sizeof(svm));
	else {
		close(s);
		return (2);
	}
	if (error == 0) {
		close(s);
		return (0);
	}
	error = errno;
	close(s);
	if (error == EACCES || error == EPERM)
		return (1);
	return (2);
}

static int
vsock_provider_attach(uint32_t cid)
{
	struct vsock_transport_attach attach;
	int error, fd;

	fd = open("/dev/vsock", O_RDWR);
	if (fd < 0)
		return (errno == EACCES || errno == EPERM ? 1 : 2);
	memset(&attach, 0, sizeof(attach));
	attach.version = VSOCK_TRANSPORT_VERSION;
	attach.guest_cid = cid;
	if (ioctl(fd, VSOCK_IOC_TRANSPORT_ATTACH, &attach) == 0) {
		close(fd);
		return (0);
	}
	error = errno;
	close(fd);
	return (error == EACCES || error == EPERM ? 1 : 2);
}

/*
 * Fill in *ss from an IPv4 or IPv6 address and a port in host order.
 * Returns the length of the address, or 0 if the text is not one.
 */
static socklen_t
sctp_parse_addr(const char *addr, const char *port, struct sockaddr_storage *ss)
{
	struct sockaddr_in6 *sin6;
	struct sockaddr_in *sin;
	unsigned long value;
	char *end;

	value = strtoul(port, &end, 10);
	if (*end != '\0' || value > UINT16_MAX)
		return (0);
	memset(ss, 0, sizeof(*ss));
	if (strchr(addr, ':') != NULL) {
		sin6 = (struct sockaddr_in6 *)ss;
		sin6->sin6_family = AF_INET6;
		sin6->sin6_len = sizeof(*sin6);
		sin6->sin6_port = htons((uint16_t)value);
		if (inet_pton(AF_INET6, addr, &sin6->sin6_addr) != 1)
			return (0);
	} else {
		sin = (struct sockaddr_in *)ss;
		sin->sin_family = AF_INET;
		sin->sin_len = sizeof(*sin);
		sin->sin_port = htons((uint16_t)value);
		if (inet_pton(AF_INET, addr, &sin->sin_addr) != 1)
			return (0);
	}
	return (ss->ss_len);
}

/* Send one byte to *to, with the address *dst in a control message. */
static ssize_t
sctp_send_dstaddr(int s, struct sockaddr_storage *to, struct sockaddr *dst)
{
	char control[CMSG_SPACE(sizeof(struct in6_addr))];
	struct cmsghdr *cmsg;
	struct iovec iov;
	struct msghdr msg;
	char byte;

	byte = 'x';
	iov.iov_base = &byte;
	iov.iov_len = sizeof(byte);
	memset(control, 0, sizeof(control));
	memset(&msg, 0, sizeof(msg));
	msg.msg_name = to;
	msg.msg_namelen = to->ss_len;
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = control;
	msg.msg_controllen = sizeof(control);
	cmsg = CMSG_FIRSTHDR(&msg);
	cmsg->cmsg_level = IPPROTO_SCTP;
	if (dst->sa_family == AF_INET) {
		cmsg->cmsg_type = SCTP_DSTADDRV4;
		cmsg->cmsg_len = CMSG_LEN(sizeof(struct in_addr));
		memcpy(CMSG_DATA(cmsg),
		    &((struct sockaddr_in *)(void *)dst)->sin_addr,
		    sizeof(struct in_addr));
		msg.msg_controllen = CMSG_SPACE(sizeof(struct in_addr));
	} else {
		cmsg->cmsg_type = SCTP_DSTADDRV6;
		cmsg->cmsg_len = CMSG_LEN(sizeof(struct in6_addr));
		memcpy(CMSG_DATA(cmsg),
		    &((struct sockaddr_in6 *)(void *)dst)->sin6_addr,
		    sizeof(struct in6_addr));
	}
	return (sendmsg(s, &msg, 0));
}

/*
 * net-sctp <route> <addr> <port> [<addr2> <port2>]
 *
 * Give the address, or both, to SCTP by one of the routes that are not
 * bind(2), connect(2) or sendto(2):
 *
 *	sendmsg			sctp_generic_sendmsg(2) to addr
 *	sendmsg-iov		sctp_generic_sendmsg_iov(2) to addr
 *	connectx		SCTP_CONNECT_X with the list addr, addr2
 *	connectx-delayed	SCTP_CONNECT_X_DELAYED with the same list
 *	bindx			SCTP_BINDX_ADD_ADDR of addr, or bind(2) to
 *				addr and then SCTP_BINDX_ADD_ADDR of addr2
 *	dstaddr			sendmsg(2) to addr with addr2 in a control
 *				message (port2 is not used)
 *
 * The socket does not block and aborts at close, so nothing here waits for a
 * peer.  Returns the errno of the call, 0 if it succeeded, or 255 if the call
 * could not be made.
 */
static int
sctp_route(int argc, char **argv)
{
	struct sockaddr_storage addr[2];
	char list[sizeof(int) + sizeof(addr)];
	const struct linger abort_at_close = { .l_onoff = 1, .l_linger = 0 };
	struct iovec iov;
	const char *route;
	size_t len;
	ssize_t error;
	int domain, i, naddr, off, s;
	char byte;

	route = argv[0];
	naddr = (argc - 1) / 2;
	domain = AF_INET;
	len = sizeof(int);
	memcpy(list, &naddr, sizeof(naddr));
	for (i = 0; i < naddr; i++) {
		if (sctp_parse_addr(argv[1 + 2 * i], argv[2 + 2 * i],
		    &addr[i]) == 0)
			return (255);
		if (addr[i].ss_family == AF_INET6)
			domain = AF_INET6;
		memcpy(&list[len], &addr[i], addr[i].ss_len);
		len += addr[i].ss_len;
	}

	s = socket(domain, SOCK_SEQPACKET | SOCK_NONBLOCK, IPPROTO_SCTP);
	if (s < 0)
		return (255);
	if (setsockopt(s, SOL_SOCKET, SO_LINGER, &abort_at_close,
	    sizeof(abort_at_close)) != 0)
		return (255);
	off = 0;
	if (domain == AF_INET6 && setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY,
	    &off, sizeof(off)) != 0)
		return (255);

	byte = 'x';
	iov.iov_base = &byte;
	iov.iov_len = sizeof(byte);
	if (strcmp(route, "sendmsg") == 0 && naddr == 1) {
		error = syscall(SYS_sctp_generic_sendmsg, s, &byte,
		    sizeof(byte), &addr[0], addr[0].ss_len, NULL, 0);
	} else if (strcmp(route, "sendmsg-iov") == 0 && naddr == 1) {
		error = syscall(SYS_sctp_generic_sendmsg_iov, s, &iov, 1,
		    &addr[0], addr[0].ss_len, NULL, 0);
	} else if (strcmp(route, "connectx") == 0 && naddr == 2) {
		error = setsockopt(s, IPPROTO_SCTP, SCTP_CONNECT_X, list, len);
	} else if (strcmp(route, "connectx-delayed") == 0 && naddr == 2) {
		error = setsockopt(s, IPPROTO_SCTP, SCTP_CONNECT_X_DELAYED,
		    list, len);
	} else if (strcmp(route, "bindx") == 0) {
		if (naddr == 2 && bind(s, (struct sockaddr *)&addr[0],
		    addr[0].ss_len) != 0)
			return (255);
		error = setsockopt(s, IPPROTO_SCTP, SCTP_BINDX_ADD_ADDR,
		    &addr[naddr - 1], addr[naddr - 1].ss_len);
	} else if (strcmp(route, "dstaddr") == 0 && naddr == 2) {
		error = sctp_send_dstaddr(s, &addr[0],
		    (struct sockaddr *)&addr[1]);
	} else
		return (255);
	return (error < 0 ? errno : 0);
}

int
main(int argc, char **argv)
{
	char *end;
	const char *addr;
	int svc, op, domain, protocol;
	unsigned long port, direction, prefix;

	if (argc == 5 && strcmp(argv[1], "inherited-directory") == 0) {
		char buffer[4096];
		off_t base;
		ssize_t result;
		int fd, token;

		fd = (int)strtol(argv[2], &end, 10);
		if (*end != '\0' || fd < 0)
			return (2);
		token = (int)strtol(argv[4], &end, 10);
		if (*end != '\0' || (token >= 0 && fi_authorize(token) != 0))
			return (2);
		if (strcmp(argv[3], "read") == 0) {
			result = getdirentries(fd, buffer, sizeof(buffer), &base);
			if (result == 0)
				return (2);
		} else if (strcmp(argv[3], "chdir") == 0)
			result = fchdir(fd);
		else if (strcmp(argv[3], "chroot") == 0)
			result = fchroot(fd);
		else
			return (2);
		if (result >= 0)
			return (0);
		return (errno == EACCES || errno == EPERM ? 1 : 2);
	}

	if (argc == 5 && strcmp(argv[1], "inherited-xattr") == 0) {
		char buffer[256];
		ssize_t result;
		int fd, token;

		fd = (int)strtol(argv[2], &end, 10);
		if (*end != '\0' || fd < 0)
			return (2);
		token = (int)strtol(argv[4], &end, 10);
		if (*end != '\0' || (token >= 0 && fi_authorize(token) != 0))
			return (2);
		if (strcmp(argv[3], "set") == 0)
			result = extattr_set_fd(fd, EXTATTR_NAMESPACE_USER, "isolation", "x", 1);
		else if (strcmp(argv[3], "get") == 0)
			result = extattr_get_fd(fd, EXTATTR_NAMESPACE_USER, "isolation", buffer, sizeof(buffer));
		else if (strcmp(argv[3], "list") == 0)
			result = extattr_list_fd(fd, EXTATTR_NAMESPACE_USER, buffer, sizeof(buffer));
		else if (strcmp(argv[3], "delete") == 0)
			result = extattr_delete_fd(fd, EXTATTR_NAMESPACE_USER, "isolation");
		else
			return (2);
		if (result >= 0)
			return (0);
		return (errno == EACCES || errno == EPERM ? 1 : 2);
	}

	if (argc == 4 && strcmp(argv[1], "token-map-read") == 0) {
		volatile char byte;
		void *mapping, *other;
		int token, fd, result, saved;

		token = (int)strtol(argv[2], &end, 10);
		if (*end != '\0' || token < 0 || fi_authorize(token) != 0)
			return (2);
		fd = open(argv[3], O_RDONLY);
		if (fd < 0)
			return (3);
		mapping = mmap(NULL, 1, PROT_READ | PROT_MAX(PROT_READ),
		    MAP_PRIVATE, fd, 0);
		if (mapping == MAP_FAILED)
			return (4);
		byte = *(volatile char *)mapping;
		if (byte != 'q')
			return (11);
		errno = 0;
		result = mprotect(mapping, 1, PROT_READ | PROT_WRITE);
		saved = errno;
		fprintf(stderr, "mapping write escalation: result=%d errno=%d\n", result, saved);
		if (result != -1 || saved != EACCES)
			return (5);
		errno = 0;
		result = mprotect(mapping, 1, PROT_READ | PROT_EXEC);
		saved = errno;
		fprintf(stderr, "mapping exec escalation: result=%d errno=%d\n", result, saved);
		if (result != -1 || saved != EACCES)
			return (6);
		/* Failed escalation must leave the useful read mapping intact. */
		byte = *(volatile char *)mapping;
		if (byte != 'q')
			return (11);
		if (munmap(mapping, 1) != 0)
			return (7);
		/* No initial access, but a ceiling permitting later execute. */
		errno = 0;
		other = mmap(NULL, 1, PROT_NONE | PROT_MAX(PROT_READ | PROT_EXEC),
		    MAP_PRIVATE, fd, 0);
		if (other != MAP_FAILED || (errno != EACCES && errno != EPERM))
			return (8);
		errno = 0;
		other = mmap(NULL, 1, PROT_EXEC | PROT_MAX(PROT_EXEC),
		    MAP_PRIVATE, fd, 0);
		if (other != MAP_FAILED || (errno != EACCES && errno != EPERM))
			return (9);
		close(fd);
		return (0);
	}

	if (argc == 3 && strcmp(argv[1], "inherited-map-read") == 0) {
		volatile char byte;
		void *mapping;
		int fd;

		fd = (int)strtol(argv[2], &end, 10);
		if (*end != '\0' || fd < 0)
			return (2);
		mapping = mmap(NULL, 1, PROT_READ, MAP_PRIVATE, fd, 0);
		if (mapping == MAP_FAILED)
			return (errno == EACCES || errno == EPERM ? 1 : 2);
		byte = *(volatile char *)mapping;
		(void)byte;
		return (munmap(mapping, 1) == 0 ? 0 : 2);
	}

	if (argc == 3 && strcmp(argv[1], "inherited-read") == 0) {
		char byte;
		int fd;

		fd = (int)strtol(argv[2], &end, 10);
		if (*end != '\0' || fd < 0)
			return (2);
		if (pread(fd, &byte, 1, 0) == 1)
			return (0);
		return (errno == EACCES || errno == EPERM ? 1 : 2);
	}

	if (argc == 3 && strcmp(argv[1], "inherited-write") == 0) {
		int fd;

		fd = (int)strtol(argv[2], &end, 10);
		if (*end != '\0' || fd < 0)
			return (2);
		if (pwrite(fd, "x", 1, 0) == 1)
			return (0);
		return (errno == EACCES || errno == EPERM ? 1 : 2);
	}

	/* Exercise the MAC hook with only the sockaddr header present. */
	if (argc == 2 && strcmp(argv[1], "vsock-short-bind") == 0) {
		struct sockaddr sa;
		int error, s;

		s = socket(AF_VSOCK, SOCK_STREAM, 0);
		if (s < 0)
			return (errno == EACCES || errno == EPERM ? 1 : 2);
		memset(&sa, 0, sizeof(sa));
		sa.sa_len = 2;
		sa.sa_family = AF_VSOCK;
		error = bind(s, &sa, sa.sa_len);
		if (error == 0) {
			close(s);
			return (2);
		}
		error = errno;
		close(s);
		return (error == EINVAL ? 0 :
		    (error == EACCES || error == EPERM ? 1 : 2));
	}

	/*
	 * net-short <domain> <bind|connect|sendto> <len>
	 * net-short-netlink <domain> <bind|connect|sendto> <len>
	 *
	 * Pass the first <len> bytes of a loopback address to the call on a
	 * UDP socket of that domain, or, for net-short-netlink, on a netlink
	 * socket.  There the port and address are left 0, so that the bytes
	 * read as port id 0 and no groups.
	 * Returns the errno of the call, 0 if it succeeded, or 255 if the
	 * call could not be made.
	 */
	if (argc == 5 && (strcmp(argv[1], "net-short") == 0 ||
	    strcmp(argv[1], "net-short-netlink") == 0)) {
		struct sockaddr_storage ss;
		struct nlmsghdr nlh;
		unsigned long len;
		ssize_t error;
		int s;
		bool netlink;

		netlink = strcmp(argv[1], "net-short-netlink") == 0;

		domain = (int)strtol(argv[2], &end, 10);
		if (*end != '\0')
			return (255);
		len = strtoul(argv[4], &end, 10);
		if (*end != '\0' || len > sizeof(ss))
			return (255);

		memset(&ss, 0, sizeof(ss));
		ss.ss_family = domain;
		if (netlink) {
			/* Only the family is set. */
		} else if (domain == AF_INET) {
			struct sockaddr_in *sin = (struct sockaddr_in *)&ss;

			sin->sin_port = htons(18450);
			sin->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		} else if (domain == AF_INET6) {
			struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)&ss;

			sin6->sin6_port = htons(18450);
			sin6->sin6_addr = in6addr_loopback;
		} else
			return (255);

		/* A message that netlink takes and does not act on. */
		memset(&nlh, 0, sizeof(nlh));
		nlh.nlmsg_len = sizeof(nlh);
		nlh.nlmsg_type = NLMSG_NOOP;

		if (netlink)
			s = socket(PF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
		else
			s = socket(domain, SOCK_DGRAM, IPPROTO_UDP);
		if (s < 0)
			return (255);
		if (strcmp(argv[3], "bind") == 0)
			error = bind(s, (struct sockaddr *)&ss, len);
		else if (strcmp(argv[3], "connect") == 0)
			error = connect(s, (struct sockaddr *)&ss, len);
		else if (strcmp(argv[3], "sendto") == 0)
			error = sendto(s, &nlh, sizeof(nlh), 0,
			    (struct sockaddr *)&ss, len);
		else
			return (255);
		return (error < 0 ? errno : 0);
	}

	/*
	 * net-short-send <domain> <call> <len>
	 *
	 * Send an IPv6 packet from ::1 to ::1 with no next header out of lo0
	 * on a SeND (IPPROTO_SEND) socket.  Its sockaddr_send says AF_INET6
	 * and is shorter than sockaddr_in6.  The other arguments, which
	 * run_net_short_helper() passes, are not used.  Returns the errno of
	 * sendto(2), 0 if it succeeded, or 255 if the call could not be made.
	 *
	 * The socket is made in the vnet of the case, the host's: while it is
	 * open it takes that vnet's neighbour discovery input (a moment), and
	 * socket(2) fails with EEXIST (255) if a sendd(8) is bound there, which
	 * fails the case at its control step.  It stays in the host vnet like the
	 * other short-address rows; run it on a guest without sendd.
	 */
	if (argc == 5 && strcmp(argv[1], "net-short-send") == 0) {
		struct sockaddr_send ss;
		struct ip6_hdr ip6;
		u_int idx;
		ssize_t error;
		int s;

		idx = if_nametoindex("lo0");
		if (idx == 0)
			return (255);
		memset(&ip6, 0, sizeof(ip6));
		ip6.ip6_vfc = IPV6_VERSION;
		ip6.ip6_hlim = 255;
		ip6.ip6_nxt = IPPROTO_NONE;
		ip6.ip6_src = in6addr_loopback;
		ip6.ip6_dst = in6addr_loopback;
		memset(&ss, 0, sizeof(ss));
		ss.send_len = sizeof(ss);
		ss.send_family = AF_INET6;
		ss.send_direction = SND_OUT;
		ss.send_ifidx = idx;

		s = socket(PF_INET6, SOCK_RAW, IPPROTO_SEND);
		if (s < 0)
			return (255);
		error = sendto(s, &ip6, sizeof(ip6), 0,
		    (struct sockaddr *)&ss, sizeof(ss));
		error = error < 0 ? errno : 0;
		close(s);
		return ((int)error);
	}

	/*
	 * net-family <socket> <bind|connect|sendto|disconnect> <family> <addr>
	 *     <port> [token_fd]
	 *
	 * Make a socket of kind <socket> (tcp4, udp4, raw4, tcp6 or netlink),
	 * then bind or connect it to an address whose sa_family is <family>,
	 * whatever the socket's domain.  For tcp4, udp4 and raw4 the address
	 * is a sockaddr_in holding the IPv4 <addr> and <port>; for tcp6 it is
	 * a sockaddr_in6 holding the IPv6 <addr> and <port>, on a socket with
	 * IPV6_V6ONLY off; for netlink it is a sockaddr_nl with port id 0 and
	 * no groups, and <addr> and <port> are ignored.  With <token_fd>,
	 * authorize on the token first.
	 * sendto sends one byte to the address.  disconnect, for udp4 only,
	 * first connects the socket to the AF_INET <addr> and <port> (11 if
	 * that fails), then connects it to the address whose family is
	 * <family>; it returns 12 if the socket is still connected after
	 * that, whatever the second connect answered.
	 * Returns the errno of the call, 0 if it succeeded, 10 if the token
	 * was refused, or 255 if the call could not be made.
	 */
	if ((argc == 7 || argc == 8) && strcmp(argv[1], "net-family") == 0) {
		struct sockaddr_storage ss;
		socklen_t len;
		long family;
		int error, off, s, token_fd;

		family = strtol(argv[4], &end, 10);
		if (*end != '\0' || family < 0 || family > UINT8_MAX)
			return (255);
		port = strtoul(argv[6], &end, 10);
		if (*end != '\0' || port > UINT16_MAX)
			return (255);
		if (argc == 8) {
			token_fd = (int)strtol(argv[7], &end, 10);
			if (*end != '\0')
				return (255);
			if (fi_authorize(token_fd) != 0)
				return (10);
			close(token_fd);
		}

		memset(&ss, 0, sizeof(ss));
		if (strcmp(argv[2], "tcp4") == 0 ||
		    strcmp(argv[2], "udp4") == 0 ||
		    strcmp(argv[2], "raw4") == 0) {
			struct sockaddr_in *sin = (struct sockaddr_in *)&ss;

			if (inet_pton(AF_INET, argv[5], &sin->sin_addr) != 1)
				return (255);
			sin->sin_port = htons((uint16_t)port);
			len = sizeof(*sin);
			if (strcmp(argv[2], "tcp4") == 0)
				s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
			else if (strcmp(argv[2], "udp4") == 0)
				s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
			else
				s = socket(AF_INET, SOCK_RAW, 253);
		} else if (strcmp(argv[2], "tcp6") == 0) {
			struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)&ss;

			if (inet_pton(AF_INET6, argv[5], &sin6->sin6_addr) != 1)
				return (255);
			sin6->sin6_port = htons((uint16_t)port);
			len = sizeof(*sin6);
			s = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
			off = 0;
			if (s >= 0 && setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY,
			    &off, sizeof(off)) != 0)
				return (255);
		} else if (strcmp(argv[2], "netlink") == 0) {
			len = sizeof(struct sockaddr_nl);
			s = socket(PF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
		} else
			return (255);
		if (s < 0)
			return (255);
		ss.ss_len = len;
		ss.ss_family = (sa_family_t)family;
		if (strcmp(argv[3], "bind") == 0)
			error = bind(s, (struct sockaddr *)&ss, len);
		else if (strcmp(argv[3], "connect") == 0)
			error = connect(s, (struct sockaddr *)&ss, len);
		else if (strcmp(argv[3], "sendto") == 0)
			error = sendto(s, "x", 1, 0, (struct sockaddr *)&ss,
			    len) < 0 ? -1 : 0;
		else if (strcmp(argv[3], "disconnect") == 0 &&
		    strcmp(argv[2], "udp4") == 0) {
			struct sockaddr_storage peer;
			socklen_t peerlen;
			int saved;

			ss.ss_family = AF_INET;
			if (connect(s, (struct sockaddr *)&ss, len) != 0)
				return (11);
			ss.ss_family = (sa_family_t)family;
			error = connect(s, (struct sockaddr *)&ss, len);
			saved = errno;
			peerlen = sizeof(peer);
			if (getpeername(s, (struct sockaddr *)&peer,
			    &peerlen) == 0)
				return (12);
			if (errno != ENOTCONN)
				return (255);
			errno = saved;
		} else
			return (255);
		return (error < 0 ? errno : 0);
	}

	if ((argc == 5 || argc == 7) && strcmp(argv[1], "net-sctp") == 0)
		return (sctp_route(argc - 2, argv + 2));

	if (argc == 3 && strcmp(argv[1], "vsock-provider-attach") == 0) {
		unsigned long cid;

		cid = strtoul(argv[2], &end, 10);
		if (*end != '\0' || cid < 3 || cid >= VSOCK_CID_ANY)
			return (2);
		return (vsock_provider_attach((uint32_t)cid));
	}

	/*
	 * Register provider write readiness under delegated authority, close
	 * this process's token reference, then let the parent close the final
	 * reference before asking kqueue for the already-active event.
	 * The provider filter must recheck authority and suppress it.
	 */
	if (argc == 6 &&
	    strcmp(argv[1], "vsock-provider-kqueue-revoke") == 0) {
		struct kevent change, event;
		struct timespec timeout;
		char byte;
		int fd, token_fd, ready_fd, go_fd, kq, n;

		fd = (int)strtol(argv[2], &end, 10);
		if (*end != '\0')
			return (2);
		token_fd = (int)strtol(argv[3], &end, 10);
		if (*end != '\0')
			return (2);
		ready_fd = (int)strtol(argv[4], &end, 10);
		if (*end != '\0')
			return (2);
		go_fd = (int)strtol(argv[5], &end, 10);
		if (*end != '\0')
			return (2);
		if (fi_authorize(token_fd) != 0)
			return (10);
		kq = kqueue();
		if (kq < 0)
			return (11);
		EV_SET(&change, fd, EVFILT_WRITE, EV_ADD, 0, 0, NULL);
		if (kevent(kq, &change, 1, NULL, 0, NULL) != 0)
			return (12);
		close(token_fd);
		byte = 'R';
		if (write(ready_fd, &byte, 1) != 1)
			return (13);
		if (read(go_fd, &byte, 1) != 1)
			return (14);
		timeout.tv_sec = 0;
		timeout.tv_nsec = 100 * 1000 * 1000;
		n = kevent(kq, NULL, 0, &event, 1, &timeout);
		close(kq);
		return (n == 0 ? 0 : (n > 0 ? 1 : 15));
	}

	/*
	 * Exercise an already-attached provider descriptor after exec changed
	 * the process image id.  An optional token is authorized before RESET.
	 */
	if ((argc == 3 &&
	    strcmp(argv[1], "vsock-provider-access") == 0) ||
	    (argc == 4 &&
	    strcmp(argv[1], "vsock-provider-token-access") == 0)) {
		int fd, token_fd;

		fd = (int)strtol(argv[2], &end, 10);
		if (*end != '\0')
			return (2);
		if (argc == 4) {
			token_fd = (int)strtol(argv[3], &end, 10);
			if (*end != '\0')
				return (2);
			if (fi_authorize(token_fd) != 0)
				return (10);
		}
		if (ioctl(fd, VSOCK_IOC_TRANSPORT_RESET) == 0)
			return (0);
		return (errno == EACCES || errno == EPERM ? 1 : 2);
	}

	/*
	 * vsock-try <cid> <port> <direction>
	 * vsock-token-try <token_fd> <cid> <port> <direction>
	 *
	 * The first mode preserves the three-state vsock_access() result so a
	 * parent can require a policy denial.  The token mode returns success
	 * for either an operational success or a non-policy transport error.
	 */
	if ((argc == 5 && strcmp(argv[1], "vsock-try") == 0) ||
	    (argc == 6 && strcmp(argv[1], "vsock-token-try") == 0)) {
		unsigned long long cid;
		int arg, result, token_fd;

		arg = 2;
		if (argc == 6) {
			token_fd = (int)strtol(argv[arg++], &end, 10);
			if (*end != '\0')
				return (2);
			if (fi_authorize(token_fd) != 0)
				return (10);
		}
		cid = strtoull(argv[arg++], &end, 10);
		if (*end != '\0' || cid > UINT32_MAX)
			return (2);
		port = strtoul(argv[arg++], &end, 10);
		if (*end != '\0' || port > UINT32_MAX)
			return (2);
		direction = strtoul(argv[arg], &end, 10);
		if (*end != '\0' ||
		    (direction != FI_NET_BIND && direction != FI_NET_CONNECT))
			return (2);
		result = vsock_access((uint64_t)cid, (uint32_t)port,
		    (uint8_t)direction);
		if (argc == 6)
			return (result == 1 ? 1 : 0);
		return (result);
	}

	/*
	 * net-token-bind <token_fd> <port>
	 *
	 * Authorize on the token, then try to bind a TCP socket
	 * on 127.0.0.1:<port>.
	 * Returns 0 if bind succeeds, 1 if blocked, 10 if
	 * authorize failed.
	 */
	if (argc == 4 && strcmp(argv[1], "net-token-bind") == 0) {
		int token_fd, s, error;
		struct sockaddr_in sin;

		token_fd = (int)strtol(argv[2], &end, 10);
		if (*end != '\0')
			return (2);
		port = strtoul(argv[3], &end, 10);
		if (*end != '\0' || port > UINT16_MAX)
			return (2);
		if (fi_authorize(token_fd) != 0)
			return (10);
		close(token_fd);

		s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
		if (s < 0) {
			if (errno == EACCES || errno == EPERM)
				return (1);
			return (2);
		}
		memset(&sin, 0, sizeof(sin));
		sin.sin_family = AF_INET;
		sin.sin_port = htons((uint16_t)port);
		sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		error = bind(s, (struct sockaddr *)&sin, sizeof(sin));
		close(s);
		if (error == 0)
			return (0);
		if (errno == EACCES || errno == EPERM)
			return (1);
		return (2);
	}

	/* Authorize a network token, then attempt socket creation. */
	if (argc == 6 && strcmp(argv[1], "net-token-socket") == 0) {
		int s, token_fd, type;

		token_fd = (int)strtol(argv[2], &end, 10);
		if (*end != '\0')
			return (2);
		domain = (int)strtol(argv[3], &end, 10);
		if (*end != '\0')
			return (2);
		type = (int)strtol(argv[4], &end, 10);
		if (*end != '\0')
			return (2);
		protocol = (int)strtol(argv[5], &end, 10);
		if (*end != '\0')
			return (2);
		if (fi_authorize(token_fd) != 0)
			return (10);
		close(token_fd);
		s = socket(domain, type, protocol);
		if (s >= 0) {
			close(s);
			return (0);
		}
		if (errno == EACCES || errno == EPERM)
			return (1);
		return (2);
	}

	/*
	 * net-token-query <svc_fd> <token_fd> <domain> <protocol>
	 *     <port_min> <port_max> <direction> <expected_flags>
	 */
	if (argc == 10 && strcmp(argv[1], "net-token-query") == 0) {
		int token_fd;
		unsigned long port_min, port_max, expected_flags;

		svc = (int)strtol(argv[2], &end, 10);
		if (*end != '\0')
			return (2);
		token_fd = (int)strtol(argv[3], &end, 10);
		if (*end != '\0')
			return (2);
		domain = (int)strtol(argv[4], &end, 10);
		if (*end != '\0')
			return (2);
		protocol = (int)strtol(argv[5], &end, 10);
		if (*end != '\0')
			return (2);
		port_min = strtoul(argv[6], &end, 10);
		if (*end != '\0' || port_min > UINT16_MAX)
			return (2);
		port_max = strtoul(argv[7], &end, 10);
		if (*end != '\0' || port_max > UINT16_MAX)
			return (2);
		direction = strtoul(argv[8], &end, 10);
		if (*end != '\0' || direction > UINT8_MAX)
			return (2);
		expected_flags = strtoul(argv[9], &end, 10);
		if (*end != '\0' || expected_flags > UINT32_MAX)
			return (2);

		if (fi_authorize(token_fd) != 0)
			return (10);
		close(token_fd);
		return (fi_net_query(svc, domain, protocol,
		    (uint16_t)port_min, (uint16_t)port_max,
		    (uint8_t)direction, (uint32_t)expected_flags));
	}

	/*
	 * vsock-token-query <svc_fd> <token_fd> <cid> <port_min>
	 *     <port_max> <direction> <expected_flags>
	 *
	 * This mode is exec'd so authorization is applied to an image id
	 * different from the claim owner.  Keep the token open through the
	 * query: the descriptor is the authorization lease.
	 */
	if (argc == 9 && strcmp(argv[1], "vsock-token-query") == 0) {
		int token_fd, result;
		unsigned long long cid;
		unsigned long port_min, port_max, expected_flags;

		svc = (int)strtol(argv[2], &end, 10);
		if (*end != '\0')
			return (2);
		token_fd = (int)strtol(argv[3], &end, 10);
		if (*end != '\0')
			return (2);
		cid = strtoull(argv[4], &end, 10);
		if (*end != '\0')
			return (2);
		port_min = strtoul(argv[5], &end, 10);
		if (*end != '\0' || port_min > UINT32_MAX)
			return (2);
		port_max = strtoul(argv[6], &end, 10);
		if (*end != '\0' || port_max > UINT32_MAX)
			return (2);
		direction = strtoul(argv[7], &end, 10);
		if (*end != '\0' || direction > UINT8_MAX)
			return (2);
		expected_flags = strtoul(argv[8], &end, 10);
		if (*end != '\0' || expected_flags > UINT32_MAX)
			return (2);

		if (fi_authorize(token_fd) != 0)
			return (10);
		result = fi_vsock_query(svc, (uint64_t)cid,
		    (uint32_t)port_min, (uint32_t)port_max,
		    (uint8_t)direction, (uint32_t)expected_flags);
		close(token_fd);
		return (result);
	}

	/*
	 * net-try-bind <port>
	 *
	 * Try to bind a TCP socket on 127.0.0.1:<port> without any token.
	 * Returns 0 if bind succeeds, 1 if blocked.
	 */
	if (argc == 3 && strcmp(argv[1], "net-try-bind") == 0) {
		int s, error;
		struct sockaddr_in sin;

		port = strtoul(argv[2], &end, 10);
		if (*end != '\0' || port > UINT16_MAX)
			return (2);

		s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
		if (s < 0) {
			if (errno == EACCES || errno == EPERM)
				return (1);
			return (2);
		}
		memset(&sin, 0, sizeof(sin));
		sin.sin_family = AF_INET;
		sin.sin_port = htons((uint16_t)port);
		sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
		error = bind(s, (struct sockaddr *)&sin, sizeof(sin));
		close(s);
		if (error == 0)
			return (0);
		if (errno == EACCES || errno == EPERM)
			return (1);
		return (2);
	}

	/*
	 * token-open <token_fd> <filepath> <mode> [twice]
	 *
	 * Authorize on the token, optionally authorize a second time,
	 * then open the file in read or write mode.
	 * Returns 0 if open succeeds, 1 if blocked, 10 if authorize failed.
	 */
	if ((argc == 5 || argc == 6) && strcmp(argv[1], "token-open") == 0) {
		int token_fd, fd, flags;

		token_fd = (int)strtol(argv[2], &end, 10);
		if (*end != '\0')
			return (2);
		if (strcmp(argv[4], "read") == 0)
			flags = O_RDONLY;
		else if (strcmp(argv[4], "write") == 0)
			flags = O_WRONLY;
		else if (strcmp(argv[4], "exec") == 0)
			flags = -1;	/* sentinel for execve path */
		else
			return (2);
		if (fi_authorize(token_fd) != 0)
			return (10);
		if (argc == 6) {
			if (strcmp(argv[5], "twice") != 0)
				return (2);
			if (fi_authorize(token_fd) != 0)
				return (10);
		}
		if (flags == -1) {
			/* Try execve — it won't return on success,
			 * so fork first. */
			pid_t cpid = fork();
			if (cpid < 0) {
				close(token_fd);
				return (2);
			}
			if (cpid == 0) {
				close(token_fd);
				execl(argv[3], argv[3], NULL);
				_exit(errno == EACCES ? 1 : 2);
			}
			{
				int st;
				waitpid(cpid, &st, 0);
				close(token_fd);
				if (WIFEXITED(st))
					return (WEXITSTATUS(st));
				return (2);
			}
		}
		fd = open(argv[3], flags);
		if (fd >= 0) {
			close(fd);
			close(token_fd);
			return (0);
		}
		close(token_fd);
		return (1);
	}

	/*
	 * token-create <token_fd> <filepath>
	 *
	 * Authorize on the token, then try to create a file.
	 * Returns 0 if O_CREAT succeeds, 1 if blocked, 10 if
	 * authorize failed.
	 */
	if (argc == 4 && strcmp(argv[1], "token-create") == 0) {
		int token_fd, fd;

		token_fd = (int)strtol(argv[2], &end, 10);
		if (*end != '\0')
			return (2);
		if (fi_authorize(token_fd) != 0)
			return (10);
		fd = open(argv[3], O_CREAT | O_WRONLY | O_EXCL, 0644);
		if (fd >= 0) {
			unlink(argv[3]);
			close(fd);
			close(token_fd);
			return (0);
		}
		close(token_fd);
		if (errno == EACCES || errno == EPERM)
			return (1);
		return (2);
	}

	/*
	 * token-rename <token_fd> <oldpath> <newpath>
	 *
	 * Authorize on the token, then try to rename.
	 * Returns 0 if rename succeeds, 1 if blocked, 10 if
	 * authorize failed.
	 */
	if (argc == 5 && strcmp(argv[1], "token-rename") == 0) {
		int token_fd;

		token_fd = (int)strtol(argv[2], &end, 10);
		if (*end != '\0')
			return (2);
		if (fi_authorize(token_fd) != 0)
			return (10);
		close(token_fd);
		if (rename(argv[3], argv[4]) == 0)
			return (0);
		if (errno == EACCES || errno == EPERM)
			return (1);
		return (2);
	}

	/*
	 * token-unlink <token_fd> <filepath>
	 *
	 * Authorize on the token, then try to unlink.
	 * Returns 0 if unlink succeeds, 1 if blocked, 10 if
	 * authorize failed.
	 */
	if (argc == 4 && strcmp(argv[1], "token-unlink") == 0) {
		int token_fd;

		token_fd = (int)strtol(argv[2], &end, 10);
		if (*end != '\0')
			return (2);
		if (fi_authorize(token_fd) != 0)
			return (10);
		close(token_fd);
		if (unlink(argv[3]) == 0)
			return (0);
		if (errno == EACCES || errno == EPERM)
			return (1);
		return (2);
	}

	/*
	 * token-uipc-connect <token_fd> <sockpath>
	 *
	 * Authorize on the token, then try to connect to a Unix socket.
	 * Returns 0 if connect succeeds, 1 if blocked, 10 if
	 * authorize failed.
	 */
	if (argc == 4 && strcmp(argv[1], "token-uipc-connect") == 0) {
		int token_fd;

		token_fd = (int)strtol(argv[2], &end, 10);
		if (*end != '\0')
			return (2);
		if (fi_authorize(token_fd) != 0)
			return (10);
		close(token_fd);
		return (unix_socket_connect(argv[3]));
	}

	/*
	 * token-check <token_fd> <filepath>
	 *
	 * Authorize on the token, then try to open the file.
	 * Returns 0 if open succeeds, 1 if blocked, 10 if
	 * authorize failed.
	 */
	if (argc == 4 && strcmp(argv[1], "token-check") == 0) {
		int token_fd, fd;

		token_fd = (int)strtol(argv[2], &end, 10);
		if (*end != '\0')
			return (2);
		if (fi_authorize(token_fd) != 0)
			return (10);
		fd = open(argv[3], O_RDONLY);
		if (fd >= 0) {
			close(fd);
			close(token_fd);
			return (0);
		}
		close(token_fd);
		return (1);
	}

	/*
	 * token-revoke/token-reclaim <token_fd> <ready_fd> <go_fd> <filepath>
	 *
	 * Authorize and establish successful access. Revoke mode closes its
	 * token copy; reclaim mode retains it. Signal ready_fd, wait on go_fd,
	 * then require EACCES when opening the file. Other errors fail the test.
	 */
	if (argc == 6 && (strcmp(argv[1], "token-revoke") == 0 ||
	    strcmp(argv[1], "token-reclaim") == 0)) {
		int token_fd, ready_fd, go_fd, fd;
		char buf;

		token_fd = (int)strtol(argv[2], &end, 10);
		if (*end != '\0')
			return (2);
		ready_fd = (int)strtol(argv[3], &end, 10);
		if (*end != '\0')
			return (2);
		go_fd = (int)strtol(argv[4], &end, 10);
		if (*end != '\0')
			return (2);

		if (fi_authorize(token_fd) != 0)
			return (10);
		/* Establish a working grant before testing its invalidation. */
		fd = open(argv[5], O_RDONLY);
		if (fd < 0)
			return (11);
		close(fd);
		/* Keep the old token live across claim replacement. */
		if (strcmp(argv[1], "token-revoke") == 0)
			close(token_fd);

		if (write(ready_fd, "r", 1) != 1)
			return (12);
		close(ready_fd);

		if (read(go_fd, &buf, 1) != 1)
			return (13);
		close(go_fd);

		fd = open(argv[5], O_RDONLY);
		if (fd < 0)
			return (errno == EACCES ? 0 : 14);
		close(fd);
		return (1);		/* opened — revoke failed */
	}

	if (argc == 5 && strcmp(argv[1], "socket") == 0) {
		int type;

		domain = (int)strtol(argv[2], &end, 10);
		if (*end != '\0')
			return (2);
		type = (int)strtol(argv[3], &end, 10);
		if (*end != '\0')
			return (2);
		protocol = (int)strtol(argv[4], &end, 10);
		if (*end != '\0')
			return (2);
		return (socket_create(domain, type, protocol));
	}

	if (argc == 3 && strcmp(argv[1], "unix-connect") == 0)
		return (unix_socket_connect(argv[2]));

	if (argc == 7 && strcmp(argv[1], "connect") == 0) {
		int type;

		domain = (int)strtol(argv[2], &end, 10);
		if (*end != '\0')
			return (2);
		type = (int)strtol(argv[3], &end, 10);
		if (*end != '\0')
			return (2);
		protocol = (int)strtol(argv[4], &end, 10);
		if (*end != '\0')
			return (2);
		addr = argv[5];
		port = strtoul(argv[6], &end, 10);
		if (*end != '\0' || port > UINT16_MAX)
			return (2);
		return (socket_connect(domain, type, protocol, addr,
		    (uint16_t)port));
	}

	if (argc == 9 && strcmp(argv[1], "net-range") == 0) {
		struct mac_capability_call_args ca;
		struct fi_net_request nr;
		struct fi_reply rpl;
		unsigned long port_min, port_max;

		svc = (int)strtol(argv[2], &end, 10);
		if (*end != '\0')
			return (2);
		op = (int)strtol(argv[3], &end, 10);
		if (*end != '\0')
			return (2);
		domain = (int)strtol(argv[4], &end, 10);
		if (*end != '\0')
			return (2);
		protocol = (int)strtol(argv[5], &end, 10);
		if (*end != '\0')
			return (2);
		port_min = strtoul(argv[6], &end, 10);
		if (*end != '\0' || port_min > UINT16_MAX)
			return (2);
		port_max = strtoul(argv[7], &end, 10);
		if (*end != '\0' || port_max > UINT16_MAX)
			return (2);
		direction = strtoul(argv[8], &end, 10);
		if (*end != '\0' || direction > UINT8_MAX)
			return (2);

		memset(&nr, 0, sizeof(nr));
		nr.op = (uint32_t)op;
		nr.domain = domain;
		nr.protocol = protocol;
		nr.port_min = htons((uint16_t)port_min);
		nr.port_max = htons((uint16_t)port_max);
		nr.direction = (uint8_t)direction;

		memset(&ca, 0, sizeof(ca));
		ca.req = &nr;
		ca.req_len = sizeof(nr);
		ca.reply = &rpl;
		ca.reply_len = sizeof(rpl);
		if (ioctl(svc, MAC_CAPABILITY_CALL, &ca) == 0)
			return (0);
		if (errno == EBUSY || errno == EACCES || errno == EPERM)
			return (1);
		return (2);
	}

	/*
	 * net-query <svc_fd> <domain> <protocol> <port_min> <port_max>
	 *     <direction> <expected_flags>
	 */
	if (argc == 9 && strcmp(argv[1], "net-query") == 0) {
		unsigned long port_min, port_max, expected_flags;

		svc = (int)strtol(argv[2], &end, 10);
		if (*end != '\0')
			return (2);
		domain = (int)strtol(argv[3], &end, 10);
		if (*end != '\0')
			return (2);
		protocol = (int)strtol(argv[4], &end, 10);
		if (*end != '\0')
			return (2);
		port_min = strtoul(argv[5], &end, 10);
		if (*end != '\0' || port_min > UINT16_MAX)
			return (2);
		port_max = strtoul(argv[6], &end, 10);
		if (*end != '\0' || port_max > UINT16_MAX)
			return (2);
		direction = strtoul(argv[7], &end, 10);
		if (*end != '\0' || direction > UINT8_MAX)
			return (2);
		expected_flags = strtoul(argv[8], &end, 10);
		if (*end != '\0' || expected_flags > UINT32_MAX)
			return (2);

		return (fi_net_query(svc, domain, protocol,
		    (uint16_t)port_min, (uint16_t)port_max,
		    (uint8_t)direction, (uint32_t)expected_flags));
	}

	/*
	 * jail-create <name>
	 *
	 * Try to create a persist jail with the given name.
	 * Returns 0 if jail_set succeeds, 1 if EACCES/EPERM, 2 on other error.
	 * On success, prints the JID to stdout.
	 */
	if (argc == 3 && strcmp(argv[1], "jail-create") == 0) {
		struct iovec iov[6];
		char *jname = argv[2];
		int jid, persist = 1;

		iov[0].iov_base = __DECONST(char *, "name");
		iov[0].iov_len = sizeof("name");
		iov[1].iov_base = jname;
		iov[1].iov_len = strlen(jname) + 1;
		iov[2].iov_base = __DECONST(char *, "path");
		iov[2].iov_len = sizeof("path");
		iov[3].iov_base = __DECONST(char *, "/");
		iov[3].iov_len = sizeof("/");
		iov[4].iov_base = __DECONST(char *, "persist");
		iov[4].iov_len = sizeof("persist");
		iov[5].iov_base = &persist;
		iov[5].iov_len = sizeof(persist);

		jid = jail_set(iov, 6, JAIL_CREATE);
		if (jid >= 0) {
			char buf[16];
			int len = snprintf(buf, sizeof(buf), "%d\n", jid);
			write(STDOUT_FILENO, buf, (size_t)len);
			return (0);
		}
		if (errno == EACCES || errno == EPERM)
			return (1);
		return (2);
	}

	/*
	 * jail-get <jid>
	 *
	 * Try jail_get on the given JID.
	 * Returns 0 on success, 1 if EACCES/EPERM.
	 */
	if (argc == 3 && strcmp(argv[1], "jail-get") == 0) {
		struct iovec iov[2];
		int jid;

		jid = (int)strtol(argv[2], &end, 10);
		if (*end != '\0')
			return (2);

		iov[0].iov_base = __DECONST(char *, "jid");
		iov[0].iov_len = sizeof("jid");
		iov[1].iov_base = &jid;
		iov[1].iov_len = sizeof(jid);

		if (jail_get(iov, 2, 0) >= 0)
			return (0);
		if (errno == EACCES || errno == EPERM)
			return (1);
		return (2);
	}

	/*
	 * jail-remove <jid>
	 *
	 * Try jail_remove on the given JID.
	 * Returns 0 on success, 1 if EACCES/EPERM.
	 */
	if (argc == 3 && strcmp(argv[1], "jail-remove") == 0) {
		int jid;

		jid = (int)strtol(argv[2], &end, 10);
		if (*end != '\0')
			return (2);

		if (jail_remove(jid) == 0)
			return (0);
		if (errno == EACCES || errno == EPERM)
			return (1);
		return (2);
	}

	/*
	 * jail-token-create <token_fd> <name>
	 *
	 * Authorize on the token, then try to create a persist jail.
	 * Returns 0 if jail_set succeeds, 1 if EACCES/EPERM,
	 * 10 if authorize failed.  On success, prints JID.
	 */
	if (argc == 4 && strcmp(argv[1], "jail-token-create") == 0) {
		int token_fd, jid, persist = 1;
		char *jname;
		struct iovec iov[6];

		token_fd = (int)strtol(argv[2], &end, 10);
		if (*end != '\0')
			return (2);
		jname = argv[3];

		if (fi_authorize(token_fd) != 0)
			return (10);
		close(token_fd);

		iov[0].iov_base = __DECONST(char *, "name");
		iov[0].iov_len = sizeof("name");
		iov[1].iov_base = jname;
		iov[1].iov_len = strlen(jname) + 1;
		iov[2].iov_base = __DECONST(char *, "path");
		iov[2].iov_len = sizeof("path");
		iov[3].iov_base = __DECONST(char *, "/");
		iov[3].iov_len = sizeof("/");
		iov[4].iov_base = __DECONST(char *, "persist");
		iov[4].iov_len = sizeof("persist");
		iov[5].iov_base = &persist;
		iov[5].iov_len = sizeof(persist);

		jid = jail_set(iov, 6, JAIL_CREATE);
		if (jid >= 0) {
			char buf[16];
			int len = snprintf(buf, sizeof(buf), "%d\n", jid);
			write(STDOUT_FILENO, buf, (size_t)len);
			return (0);
		}
		if (errno == EACCES || errno == EPERM)
			return (1);
		return (2);
	}

	/*
	 * token-query <token_fd> <svc_fd> <target_fd>
	 *
	 * Authorize on the token, then query the vnode via svc_fd.
	 * Returns the query flags as exit code (0-7), 10 if authorize
	 * failed, 11 if query failed.
	 */
	if (argc == 5 && strcmp(argv[1], "token-query") == 0) {
		struct mac_capability_call_args ca;
		struct fi_request req;
		struct fi_reply rpl;
		int token_fd, svc_fd, target_fd;

		token_fd = (int)strtol(argv[2], &end, 10);
		if (*end != '\0')
			return (2);
		svc_fd = (int)strtol(argv[3], &end, 10);
		if (*end != '\0')
			return (2);
		target_fd = (int)strtol(argv[4], &end, 10);
		if (*end != '\0')
			return (2);

		if (fi_authorize(token_fd) != 0)
			return (10);
		close(token_fd);

		memset(&req, 0, sizeof(req));
		req.op = FI_OP_QUERY;
		req.actions = FI_FS_ALL;
		memset(&ca, 0, sizeof(ca));
		ca.req = &req;
		ca.req_len = sizeof(req);
		ca.req_fds = &target_fd;
		ca.req_nfds = 1;
		ca.reply = &rpl;
		ca.reply_len = sizeof(rpl);
		if (ioctl(svc_fd, MAC_CAPABILITY_CALL, &ca) != 0)
			return (11);
		return ((int)(rpl.flags & 0x07));
	}

	if (argc != 9)
		return (2);

	svc = (int)strtol(argv[1], &end, 10);
	if (*end != '\0')
		return (2);
	op = (int)strtol(argv[2], &end, 10);
	if (*end != '\0')
		return (2);
	domain = (int)strtol(argv[3], &end, 10);
	if (*end != '\0')
		return (2);
	protocol = (int)strtol(argv[4], &end, 10);
	if (*end != '\0')
		return (2);
	port = strtoul(argv[5], &end, 10);
	if (*end != '\0' || port > UINT16_MAX)
		return (2);
	direction = strtoul(argv[6], &end, 10);
	if (*end != '\0' || direction > UINT8_MAX)
		return (2);
	addr = argv[7];
	prefix = strtoul(argv[8], &end, 10);
	if (*end != '\0' || prefix > UINT8_MAX)
		return (2);

	if (fi_net_call(svc, (uint32_t)op, domain, protocol,
	    htons((uint16_t)port), (uint8_t)direction, addr,
	    (uint8_t)prefix) == 0)
		return (0);
	if (errno == EBUSY)
		return (1);
	return (2);
}
