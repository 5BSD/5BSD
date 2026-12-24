/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

/*
 * 5BSD: network interface descriptors (ifnet(2)).
 *
 * A descriptor names one struct ifnet by reference, carries a fixed set of
 * IFNR_* rights that only shrink, and works only while its interface is in
 * the network stack it was minted in.  Privilege is checked once, at mint,
 * for each right; holding the right is enough afterwards.
 */

#ifndef _NET_IF_DESC_H_
#define	_NET_IF_DESC_H_

#include <sys/types.h>
#include <sys/ioccom.h>

/*
 * The size of ifni_name: IFNAMSIZ of <net/if.h>, which this header does
 * not include, so it can come before or after it (the kernel asserts that
 * the two agree).
 */
#define	IFNET_NAMESIZE	16

/*
 * Rights.  Each needs, at mint, the privileges its requests need on the
 * name path (ifnet(2)); IFNR_DRIVER is never part of IFNR_ALL.
 */
#define	IFNR_INFO	0x0000000000000001ULL	/* reads, IFNIOC_INFO */
#define	IFNR_FLAGS	0x0000000000000002ULL	/* SIOCSIFFLAGS */
#define	IFNR_MTU	0x0000000000000004ULL	/* SIOCSIFMTU */
#define	IFNR_ADDR	0x0000000000000008ULL	/* inet and inet6 addresses */
#define	IFNR_ND6	0x0000000000000010ULL	/* SIOCSIFINFO_{FLAGS,IN6} */
#define	IFNR_CONFIG	0x0000000000000020ULL	/* descr, metric, caps, mcast */
#define	IFNR_HW		0x0000000000000040ULL	/* media, tunnel, lladdr */
#define	IFNR_NAME	0x0000000000000080ULL	/* SIOCSIFNAME */
#define	IFNR_LABEL	0x0000000000000100ULL	/* SIOCSIFMAC */
#define	IFNR_VMOVE	0x0000000000000200ULL	/* IFNIOC_VMOVE, IFNIOC_VRECLAIM */
#define	IFNR_DESTROY	0x0000000000000400ULL	/* IFNIOC_DESTROY */
#define	IFNR_DERIVE	0x0000000000000800ULL	/* ifnet_derive(2) */
#define	IFNR_GROUP	0x0000000000001000ULL	/* SIOC[AD]IFGROUP */
#define	IFNR_MEMBERS	0x0000000000002000ULL	/* container membership */
#define	IFNR_SPAWN	0x0000000000010000ULL	/* ifnet_create_child(2) */
#define	IFNR_JOIN	0x0000000000004000ULL	/* interface may be joined */
#define	IFNR_DATA	0x0000000000008000ULL	/* derive tun/tap data access */
#define	IFNR_DRIVER	0x8000000000000000ULL	/* driver requests, opt-in */

#define	IFNR_ALL	(IFNR_INFO | IFNR_FLAGS | IFNR_MTU | IFNR_ADDR |	\
			 IFNR_ND6 | IFNR_CONFIG | IFNR_HW | IFNR_NAME |		\
			 IFNR_LABEL | IFNR_VMOVE | IFNR_DESTROY |		\
			 IFNR_DERIVE | IFNR_GROUP | IFNR_MEMBERS | IFNR_SPAWN | \
			 IFNR_JOIN | IFNR_DATA)

/* ifnet_open(2), ifnet_create(2) and ifnet_derive(2) flags. */
#define	IFNET_F_CLOEXEC		0x00000001	/* close-on-exec */
#define	IFNET_F_CLOFORK		0x00000002	/* close-on-fork */
#define	IFNET_F_OWNING		0x00000004	/* ifnet_create: last close destroys */
#define	IFNET_F_NOPATHOPEN	0x00000008	/* tun/tap: deny device-path opens */
#define	IFNET_DERIVE_PEER	0x00000100	/* ifnet_derive: the peer */
#define	IFNET_DERIVE_DATA	0x00000200	/* ifnet_derive: tun/tap data */

struct ifnet_vlan_child {
	uint16_t	ivc_tag;
	uint16_t	ivc_proto;
};

struct ifnet_member_req {
	int		imr_fd;
	uint32_t	imr_flags;
	uint16_t	imr_tag;
	uint16_t	imr_proto;
	uint32_t	imr_spare[3];
};

/* IFNIOC_INFO. */
struct ifnet_info {
	char		ifni_name[IFNET_NAMESIZE]; /* current name */
	uint32_t	ifni_index;		/* index */
	uint32_t	ifni_gen;		/* index generation (a hint) */
	uint64_t	ifni_rights;		/* the descriptor's IFNR_* */
	uint32_t	ifni_flags;		/* IFNI_F_* */
	uint32_t	ifni_pad;
};

#define	IFNI_F_LOANED	0x00000001	/* moved here from its home stack */
#define	IFNI_F_OWNING	0x00000002	/* its last close destroys the interface */

/* Descriptor requests; any other 'O' request is ENOTTY. */
#define	IFNIOC_GROUP	'O'
#define	IFNIOC_INFO	_IOR('O', 1, struct ifnet_info)
#define	IFNIOC_LIMIT	_IOW('O', 2, uint64_t)
#define	IFNIOC_VMOVE	_IOW('O', 3, int)	/* into a jail descriptor's jail */
#define	IFNIOC_VRECLAIM	_IOW('O', 4, int)	/* back from a jail descriptor's jail */
#define	IFNIOC_DESTROY	_IO('O', 5)
#define	IFNIOC_VLAN_SET	_IOW('O', 8, struct ifnet_member_req)
#define	IFNIOC_VLAN_CLEAR	_IO('O', 9)
#define	IFNIOC_LAGG_ADD	_IOW('O', 10, struct ifnet_member_req)
#define	IFNIOC_LAGG_DEL	_IOW('O', 11, struct ifnet_member_req)
#define	IFNIOC_LIMIT_VLAN	_IOW('O', 12, struct ifnet_vlan_range)

/* Inclusive VLAN range.  Zero is never a valid tag. */
struct ifnet_vlan_range {
	uint16_t	ivr_lo;
	uint16_t	ivr_hi;
};

#ifndef _KERNEL
__BEGIN_DECLS
int	ifnet_open(const char *, u_int, uint64_t, int);
int	ifnet_create(const char *, const void *, size_t, uint64_t, int);
int	ifnet_create_at(int, const char *, const void *, size_t, uint64_t, int);
int	ifnet_open_at(int, const char *, u_int, uint64_t, int);
int	ifnet_derive_at(int, int, uint64_t, int);
int	ifnet_create_child(int, const char *, const void *, size_t, uint64_t, int);
int	ifnet_derive(int, uint64_t, int);
__END_DECLS
#endif

#endif /* !_NET_IF_DESC_H_ */
