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
#define	IFNR_DRIVER	0x8000000000000000ULL	/* driver requests, opt-in */

#define	IFNR_ALL	(IFNR_INFO | IFNR_FLAGS | IFNR_MTU | IFNR_ADDR |	\
			 IFNR_ND6 | IFNR_CONFIG | IFNR_HW | IFNR_NAME |		\
			 IFNR_LABEL | IFNR_VMOVE | IFNR_DESTROY |		\
			 IFNR_DERIVE | IFNR_GROUP)

/* ifnet_open(2), ifnet_create(2) and ifnet_derive(2) flags. */
#define	IFNET_F_CLOEXEC		0x00000001	/* close-on-exec */
#define	IFNET_F_CLOFORK		0x00000002	/* close-on-fork */
#define	IFNET_F_OWNING		0x00000004	/* ifnet_create: last close destroys */
#define	IFNET_DERIVE_PEER	0x00000100	/* ifnet_derive: the peer */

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
#define	IFNI_F_MARKED	0x00000004	/* minted credential (test kernels only) */

/* Descriptor requests; any other 'O' request is ENOTTY. */
#define	IFNIOC_GROUP	'O'
#define	IFNIOC_INFO	_IOR('O', 1, struct ifnet_info)
#define	IFNIOC_LIMIT	_IOW('O', 2, uint64_t)
#define	IFNIOC_VMOVE	_IOW('O', 3, int)	/* into a jail descriptor's jail */
#define	IFNIOC_VRECLAIM	_IOW('O', 4, int)	/* back from a jail descriptor's jail */
#define	IFNIOC_DESTROY	_IO('O', 5)

/*
 * debug.ifdesc.test_fd_descmint (options IFDESC_TEST_HOOKS, test kernels
 * only): whether a descriptor's credential is a mint credential, and
 * whether a copy of it is.
 */
struct ifdesc_test_descmint {
	int32_t		itd_marked;
	int32_t		itd_copy_marked;
};

/*
 * The ifdtest interface (options IFDESC_TEST_HOOKS, test kernels only):
 * the privilege its driver checks, in ifr_media of SIOCSIFMEDIA or ifd_cmd
 * of SIOCSDRVSPEC.  With IFDTEST_F_CAPTURED (SIOCSIFMEDIA), the check is
 * made on the credential the interface captured when it came up.
 */
#define	IFDTEST_PRIV(p)		(p)
#define	IFDTEST_F_CAPTURED	0x40000000

#ifndef _KERNEL
__BEGIN_DECLS
int	ifnet_open(const char *, u_int, uint64_t, int);
int	ifnet_create(const char *, const void *, size_t, uint64_t, int);
int	ifnet_derive(int, uint64_t, int);
__END_DECLS
#endif

#endif /* !_NET_IF_DESC_H_ */
