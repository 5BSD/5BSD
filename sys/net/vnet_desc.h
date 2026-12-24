/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

#ifndef _NET_VNET_DESC_H_
#define _NET_VNET_DESC_H_

#include <sys/ioccom.h>
#include <sys/types.h>

#ifdef _KERNEL
#include <sys/queue.h>
#include <sys/selinfo.h>
#include <sys/_lock.h>
#include <sys/_mutex.h>

struct file;
struct prison;
struct thread;
struct ucred;

struct vnetdesc {
	LIST_ENTRY(vnetdesc)	vd_link;
	struct prison		*vd_pr;
	struct mtx		 vd_lock;
	struct selinfo		 vd_selinfo;
	uint64_t		 vd_rights;
	uint32_t		 vd_flags;
};

#define VNETDESC_LOCK(vd)	mtx_lock(&(vd)->vd_lock)
#define VNETDESC_UNLOCK(vd)	mtx_unlock(&(vd)->vd_lock)
#define VNETDESC_LOCK_INIT(vd)	mtx_init(&(vd)->vd_lock, "vnetdesc", NULL, MTX_DEF)
#define VNETDESC_LOCK_DESTROY(vd)	mtx_destroy(&(vd)->vd_lock)

#define VDF_OWNING	0x00000001
#define VDF_HUP		0x00000002

int vnetdesc_alloc(struct thread *, struct prison *, struct ucred *,
	uint64_t, int, int, int *);
int vnetdesc_get_prison(struct file *, uint64_t, struct prison **);
void vnetdesc_prison_cleanup(struct prison *);
#endif

/* vnet_create(2) and vnet_open(2) descriptor flags. */
#define VNET_F_CLOEXEC	0x00000001
#define VNET_F_CLOFORK	0x00000002

/* VNET descriptor rights.  Rights may only be removed. */
#define VNR_INFO		0x00000001ULL
#define VNR_ENTER		0x00000002ULL
#define VNR_SOCKET		0x00000004ULL
#define VNR_IFCREATE		0x00000008ULL
#define VNR_IFOPEN		0x00000010ULL
#define VNR_IFMINT		0x00000020ULL
#define VNR_IFMOVE		0x00000040ULL
#define VNR_PF			0x00000080ULL
#define VNR_SYSCTL		0x00000100ULL
#define VNR_DERIVE		0x00000200ULL
#define VNR_IFCREATE_BASIC	0x00000400ULL
#define VNR_ALL			(VNR_INFO | VNR_ENTER | VNR_SOCKET | \
				VNR_IFCREATE | VNR_IFOPEN | VNR_IFMINT | \
				VNR_IFMOVE | VNR_PF | VNR_SYSCTL | VNR_DERIVE | \
				VNR_IFCREATE_BASIC)

#define VNI_F_NETONLY	0x00000001
#define VNI_F_OWNING	0x00000002
#define VNI_F_DYING	0x00000004

struct vnet_info {
	uint32_t	vni_flags;
	int32_t		vni_jid;
	uint64_t	vni_rights;
};

/* Bounded MIB request used by VNIOC_SYSCTL. */
#define VNET_SYSCTL_NAME_MAX	24
#define VNET_SYSCTL_MAXLEN	(16 * 1024 * 1024)
struct vnet_sysctl {
	int32_t		vs_name[VNET_SYSCTL_NAME_MAX];
	uint32_t	vs_namelen;
	void		*vs_old;
	size_t		vs_oldlen;
	const void	*vs_new;
	size_t		vs_newlen;
};

#define VNIOC_INFO	_IOR('O', 32, struct vnet_info)
#define VNIOC_LIMIT	_IOW('O', 33, uint64_t)
#define VNIOC_SYSCTL	_IOWR('O', 34, struct vnet_sysctl)

#ifndef _KERNEL
#include <sys/cdefs.h>

__BEGIN_DECLS
int vnet_create(int, uint64_t, int);
int vnet_open(int, uint64_t, int);
__END_DECLS
#endif

#endif /* _NET_VNET_DESC_H_ */
