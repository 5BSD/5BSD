/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#include <sys/types.h>
#include <sys/ioctl.h>
#include <net/if.h>
#include <net/if_desc.h>
#include <net/vnet_desc.h>
#include <errno.h>
#include "fabric_keeper.h"
#include "fabric_keeper_inspect.h"

int
fabric_keeper_inspect(const struct fabric_keeper *keeper, uint64_t slot,
    enum fabric_keeper_kind kind, struct fabric_keeper_info *out)
{
	struct fabric_keeper_info result = { .slot = slot, .kind = kind };
	struct ifnet_info interface = { 0 };
	struct vnet_info stack = { 0 };
	enum fabric_keeper_kind admitted_kind;
	int fd, error;

	if (out == NULL || (kind != FABRIC_KEEPER_INTERFACE &&
	    kind != FABRIC_KEEPER_STACK))
		return (EINVAL);
	error = fabric_keeper_get(keeper, slot, &fd);
	if (error != 0)
		return (error);
	error = fabric_keeper_get_kind(keeper, slot, &admitted_kind);
	if (error != 0)
		return (error);
	if (admitted_kind != kind)
		return (EPROTO);
	if (kind == FABRIC_KEEPER_INTERFACE) {
		if (ioctl(fd, IFNIOC_INFO, &interface) == -1)
			return (errno != 0 ? errno : EIO);
		if ((interface.ifni_flags & IFNI_F_OWNING) == 0)
			return (EPROTO);
		if (interface.ifni_index == 0 ||
		    (interface.ifni_rights & IFNR_INFO) == 0 ||
		    (interface.ifni_rights & ~(IFNR_ALL | IFNR_DRIVER)) != 0)
			return (EPROTO);
		result.object_id = interface.ifni_index;
		result.generation = interface.ifni_gen;
		result.rights = interface.ifni_rights;
		result.flags = interface.ifni_flags;
	} else {
		if (ioctl(fd, VNIOC_INFO, &stack) == -1)
			return (errno != 0 ? errno : EIO);
		if ((stack.vni_flags & (VNI_F_OWNING | VNI_F_NETONLY)) !=
		    (VNI_F_OWNING | VNI_F_NETONLY) || stack.vni_jid <= 0 ||
		    (stack.vni_rights & VNR_INFO) == 0 ||
		    (stack.vni_rights & ~VNR_ALL) != 0)
			return (EPROTO);
		if ((stack.vni_flags & VNI_F_DYING) != 0)
			return (ENOENT);
		result.object_id = (uint32_t)stack.vni_jid;
		result.rights = stack.vni_rights;
		result.flags = stack.vni_flags;
	}
	*out = result;
	return (0);
}

int
fabric_keeper_inspect_next(const struct fabric_keeper *keeper, uint64_t after,
    struct fabric_keeper_info *out)
{
	enum fabric_keeper_kind kind;
	uint64_t slot;
	int fd, error;

	if (out == NULL)
		return (EINVAL);
	error = fabric_keeper_next(keeper, after, &slot, &fd);
	if (error != 0)
		return (error);
	error = fabric_keeper_get_kind(keeper, slot, &kind);
	if (error == 0)
		error = fabric_keeper_inspect(keeper, slot, kind, out);
	/* ENOENT is reserved for the table's end, never an unhealthy owner. */
	return (error == ENOENT ? ESTALE : error);
}
