/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#include <sys/types.h>
#include <sys/ioctl.h>
#include <net/if.h>
#include <net/if_desc.h>
#include <net/vnet_desc.h>
#include <errno.h>
#include <stdarg.h>
#include <string.h>
#include <atf-c.h>
#include "fabric_keeper.h"
#include "fabric_keeper_inspect.h"

static struct ifnet_info mock_interface;
static struct vnet_info mock_stack;
static int get_error, ioctl_error, calls;
static enum fabric_keeper_kind mock_kind = FABRIC_KEEPER_INTERFACE;
static const struct fabric_keeper *const mock_keeper = (const void *)&get_error;
static int
fake_get(const struct fabric_keeper *k, uint64_t slot, int *fd)
{
	if (k == NULL || slot == 0)
		return (EINVAL);
	ATF_REQUIRE(k == mock_keeper);
	ATF_REQUIRE_EQ(19, slot);
	if (get_error != 0)
		return (get_error);
	*fd = 23;
	return (0);
}
static int
fake_ioctl(int fd, unsigned long command, ...)
{
	va_list ap;
	void *out;

	ATF_REQUIRE_EQ(23, fd);
	calls++;
	if (ioctl_error != 0) {
		errno = ioctl_error;
		return (-1);
	}
	va_start(ap, command);
	out = va_arg(ap, void *);
	va_end(ap);
	if (command == IFNIOC_INFO)
		memcpy(out, &mock_interface, sizeof(mock_interface));
	else {
		ATF_REQUIRE_EQ(VNIOC_INFO, command);
		memcpy(out, &mock_stack, sizeof(mock_stack));
	}
	return (0);
}
static int
fake_kind(const struct fabric_keeper *k, uint64_t slot,
    enum fabric_keeper_kind *kind)
{
	int fd, error;

	error = fake_get(k, slot, &fd);
	if (error == 0)
		*kind = mock_kind;
	return (error);
}
static int
fake_next(const struct fabric_keeper *k, uint64_t after, uint64_t *slot, int *fd)
{
	if (k == NULL)
		return (EINVAL);
	if (after >= 19)
		return (ENOENT);
	*slot = 19;
	return (fake_get(k, *slot, fd));
}
#define fabric_keeper_get_kind fake_kind
#define fabric_keeper_next fake_next
#define fabric_keeper_get fake_get
#define ioctl fake_ioctl
#include "fabric_keeper_inspect.c"
#undef ioctl
#undef fabric_keeper_get
#undef fabric_keeper_get_kind
#undef fabric_keeper_next

ATF_TC_WITHOUT_HEAD(inventory);
ATF_TC_BODY(inventory, tc)
{
	struct fabric_keeper_info out;

	mock_interface.ifni_index = 7;
	mock_interface.ifni_gen = 0; /* Generation is a hint; wrap is not corruption. */
	mock_interface.ifni_flags = IFNI_F_OWNING | IFNI_F_LOANED;
	mock_interface.ifni_rights = IFNR_INFO | IFNR_DERIVE;
	ATF_REQUIRE_EQ(0, fabric_keeper_inspect(mock_keeper, 19,
	    FABRIC_KEEPER_INTERFACE, &out));
	ATF_CHECK_EQ(19, out.slot);
	ATF_CHECK_EQ(FABRIC_KEEPER_INTERFACE, out.kind);
	ATF_CHECK_EQ(7, out.object_id);
	ATF_CHECK_EQ(0, out.generation);
	ATF_CHECK_EQ(mock_interface.ifni_rights, out.rights);
	ATF_CHECK_EQ(mock_interface.ifni_flags, out.flags);
	mock_kind = FABRIC_KEEPER_STACK;
	mock_stack.vni_jid = 31;
	mock_stack.vni_flags = VNI_F_OWNING | VNI_F_NETONLY;
	mock_stack.vni_rights = VNR_INFO | VNR_DERIVE;
	ATF_REQUIRE_EQ(0, fabric_keeper_inspect(mock_keeper, 19,
	    FABRIC_KEEPER_STACK, &out));
	ATF_CHECK_EQ(FABRIC_KEEPER_STACK, out.kind);
	ATF_CHECK_EQ(31, out.object_id);
	ATF_CHECK_EQ(0, out.generation);
	ATF_CHECK_EQ(mock_stack.vni_rights, out.rights);
	ATF_CHECK_EQ(2, calls);
	ATF_REQUIRE_EQ(0, fabric_keeper_inspect_next(mock_keeper, 0, &out));
	ATF_CHECK_EQ(19, out.slot);
	ATF_CHECK_EQ(FABRIC_KEEPER_STACK, out.kind);
	ATF_REQUIRE_EQ(ENOENT, fabric_keeper_inspect_next(mock_keeper, 19, &out));
	ATF_CHECK_EQ(19, out.slot);

}
static void
refused(enum fabric_keeper_kind kind, int error)
{
	struct fabric_keeper_info before, out;

	memset(&before, 0x5a, sizeof(before));
	out = before;
	ATF_REQUIRE_EQ(error, fabric_keeper_inspect(mock_keeper, 19, kind, &out));
	ATF_CHECK_EQ(0, memcmp(&out, &before, sizeof(out)));
}
ATF_TC_WITHOUT_HEAD(refusals);
ATF_TC_BODY(refusals, tc)
{
	get_error = ENOENT;
	refused(FABRIC_KEEPER_STACK, ENOENT);
	ATF_CHECK_EQ(0, calls);
	get_error = 0;
	mock_kind = FABRIC_KEEPER_STACK;
	ioctl_error = ENOTTY;
	refused(FABRIC_KEEPER_STACK, ENOTTY);
	ioctl_error = 0;
	mock_kind = FABRIC_KEEPER_INTERFACE;
	refused(FABRIC_KEEPER_INTERFACE, EPROTO);
	mock_interface.ifni_flags = IFNI_F_OWNING;
	mock_interface.ifni_rights = IFNR_INFO;
	refused(FABRIC_KEEPER_INTERFACE, EPROTO); /* index zero */
	mock_interface.ifni_index = 1;
	mock_interface.ifni_rights |= UINT64_C(1) << 62;
	refused(FABRIC_KEEPER_INTERFACE, EPROTO);
	refused(FABRIC_KEEPER_STACK, EPROTO); /* admitted kind mismatch */
	mock_kind = FABRIC_KEEPER_STACK;
	refused(FABRIC_KEEPER_STACK, EPROTO);
	mock_stack.vni_jid = 2;
	mock_stack.vni_flags = VNI_F_OWNING | VNI_F_NETONLY;
	mock_stack.vni_rights = VNR_INFO;
	mock_stack.vni_flags |= VNI_F_DYING;
	refused(FABRIC_KEEPER_STACK, ENOENT);
	{
		struct fabric_keeper_info out = { .slot = 77 };

		ATF_REQUIRE_EQ(ESTALE,
		    fabric_keeper_inspect_next(mock_keeper, 0, &out));
		ATF_CHECK_EQ(77, out.slot);
	}
	mock_stack.vni_flags &= ~VNI_F_DYING;
	mock_stack.vni_rights |= UINT64_C(1) << 62;
	refused(FABRIC_KEEPER_STACK, EPROTO);
}
ATF_TC_WITHOUT_HEAD(arguments);
ATF_TC_BODY(arguments, tc)
{
	struct fabric_keeper_info out;

	ATF_CHECK_EQ(EINVAL, fabric_keeper_inspect(NULL, 19,
	    FABRIC_KEEPER_STACK, &out));
	ATF_CHECK_EQ(EINVAL, fabric_keeper_inspect(mock_keeper, 0,
	    FABRIC_KEEPER_STACK, &out));
	ATF_CHECK_EQ(EINVAL, fabric_keeper_inspect(mock_keeper, 19,
	    FABRIC_KEEPER_STACK, NULL));
	refused(0, EINVAL);
	ATF_CHECK_EQ(0, calls);
}
ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, inventory);
	ATF_TP_ADD_TC(tp, refusals);
	ATF_TP_ADD_TC(tp, arguments);
	return (atf_no_error());
}
