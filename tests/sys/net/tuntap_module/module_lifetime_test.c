/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard
 *
 * Run only in a disposable guest with tuntap built as a module.  These
 * cases exercise normal descriptor/module lifetime, not packet traffic.
 */
#include <sys/types.h>
#include <sys/linker.h>
#include <sys/module.h>
#include <sys/poll.h>
#include <net/if_desc.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <string.h>
#include <unistd.h>

static int
module_ready(const atf_tc_t *tc)
{
	int file, marker;

	if (!atf_tc_get_config_var_as_bool_wd(tc, "allow_module_unload", false))
		atf_tc_skip("DEFERRED_LOADABLE_TUNTAP: disposable module guest required");
	file = kldfind("if_tuntap.ko");
	if (file < 0) {
		if (modfind("if_tuntap") >= 0)
			atf_tc_skip("DEFERRED_LOADABLE_TUNTAP: driver is built in");
		file = kldload("if_tuntap");
	}
	ATF_REQUIRE_MSG(file > 0, "load tuntap: %s", strerror(errno));
	marker = open("module-owned", O_WRONLY | O_CREAT | O_EXCL, 0600);
	ATF_REQUIRE(marker >= 0);
	ATF_REQUIRE_EQ(0, close(marker));
	return (file);
}

static void
aliases_present(void)
{
	ATF_REQUIRE(modfind("if_tuntap") >= 0);
	ATF_REQUIRE(modfind("if_tun") >= 0);
	ATF_REQUIRE(modfind("if_tap") >= 0);
}

ATF_TC_WITH_CLEANUP(data_pins_module);
ATF_TC_HEAD(data_pins_module, tc)
{
	atf_tc_set_md_var(tc, "descr", "live and HUP data descriptors pin tuntap; last close permits unload and reload");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "is_exclusive", "true");
	atf_tc_set_md_var(tc, "timeout", "60");
}
ATF_TC_BODY(data_pins_module, tc)
{
	struct pollfd pfd;
	int file, control, data, cycle;
	char byte;

	file = module_ready(tc);
	for (cycle = 0; cycle < 2; cycle++) {
		aliases_present();
		control = ifnet_create("tap", NULL, 0, IFNR_DATA,
		    IFNET_F_OWNING | IFNET_F_NOPATHOPEN);
		ATF_REQUIRE_MSG(control >= 0, "create: %s", strerror(errno));
		data = ifnet_derive(control, 0, IFNET_DERIVE_DATA);
		ATF_REQUIRE_MSG(data >= 0, "derive: %s", strerror(errno));
		ATF_REQUIRE_ERRNO(EBUSY, kldunload(file) == -1);
		/* An unload refusal must leave both compatibility aliases intact. */
		aliases_present();
		ATF_REQUIRE_EQ(0, close(control));
		pfd.fd = data;
		pfd.events = POLLIN | POLLOUT;
		ATF_REQUIRE_EQ(1, poll(&pfd, 1, 0));
		ATF_REQUIRE((pfd.revents & POLLHUP) != 0);
		ATF_REQUIRE_EQ(0, read(data, &byte, 1));
		/* Even a disconnected descriptor still owns provider operations. */
		ATF_REQUIRE_ERRNO(EBUSY, kldunload(file) == -1);
		aliases_present();
		ATF_REQUIRE_EQ(0, close(data));
		ATF_REQUIRE_MSG(kldunload(file) == 0, "last-close unload: %s", strerror(errno));
		ATF_REQUIRE_ERRNO(ENOENT, modfind("if_tuntap") == -1);
		ATF_REQUIRE_ERRNO(ENOENT, modfind("if_tun") == -1);
		ATF_REQUIRE_ERRNO(ENOENT, modfind("if_tap") == -1);
		file = kldload("if_tuntap");
		ATF_REQUIRE_MSG(file > 0, "reload: %s", strerror(errno));
	}
	aliases_present();
}
ATF_TC_CLEANUP(data_pins_module, tc)
{
	(void)tc;
	/* No cleanup mutation when the explicit guest gate skipped the case. */
	if (access("module-owned", F_OK) == 0 && modfind("if_tuntap") < 0)
		(void)kldload("if_tuntap");
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, data_pins_module);
	return (atf_no_error());
}
