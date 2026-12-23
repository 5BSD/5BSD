/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Commands that change a file's label, on file systems made for the case on
 * md(4).  No rule is loaded and no process is labelled, so nothing here
 * constrains any process.
 */

#include <sys/mac.h>

#include "idle_common.h"

#define	MD_FILE		"md_unit"
#define	LFILE		"mnt/file"

#define	HOOKS_COUNTER	"security.mac.test_hooks.counter."

/* A file on a fresh UFS made with newfs(8) and these options. */
static int
open_on_fresh_ufs(const char *newfs_opts)
{
	char cmd[128];
	int fd;

	ATF_REQUIRE_MSG(system("mdconfig -a -t swap -s 32m > " MD_FILE) == 0,
	    "mdconfig failed");
	snprintf(cmd, sizeof(cmd), "newfs %s /dev/$(cat " MD_FILE
	    ") > /dev/null", newfs_opts);
	ATF_REQUIRE_MSG(system(cmd) == 0, "newfs failed");
	ATF_REQUIRE(mkdir("mnt", 0755) == 0);
	ATF_REQUIRE_MSG(system("mount /dev/$(cat " MD_FILE ") mnt") == 0,
	    "mount failed");
	fd = open(LFILE, O_RDWR | O_CREAT, 0644);
	ATF_REQUIRE_MSG(fd >= 0, "open: %s", strerror(errno));
	return (fd);
}

static void
command_cleanup(void)
{

	(void)system("umount -f mnt > /dev/null 2>&1");
	(void)system("[ -s " MD_FILE " ] && mdconfig -d -u $(cat " MD_FILE
	    ")");
}

#define	COMMAND_TC(name, kmods, descr)					\
ATF_TC_WITH_CLEANUP(name);						\
ATF_TC_HEAD(name, tc)							\
{									\
	atf_tc_set_md_var(tc, "descr", descr);				\
	atf_tc_set_md_var(tc, "require.user", "root");			\
	atf_tc_set_md_var(tc, "require.kmods", kmods);			\
	atf_tc_set_md_var(tc, "is.exclusive", "true");			\
}									\
ATF_TC_CLEANUP(name, tc) { (void)tc; command_cleanup(); }		\
ATF_TC_BODY(name, tc)

static int
hook_counter(const char *hook)
{
	char name[128];
	size_t len;
	int v;

	snprintf(name, sizeof(name), HOOKS_COUNTER "%s", hook);
	len = sizeof(v);
	ATF_REQUIRE_MSG(sysctlbyname(name, &v, &len, NULL, 0) == 0,
	    "%s: %s", name, strerror(errno));
	return (v);
}

/*
 * mac_set_fd(3) of another policy's label on a multilabel file system asks
 * every policy to store its part of the new label.  mac_abac takes no part:
 * it claims no element of a mac(3) label.  It must not refuse the call.
 */
COMMAND_TC(set_other_policy_label, "mac_abac mac_test_hooks",
    "mac_abac does not refuse another policy's mac_set_fd(3)")
{
	mac_t mac;
	int before, error, fd;

	fd = open_on_fresh_ufs("-l");
	ATF_REQUIRE(mac_from_text(&mac, "mac_test_hooks/x") == 0);
	before = hook_counter("vnode_setlabel_extattr");
	error = mac_set_fd(fd, mac) == 0 ? 0 : errno;
	ATF_REQUIRE_MSG(error == 0, "mac_set_fd: %s", strerror(error));
	ATF_CHECK_MSG(hook_counter("vnode_setlabel_extattr") > before,
	    "the call stored no label");
	mac_free(mac);
	close(fd);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, set_other_policy_label);
	return (atf_no_error());
}
