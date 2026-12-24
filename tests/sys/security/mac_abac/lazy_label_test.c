/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * The first use of a vnode label on a single-label file system.
 *
 * The label is read from the file's extended attribute by whichever hook
 * needs it first, under the vnode lock that hook was given; fstat(2) gives
 * it a shared one, so two threads can be reading the same label at once.
 * Only one of them may store what it read: once a label is in the vnode the
 * other thread may be matching with it, and it stays until the vnode is
 * locked exclusively.  The load_* cases hold one load at a chosen point
 * (options ABAC_TEST_HOOKS, a test kernel only), let a second one finish,
 * and count the labels stored.
 *
 * The rule that makes stat(2) read labels denies SUBJ_LABEL, which no
 * process here carries, so it constrains nobody.  labels_read is
 * system-wide, but counts only vnodes whose file carries a label; the only
 * such file is the case's own, and the program is exclusive.  The totals
 * labels_allocated and labels_freed are not used: every POSIX and System V
 * IPC object any process makes moves them.
 */

#include <pthread.h>

#include "idle_common.h"

#define	HOLD_PID	"debug.abac.load_hold_pid"
#define	HOLD_POINT	"debug.abac.load_hold_point"
#define	HOLD_WAIT	"debug.abac.load_hold_wait"
#define	HOLD_RELEASE	"debug.abac.load_hold_release"
#define	POINT_READ	1	/* before the attribute is read */
#define	POINT_STORE	2	/* before the label is stored */

#define	MD_FILE		"md_unit"
#define	LFILE		"mnt/labelled"

static int
knob_write(const char *name, int value)
{

	return (sysctlbyname(name, NULL, NULL, &value, sizeof(value)) == 0 ?
	    0 : errno);
}

static void
require_hold_knobs(void)
{

	if (sysctlbyname(HOLD_PID, NULL, NULL, NULL, 0) != 0)
		atf_tc_skip("DEFERRED_TEST_KERNEL_TIER: needs options "
		    "ABAC_TEST_HOOKS");
}

/*
 * A file labelled OBJ_LABEL on a fresh single-label UFS, opened after a
 * remount so that its vnode is new and its label unread.
 */
static int
open_fresh_labelled(void)
{
	int fd;

	ATF_REQUIRE_MSG(system("mdconfig -a -t swap -s 32m > " MD_FILE) == 0,
	    "mdconfig failed");
	ATF_REQUIRE_MSG(system("newfs /dev/$(cat " MD_FILE ") > /dev/null") ==
	    0, "newfs failed");
	ATF_REQUIRE(mkdir("mnt", 0755) == 0);
	ATF_REQUIRE_MSG(system("mount /dev/$(cat " MD_FILE ") mnt") == 0,
	    "mount failed");
	fd = open(LFILE, O_RDWR | O_CREAT, 0644);
	ATF_REQUIRE(fd >= 0);
	(void)close(fd);
	ATF_REQUIRE_MSG(idle_label_file(LFILE) == 0, "label the file: %s",
	    strerror(errno));
	ATF_REQUIRE_MSG(system("umount mnt && mount /dev/$(cat " MD_FILE
	    ") mnt") == 0, "remount failed");
	fd = open(LFILE, O_RDWR);
	ATF_REQUIRE_MSG(fd >= 0, "open: %s", strerror(errno));
	return (fd);
}

static void
lazy_cleanup(void)
{

	/* These two fail harmlessly when nothing is armed or held. */
	(void)knob_write(HOLD_PID, 0);
	(void)knob_write(HOLD_RELEASE, 1);
	idle_cleanup();
	(void)system("umount -f mnt > /dev/null 2>&1");
	(void)system("[ -s " MD_FILE " ] && mdconfig -d -u $(cat " MD_FILE
	    ")");
}

#define	LAZY_TC(name, descr)						\
ATF_TC_WITH_CLEANUP(name);						\
ATF_TC_HEAD(name, tc)							\
{									\
	atf_tc_set_md_var(tc, "descr", descr);				\
	atf_tc_set_md_var(tc, "require.user", "root");			\
	atf_tc_set_md_var(tc, "require.kmods", "mac_abac");		\
	atf_tc_set_md_var(tc, "is.exclusive", "true");			\
}									\
ATF_TC_CLEANUP(name, tc) { (void)tc; lazy_cleanup(); }			\
ATF_TC_BODY(name, tc)

struct held_load {
	int	hl_fd;
	int	hl_error;	/* of its fstat(2) */
};

/* The held thread. */
static void *
held_stat(void *arg)
{
	struct held_load *hl = arg;
	struct stat sb;

	hl->hl_error = fstat(hl->hl_fd, &sb) == 0 ? 0 : errno;
	/*
	 * If this fstat(2) loaded no label, the hold is still armed and the
	 * main thread waits for it: taking it back ends that wait with
	 * ENOENT.
	 */
	(void)knob_write(HOLD_PID, 0);
	return (NULL);
}

/*
 * Hold one thread's load at the point, load the label in this thread, then
 * let the first one go on.  Exactly one of the two loads may store a label.
 */
static void
race_two_loads(int point)
{
	struct held_load hl;
	struct stat sb;
	pthread_t t;
	uint64_t reads;
	int error;

	require_hold_knobs();
	idle_save_state();
	hl.hl_fd = open_fresh_labelled();
	idle_set_defpol(0);
	idle_set_mode(ABAC_MODE_ENFORCING);
	(void)idle_add_rule_full(ABAC_ACTION_DENY, ABAC_OP_STAT, IDLE_SET,
	    SUBJ_LABEL, OBJ_LABEL);

	reads = idle_sysctl_u64("security.mac.mac_abac.labels_read");

	ATF_REQUIRE_EQ(0, knob_write(HOLD_POINT, point));
	ATF_REQUIRE_EQ(0, knob_write(HOLD_PID, getpid()));
	ATF_REQUIRE_EQ(0, pthread_create(&t, NULL, held_stat, &hl));
	error = knob_write(HOLD_WAIT, 1);
	ATF_REQUIRE_EQ_MSG(0, error, "no label load was held: %s",
	    strerror(error));

	/* The held load consumed the setting, so this one is not stopped. */
	ATF_REQUIRE_MSG(fstat(hl.hl_fd, &sb) == 0, "second fstat: %s",
	    strerror(errno));
	ATF_CHECK_EQ_MSG(1, idle_sysctl_u64("security.mac.mac_abac.labels_read")
	    - reads, "the second load did not store the label");

	ATF_REQUIRE_EQ(0, knob_write(HOLD_RELEASE, 1));
	ATF_REQUIRE_EQ(0, pthread_join(t, NULL));
	ATF_CHECK_EQ_MSG(0, hl.hl_error, "held fstat: %s",
	    strerror(hl.hl_error));

	reads = idle_sysctl_u64("security.mac.mac_abac.labels_read") - reads;
	ATF_CHECK_EQ_MSG(1, reads, "%ju loads stored a label in one vnode",
	    (uintmax_t)reads);
	(void)close(hl.hl_fd);
}

LAZY_TC(load_held_before_store,
    "A label another thread stored is not replaced by a load that had read "
    "the attribute already")
{

	(void)tc;
	race_two_loads(POINT_STORE);
}

LAZY_TC(load_held_before_read,
    "A label another thread stored is not replaced by a load that found it "
    "unread")
{

	(void)tc;
	race_two_loads(POINT_READ);
}

LAZY_TC(setextattr_matches_unread_label,
    "A rule on setextattr of the label attribute matches the file's own "
    "label when no hook has read it yet")
{
	int fd;

	(void)tc;
	idle_save_state();
	fd = open_fresh_labelled();
	idle_set_defpol(0);
	idle_set_mode(ABAC_MODE_ENFORCING);
	(void)idle_add_rule_full(ABAC_ACTION_DENY, ABAC_OP_SETEXTATTR,
	    IDLE_SET, "*", OBJ_LABEL);
	errno = 0;
	ATF_CHECK_MSG(extattr_set_fd(fd, EXTATTR_NAMESPACE_SYSTEM, "mac_abac",
	    "type=other", sizeof("type=other")) == -1 && errno == EACCES,
	    "setextattr of the denied file's label: %s",
	    errno == 0 ? "succeeded" : strerror(errno));
	(void)close(fd);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, load_held_before_store);
	ATF_TP_ADD_TC(tp, load_held_before_read);
	ATF_TP_ADD_TC(tp, setextattr_matches_unread_label);
	return (atf_no_error());
}
