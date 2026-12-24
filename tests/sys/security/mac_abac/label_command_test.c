/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Commands that change a file's label, on file systems made for the case on
 * md(4), and the command that lists rules.  No process is labelled, and the
 * one rule loaded names a label no process carries, so nothing here
 * constrains any process.
 */

#include <sys/param.h>
#include <sys/capsicum.h>
#include <sys/ioctl.h>
#include <sys/mac.h>
#include <sys/mount.h>

#include <ufs/ffs/fs.h>

#include <memstat.h>
#include <paths.h>

#include "idle_common.h"
#include "sleep_watch.h"

#define	MD_FILE		"md_unit"
#define	LFILE		"mnt/file"

#define	HOOKS_COUNTER	"security.mac.test_hooks.counter."

#define	EXTATTR_NAME	"mac_abac"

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

static int
removelabel_fd(int fd)
{

	return (mac_syscall("mac_abac", ABAC_SYS_REMOVELABEL, &fd));
}

/* The label stored in the file is `want`, or there is none (NULL). */
static void
check_stored(int fd, const char *want)
{
	char buf[128];
	ssize_t n;

	n = extattr_get_fd(fd, EXTATTR_NAMESPACE_SYSTEM, EXTATTR_NAME, buf,
	    sizeof(buf));
	if (want == NULL) {
		ATF_CHECK_MSG(n == -1 && errno == ENOATTR,
		    "the file has a label");
		return;
	}
	ATF_CHECK_MSG(n == (ssize_t)strlen(want) &&
	    memcmp(buf, want, n) == 0, "the file does not have label %s",
	    want);
}

/*
 * A descriptor without CAP_MAC_SET does not set or remove a label, as with
 * mac_set_fd(3).
 */
COMMAND_TC(command_rights, "mac_abac",
    "SETLABEL and REMOVELABEL need CAP_MAC_SET on the descriptor")
{
	cap_rights_t rights;
	int fd, ro, set;

	fd = open_on_fresh_ufs("");
	ATF_REQUIRE((ro = dup(fd)) >= 0);
	ATF_REQUIRE((set = dup(fd)) >= 0);
	cap_rights_init(&rights, CAP_READ, CAP_WRITE, CAP_FSTAT, CAP_MAC_GET);
	ATF_REQUIRE_EQ(0, cap_rights_limit(ro, &rights));
	cap_rights_init(&rights, CAP_MAC_SET);
	ATF_REQUIRE_EQ(0, cap_rights_limit(set, &rights));

	ATF_CHECK_ERRNO(ENOTCAPABLE, idle_setlabel_fd(ro, OBJ_LABEL) == -1);
	check_stored(fd, NULL);

	ATF_REQUIRE_MSG(idle_setlabel_fd(set, OBJ_LABEL) == 0,
	    "SETLABEL with CAP_MAC_SET: %s", strerror(errno));
	check_stored(fd, OBJ_LABEL);

	ATF_CHECK_ERRNO(ENOTCAPABLE, removelabel_fd(ro) == -1);
	check_stored(fd, OBJ_LABEL);

	ATF_REQUIRE_MSG(removelabel_fd(set) == 0,
	    "REMOVELABEL with CAP_MAC_SET: %s", strerror(errno));
	check_stored(fd, NULL);
	close(set);
	close(ro);
	close(fd);
}

/*
 * A child changes the label of a file on a suspended file system.  It must
 * sleep until the file system resumes ("suspfs", as every write there does)
 * and then succeed.
 *
 * On a kernel where the command does not wait, UFS panics as soon as the
 * write is started, so there these two cases take the guest down; they do
 * not get as far as the assertion.
 */
static const char suspfs_script[] =
    "BEGIN { printf(\"READY\\n\"); }\n"
    "sched:::sleep /ppid == $1 &&\n"
    "    stringof(curthread->td_wmesg) == \"suspfs\"/ {\n"
    "	printf(\"S\\n\"); }\n";

static void
command_waits_for_resume(bool set)
{
	struct sleep_watch w;
	struct pollfd pfd[2];
	struct statfs sfs;
	pid_t pid;
	ssize_t n;
	int done[2], error, fd, go[2], rw, sfd, status;
	char c;

	/*
	 * UFSSUSPEND refuses a caller that has a file of the file system open
	 * for writing (EDEADLK), and the label commands need only CAP_MAC_SET,
	 * so this process and the child keep a read-only descriptor.
	 */
	rw = open_on_fresh_ufs("");
	fd = open(LFILE, O_RDONLY);
	ATF_REQUIRE_MSG(fd >= 0, "open: %s", strerror(errno));
	close(rw);
	if (!set)
		ATF_REQUIRE_MSG(idle_setlabel_fd(fd, OBJ_LABEL) == 0,
		    "SETLABEL: %s", strerror(errno));
	ATF_REQUIRE_EQ(0, statfs("mnt", &sfs));

	ATF_REQUIRE_EQ(0, pipe(go));
	ATF_REQUIRE_EQ(0, pipe(done));
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		close(go[1]);
		close(done[0]);
		if (read(go[0], &c, 1) != 1)
			_exit(1);
		error = (set ? idle_setlabel_fd(fd, OBJ_LABEL) :
		    removelabel_fd(fd)) == 0 ? 0 : errno;
		_exit(write(done[1], &error, sizeof(error)) ==
		    sizeof(error) ? 0 : 1);
	}
	close(go[0]);
	close(done[1]);

	sleep_watch_dtrace(&w, suspfs_script, NULL, NULL);

	/*
	 * Only this process has the suspension open: if it exits, for any
	 * reason, the file system resumes.
	 */
	sfd = open(_PATH_UFSSUSPEND, O_RDWR);
	ATF_REQUIRE_MSG(sfd >= 0, "%s: %s", _PATH_UFSSUSPEND, strerror(errno));
	ATF_REQUIRE_MSG(ioctl(sfd, UFSSUSPEND, &sfs.f_fsid) == 0,
	    "UFSSUSPEND: %s", strerror(errno));
	ATF_REQUIRE_EQ(1, write(go[1], "g", 1));

	/* The child sleeps, or its command returns. */
	pfd[0].fd = fileno(w.out);
	pfd[1].fd = done[0];
	pfd[0].events = pfd[1].events = POLLIN;
	do {
		ATF_REQUIRE_MSG(poll(pfd, 2, INFTIM) > 0, "poll: %s",
		    strerror(errno));
		ATF_REQUIRE_MSG(pfd[1].revents == 0,
		    "the command did not wait for the file system to resume");
		n = read(pfd[0].fd, &c, 1);
		ATF_REQUIRE_MSG(n == 1, "dtrace exited before the child slept");
	} while (c != 'S');

	ATF_REQUIRE_MSG(ioctl(sfd, UFSRESUME) == 0, "UFSRESUME: %s",
	    strerror(errno));
	close(sfd);
	ATF_REQUIRE_EQ_MSG((ssize_t)sizeof(error),
	    read(done[0], &error, sizeof(error)), "the child gave no result");
	ATF_REQUIRE_MSG(error == 0, "after the resume: %s", strerror(error));
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	ATF_CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	check_stored(fd, set ? OBJ_LABEL : NULL);

	sleep_watch_stop(&w);
	close(go[1]);
	close(done[0]);
	close(fd);
}

COMMAND_TC(setlabel_suspended, "mac_abac dtraceall",
    "SETLABEL waits for a suspended file system")
{

	command_waits_for_resume(true);
}

COMMAND_TC(removelabel_suspended, "mac_abac dtraceall",
    "REMOVELABEL waits for a suspended file system")
{

	command_waits_for_resume(false);
}

/* Bytes ever allocated as M_TEMP. */
static uint64_t
temp_allocated(void)
{
	struct memory_type_list *mtl;
	struct memory_type *mt;
	uint64_t bytes;

	mtl = memstat_mtl_alloc();
	ATF_REQUIRE(mtl != NULL);
	ATF_REQUIRE_MSG(memstat_sysctl_malloc(mtl, 0) == 0, "%s",
	    memstat_strerror(memstat_mtl_geterror(mtl)));
	mt = memstat_mtl_find(mtl, ALLOCATOR_MALLOC, "temp");
	ATF_REQUIRE_MSG(mt != NULL, "no malloc type \"temp\"");
	bytes = memstat_get_memalloced(mt);
	memstat_mtl_free(mtl);
	return (bytes);
}

/*
 * The kernel's copy of the rule list is as large as a full table at most,
 * whatever buffer size the caller claims.  The claim is far above that size
 * (about 10 MB) and above what else M_TEMP serves during one call.
 */
#define	CLAIMED_BUFLEN	(256U * 1024 * 1024)

ATF_TC_WITH_CLEANUP(list_buffer_bounded);
ATF_TC_HEAD(list_buffer_bounded, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "RULE_LIST does not allocate the buffer size the caller claims");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods", "mac_abac");
	atf_tc_set_md_var(tc, "is.exclusive", "true");
}
ATF_TC_BODY(list_buffer_bounded, tc)
{
	struct abac_rule_list_arg list;
	struct abac_rule_out out;
	char buf[4096];
	uint64_t before, grown;
	uint32_t id;

	idle_save_state();
	id = idle_add_rule(ABAC_ACTION_ALLOW, ABAC_OP_READ);

	memset(&list, 0, sizeof(list));
	list.vrl_buf = buf;
	list.vrl_buflen = CLAIMED_BUFLEN;
	before = temp_allocated();
	idle_call(ABAC_SYS_RULE_LIST, &list);
	grown = temp_allocated() - before;

	ATF_CHECK_EQ(1, list.vrl_total);
	ATF_REQUIRE_EQ(1, list.vrl_count);
	memcpy(&out, buf, sizeof(out));
	ATF_CHECK_EQ(id, out.vr_id);
	ATF_CHECK_MSG(grown < CLAIMED_BUFLEN,
	    "the kernel allocated %ju bytes for one rule", (uintmax_t)grown);
}
ATF_TC_CLEANUP(list_buffer_bounded, tc)
{

	idle_cleanup();
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, set_other_policy_label);
	ATF_TP_ADD_TC(tp, command_rights);
	ATF_TP_ADD_TC(tp, setlabel_suspended);
	ATF_TP_ADD_TC(tp, removelabel_suspended);
	ATF_TP_ADD_TC(tp, list_buffer_bounded);
	return (atf_no_error());
}
