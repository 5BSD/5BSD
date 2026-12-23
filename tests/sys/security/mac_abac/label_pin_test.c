/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Pins of what an unlabelled subject or object looks like to mac_abac,
 * which must hold however unlabelled objects are stored: a process, file,
 * pipe or socket that nobody labelled is "type=unlabeled" for rule
 * matching and for label export, a pipe or socket carries its creator's
 * label, and a relabelled process exports and is matched by its new label.
 * Rules name SUBJ_LABEL or OBJ_LABEL so nothing else is constrained.
 *
 * The last cases pin how mac_abac_ctl(8) labels FIFOs and sockets.
 */

#include <sys/event.h>
#include <sys/socket.h>
#include <sys/un.h>

#include "idle_common.h"

static const char *open_path;

static int
open_one(int a __unused, int b __unused)
{
	int fd;

	fd = open(open_path, O_RDONLY);
	if (fd < 0)
		return (errno);
	(void)close(fd);
	return (0);
}

/* A child labelled SUBJ_LABEL runs fn and exits with its errno. */
static int
labelled_child(int (*fn)(int, int), int a, int b)
{
	pid_t pid;
	mac_t l;
	int status;

	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		if (mac_from_text(&l, "mac_abac/" SUBJ_LABEL) != 0 ||
		    mac_set_proc(l) != 0)
			_exit(100);
		_exit(fn(a, b));
	}
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	return (WIFEXITED(status) ? WEXITSTATUS(status) : -1);
}

static void
idle_head(atf_tc_t *tc, const char *descr)
{

	atf_tc_set_md_var(tc, "descr", descr);
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods", "mac_abac");
	atf_tc_set_md_var(tc, "is.exclusive", "true");
}

#define	LABEL_TC(name, descr)						\
ATF_TC_WITH_CLEANUP(name);						\
ATF_TC_HEAD(name, tc) { idle_head(tc, descr); }				\
ATF_TC_CLEANUP(name, tc) { (void)tc; idle_cleanup(); }			\
ATF_TC_BODY(name, tc)

/* The mac_abac element of the calling process's label, as text. */
static char *
proc_label(void)
{
	mac_t label;
	char *text;

	ATF_REQUIRE(mac_prepare(&label, "mac_abac") == 0);
	ATF_REQUIRE_MSG(mac_get_proc(label) == 0, "mac_get_proc: %s",
	    strerror(errno));
	ATF_REQUIRE(mac_to_text(label, &text) == 0);
	mac_free(label);
	return (text);
}

LABEL_TC(l1_unlabelled_process_exports,
    "L-1: an unlabelled process exports type=unlabeled; a labelled one "
    "its label, inherited over fork")
{
	char *text;
	pid_t pid;
	int status;

	(void)tc;
	idle_save_state();
	text = proc_label();
	ATF_CHECK_STREQ_MSG("mac_abac/type=unlabeled", text,
	    "unlabelled process: %s", text);
	free(text);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		mac_t l;

		if (mac_from_text(&l, "mac_abac/" SUBJ_LABEL) != 0 ||
		    mac_set_proc(l) != 0)
			_exit(1);
		text = proc_label();
		if (strcmp(text, "mac_abac/" SUBJ_LABEL) != 0)
			_exit(2);
		if (fork() == 0) {
			text = proc_label();
			_exit(strcmp(text, "mac_abac/" SUBJ_LABEL) != 0 ? 3 :
			    0);
		}
		(void)wait(&status);
		_exit(WIFEXITED(status) ? WEXITSTATUS(status) : 4);
	}
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_CHECK_EQ_MSG(0, WEXITSTATUS(status), "labelled child: step %d",
	    WEXITSTATUS(status));
}

LABEL_TC(l2_unlabelled_file_is_matched,
    "L-2: an unlabelled file matches object type=unlabeled")
{
	int fd;

	(void)tc;
	idle_save_state();
	idle_make_objects();
	idle_set_defpol(0);
	idle_set_mode(ABAC_MODE_ENFORCING);
	fd = open("plain", O_RDWR | O_CREAT, 0644);
	ATF_REQUIRE(fd >= 0);
	(void)close(fd);
	(void)idle_add_rule_full(ABAC_ACTION_DENY, ABAC_OP_OPEN, IDLE_SET,
	    SUBJ_LABEL, "type=unlabeled");
	open_path = idle_obj;
	ATF_CHECK_EQ_MSG(0, labelled_child(open_one, 0, 0), "labelled file");
	open_path = "plain";
	ATF_CHECK_EQ_MSG(EACCES, labelled_child(open_one, 0, 0),
	    "unlabelled file");
}

LABEL_TC(l3_unlabelled_subject_is_matched,
    "L-3: an unlabelled subject matches subject type=unlabeled")
{
	pid_t pid;
	int status, fd;

	(void)tc;
	idle_save_state();
	idle_make_objects();
	idle_set_defpol(0);
	idle_set_mode(ABAC_MODE_ENFORCING);
	(void)idle_add_rule_full(ABAC_ACTION_DENY, ABAC_OP_OPEN, IDLE_SET,
	    "type=unlabeled", OBJ_LABEL);
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		fd = open(idle_obj, O_RDONLY);
		_exit(fd < 0 ? errno : 0);
	}
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_CHECK_EQ_MSG(EACCES, WEXITSTATUS(status),
	    "unlabelled subject opened the labelled file: %d",
	    WEXITSTATUS(status));
}


static int
read_one(int rfd, int wfd)
{
	char c;

	if (write(wfd, "x", 1) != 1)
		return (errno);
	return (read(rfd, &c, 1) == 1 ? 0 : errno);
}

static int
own_pipe_read(int a __unused, int b __unused)
{
	int p[2];

	if (pipe(p) != 0)
		return (errno);
	return (read_one(p[0], p[1]));
}

static int
send_one(int s, int b __unused)
{

	return (send(s, "x", 1, 0) == 1 ? 0 : errno);
}

LABEL_TC(l4_pipe_carries_creator_label,
    "L-4: a pipe is labelled as its creator, unlabelled for an unlabelled "
    "creator")
{
	int p[2];

	(void)tc;
	idle_save_state();
	idle_set_defpol(0);
	idle_set_mode(ABAC_MODE_ENFORCING);
	ATF_REQUIRE(pipe(p) == 0);	/* created unlabelled */
	(void)idle_add_rule_full(ABAC_ACTION_DENY, ABAC_OP_READ, IDLE_SET,
	    SUBJ_LABEL, "type=unlabeled");
	ATF_CHECK_EQ_MSG(EACCES, labelled_child(read_one, p[0], p[1]),
	    "read of an unlabelled creator's pipe");
	ATF_CHECK_EQ_MSG(0, labelled_child(own_pipe_read, 0, 0),
	    "read of the subject's own pipe");
	idle_call(ABAC_SYS_RULE_CLEAR, NULL);
	(void)idle_add_rule_full(ABAC_ACTION_DENY, ABAC_OP_READ, IDLE_SET,
	    SUBJ_LABEL, SUBJ_LABEL);
	ATF_CHECK_EQ_MSG(EACCES, labelled_child(own_pipe_read, 0, 0),
	    "own pipe carries the subject label");
	ATF_CHECK_EQ_MSG(0, labelled_child(read_one, p[0], p[1]),
	    "unlabelled creator's pipe is not SUBJ_LABEL");
}

LABEL_TC(l5_socket_carries_creator_label,
    "L-5: a socket is labelled as its creator")
{
	int s[2];

	(void)tc;
	idle_save_state();
	idle_set_defpol(0);
	idle_set_mode(ABAC_MODE_ENFORCING);
	ATF_REQUIRE(socketpair(AF_UNIX, SOCK_DGRAM, 0, s) == 0);
	(void)idle_add_rule_full(ABAC_ACTION_DENY, ABAC_OP_SEND, IDLE_SET,
	    SUBJ_LABEL, "type=unlabeled");
	ATF_CHECK_EQ_MSG(EACCES, labelled_child(send_one, s[0], 0),
	    "send on an unlabelled creator's socket");
	idle_call(ABAC_SYS_RULE_CLEAR, NULL);
	(void)idle_add_rule_full(ABAC_ACTION_DENY, ABAC_OP_SEND, IDLE_SET,
	    SUBJ_LABEL, SUBJ_LABEL);
	ATF_CHECK_EQ_MSG(0, labelled_child(send_one, s[0], 0),
	    "unlabelled creator's socket is not SUBJ_LABEL");
}

#define	TOOL	"/usr/sbin/mac_abac_ctl"

/* Run "mac_abac_ctl label ..." and return its exit status. */
static int
label_tool(const char *cmd, const char *path, const char *label)
{
	pid_t pid;
	int status;

	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		execl(TOOL, TOOL, "label", cmd, path, label, (char *)NULL);
		_exit(127);
	}
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) != 127,
	    "label %s %s: wait status 0x%x", cmd, path, status);
	return (WEXITSTATUS(status));
}

/* Whether this file system stores a label on the object. */
static bool
takes_label(const char *path)
{
	int fd, rc;

	fd = open(path, O_PATH | O_CLOEXEC);
	ATF_REQUIRE_MSG(fd >= 0, "open %s: %s", path, strerror(errno));
	rc = idle_setlabel_fd(fd, "type=probe");
	if (rc != 0)
		ATF_REQUIRE_MSG(errno == EOPNOTSUPP, "label %s: %s", path,
		    strerror(errno));
	(void)close(fd);
	return (rc == 0);
}

/* The label stored on the object is want, or there is none if want is NULL. */
static void
check_stored(const char *cmd, const char *path, const char *want)
{
	char buf[128];
	ssize_t n;

	n = extattr_get_file(path, ABAC_EXTATTR_NAMESPACE, ABAC_EXTATTR_NAME,
	    buf, sizeof(buf) - 1);
	if (want == NULL) {
		ATF_CHECK_MSG(n < 0 && errno == ENOATTR,
		    "label %s left a label on %s", cmd, path);
		return;
	}
	if (n < 0) {
		atf_tc_fail_nonfatal("label %s stored nothing on %s: %s", cmd,
		    path, strerror(errno));
		return;
	}
	buf[n] = '\0';
	ATF_CHECK_STREQ_MSG(want, buf, "label %s stored \"%s\" on %s", cmd,
	    buf, path);
}

/* Whether anything opened the watched file since the last call. */
static bool
was_opened(int kq)
{
	const struct timespec now = { 0, 0 };
	struct kevent ev;
	int n;

	n = kevent(kq, NULL, 0, &ev, 1, &now);
	ATF_REQUIRE_MSG(n >= 0, "kevent: %s", strerror(errno));
	return (n != 0);
}

LABEL_TC(l6_label_tool_does_not_open_a_fifo,
    "L-6: mac_abac_ctl labels a FIFO without opening it for I/O")
{
	static const struct {
		const char	*cmd;
		bool		 tree;
		const char	*label;
		const char	*stored;
	} cmds[] = {
		{ "set", false, OBJ_LABEL, OBJ_LABEL "\n" },
		{ "refresh", false, NULL, OBJ_LABEL "\n" },
		{ "remove", false, NULL, NULL },
		{ "setrecursive", true, OBJ_LABEL, OBJ_LABEL "\n" },
	};
	char fifo[PATH_MAX + 32], tree[PATH_MAX + 16];
	struct kevent ev;
	bool stores;
	size_t i;
	int fd, kq, status;

	(void)tc;
	idle_save_state();
	idle_make_objects();
	snprintf(tree, sizeof(tree), "%s/tree", idle_dir);
	snprintf(fifo, sizeof(fifo), "%s/fifo", tree);
	ATF_REQUIRE(mkdir(tree, 0755) == 0);
	ATF_REQUIRE(mkfifo(fifo, 0644) == 0);
	stores = takes_label(fifo);

	/*
	 * This descriptor both reads and writes, so a tool that opens the FIFO
	 * does not wait for the other side: the open posts an event instead of
	 * hanging the case.
	 */
	fd = open(fifo, O_RDWR | O_CLOEXEC);
	ATF_REQUIRE_MSG(fd >= 0, "open %s: %s", fifo, strerror(errno));
	kq = kqueue();
	ATF_REQUIRE(kq >= 0);
	EV_SET(&ev, fd, EVFILT_VNODE, EV_ADD | EV_CLEAR, NOTE_OPEN, 0, NULL);
	ATF_REQUIRE_MSG(kevent(kq, &ev, 1, NULL, 0, NULL) == 0,
	    "watch the FIFO: %s", strerror(errno));
	ATF_REQUIRE_MSG(!was_opened(kq), "an open is reported before any");
	open_path = fifo;
	ATF_REQUIRE_EQ(0, open_one(0, 0));
	ATF_REQUIRE_MSG(was_opened(kq), "an open of the FIFO is not reported");

	for (i = 0; i < nitems(cmds); i++) {
		status = label_tool(cmds[i].cmd, cmds[i].tree ? tree : fifo,
		    cmds[i].label);
		ATF_CHECK_MSG(!was_opened(kq), "label %s opened the FIFO",
		    cmds[i].cmd);
		if (!stores)
			continue;
		ATF_CHECK_EQ_MSG(0, status, "label %s: exit status %d",
		    cmds[i].cmd, status);
		check_stored(cmds[i].cmd, fifo, cmds[i].stored);
	}
	if (!stores)
		printf("note: this file system stores no label on a FIFO\n");
	(void)close(kq);
	(void)close(fd);
}

LABEL_TC(l7_label_tool_labels_a_socket,
    "L-7: mac_abac_ctl labels a unix socket in the file system")
{
	struct sockaddr_un sun;
	int s;

	(void)tc;
	idle_save_state();
	idle_make_objects();
	/* A name relative to the directory always fits sun_path. */
	ATF_REQUIRE(chdir(idle_dir) == 0);
	memset(&sun, 0, sizeof(sun));
	sun.sun_family = AF_UNIX;
	strlcpy(sun.sun_path, "socket", sizeof(sun.sun_path));
	s = socket(AF_UNIX, SOCK_STREAM, 0);
	ATF_REQUIRE(s >= 0);
	ATF_REQUIRE_MSG(bind(s, (struct sockaddr *)&sun, SUN_LEN(&sun)) == 0,
	    "bind: %s", strerror(errno));
	if (!takes_label("socket"))
		atf_tc_skip("this file system stores no label on a socket");
	ATF_CHECK_EQ(0, label_tool("set", "socket", OBJ_LABEL));
	check_stored("set", "socket", OBJ_LABEL "\n");
	ATF_CHECK_EQ(0, label_tool("remove", "socket", NULL));
	check_stored("remove", "socket", NULL);
	(void)close(s);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, l1_unlabelled_process_exports);
	ATF_TP_ADD_TC(tp, l2_unlabelled_file_is_matched);
	ATF_TP_ADD_TC(tp, l3_unlabelled_subject_is_matched);
	ATF_TP_ADD_TC(tp, l4_pipe_carries_creator_label);
	ATF_TP_ADD_TC(tp, l5_socket_carries_creator_label);
	ATF_TP_ADD_TC(tp, l6_label_tool_does_not_open_a_fifo);
	ATF_TP_ADD_TC(tp, l7_label_tool_labels_a_socket);
	return (atf_no_error());
}
