/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * dqswap: run an unmodified command attached to a supervisor queue and
 * answer its opens three ways, side by side:
 *
 *   dqswap [-Dr] [-j jail] [-l log] [-u user] -s path=substitute -p path
 *	 command ...
 *
 *   -s path=substitute	an open of path is answered SWAP: this program
 *			opens substitute itself and the kernel installs that
 *			real open file in the command.  Later reads never
 *			reach this program.
 *   -p path		an open of path is answered FD: the kernel mints a
 *			proxy descriptor; every read of it is a READ event
 *			answered here from memory.  path is opened as the -u
 *			user to make the identity.
 *   anything else	PASS: the command's own lookup proceeds.
 *
 *   -r			with -s, the swapped descriptor is read-only, never sent
 *			and kept across one exec only (an answer block, dq(4)
 *			"Answer blocks": CAP_XFER_NONE, CAP_CLOEXEC_ONCE,
 *			CAP_CLOFORK_LOCKED); a write open of path is EACCES.
 *   -D			pdfork with PD_DAEMON, so the command outlives this
 *			program (for showing what each descriptor does once
 *			the supervisor is gone).
 *   -j jail		the command enters this jail before it is attached;
 *			only the command and its descendants are attached
 *			(a process that enters the jail later by other means
 *			is not; dqjail.c serves a whole jail, dq(4) "Served
 *			jails").
 *   -l log		the event log (default stderr): one line per record
 *			read from the queue.
 *   -u user		this program and the command run as this user
 *			(default nobody; not root, nor a user whose group is
 *			wheel).  The queue is opened as root; the command
 *			gives up root and is then attached by this program,
 *			still root, which gives up root before the command
 *			runs and before it opens anything it hands over.
 *			The command gets USER, LOGNAME and HOME of the user,
 *			keeps the session's login name and has no
 *			supplementary groups.  A swapped file
 *			keeps the credential of the open that made it (dq(4),
 *			"The substituted file and the restricted Descriptor
 *			Broker"): one opened by root would keep set-ID bits
 *			and ignore quotas in the command's hands.
 *
 * The open of path is compared as a string with what the command passed
 * to open(2).  The swapped name's other calls (stat, chmod, utimes,
 * unlink, rename...) reach the substitute too, through libdq(3)'s
 * dq_swap_names: the name is made absolute with the command's working
 * directory, which is this program's, its directory is held, and the
 * requester's name checks (search on every directory its walk searches)
 * are made before an answer.  An unlinked or renamed-away name stays
 * removed.  A jailed command (-j) names its files relative to the jail,
 * so only its open is substituted.  Every other path call PASSes.
 */

#include <sys/param.h>
#include <sys/capsicum.h>
#include <sys/jail.h>
#include <sys/mount.h>
#include <sys/procdesc.h>
#include <sys/stat.h>
#include <sys/wait.h>

#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <jail.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <libdq.h>

#define	BUFSIZE		(256 * 1024)

static const char *swap_path, *swap_subst, *proxy_path;
static struct dq_swap_names *swap_names;
static char subst_real[PATH_MAX], name_abs[PATH_MAX];
static int swap_readonly;
static struct dq_limits swap_lim;
static char proxy_data[256];
static size_t proxy_len;
static FILE *out;
static unsigned long nrec;
static const char *jailname;
static uid_t drop_uid;
static gid_t drop_gid;
static char *drop_name, *drop_home;

/* Who asked: the requesting process, its parent and its jail. */
static const char *
who(const struct dq_event *ev)
{
	static char b[80];

	snprintf(b, sizeof(b), "pid %d (ppid %d, jid %u)",
	    ev->de_caller.dc_pid, ev->de_caller.dc_ppid, ev->de_caller.dc_jid);
	return (b);
}

static void
answer_swap(int q, const struct dq_event *ev, const struct dq_resolve_body *rb,
    const char *path)
{
	int error, fd, rv;

	/*
	 * Opened afresh for this answer, with the command's own access mode
	 * and status flags (the kernel wants them equal) and never O_TRUNC:
	 * the kernel truncates for the command once it has checked the
	 * command's own permission.  O_CLOFORK: no child of ours may share
	 * it.
	 *
	 * O_CREAT and O_EXCL are ours to honour, since the kernel resolves
	 * no name for a swap: they are passed on, with the command's mode,
	 * so the substitute exists (EEXIST under O_EXCL) or is made anew
	 * after the command removed the name (dq_swap_names keeps a removed
	 * name removed; this program runs as the -u user by then, so the
	 * new file is the user's).
	 */
	/*
	 * -r: the block gives read rights only, and a block must cover what
	 * the open's flags need, so a write open is refused here.
	 */
	if (swap_readonly && (((int)rb->drs_mode & O_ACCMODE) != O_RDONLY ||
	    ((int)rb->drs_mode & (O_TRUNC | O_CREAT | O_EXEC)) != 0)) {
		fprintf(out, "dqswap: #%lu RESOLVE open \"%s\" %s -> errno "
		    "%d (-r)\n", nrec, path, who(ev), EACCES);
		(void)dq_reply_resolve_errno(q, ev->de_id, EACCES);
		return;
	}
	fd = open(swap_subst, ((int)rb->drs_mode & (O_ACCMODE | O_EXEC |
	    O_PATH | O_DIRECTORY | O_APPEND | O_NONBLOCK | O_SYNC | O_DSYNC |
	    O_DIRECT | O_ASYNC | O_CREAT | O_EXCL)) | O_CLOEXEC | O_CLOFORK,
	    (mode_t)(rb->drs_cmode & ALLPERMS));
	if (fd == -1) {
		error = errno;
		fprintf(out, "dqswap: #%lu RESOLVE open \"%s\" %s -> errno "
		    "%d (open %s)\n", nrec, path, who(ev), error,
		    swap_subst);
		(void)dq_reply_resolve_errno(q, ev->de_id, error);
		return;
	}
	/*
	 * The substitute's canonical path (made at start) names the file
	 * even when this open made it.
	 */
	rv = dq_swap_answer(swap_names, ev, fd, subst_real, 0,
	    swap_readonly ? &swap_lim : NULL);
	if (rv == 1) {
		/* The name checks refused: the event is answered. */
		fprintf(out, "dqswap: #%lu RESOLVE open \"%s\" %s -> refused "
		    "by the name checks\n", nrec, path, who(ev));
		(void)close(fd);
	} else if (rv == -1) {
		error = errno;
		fprintf(out, "dqswap: #%lu RESOLVE open \"%s\" %s -> SWAP "
		    "%s: %s\n", nrec, path, who(ev),
		    error == ECANCELED ? "taken, requester gone" : "refused",
		    strerror(error));
		if (error == ECANCELED)
			return;		/* fd went with the take */
		/* The event is still in flight unless it is gone. */
		if (error != ESRCH)
			(void)dq_reply_resolve_errno(q, ev->de_id, EIO);
		(void)close(fd);
	} else
		fprintf(out, "dqswap: #%lu RESOLVE open \"%s\" %s -> SWAP "
		    "(my fd %d of %s, closed with the take)\n", nrec, path,
		    who(ev), fd, swap_subst);
}

static void
answer_proxy(int q, const struct dq_event *ev, const char *path)
{
	struct dq_ident_file *ident;
	struct dq_policy pol;
	struct statfs sfs;
	struct stat st;
	uint64_t object;
	int32_t reason;
	int error, fd;

	ident = calloc(1, sizeof(*ident));
	if (ident == NULL)
		err(2, "calloc");
	error = 0;
	fd = open(proxy_path, O_RDONLY | O_CLOEXEC);
	if (fd == -1 || fstat(fd, &st) == -1 || fstatfs(fd, &sfs) == -1 ||
	    dq_ident_from_stat(ident, proxy_path, &st, &sfs, fd) == -1)
		error = errno != 0 ? errno : EIO;
	if (fd != -1)
		(void)close(fd);
	if (error != 0) {
		fprintf(out, "dqswap: #%lu RESOLVE open \"%s\" %s -> errno "
		    "%d\n", nrec, path, who(ev), error);
		(void)dq_reply_resolve_errno(q, ev->de_id, error);
		free(ident);
		return;
	}
	ident->di_size = proxy_len;
	dq_policy_default(&pol);
	pol.dp_events = DQ_EVENTS_CLOSE;
	reason = 0;
	if (dq_reply_resolve_fd(q, ev->de_id, DQ_KIND_FILE, 0, ident, &pol,
	    &object, &reason) == -1) {
		error = errno;
		fprintf(out, "dqswap: #%lu RESOLVE open \"%s\" %s -> FD "
		    "refused: %s (reason %d)\n", nrec, path,
		    who(ev), strerror(error), reason);
		if (error != ESRCH)
			(void)dq_reply_resolve_errno(q, ev->de_id, EIO);
	} else
		fprintf(out, "dqswap: #%lu RESOLVE open \"%s\" %s -> FD "
		    "(proxy object %ju)\n", nrec, path, who(ev),
		    (uintmax_t)object);
	free(ident);
}

static void
handle(int q, const struct dq_event *ev)
{
	const struct dq_resolve_body *rb;
	const struct dq_read_body *rd;
	const void *body;
	const char *path, *path2;
	size_t bodylen, n, off;

	nrec++;
	switch (ev->de_op) {
	case DQ_OP_RESOLVE:
		if (dq_event_resolve(ev, &rb, &path, &path2, NULL, NULL) != 0) {
			fprintf(out, "dqswap: #%lu RESOLVE malformed -> PASS\n",
			    nrec);
			(void)dq_reply_resolve_pass(q, ev->de_id);
			return;
		}
		if (rb->drs_op == DQ_ROP_OPEN && swap_path != NULL &&
		    strcmp(path, swap_path) == 0 &&
		    dq_resolve_accepts(rb, DQ_RESOLVE_SWAP)) {
			answer_swap(q, ev, rb, path);
			return;
		}
		if (rb->drs_op == DQ_ROP_OPEN && proxy_path != NULL &&
		    strcmp(path, proxy_path) == 0 &&
		    dq_resolve_accepts(rb, DQ_RESOLVE_FD)) {
			answer_proxy(q, ev, path);
			return;
		}
		switch (dq_swap_names_resolve(swap_names, ev)) {
		case 1:
			fprintf(out, "dqswap: #%lu RESOLVE op %u \"%s\" %s -> "
			    "the substitute's name\n", nrec, rb->drs_op, path,
			    who(ev));
			return;
		case -1:
			fprintf(out, "dqswap: #%lu RESOLVE op %u \"%s\" reply "
			    "failed: %s\n", nrec, rb->drs_op, path,
			    strerror(errno));
			return;
		default:
			break;
		}
		fprintf(out, "dqswap: #%lu RESOLVE op %u \"%s\" %s -> PASS\n",
		    nrec, rb->drs_op, path, who(ev));
		if (dq_reply_resolve_pass(q, ev->de_id) != 0 && errno != ESRCH)
			fprintf(out, "dqswap: #%lu PASS failed: %s\n", nrec,
			    strerror(errno));
		return;
	case DQ_OP_READ:
		body = dq_event_body(ev, &bodylen);
		if (body == NULL || bodylen < sizeof(*rd)) {
			(void)dq_reply(q, ev->de_id, EIO, NULL, 0);
			return;
		}
		rd = body;
		off = rd->dr_offset;
		n = off >= proxy_len ? 0 : proxy_len - off;
		if (n > rd->dr_len)
			n = rd->dr_len;
		fprintf(out, "dqswap: #%lu READ proxy object %ju offset %ju "
		    "len %u %s -> %zu bytes\n", nrec,
		    (uintmax_t)ev->de_object, (uintmax_t)rd->dr_offset,
		    rd->dr_len, who(ev), n);
		if (dq_reply(q, ev->de_id, 0, proxy_data + off, n) == -1)
			fprintf(out, "dqswap: #%lu READ reply: %s\n", nrec,
			    strerror(errno));
		return;
	case DQ_OP_CLOSE:
		fprintf(out, "dqswap: #%lu CLOSE proxy object %ju\n", nrec,
		    (uintmax_t)ev->de_object);
		return;
	default:
		fprintf(out, "dqswap: #%lu op %u object %ju -> %s\n", nrec,
		    ev->de_op, (uintmax_t)ev->de_object,
		    ev->de_id != 0 ? "EIO" : "(no reply)");
		if (ev->de_id != 0)
			(void)dq_reply(q, ev->de_id, EIO, NULL, 0);
		return;
	}
}

static void
drain_once(int q, char *buf)
{
	const struct dq_event *ev;
	ssize_t got;

	if (dq_read_events(q, buf, BUFSIZE, &got) != 0) {
		if (errno == EAGAIN || errno == EINTR)
			return;
		err(2, "read queue");
	}
	for (ev = dq_event_first(buf, (size_t)got); ev != NULL;
	    ev = dq_event_next(buf, (size_t)got, ev))
		handle(q, ev);
	fflush(out);
}

/*
 * Give up root for good.  Called once in the supervisor, after the
 * queue is open and the command attached, and once in the command
 * before it says it is ready.  Returns 0, or -1 with errno set; on -1
 * the caller must not continue.
 */
static int
drop_privilege(void)
{
	uid_t ruid, euid, suid;
	gid_t rgid, egid, sgid;

	if (setgroups(1, &drop_gid) == -1 || setgid(drop_gid) == -1 ||
	    setuid(drop_uid) == -1)
		return (-1);
	/* Real, effective and saved: all of them the user's. */
	if (getresuid(&ruid, &euid, &suid) == -1 ||
	    getresgid(&rgid, &egid, &sgid) == -1)
		return (-1);
	if (ruid != drop_uid || euid != drop_uid || suid != drop_uid ||
	    rgid != drop_gid || egid != drop_gid || sgid != drop_gid) {
		errno = EPERM;
		return (-1);
	}
	/* It must not come back. */
	if (setuid(0) != -1 || seteuid(0) != -1 || setgid(0) != -1 ||
	    setegid(0) != -1) {
		errno = EPERM;
		return (-1);
	}
	return (0);
}

static void
usage(void)
{

	fprintf(stderr, "usage: dqswap [-Dr] [-j jail] [-l log] [-u user] "
	    "[-s path=substitute] [-p path] command [argument ...]\n");
	exit(2);
}

int
main(int argc, char **argv)
{
	struct pollfd pfd[2];
	struct passwd *pw;
	const char *user;
	char *buf, *end, *eq, b;
	unsigned long ul;
	pid_t pid;
	int ch, go[2], i, pd, pdflags, q, ready[2], status, rv;

	out = stderr;
	user = "nobody";
	pdflags = PD_CLOEXEC;
	while ((ch = getopt(argc, argv, "Dj:l:p:rs:u:")) != -1) {
		switch (ch) {
		case 'r':
			swap_readonly = 1;
			break;
		case 'D':
			pdflags |= PD_DAEMON;
			break;
		case 'j':
			jailname = optarg;
			break;
		case 'l':
			out = fopen(optarg, "w");
			if (out == NULL)
				err(2, "%s", optarg);
			break;
		case 'p':
			proxy_path = optarg;
			break;
		case 's':
			eq = strchr(optarg, '=');
			if (eq == NULL)
				usage();
			*eq = '\0';
			swap_path = optarg;
			swap_subst = eq + 1;
			break;
		case 'u':
			user = optarg;
			break;
		default:
			usage();
		}
	}
	if (swap_readonly) {
		cap_rights_t r;

		dq_limits_init(&swap_lim);
		cap_rights_init(&r, CAP_READ, CAP_SEEK, CAP_FSTAT, CAP_MMAP_R,
		    CAP_FLOCK, CAP_FSYNC,
		    CAP_FCNTL, CAP_EVENT);
		if (dq_limits_rights(&swap_lim, &r) == -1 ||
		    dq_limits_xfer(&swap_lim, CAP_XFER_NONE) == -1 ||
		    dq_limits_cloexec(&swap_lim, CAP_CLOEXEC_ONCE) == -1 ||
		    dq_limits_clofork(&swap_lim, CAP_CLOFORK_LOCKED) == -1)
			err(2, "answer block");
	}
	argc -= optind;
	argv += optind;
	if (argc < 1)
		usage();
	/* While root and outside any jail, before any fork: the lookup reads /etc. */
	pw = getpwnam(user);
	if (pw == NULL) {
		errno = 0;
		ul = strtoul(user, &end, 10);
		if (*user != '\0' && *end == '\0' && errno == 0 &&
		    ul <= UID_MAX)
			pw = getpwuid((uid_t)ul);
	}
	if (pw == NULL)
		errx(2, "-u %s: no such user", user);
	if (pw->pw_uid == 0)
		errx(2, "-u %s: the user must not be root", user);
	if (pw->pw_gid == 0)
		errx(2, "-u %s: the user's group must not be wheel", user);
	drop_uid = pw->pw_uid;
	drop_gid = pw->pw_gid;
	drop_name = strdup(pw->pw_name);
	drop_home = strdup(pw->pw_dir);
	if (drop_name == NULL || drop_home == NULL)
		err(2, "strdup");
	proxy_len = (size_t)snprintf(proxy_data, sizeof(proxy_data),
	    "PROXY CONTENT: these bytes exist only in dqswap (pid %d) memory\n",
	    getpid());

	buf = malloc(BUFSIZE);
	if (buf == NULL)
		err(2, "malloc");
	q = dq_open();		/* O_CLOFORK: the child never holds it */
	if (q == -1)
		err(2, "dq_open (%s)", DQ_DEVICE);
	/*
	 * The swapped name's other calls (stat, chmod, unlink, rename...)
	 * reach the substitute too (libdq(3) dq_swap_names).
	 */
	if (swap_path != NULL) {
		/* The command's names are made absolute with its cwd: ours. */
		if (swap_path[0] == '/')
			strlcpy(name_abs, swap_path, sizeof(name_abs));
		else if (getcwd(name_abs, sizeof(name_abs)) == NULL ||
		    strlcat(name_abs, "/", sizeof(name_abs)) >=
		    sizeof(name_abs) || strlcat(name_abs, swap_path,
		    sizeof(name_abs)) >= sizeof(name_abs))
			errx(2, "%s: name too long", swap_path);
		swap_names = dq_swap_names_create(q);
		if (swap_names == NULL ||
		    realpath(swap_subst, subst_real) == NULL ||
		    dq_swap_names_add(swap_names, name_abs, subst_real) == -1)
			err(2, "dq_swap_names for %s", swap_path);
	}
	if (fcntl(q, F_SETFL, O_NONBLOCK) == -1)
		err(2, "F_SETFL");
	if (pipe2(go, O_CLOEXEC) == -1 || pipe2(ready, O_CLOEXEC) == -1)
		err(2, "pipe");

	pid = pdfork(&pd, pdflags);
	if (pid == -1)
		err(2, "pdfork");
	if (pid == 0) {
		/*
		 * -j: enter the jail first.  An attached process may not
		 * change jail (EPERM), so the order is: enter, wait
		 * quiesced, be attached from outside, exec.
		 */
		if (jailname != NULL) {
			i = jail_getid(jailname);
			if (i == -1 || jail_attach(i) == -1) {
				fprintf(stderr, "dqswap: jail %s: %s\n",
				    jailname, i == -1 ? jail_errmsg :
				    strerror(errno));
				_exit(125);
			}
		}
		/* The command runs without root from before it is attached. */
		if (drop_privilege() == -1) {
			fprintf(stderr, "dqswap: command: give up root: %s\n",
			    strerror(errno));
			_exit(125);
		}
		/* In place (and in the jail): now the parent may attach. */
		(void)close(ready[0]);
		b = 'r';
		if (write(ready[1], &b, 1) != 1)
			_exit(126);
		(void)close(ready[1]);
		/* Wait until attached: everything after this is consulted. */
		(void)close(go[1]);
		if (read(go[0], &b, 1) != 1)
			_exit(126);
		(void)close(go[0]);
		/*
		 * The user's environment, not root's.  The login name stays
		 * the session's: this process does not lead a session, and
		 * setlogin(2) here would rename the invoking session.
		 */
		if (setenv("USER", drop_name, 1) == -1 ||
		    setenv("LOGNAME", drop_name, 1) == -1 ||
		    setenv("HOME", drop_home, 1) == -1)
			_exit(126);
		execvp(argv[0], argv);
		fprintf(stderr, "dqswap: %s: %s\n", argv[0], strerror(errno));
		_exit(errno == ENOENT ? 127 : 126);
	}
	(void)close(go[0]);
	(void)close(ready[1]);
	if (read(ready[0], &b, 1) != 1)
		errx(2, "the command did not start%s%s", jailname != NULL ?
		    " in jail " : "", jailname != NULL ? jailname : "");
	(void)close(ready[0]);
	if (dq_attach(q, pd) == -1)
		err(2, "DQ_IOC_ATTACH");
	fprintf(out, "dqswap: supervisor pid %d attached command pid %d%s%s\n",
	    getpid(), pid, jailname != NULL ? " in jail " : "",
	    jailname != NULL ? jailname : "");
	/*
	 * Attached (that needed root: the command changed its user).  Now
	 * give up root, before the command runs and before any substitute
	 * is opened: what this program can open from here on is all it can
	 * hand over.
	 */
	if (drop_privilege() == -1)
		err(2, "give up root");
	fprintf(out, "dqswap: supervisor pid %d now uid %ju gid %ju; the "
	    "queue was opened as root\n", getpid(), (uintmax_t)getuid(),
	    (uintmax_t)getgid());
	fflush(out);
	b = 'g';
	if (write(go[1], &b, 1) != 1)
		err(2, "start the command");
	(void)close(go[1]);

	for (;;) {
		pfd[0].fd = q;
		pfd[0].events = POLLIN;
		pfd[1].fd = pd;
		pfd[1].events = POLLHUP;
		pfd[0].revents = pfd[1].revents = 0;
		rv = poll(pfd, 2, -1);
		if (rv == -1) {
			if (errno == EINTR)
				continue;
			err(2, "poll");
		}
		if ((pfd[0].revents & POLLIN) != 0)
			drain_once(q, buf);
		if ((pfd[1].revents & POLLHUP) != 0)
			break;
	}
	for (i = 0; i < 10; i++) {
		pfd[0].fd = q;
		pfd[0].events = POLLIN;
		pfd[0].revents = 0;
		if (poll(pfd, 1, 50) <= 0)
			break;
		drain_once(q, buf);
	}
	if (pdwait(pd, &status, WEXITED, NULL, NULL) == -1)
		err(2, "pdwait");
	fprintf(out, "dqswap: command exited, %lu records handled\n", nrec);
	fflush(out);
	(void)close(q);
	if (WIFSIGNALED(status))
		return (128 + WTERMSIG(status));
	return (WIFEXITED(status) ? WEXITSTATUS(status) : 125);
}
