/*-
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Copyright (c) 1991, 1993
 *	The Regents of the University of California.  All rights reserved.
 * Copyright (c) 2026 Kory Heard
 *
 * This code is derived from software contributed to Berkeley by
 * Donn Seeley at Berkeley Software Design, Inc.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the University nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

/*
 * Capsule PID 1 personality.
 *
 * A port of init(8)'s state machine (see
 * docs/book/src/plane/capsule.md for the behavior contract) with
 * an ESTABLISH_CAPSULE state that brings up the capability engine
 * (mac_capability, control socket, switchboard under a procdesc).
 * Switchboard runs /etc/rc and launches native boot units; PID 1 waits
 * for convergence before multi-user session management begins.  The
 * kqueue loop handles the engine's control socket, switchboard
 * procdesc/channel, and restart timers in PID 1 without threads.
 *
 * Compatibility contract (docs/book/src/plane/capsule.md):
 *  - never daemonize, never exit: every stock init exit path becomes a
 *    logged emergency followed by deliberate reboot or recovery;
 *  - PID 1 is already the real-init reaper: verify, don't acquire;
 *  - rc remains the owner of legacy Unix services; switchboard runs rc
 *    as a oneshot and manages native capability services;
 *  - shutdown order: revoke ttys -> /etc/rc.shutdown (switchboard still
 *    available) -> drain/stop switchboard via its procdesc -> global
 *    SIGTERM/SIGKILL sweep -> /etc/rc.final -> reboot(2).
 *
 * Intentional divergences from stock init (each logged at runtime):
 *  - init_exec is ignored: it is the hook that led the kernel to this
 *    program; honoring it again would exec-loop;
 *  - COMPAT_SYSV_INIT runlevels are not accepted (stock /sbin/init
 *    remains installed for that);
 *  - fatal signals reboot deliberately instead of exiting (a PID 1 exit
 *    panics the kernel); a failure before the boot converges (a rejected
 *    configuration or boot policy, a switchboard that cannot start or
 *    dies) enters single-user with its reason on the console, and that
 *    single-user asks for root's password whatever /etc/ttys says.
 */

#include <sys/param.h>
#include <sys/boottrace.h>
#include <sys/capsicum.h>
#include <sys/event.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/procctl.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>

#include <bsm/audit.h>
#include <db.h>
#include <errno.h>
#include <fcntl.h>
#include <kenv.h>
#include <libutil.h>
#include <login_cap.h>
#include <mntopts.h>
#include <paths.h>
#include <pwd.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <syslog.h>
#include <time.h>
#include <ttyent.h>
#include <unistd.h>

#include "capsule_daemon.h"
#include "capsule.h"
#include "protected_storage.h"
#include "protected_crypto.h"
#include "capsule_ctl.h"
#include "commands.h"		/* config_apply_claims */
#include "capsule_ambient.h"	/* capsule_ambient_pin (§21 fd hygiene) */
#include "capsule_lifecycle.h"	/* capsule_lifecycle_decide/_permits */
#include "capsule_plane.h"	/* capsule_plane_disabled */
#include "mac_capability_priv.h"
#include "probes.h"		/* CAPSULE_PROBE_CAPSULE_* USDT probes */
#include "service_bootstrap.h"	/* process-held getty discovery */

#define	_PATH_INITLOG		"/var/log/init.log"
#define	_PATH_RUNCOM		"/etc/rc"
#define	_PATH_RUNDOWN		"/etc/rc.shutdown"
#define	_PATH_RUNFINAL		"/etc/rc.final"
#define	_PATH_REROOT		"/dev/reroot"
#define	_PATH_REROOT_INIT	_PATH_REROOT "/init"

/*
 * Sleep times; used to prevent thrashing.  Observable compatibility
 * constants — see audit section 10.
 */
#define	GETTY_SPACING		 5	/* N secs minimum getty spacing */
#define	GETTY_SLEEP		30	/* sleep N secs after spacing problem */
#define	GETTY_NSPACE		 3	/* max. spacing count to bring reaction */
#define	WINDOW_WAIT		 3	/* wait N secs after starting window */
#define	STALL_TIMEOUT		30	/* wait N secs after warning */
#define	DEATH_WATCH		10	/* wait N secs for procs to die */
#define	DEATH_SCRIPT		120	/* wait for 2min for /etc/rc.shutdown */
#define	RESOURCE_RC		"daemon"
#define	RESOURCE_WINDOW		"default"
#define	RESOURCE_GETTY		"default"
#define	SCRIPT_ARGV_SIZE	3

static void capsule_handle(sig_t, ...);
static void capsule_handle_info(void (*)(int, siginfo_t *, void *), ...);
static void capsule_delset(sigset_t *, ...);

static void stall(const char *, ...) __printflike(1, 2);
static void warning(const char *, ...) __printflike(1, 2);
static void emergency(const char *, ...) __printflike(1, 2);
static void capsule_fatal(const char *, ...) __printflike(1, 2) __dead2;
static void boot_failed(const char *, ...) __printflike(1, 2);
static void disaster(int);
static void revoke_ttys(void);
static int  runshutdown(void);
static int  shutdown_timeout(void);
static char *strk(char *);
static void runfinal(void);

/*
 * A state function returns the next state.  C cannot spell a function type
 * that returns its own type, so the result is wrapped in a struct rather than
 * cast through an unrelated function pointer type.
 */
struct state_next;
typedef struct state_next (*state_t)(void);
struct state_next {
	state_t	next;
};
#define	NEXT_STATE(s)	((struct state_next){ .next = (s) })

static struct state_next single_user(void);
static struct state_next runcom(void);
static struct state_next establish_capsule(void);
static struct state_next read_ttys(void);
static struct state_next multi_user(void);
static struct state_next clean_ttys(void);
static struct state_next catatonia(void);
static struct state_next death(void);
static struct state_next death_single(void);
static struct state_next reroot(void);

static struct state_next run_script(const char *);

static enum { AUTOBOOT, FASTBOOT } runcom_mode = AUTOBOOT;
static bool capsule_rc_fastboot;	/* the coming /etc/rc runs without autoboot */

static bool Reboot = false;
static int howto = RB_AUTOBOOT;

static bool devfs = false;

static void transition(state_t) __dead2;
static const char *get_current_state(void);
static state_t requested_transition;
/* Kernel shutdown requests transition_handler() posts for the main context. */
static struct capsule_lc_posted lc_posted;
static state_t current_state = death_single;

static void execute_script(char *argv[]);
static void open_console(void);
static const char *get_shell(void);
static void write_stderr(const char *message);

/* Capsule engine integration. */
static int  capsule_kq = -1;
static bool capsule_engine_up;
static bool capsule_mac_up;

/*
 * Discovery channel supplied by SwitchBoard for trusted login providers.
 * The master descriptor is retained by Capsule; each getty child installs a
 * held reference in its kernel process context before exec. No environment
 * variable or fixed descriptor is needed across getty and login.
 */
static int capsule_ambient_lookup_fd = -1;
static void capsule_engine_start(void);
static void capsule_dispatch(struct kevent *);
static void capsule_lifecycle_apply(int op);
static void capsule_lifecycle_take(void);
static state_t capsule_transition_requested(void);
static int capsule_await_convergence(void);
static void capsule_assert_signal_shield(void);
static void capsule_drain_children(void);
static void capsule_dispatch_queued(void);
static void capsule_world_stop(void);

typedef struct init_session {
	pid_t	se_process;		/* controlling process */
	time_t	se_started;		/* used to avoid thrashing */
	int	se_flags;		/* status of session */
#define	SE_SHUTDOWN	0x1		/* session won't be restarted */
#define	SE_PRESENT	0x2		/* session is in /etc/ttys */
#define	SE_IFEXISTS	0x4		/* session defined as "onifexists" */
#define	SE_IFCONSOLE	0x8		/* session defined as "onifconsole" */
	int	se_nspace;		/* spacing count */
	char	*se_device;		/* filename of port */
	char	*se_getty;		/* what to run on that port */
	char	*se_getty_argv_space;   /* pre-parsed argument array space */
	char	**se_getty_argv;	/* pre-parsed argument array */
	char	*se_window;		/* window system (started only once) */
	char	*se_window_argv_space;  /* pre-parsed argument array space */
	char	**se_window_argv;	/* pre-parsed argument array */
	char	*se_type;		/* default terminal type */
	struct	init_session *se_prev;
	struct	init_session *se_next;
} session_t;

static void free_session(session_t *);
static session_t *new_session(session_t *, struct ttyent *);
static session_t *sessions;

static char **construct_argv(char *);
static void start_window_system(session_t *);
static void collect_child(pid_t);
static pid_t start_getty(session_t *);
static void transition_handler(int, siginfo_t *, void *);
static void boottrace_transition(int);
static void alrm_handler(int);
static void setsecuritylevel(int);
static int getsecuritylevel(void);
static int setupargv(session_t *, struct ttyent *);
static void setprocresources(const char *);
static bool clang;

static int start_session_db(void);
static void add_session(session_t *);
static void del_session(session_t *);
static session_t *find_session(pid_t);
static DB *session_db;

/*
 * The mother of all processes: PID 1 entry point.
 */
void
capsule_main(int argc, char *argv[])
{
	state_t initial_transition = runcom;
	char kenv_value[PATH_MAX];
	int c, error, sig;
	struct sigaction sa;
	struct kevent kev;
	sigset_t mask;

	/* Present as "Capsule" in ps/top -- PID 1, the plane's spine, not base
	 * init. */
	setproctitle("-Capsule");

	BOOTTRACE("capsule starting...");

	/* LOG_CONS keeps early diagnostics on the console until syslogd
	 * runs; there is no /var dependency for survival. */
	openlog("init", LOG_CONS, LOG_AUTH);

	if (setsid() < 0 && (errno != EPERM || getsid(0) != 1))
		warning("initial setsid() failed: %m");

	if (setlogin("root") < 0)
		warning("setlogin() failed: %m");

	/* Reset the option index: main() has not consumed anything when
	 * PID 1 dispatch happens, but be explicit for safety. */
	optreset = 1;
	optind = 1;
	while ((c = getopt(argc, argv, "dsf")) != -1)
		switch (c) {
		case 'd':
			devfs = true;
			break;
		case 's':
			initial_transition = single_user;
			break;
		case 'f':
			runcom_mode = FASTBOOT;
			break;
		default:
			warning("unrecognized flag '-%c'", c);
			break;
		}

	if (optind != argc)
		warning("ignoring excess arguments");

	/*
	 * Plane-free boot escape hatch.  When the loader sets
	 * capability_plane="NO" (or off/0), capsule hands PID 1 to
	 * stock /sbin/init and the capability plane never starts.  This gives
	 * a normal FreeBSD boot for recovery and, crucially, a run environment
	 * for the mac_capability device tests: kyua must open
	 * /dev/mac_capability and drive freshly loaded modules without a live
	 * switchboard owning the control device or capability-mode confining the
	 * test runner.  We check before any plane state is built.  On exec
	 * failure we fall through and boot the plane -- PID 1 is never left
	 * dead.  The single-user request (-s) is forwarded so a plane-free
	 * boot can still drop to single user.
	 */
	if (kenv(KENV_GET, "capability_plane", kenv_value, sizeof(kenv_value)) >
	    0 && capsule_plane_disabled(kenv_value)) {
		char *stock_argv[3];
		int n = 0;

		CAPSULE_PROBE_CAPSULE_HANDOFF(kenv_value);
		warning("capability_plane=%s: handing PID 1 to /sbin/init "
		    "(plane-free boot)", kenv_value);
		stock_argv[n++] = __DECONST(char *, "/sbin/init");
		if (initial_transition == single_user)
			stock_argv[n++] = __DECONST(char *, "-s");
		stock_argv[n] = NULL;
		execv("/sbin/init", stock_argv);
		warning("exec /sbin/init failed: %m; continuing with the plane");
	}

	/*
	 * We catch or block signals rather than ignore them,
	 * so that they get reset on exec.
	 */
	capsule_handle(disaster, SIGABRT, SIGFPE, SIGILL, SIGSEGV, SIGBUS, SIGSYS,
	    SIGXCPU, SIGXFSZ, 0);
	capsule_handle_info(transition_handler, SIGHUP, SIGINT, SIGEMT, SIGTERM,
	    SIGTSTP, SIGUSR1, SIGUSR2, SIGWINCH, 0);
	capsule_handle(alrm_handler, SIGALRM, 0);
	sigfillset(&mask);
	capsule_delset(&mask, SIGABRT, SIGFPE, SIGILL, SIGSEGV, SIGBUS, SIGSYS,
	    SIGXCPU, SIGXFSZ, SIGHUP, SIGINT, SIGEMT, SIGTERM, SIGTSTP,
	    SIGALRM, SIGUSR1, SIGUSR2, SIGWINCH, 0);
	sigprocmask(SIG_SETMASK, &mask, NULL);
	sigemptyset(&sa.sa_mask);
	sa.sa_flags = 0;
	sa.sa_handler = SIG_IGN;
	sigaction(SIGTTIN, &sa, NULL);
	sigaction(SIGTTOU, &sa, NULL);

	close(0);
	close(1);
	close(2);

	/*
	 * The PID 1 wait loops are kqueue-driven so the Capsule engine's
	 * events can be switchboard from multi-user state.  SIGCHLD stays
	 * blocked (as in stock init); EVFILT_SIGNAL fires on generation
	 * regardless, waking the loop to drain waitpid(WNOHANG).
	 */
	capsule_kq = kqueue();
	if (capsule_kq >= 0 && capsule_kq < 3) {
		/*
		 * Keep the stdio slots free: children expect to place
		 * their console/tty at 0-2, and a kqueue parked there
		 * is a state no other process ever presents to the
		 * kernel's fork/exec descriptor handling.
		 */
		int nfd = fcntl(capsule_kq, F_DUPFD, 3);

		if (nfd >= 0) {
			close(capsule_kq);
			capsule_kq = nfd;
		}
	}
	if (capsule_kq >= 0) {
		EV_SET(&kev, SIGCHLD, EVFILT_SIGNAL, EV_ADD | EV_ENABLE,
		    0, 0, NULL);
		if (kevent(capsule_kq, &kev, 1, NULL, 0, NULL) == -1)
			warning("kevent SIGCHLD: %m");
		/*
		 * The kernel's shutdown requests (shutdown_nice(9)) also wake
		 * the loop.  transition_handler() posts the request before
		 * kevent() returns the event, and the loop takes it
		 * (capsule_transition_requested()) before it waits again, so
		 * a request that arrives between a loop's check and its
		 * kevent() is not left waiting for an unrelated event.
		 */
		for (sig = 1; sig < NSIG; sig++) {
			if (capsule_lifecycle_signal_op(sig, SI_KERNEL) == 0)
				continue;
			EV_SET(&kev, sig, EVFILT_SIGNAL, EV_ADD | EV_ENABLE,
			    0, 0, NULL);
			if (kevent(capsule_kq, &kev, 1, NULL, 0, NULL) == -1)
				warning("kevent signal %d: %m", sig);
		}
	} else
		warning("kqueue: %m");

	/*
	 * Divergence from stock init: init_exec is how the kernel's
	 * chosen init reached this program; honoring it here would
	 * exec-loop.  Log and continue.
	 */
	if (kenv(KENV_GET, "init_exec", kenv_value, sizeof(kenv_value)) > 0)
		warning("init_exec=%s ignored by capsule", kenv_value);

	if (kenv(KENV_GET, "init_script", kenv_value, sizeof(kenv_value)) > 0) {
		state_t next_transition;

		if ((next_transition = run_script(kenv_value).next) != NULL)
			initial_transition = next_transition;
	}

	if (kenv(KENV_GET, "init_chroot", kenv_value, sizeof(kenv_value)) > 0) {
		if (chdir(kenv_value) != 0 || chroot(".") != 0)
			warning("Can't chroot to %s: %m", kenv_value);
	}

	/*
	 * Additional check if devfs needs to be mounted:
	 * If "/" and "/dev" have the same device number,
	 * then it hasn't been mounted yet.
	 */
	if (!devfs) {
		struct stat stst;
		dev_t root_devno;

		stat("/", &stst);
		root_devno = stst.st_dev;
		if (stat("/dev", &stst) != 0)
			warning("Can't stat /dev: %m");
		else if (stst.st_dev == root_devno)
			devfs = true;
	}

	if (devfs) {
		struct iovec iov[4];
		char *s;
		int i;

		char _fstype[]	= "fstype";
		char _devfs[]	= "devfs";
		char _fspath[]	= "fspath";
		char _path_dev[]= _PATH_DEV;

		iov[0].iov_base = _fstype;
		iov[0].iov_len = sizeof(_fstype);
		iov[1].iov_base = _devfs;
		iov[1].iov_len = sizeof(_devfs);
		iov[2].iov_base = _fspath;
		iov[2].iov_len = sizeof(_fspath);
		s = strdup(_PATH_DEV);
		if (s != NULL) {
			i = strlen(s);
			if (i > 0 && s[i - 1] == '/')
				s[i - 1] = '\0';
			iov[3].iov_base = s;
			iov[3].iov_len = strlen(s) + 1;
		} else {
			iov[3].iov_base = _path_dev;
			iov[3].iov_len = sizeof(_path_dev);
		}
		nmount(iov, 4, 0);
		if (s != NULL)
			free(s);
	}

	/*
	 * Unmount reroot leftovers.  This runs after the reroot seed has
	 * executed this program from the new root.
	 */
	error = unmount(_PATH_REROOT, MNT_FORCE);
	if (error != 0 && errno != EINVAL)
		warning("Cannot unmount %s: %m", _PATH_REROOT);

	transition(initial_transition);
	/* NOTREACHED */
}

static void
capsule_handle(sig_t handler, ...)
{
	int sig;
	struct sigaction sa;
	sigset_t mask_everything;
	va_list ap;
	va_start(ap, handler);

	sa.sa_handler = handler;
	sigfillset(&mask_everything);

	while ((sig = va_arg(ap, int)) != 0) {
		sa.sa_mask = mask_everything;
		sa.sa_flags = sig == SIGCHLD ? SA_NOCLDSTOP : 0;
		sigaction(sig, &sa, NULL);
	}
	va_end(ap);
}

/* As capsule_handle(), for a handler that reads the signal's origin. */
static void
capsule_handle_info(void (*handler)(int, siginfo_t *, void *), ...)
{
	int sig;
	struct sigaction sa;
	va_list ap;
	va_start(ap, handler);

	sa.sa_sigaction = handler;
	sa.sa_flags = SA_SIGINFO;
	sigfillset(&sa.sa_mask);
	while ((sig = va_arg(ap, int)) != 0)
		sigaction(sig, &sa, NULL);
	va_end(ap);
}

static void
capsule_delset(sigset_t *maskp, ...)
{
	int sig;
	va_list ap;
	va_start(ap, maskp);

	while ((sig = va_arg(ap, int)) != 0)
		sigdelset(maskp, sig);
	va_end(ap);
}

static void
stall(const char *message, ...)
{
	va_list ap;
	va_start(ap, message);

	vsyslog(LOG_ALERT, message, ap);
	va_end(ap);
	sleep(STALL_TIMEOUT);
}

static void
warning(const char *message, ...)
{
	va_list ap;
	va_start(ap, message);

	vsyslog(LOG_ALERT, message, ap);
	va_end(ap);
}

static void
emergency(const char *message, ...)
{
	va_list ap;
	va_start(ap, message);

	vsyslog(LOG_EMERG, message, ap);
	va_end(ap);
}

/*
 * An unrecoverable PID 1 error: reboot(2) itself failed.  Stock init would
 * exit here, which panics the kernel.  Log, give the operator a chance to
 * read the console, then try the reboot again.  A failure before the
 * boot converges enters single-user instead (boot_failed()).
 */
static void
capsule_fatal(const char *message, ...)
{
	va_list ap;
	va_start(ap, message);

	vsyslog(LOG_EMERG, message, ap);
	va_end(ap);
	emergency("unrecoverable error in PID 1; rebooting in %d seconds",
	    STALL_TIMEOUT);
	sync();
	sleep(STALL_TIMEOUT);
	reboot(RB_AUTOBOOT);
	/* If even reboot(2) fails there is nothing left to do but spin;
	 * exiting would panic with less information. */
	for (;;)
		sleep(STALL_TIMEOUT);
}

/*
 * Why the boot failed before it converged, or empty.  single_user() prints
 * it on the console and, while it is set, asks for root's password whatever
 * /etc/ttys says about the console (owner decision 2026-11-26): the failure
 * may be a tampered configuration, and an unauthenticated shell would run
 * the system without the policy it was given.  establish_capsule() clears
 * it for the next attempt.
 */
static char boot_failure[256];

/* Record and log why the boot cannot go on; the caller enters single-user. */
static void
boot_failed(const char *message, ...)
{
	va_list ap;

	va_start(ap, message);
	vsnprintf(boot_failure, sizeof(boot_failure), message, ap);
	va_end(ap);
	emergency("%s", boot_failure);
	BOOTTRACE("boot failed before convergence");
}

/*
 * In a child of PID 1 that no SwitchBoard serves: the explicit "no route"
 * (cap_process(2) SET_NONE), so its lookups answer ENOENT.  PID 1 created
 * an issuer before it started SwitchBoard, which arms the system route for
 * the whole boot; a SwitchBoard that failed before it bound it leaves that
 * route armed and unbound, and a lookup on it would wait for an answer that
 * never comes (channel-ipc-promotion.md S4b, R2-L2).  Called for the
 * single-user shell, whatever brought single-user (no SwitchBoard runs
 * then), and for the scripts PID 1 runs after a failed boot.  A failure is
 * reported and the child goes on: a shell whose lookups may wait is better
 * than none.
 */
static void
child_no_route(void)
{

	if (service_clear_ambient_lookup() == -1)
		emergency("cannot clear the service route: %m");
}

/*
 * Catch a fatal synchronous signal.  Stock init sleeps and exits
 * (kernel panic); reboot deliberately instead.  reboot(2) and sync(2)
 * are async-signal-safe.
 */
static void
disaster(int sig)
{

	emergency("fatal signal: %s",
	    (unsigned)sig < NSIG ? sys_siglist[sig] : "unknown signal");

	sleep(STALL_TIMEOUT);
	sync();
	reboot(RB_AUTOBOOT);
	_exit(sig);	/* unreachable; kernel panic as last resort */
}

static int
getsecuritylevel(void)
{
	int name[2], curlevel;
	size_t len;

	name[0] = CTL_KERN;
	name[1] = KERN_SECURELVL;
	len = sizeof curlevel;
	if (sysctl(name, 2, &curlevel, &len, NULL, 0) == -1) {
		emergency("cannot get kernel security level: %m");
		return (-1);
	}
	return (curlevel);
}

static void
setsecuritylevel(int newlevel)
{
	int name[2], curlevel;

	curlevel = getsecuritylevel();
	if (newlevel == curlevel)
		return;
	name[0] = CTL_KERN;
	name[1] = KERN_SECURELVL;
	if (sysctl(name, 2, NULL, NULL, &newlevel, sizeof newlevel) == -1) {
		emergency(
		    "cannot change kernel security level from %d to %d: %m",
		    curlevel, newlevel);
		return;
	}
	warning("kernel security level changed from %d to %d",
	    curlevel, newlevel);
}

static void
transition(state_t s)
{

	current_state = s;
	for (;;) {
		CAPSULE_PROBE_CAPSULE_TRANSITION(get_current_state());
		current_state = (*current_state)().next;
	}
}

/*
 * Start a session and allocate a controlling terminal.
 * Only called by children of PID 1 after forking.
 */
static void
open_console(void)
{
	int fd;

	revoke(_PATH_CONSOLE);
	if ((fd = open(_PATH_CONSOLE, O_RDWR | O_NONBLOCK)) != -1) {
		(void)fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) & ~O_NONBLOCK);
		if (login_tty(fd) == 0)
			return;
		close(fd);
	}

	/* No luck.  Log output to file if possible. */
	if ((fd = open(_PATH_DEVNULL, O_RDWR)) == -1) {
		stall("cannot open null device.");
		_exit(1);
	}
	if (fd != STDIN_FILENO) {
		dup2(fd, STDIN_FILENO);
		close(fd);
	}
	fd = open(_PATH_INITLOG, O_WRONLY | O_APPEND | O_CREAT, 0644);
	if (fd == -1)
		dup2(STDIN_FILENO, STDOUT_FILENO);
	else if (fd != STDOUT_FILENO) {
		dup2(fd, STDOUT_FILENO);
		close(fd);
	}
	dup2(STDOUT_FILENO, STDERR_FILENO);
}

static const char *
get_shell(void)
{
	static char kenv_value[PATH_MAX];

	if (kenv(KENV_GET, "init_shell", kenv_value, sizeof(kenv_value)) > 0)
		return kenv_value;
	else
		return _PATH_BSHELL;
}

static void
write_stderr(const char *message)
{

	write(STDERR_FILENO, message, strlen(message));
}

static int
create_file(const char *path, const void *buf, size_t bufsize)
{
	ssize_t nbytes;
	int error, fd;

	fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0700);
	if (fd < 0) {
		emergency("%s: %m", path);
		return (-1);
	}

	nbytes = write(fd, buf, bufsize);
	if (nbytes != (ssize_t)bufsize) {
		emergency("write: %m");
		close(fd);
		return (-1);
	}

	error = close(fd);
	if (error != 0) {
		emergency("close: %m");
		return (-1);
	}

	return (0);
}

static int
mount_tmpfs(const char *fspath)
{
	struct iovec *iov;
	char errmsg[255];
	int error, iovlen;

	iov = NULL;
	iovlen = 0;
	memset(errmsg, 0, sizeof(errmsg));
	build_iovec(&iov, &iovlen, "fstype",
	    __DECONST(void *, "tmpfs"), (size_t)-1);
	build_iovec(&iov, &iovlen, "fspath",
	    __DECONST(void *, fspath), (size_t)-1);
	build_iovec(&iov, &iovlen, "errmsg",
	    errmsg, sizeof(errmsg));

	error = nmount(iov, iovlen, 0);
	if (error != 0) {
		if (*errmsg != '\0') {
			emergency("cannot mount tmpfs on %s: %s: %m",
			    fspath, errmsg);
		} else {
			emergency("cannot mount tmpfs on %s: %m",
			    fspath);
		}
		return (error);
	}
	return (0);
}

/* The static second-phase reroot program (sbin/reroot_seed). */
extern char reroot_seed_start[], reroot_seed_end[];

static struct state_next
reroot(void)
{
	int error;

	revoke_ttys();
	runshutdown();
	capsule_world_stop();

	/*
	 * Make sure nobody can interfere with our scheme.
	 * Ignore ESRCH, which can apparently happen when
	 * there are no processes to kill.
	 */
	error = kill(-1, SIGKILL);
	if (error != 0 && errno != ESRCH) {
		emergency("kill(2) failed: %m");
		goto out;
	}

	/*
	 * This program is dynamically linked: a copy of it could not run once
	 * RB_REROOT unmounts the old root under its libraries.  Write the
	 * static seed into tmpfs instead; it asks for the reroot and then
	 * executes init_path from the new root, as init(8) does.
	 */
	error = mount_tmpfs(_PATH_REROOT);
	if (error != 0)
		goto out;
	error = create_file(_PATH_REROOT_INIT, reroot_seed_start,
	    reroot_seed_end - reroot_seed_start);
	if (error != 0)
		goto out;

	execl(_PATH_REROOT_INIT, _PATH_REROOT_INIT, NULL);
	emergency("cannot exec %s: %m", _PATH_REROOT_INIT);

out:
	emergency("reroot failed; going to single user mode");
	return (NEXT_STATE(single_user));
}

/*
 * Bring the system up single user, or perform the final reboot syscall.
 */
static struct state_next
single_user(void)
{
	pid_t pid, wpid;
	int status;
	sigset_t mask;
	const char *shell;
	char *argv[2];
	struct timeval tv, tn;
	struct passwd *pp;
	struct ttyent *typ;
	static const char banner[] =
		"Enter root password, or ^D to go multi-user\n";
	char *clear, *password;
	char altshell[128];

	/* A shutdown signal that arrived during the death path. */
	capsule_lifecycle_take();
	if (Reboot) {
		/* Instead of going single user, reboot the machine */
		BOOTTRACE("shutting down the system");
		sync();
		runfinal();
		if (reboot(howto) == -1)
			emergency("reboot(%#x) failed, %m", howto);
		else
			warning("reboot(%#x) returned", howto);
		/* Stock init exits here (kernel panic); reboot again
		 * with defaults as a last resort. */
		sleep(STALL_TIMEOUT);
		reboot(RB_AUTOBOOT);
		capsule_fatal("reboot(2) is not working");
	}

	BOOTTRACE("going to single user mode");
	shell = get_shell();

	if ((pid = fork()) == 0) {
		/*
		 * Start the single user session.
		 */
		open_console();
		child_no_route();

		pp = getpwnam("root");
		/*
		 * Check the root password (SECURE behavior).
		 * We don't care if the console is 'on' by default;
		 * it's the only tty that can be 'off' and 'secure'.
		 */
		typ = getttynam("console");
		/*
		 * After a failed boot the password is required whatever the
		 * console's entry says; with no usable password for root
		 * (none, locked, no entry) nothing is accepted, and ^D tries
		 * the boot again.
		 */
		if (boot_failure[0] != '\0') {
			write_stderr(boot_failure);
			write_stderr("\nThe root password is required.  If it "
			    "is locked or unknown, recover from installation "
			    "media.\n");
		}
		if (boot_failure[0] != '\0' ||
		    (typ && (typ->ty_status & TTY_SECURE) == 0 &&
		    pp && *pp->pw_passwd)) {
			write_stderr(banner);
			for (;;) {
				clear = getpass("Password:");
				if (clear == NULL || *clear == '\0')
					_exit(0);
				password = pp != NULL && *pp->pw_passwd != '\0' ?
				    crypt(clear, pp->pw_passwd) : NULL;
				explicit_bzero(clear, _PASSWORD_LEN);
				if (password != NULL &&
				    strcmp(password, pp->pw_passwd) == 0)
					break;
				warning("single-user login failed\n");
			}
		}
		endttyent();

		/* DEBUGSHELL behavior. */
		{
			char *cp = altshell;
			int num;

#define	SHREQUEST "Enter full pathname of shell or RETURN for "
			write_stderr(SHREQUEST);
			write_stderr(shell);
			write_stderr(": ");
			while ((num = read(STDIN_FILENO, cp, 1)) != -1 &&
			    num != 0 && *cp != '\n' && cp < &altshell[127])
				cp++;
			*cp = '\0';
			if (altshell[0] != '\0')
				shell = altshell;
		}

		if (pp != NULL && pp->pw_dir != NULL && *pp->pw_dir != '\0' &&
		    chdir(pp->pw_dir) == 0) {
			setenv("HOME", pp->pw_dir, 1);
		} else {
			chdir("/");
			setenv("HOME", "/", 1);
		}
		endpwent();

		sigemptyset(&mask);
		sigprocmask(SIG_SETMASK, &mask, NULL);

		{
			char name[] = "-sh";

			argv[0] = name;
			argv[1] = NULL;
			execv(shell, argv);
			emergency("can't exec %s for single user: %m", shell);
			execv(_PATH_BSHELL, argv);
			emergency("can't exec %s for single user: %m",
			    _PATH_BSHELL);
		}
		sleep(STALL_TIMEOUT);
		_exit(1);
	}

	if (pid == -1) {
		/*
		 * We are seriously hosed.  Do our best.
		 */
		emergency("can't fork single-user shell, trying again");
		while (waitpid(-1, (int *) 0, WNOHANG) > 0)
			continue;
		return (NEXT_STATE(single_user));
	}

	requested_transition = 0;
	do {
		if ((wpid = waitpid(-1, &status, WUNTRACED)) != -1)
			collect_child(wpid);
		if (wpid == -1) {
			if (errno == EINTR)
				continue;
			warning("wait for single-user shell failed: %m; restarting");
			return (NEXT_STATE(single_user));
		}
		if (wpid == pid && WIFSTOPPED(status)) {
			warning("shell stopped, restarting\n");
			kill(pid, SIGCONT);
			wpid = -1;
		}
	} while (wpid != pid && capsule_transition_requested() == NULL);

	if (requested_transition)
		return (NEXT_STATE(requested_transition));

	if (!WIFEXITED(status)) {
		if (WTERMSIG(status) == SIGKILL) {
			/*
			 *  reboot(8) killed shell?
			 */
			warning("single user shell terminated.");
			gettimeofday(&tv, NULL);
			tn = tv;
			tv.tv_sec += STALL_TIMEOUT;
			while (tv.tv_sec > tn.tv_sec || (tv.tv_sec ==
			    tn.tv_sec && tv.tv_usec > tn.tv_usec)) {
				sleep(1);
				gettimeofday(&tn, NULL);
			}
			/* Stock init exits here while reboot(8) completes
			 * the syscall.  Wait quietly instead; if the
			 * rebooting process died too, recover. */
			warning("reboot did not arrive; recovering");
			return (NEXT_STATE(single_user));
		} else {
			warning("single user shell terminated, restarting");
			return (NEXT_STATE(single_user));
		}
	}

	runcom_mode = FASTBOOT;
	return (NEXT_STATE(runcom));
}

/*
 * Run the system startup script.
 */
static struct state_next
runcom(void)
{

	/*
	 * switchboard owns rc startup now: it runs /etc/rc as a oneshot, then
	 * launches native capability services.  PID 1 therefore does NOT run
	 * /etc/rc; it brings up the capability engine (which starts
	 * switchboard) in establish_capsule.  This state is retained only as
	 * the entry into establish_capsule so the single-user -> multi-user
	 * path is unchanged; init_rc/autoboot no longer apply here.
	 */
	BOOTTRACE("rc startup delegated to switchboard");
	/* As init would: no autoboot (fsck) for the rc after single-user. */
	capsule_rc_fastboot = runcom_mode == FASTBOOT;
	runcom_mode = AUTOBOOT;
	return (NEXT_STATE(establish_capsule));
}

/*
 * A failed boot ends the boot: nothing has consumed the boot crypto and
 * storage policy (SwitchBoard, if it ran, is gone), so release what was
 * prepared from it.  The attempt after single-user reads capsule.conf
 * again and prepares from that file, which may have been repaired there;
 * keeping the first attempt's policy would refuse any change (EPERM) and
 * fail that boot too.
 */
static void
capsule_boot_release(void)
{

	protected_crypto_release();
	protected_storage_release();
}

/*
 * Phase two of boot: bring up the Capsule capability engine, which starts
 * switchboard, which runs /etc/rc and the native services.  Because switchboard
 * now owns rc startup, PID 1 must not proceed to multi-user until switchboard
 * signals convergence -- and if switchboard cannot bring the system up, PID 1
 * must reach a recovery shell rather than a dead multi-user with no rc
 * world.  This is the converge-or-recover gate.
 */
static struct state_next
establish_capsule(void)
{
	int convergence;

	boot_failure[0] = '\0';
	capsule_engine_start();
	if (!capsule_engine_up) {
		/* No switchboard => nothing runs /etc/rc. */
		if (boot_failure[0] == '\0')
			boot_failed("Capsule: capability engine did not start; "
			    "entering single-user");
		capsule_boot_release();
		return (NEXT_STATE(single_user));
	}
	convergence = capsule_await_convergence();
	if (convergence > 0)
		return (NEXT_STATE(requested_transition));
	if (convergence < 0) {
		boot_failed("Capsule: switchboard %s before the boot converged; "
		    "entering single-user", bootstrap_lost_reason());
		/* Stopped: the next attempt starts a new switchboard. */
		capsule_world_stop();
		capsule_boot_release();
		return (NEXT_STATE(single_user));
	}
	/* Re-assert the signal shield now that /etc/rc has run (idempotent). */
	capsule_assert_signal_shield();
	return (NEXT_STATE(read_ttys));
}

/*
 * Wait for switchboard to signal boot convergence over its authenticated,
 * per-instance Capsule channel after running /etc/rc and launching native
 * services.  The engine kqueue is serviced meanwhile so switchboard's
 * channel and procdesc events are handled, its exit included.
 *
 * There is deliberately no time deadline: /etc/rc has no knowable
 * duration (fsck, key generation, network/entropy waits), and init
 * historically waited on it indefinitely.  Recovery is triggered only by
 * switchboard exiting before READY (PID 1 never restarts it: the exit is
 * a failed boot, bootstrap_has_given_up()), not by a clock, so a
 * legitimately slow boot is never cut short.  A wedged-but-alive
 * switchboard hangs boot exactly as a wedged /etc/rc hung init before;
 * that remains an operator/console matter.
 *
 * Returns 0 on convergence, 1 when an authenticated lifecycle request
 * interrupted startup, and -1 if switchboard exited before READY.
 */
static int
capsule_await_convergence(void)
{
	struct kevent kev;
	int nev;

	BOOTTRACE("awaiting switchboard convergence");
	for (;;) {
		/*
		 * A lifecycle request accepted during boot takes precedence over
		 * a simultaneous READY.  The target state stops switchboard before
		 * running the remaining shutdown path.
		 */
		if (capsule_transition_requested() != NULL) {
			BOOTTRACE("lifecycle interrupted boot convergence");
			return (1);
		}
		if (capsule_proto_is_ready()) {
			CAPSULE_PROBE_CAPSULE_CONVERGE();
			BOOTTRACE("switchboard converged");
			return (0);
		}
		if (bootstrap_has_given_up()) {
			CAPSULE_PROBE_CAPSULE_CONVERGE_FAIL();
			warning("switchboard permanently failed before convergence");
			return (-1);
		}

		/*
		 * Every state checked above changes in capsule_dispatch() or
		 * is posted by transition_handler(), each behind an event this
		 * kqueue delivers: block until the next one.
		 * capsule_engine_start() has a kqueue, or the engine is not up
		 * and nothing waits here.
		 */
		nev = kevent(capsule_kq, NULL, 0, &kev, 1, NULL);
		if (nev == -1) {
			if (errno != EINTR)
				warning("kevent awaiting convergence: %m");
		} else if (nev > 0) {
			if (kev.filter == EVFILT_SIGNAL &&
			    (int)kev.ident == SIGCHLD)
				capsule_drain_children();
			else
				capsule_dispatch(&kev);
		}
		capsule_drain_children();
	}
}

/*
 * Close the signal ABI, idempotently.  Called from capsule_engine_start (before
 * /etc/rc) and again after convergence.
 *
 * P4b (docs/book/src/plane/capsule.md): the getpeereid control socket is
 * retired.  Lifecycle, status, and reload are reached through capsulectl(8)
 * over switchboard's ADMIN-gated capability plane, and reboot(8)/shutdown(8)
 * delegate to it (falling back to reboot(2), the kernel escape).  Nothing drives
 * a lifecycle transition by signalling init any more, so the CP_SF_SIGNAL shield
 * is raised unconditionally: a userland kill(1,SIG*) can never reach init's
 * legacy transition handler.
 */
static void
capsule_assert_signal_shield(void)
{

	/*
	 * Gate on capsule_mac_up, not capsule_engine_up: the shield only needs the
	 * mac_capability device (apply_signal_shield connects to capprotect), and
	 * capsule_engine_up is not set until AFTER bootstrap_start()/switchboard.  This
	 * function is called from capsule_engine_start() (right after the device
	 * comes up, before /etc/rc runs) precisely to close the signal ABI for the
	 * whole boot window; gating on capsule_engine_up short-circuited that early
	 * raise and left CP_SF_SIGNAL down until convergence.  Idempotent.
	 */
	if (capsule_mac_up) {
		if (apply_signal_shield() == -1) {
			CAPSULE_PROBE_CAPSULE_SHIELD_FAIL();
			warning("signal shield not raised; signal ABI stays open");
		} else
			CAPSULE_PROBE_CAPSULE_SHIELD_RAISE();
	}
}

static void
capsule_engine_start(void)
{
	const char *conffile;

	if (capsule_engine_up)
		return;
	if (capsule_kq < 0) {
		boot_failed("Capsule: no kqueue; entering single-user");
		return;
	}
	/*
	 * A switchboard left behind by capsule_world_stop() still runs, unless
	 * it has died since.  Single-user waits for its shell with waitpid(2)
	 * and dispatches nothing, so that exit can be queued here unprocessed:
	 * process what is already queued, without waiting, and then look.
	 */
	if (!bootstrap_is_stopped())
		capsule_dispatch_queued();
	if (!bootstrap_is_stopped()) {
		boot_failed("Capsule: switchboard (pid %d) of the previous boot "
		    "would not die; entering single-user", (int)bootstrap_pid());
		return;
	}

	BOOTTRACE("Capsule engine starting...");

	if (!capsule_mac_up) {
		conffile = CAPSULE_DEFAULT_CONFFILE;
		config_init_defaults(&od.cfg);
		/*
		 * config_load() sets errno on every failure: the failing
		 * call's, or EINVAL for content it rejects.  A UCL syntax
		 * error is also logged with the parser's own message, ahead
		 * of this one (LOG_CONS: on the console before syslogd runs).
		 */
		if (config_load(&od.cfg, conffile) != 0) {
			boot_failed("Capsule: configuration rejected: %s: %s; "
			    "entering single-user", conffile, strerror(errno));
			return;
		}
		/*
		 * Without a service manager nothing runs /etc/rc and nothing
		 * would ever report convergence: PID 1 would wait forever.
		 */
		if (od.cfg.service_manager[0] == '\0') {
			boot_failed("Capsule: configuration rejected: %s: "
			    "service_manager is empty; entering single-user",
			    conffile);
			return;
		}
		/*
		 * Daemon-personality keys (pidfile, control_socket, ...) are
		 * accepted and unused here, so one file serves both
		 * personalities and PID 1 never refuses to boot over one.
		 * Unlike the paths, this one switches a feature on, so say
		 * that it has no effect: PID 1 opens no control socket.
		 */
		if (od.cfg.lookup_route_export)
			syslog(LOG_NOTICE, "%s: lookup_route_export ignored: "
			    "PID 1 opens no control socket", conffile);
		strlcpy(od.conffile, conffile, sizeof(od.conffile));

		/*
		 * PID 1 is already the real-init reaper: verify rather
		 * than acquire (PROC_REAP_ACQUIRE would return EBUSY).
		 */
		{
			struct procctl_reaper_status rs;

			memset(&rs, 0, sizeof(rs));
			if (procctl(P_PID, getpid(), PROC_REAP_STATUS,
			    &rs) == -1) {
				CAPSULE_PROBE_CAPSULE_REAPER_STATUS(0, 0);
				warning("PROC_REAP_STATUS: %m");
			} else if ((rs.rs_flags & REAPER_STATUS_OWNED) == 0 ||
			    (rs.rs_flags & REAPER_STATUS_REALINIT) == 0) {
				CAPSULE_PROBE_CAPSULE_REAPER_STATUS(
				    rs.rs_flags, 0);
				warning("PID 1 lacks real-init reaper "
				    "status (flags %#x)", rs.rs_flags);
			} else
				CAPSULE_PROBE_CAPSULE_REAPER_STATUS(
				    rs.rs_flags, 1);
		}

		if (mac_capability_setup() == -1) {
			CAPSULE_PROBE_CAPSULE_MAC_FAIL();
			boot_failed("Capsule: mac_capability unavailable; "
			    "entering single-user");
			return;
		}
		CAPSULE_PROBE_CAPSULE_MAC_UP();
		capsule_mac_up = true;
	}

	capsule_assert_signal_shield();

	/*
	 * A retry after single-user: the file may have been repaired there.
	 * Read it again; claims that changed are acquired before the old ones
	 * are released, and the boot policy below is prepared from the new
	 * file.  A claim that cannot be acquired, or a configuration that
	 * cannot be taken, fails this boot as a failed claim fails the first
	 * one: single-user again.  od.cfg's claims then record what the kernel
	 * holds (the reload's effective set), so the next attempt reloads
	 * from the truth.
	 */
	if (capsule_mac_up && od.conffile[0] != '\0') {
		struct capsule_config newcfg;

		config_init_defaults(&newcfg);
		if (config_load(&newcfg, od.conffile) != 0) {
			boot_failed("Capsule: configuration rejected: %s: %s; "
			    "entering single-user", od.conffile, strerror(errno));
			config_free(&newcfg);
			return;
		}
		if (newcfg.service_manager[0] == '\0') {
			boot_failed("Capsule: configuration rejected: %s: "
			    "service_manager is empty; entering single-user",
			    od.conffile);
			config_free(&newcfg);
			return;
		}
		if (mac_capability_reload_claims(&newcfg) == -1) {
			config_apply_claims(&newcfg);
			boot_failed("Capsule: %s: some claims could not be "
			    "acquired or released; entering single-user",
			    od.conffile);
			config_free(&newcfg);
			return;
		}
		if (config_copy(&od.cfg, &newcfg) == -1) {
			config_apply_claims(&newcfg);
			boot_failed("Capsule: %s: cannot take the new "
			    "configuration: %s; entering single-user",
			    od.conffile, strerror(errno));
			config_free(&newcfg);
			return;
		}
		config_free(&newcfg);
	}

	if (protected_crypto_prepare(&od.cfg) != 0) {
		boot_failed("Capsule: boot crypto policy failed: %s; entering "
		    "single-user", strerror(errno));
		return;
	}

	if (protected_storage_prepare(&od.cfg) != 0) {
		boot_failed("Capsule: boot storage policy failed: %s; entering "
		    "single-user", strerror(errno));
		return;
	}

	od.shutting_down = false;
	if (bootstrap_start(capsule_kq) == -1) {
		if (bootstrap_issuer_refused() != 0)
			boot_failed("no authority issuer: %s; switchboard not "
			    "started; entering recovery",
			    strerror(bootstrap_issuer_refused()));
		else
			boot_failed("bootstrap: switchboard start failed; "
			    "capability engine unavailable; entering recovery");
		return;
	}

	od.running = true;
	capsule_engine_up = true;
	CAPSULE_PROBE_CAPSULE_ENGINE_UP(bootstrap_pid());
	syslog(LOG_INFO, "Capsule engine started; switchboard pid %jd",
	    (intmax_t)bootstrap_pid());
	BOOTTRACE("Capsule engine started");
}

/*
 * Translate a lifecycle request into a state-machine transition: an
 * authenticated request switchboard relayed (capsule_lifecycle()), or a
 * kernel shutdown request transition_handler() posted
 * (capsule_lifecycle_take()).  Main context only: never from the signal
 * handler, so two requests cannot interleave here.  The op-to-transition
 * mapping is the signal mapping documented in the init behavior audit
 * (section 14), so both drive the same states.
 */
static void
capsule_lifecycle_apply(int op)
{
	struct capsule_lc_action a;
	bool to_death, catatonia_ok;

	/* States from which a shutdown request runs the full death
	 * path (rc.shutdown etc.); otherwise the minimal one, as in
	 * init(8)'s transition_handler(). */
	to_death = (current_state == read_ttys || current_state == multi_user ||
	    current_state == clean_ttys || current_state == catatonia);
	catatonia_ok = (current_state == runcom || current_state == read_ttys ||
	    current_state == clean_ttys || current_state == multi_user ||
	    current_state == catatonia);

	a = capsule_lifecycle_decide(op, to_death, catatonia_ok);
	if (!a.valid) {
		warning("unknown lifecycle op %d", op);
		return;
	}

	/*
	 * Assign howto/Reboot outright (never |=): a request can arrive
	 * after a prior one that has not been torn down yet, and
	 * OR-accumulated flags would corrupt the reboot mode.  The decision
	 * table sets set_howto/set_reboot so an op leaves fields it does not
	 * own untouched (e.g. SINGLE clears Reboot but keeps howto).
	 */
	if (a.set_howto)
		howto = a.howto;
	if (a.set_reboot)
		Reboot = a.reboot;
	switch (a.trans) {
	case CAPSULE_LC_DEATH:
		requested_transition = death;
		break;
	case CAPSULE_LC_DEATH_SINGLE:
		requested_transition = death_single;
		break;
	case CAPSULE_LC_REROOT:
		requested_transition = reroot;
		break;
	case CAPSULE_LC_CLEAN_TTYS:
		requested_transition = clean_ttys;
		break;
	case CAPSULE_LC_CATATONIA:
		requested_transition = catatonia;
		break;
	case CAPSULE_LC_NONE:
		break;
	}

	CAPSULE_PROBE_CAPSULE_LIFECYCLE(op, howto, (int)Reboot,
	    (int)a.trans);
}

/*
 * Public entry for the capability lifecycle path (docs/lifecycle-capability-
 * design.md, P4b): switchboard relays a CAPSULE_OP_LIFECYCLE it authorized over
 * its ADMIN-gated system.lifecycle capability, and capsule_proto_dispatch()
 * calls this from within capsule_dispatch() — the same PID-1 context the control
 * socket path uses.  Only meaningful when Capsule is PID 1 (a plane-free boot
 * runs stock init and has no lifecycle authority here); returns 0 when applied,
 * EPERM otherwise.  Setting requested_transition is picked up by the
 * state-machine loop exactly as a control-socket lifecycle request is.
 */
int
capsule_lifecycle(int op)
{

	if (!capsule_lifecycle_permits(getpid()))
		return (EPERM);
	capsule_lifecycle_apply(op);
	return (0);
}

/*
 * The crash-loop guard stops a reboot loop (bootstrap.c): the system runs
 * no better for another reboot, so it goes to single-user, through the
 * death path as "capsulectl single" does.  As after a failed boot,
 * single_user() prints the reason and asks for root's password whatever
 * /etc/ttys says about the console: the shell is the way back to a system
 * whose service manager cannot run.  establish_capsule() clears the reason
 * when the shell exits and the boot is tried again.
 */
void
capsule_loss_single_user(const char *why, unsigned losses, unsigned limit)
{

	snprintf(boot_failure, sizeof(boot_failure), "Capsule: switchboard %s "
	    "after boot, %u times in a row (service_manager_loss_limit %u); "
	    "entering single-user", why, losses, limit);
	/* bootstrap_loss_guard() has logged it and said it on the console. */
	BOOTTRACE("switchboard lost after boot: loop stopped");
	capsule_lifecycle_apply(CTL_OP_SINGLE);
}

/*
 * Apply the kernel shutdown request transition_handler() posted, if any.
 * Main context only.  The signal that posted it also ended the wait of the
 * loop that calls this: EINTR from waitpid(2), or kevent(2)'s EINTR or
 * EVFILT_SIGNAL event.
 */
static void
capsule_lifecycle_take(void)
{
	int sig;

	if ((sig = capsule_lc_take(&lc_posted.refused)) != 0)
		BOOTTRACE("signal %d from %s refused: not from the kernel",
		    sig, get_current_state());
	if ((sig = capsule_lc_take(&lc_posted.honoured)) == 0)
		return;
	boottrace_transition(sig);
	capsule_lifecycle_apply(capsule_lifecycle_signal_op(sig, SI_KERNEL));
}

/* The transition requested of a wait loop, posted signals applied first. */
static state_t
capsule_transition_requested(void)
{

	capsule_lifecycle_take();
	return (requested_transition);
}

bool
capsule_lifecycle_stop_pending(void)
{
	state_t t;

	t = capsule_transition_requested();
	return (t == death || t == death_single || t == reroot);
}

/*
 * Dispatch one non-SIGCHLD kevent for the Capsule engine.  Mirrors the
 * non-signal dispatch in event.c's event_loop().
 */
static void
capsule_dispatch(struct kevent *kev)
{

	/*
	 * The capsule control socket is retired (P4b): lifecycle/status/reload
	 * arrive over switchboard's Capsule channel (capsule_proto_dispatch below,
	 * via capsulectl(8)), not a getpeereid socket.
	 */
	if (bootstrap_is_procdesc(kev)) {
		bootstrap_handle_exit(kev, capsule_kq);
		return;
	}

	if (bootstrap_is_channel(kev)) {
		if (kev->flags & EV_EOF) {
			syslog(LOG_INFO, "switchboard closed channel");
			bootstrap_handle_channel_eof();
		} else {
			capsule_proto_dispatch();
		}
		return;
	}

	if (bootstrap_is_timer(kev)) {
		bootstrap_handle_timer(capsule_kq);
		return;
	}
}

/*
 * Reap every waitable child, dispatching known session children.
 * pdfork()ed children (switchboard) are procdesc-managed and never
 * returned by waitpid(), so this cannot race bootstrap_handle_exit().
 */
static void
capsule_drain_children(void)
{
	pid_t pid;

	while ((pid = waitpid(-1, (int *)0, WNOHANG)) > 0)
		collect_child(pid);
}

/*
 * Dispatch the events already queued on the engine kqueue, without waiting
 * for any more: for a state that has not serviced the kqueue (single-user
 * waits with waitpid(2)) and must see what happened meanwhile.
 */
static void
capsule_dispatch_queued(void)
{
	static const struct timespec nowait = { 0, 0 };
	struct kevent kev;
	int nev;

	for (;;) {
		nev = kevent(capsule_kq, NULL, 0, &kev, 1, &nowait);
		if (nev == 0)
			break;
		if (nev == -1) {
			if (errno == EINTR)
				continue;
			warning("kevent: %m");
			break;
		}
		if (kev.filter != EVFILT_SIGNAL || (int)kev.ident != SIGCHLD)
			capsule_dispatch(&kev);
	}
	capsule_drain_children();
}

/*
 * Arm (or re-arm) the world-stop bound: one EV_ONESHOT EVFILT_TIMER on the
 * monotonic clock, ident and udata the address of a static.
 */
static bool
world_watch_arm(int kq, void *watch, int seconds)
{
	struct kevent kev;

	EV_SET(&kev, (uintptr_t)watch, EVFILT_TIMER, EV_ADD | EV_ONESHOT,
	    NOTE_SECONDS, seconds, watch);
	return (kevent(kq, &kev, 1, NULL, 0, NULL) != -1);
}

/*
 * SwitchBoard outlived SIGKILL by DEATH_WATCH seconds: it is asleep where
 * no signal reaches it (a hard NFS mount, say).  Say which process and
 * where, as init(8)'s "some processes would not die" does for the sweep.
 */
static void
world_stop_abandon(void)
{
	struct kinfo_proc kp;
	size_t len;
	pid_t pid;
	int mib[4];

	pid = bootstrap_pid();
	mib[0] = CTL_KERN;
	mib[1] = KERN_PROC;
	mib[2] = KERN_PROC_PID;
	mib[3] = pid;
	len = sizeof(kp);
	if (pid > 0 && sysctl(mib, nitems(mib), &kp, &len, NULL, 0) == 0 &&
	    len == sizeof(kp))
		warning("switchboard (pid %d) would not die %d seconds after "
		    "SIGKILL (wchan \"%s\"); continuing the shutdown",
		    (int)pid, DEATH_WATCH, kp.ki_wmesg);
	else
		warning("switchboard (pid %d) would not die %d seconds after "
		    "SIGKILL; continuing the shutdown", (int)pid, DEATH_WATCH);
}

/*
 * Stop the managed capability world: graceful stop via bootstrap, then
 * SIGKILL through the retained procdesc when switchboard has not exited
 * within kern.init_shutdown_timeout, the bound init(8) gives
 * /etc/rc.shutdown.  After SIGKILL the same timer is armed again for
 * init(8)'s DEATH_WATCH, the bound of its own SIGKILL sweep: a switchboard
 * asleep where SIGKILL cannot reach it is reported and left behind, and
 * the shutdown goes on.  switchboard's exit arrives as EVFILT_PROCDESC.
 * Runs before the global process sweep.
 */
static void
capsule_world_stop(void)
{
	static char world_watch;	/* the timer's ident and udata */
	struct kevent kev;
	int nev, timeout;
	bool armed, killed;

	/* Even with no SwitchBoard running: the next start is a boot. */
	bootstrap_world_stopped();
	if (!capsule_engine_up && bootstrap_is_stopped())
		return;

	CAPSULE_PROBE_CAPSULE_WORLD_STOP();
	BOOTTRACE("stopping capability world");
	od.shutting_down = true;
	bootstrap_stop();

	armed = killed = false;
	timeout = 0;
	if (!bootstrap_is_stopped()) {
		timeout = shutdown_timeout();
		armed = world_watch_arm(capsule_kq, &world_watch, timeout);
		if (!armed) {
			warning("switchboard stop timer: %m; killing");
			bootstrap_signal(SIGKILL);
			killed = true;
			armed = world_watch_arm(capsule_kq, &world_watch,
			    DEATH_WATCH);
			if (!armed) {
				warning("switchboard kill timer: %m; "
				    "continuing the shutdown");
				goto out;
			}
		}
	}
	while (!bootstrap_is_stopped()) {
		nev = kevent(capsule_kq, NULL, 0, &kev, 1, NULL);
		if (nev == -1) {
			if (errno == EINTR)
				continue;
			warning("kevent during world stop: %m");
			break;
		}
		if (nev == 0)
			continue;
		if (kev.filter == EVFILT_TIMER && kev.udata == &world_watch) {
			armed = false;
			if (killed) {
				world_stop_abandon();
				break;
			}
			CAPSULE_PROBE_CAPSULE_WORLD_KILL();
			warning("switchboard did not stop in %d seconds; "
			    "killing", timeout);
			bootstrap_signal(SIGKILL);
			killed = true;
			armed = world_watch_arm(capsule_kq, &world_watch,
			    DEATH_WATCH);
			if (!armed) {
				warning("switchboard kill timer: %m; "
				    "continuing the shutdown");
				break;
			}
		} else if (kev.filter == EVFILT_SIGNAL &&
		    (int)kev.ident == SIGCHLD)
			capsule_drain_children();
		else
			capsule_dispatch(&kev);
		capsule_drain_children();
	}
	if (armed) {
		EV_SET(&kev, (uintptr_t)&world_watch, EVFILT_TIMER, EV_DELETE,
		    0, 0, NULL);
		(void)kevent(capsule_kq, &kev, 1, NULL, 0, NULL);
	}
out:
	capsule_engine_up = false;
	CAPSULE_PROBE_CAPSULE_WORLD_STOPPED();
	BOOTTRACE("capability world stopped");
}

static void
execute_script(char *argv[])
{
	struct sigaction sa;
	char* sh_argv[3 + SCRIPT_ARGV_SIZE];
	const char *shell, *script;
	int error, sh_argv_len, i;

	/* After a failed boot no SwitchBoard serves the scripts. */
	if (boot_failure[0] != '\0')
		child_no_route();

	bzero(&sa, sizeof(sa));
	sigemptyset(&sa.sa_mask);
	sa.sa_handler = SIG_IGN;
	sigaction(SIGTSTP, &sa, NULL);
	sigaction(SIGHUP, &sa, NULL);

	open_console();

	sigprocmask(SIG_SETMASK, &sa.sa_mask, NULL);
	setprocresources(RESOURCE_RC);

	/*
	 * Try to directly execute the script first.  If it
	 * fails, try the old method of passing the script path
	 * to sh(1).  Don't complain if it fails because of
	 * the missing execute bit.
	 */
	script = argv[0];
	error = access(script, X_OK);
	if (error == 0) {
		execv(script, argv);
		warning("can't directly exec %s: %m", script);
	} else if (errno != EACCES) {
		warning("can't access %s: %m", script);
	}

	shell = get_shell();
	sh_argv[0] = __DECONST(char*, shell);
	sh_argv_len = 1;
	if (strcmp(shell, _PATH_BSHELL) == 0) {
		sh_argv[1] = __DECONST(char*, "-o");
		sh_argv[2] = __DECONST(char*, "verify");
		sh_argv_len = 3;
	}
	for (i = 0; i != SCRIPT_ARGV_SIZE; ++i)
		sh_argv[i + sh_argv_len] = argv[i];
	execv(shell, sh_argv);
	stall("can't exec %s for %s: %m", shell, script);
}

/*
 * Run a shell script.
 * Returns 0 on success, otherwise the next transition to enter:
 *  - single_user if fork/execv/waitpid failed, or if the script
 *    terminated with a signal or exit code != 0.
 *  - death_single if a SIGTERM was delivered.
 */
static struct state_next
run_script(const char *script)
{
	pid_t pid, wpid;
	int status;
	char *argv[SCRIPT_ARGV_SIZE];
	const char *shell;

	shell = get_shell();

	if ((pid = fork()) == 0) {

		char _autoboot[] = "autoboot";

		argv[0] = __DECONST(char *, script);
		argv[1] = runcom_mode == AUTOBOOT ? _autoboot : NULL;
		argv[2] = NULL;

		execute_script(argv);
		sleep(STALL_TIMEOUT);
		_exit(1);	/* force single user mode */
	}

	if (pid == -1) {
		emergency("can't fork for %s on %s: %m", shell, script);
		while (waitpid(-1, (int *) 0, WNOHANG) > 0)
			continue;
		sleep(STALL_TIMEOUT);
		return (NEXT_STATE(single_user));
	}

	requested_transition = 0;
	do {
		if ((wpid = waitpid(-1, &status, WUNTRACED)) != -1)
			collect_child(wpid);
		if (capsule_transition_requested() == death_single ||
		    requested_transition == reroot)
			return (NEXT_STATE(requested_transition));
		if (wpid == -1) {
			if (errno == EINTR)
				continue;
			warning("wait for %s on %s failed: %m; going to "
			    "single user mode", shell, script);
			return (NEXT_STATE(single_user));
		}
		if (wpid == pid && WIFSTOPPED(status)) {
			warning("%s on %s stopped, restarting\n",
			    shell, script);
			kill(pid, SIGCONT);
			wpid = -1;
		}
	} while (wpid != pid);

	if (WIFSIGNALED(status) && WTERMSIG(status) == SIGTERM &&
	    requested_transition == catatonia) {
		/* /etc/rc executed /sbin/reboot; wait for the end quietly */
		sigset_t s;

		sigfillset(&s);
		for (;;)
			sigsuspend(&s);
	}

	if (!WIFEXITED(status)) {
		warning("%s on %s terminated abnormally, going to single "
		    "user mode", shell, script);
		return (NEXT_STATE(single_user));
	}

	if (WEXITSTATUS(status))
		return (NEXT_STATE(single_user));

	return (NEXT_STATE(NULL));
}

static int
start_session_db(void)
{
	if (session_db && (*session_db->close)(session_db))
		emergency("session database close: %m");
	if ((session_db = dbopen(NULL, O_RDWR, 0, DB_HASH, NULL)) == NULL) {
		emergency("session database open: %m");
		return (1);
	}
	return (0);

}

static void
add_session(session_t *sp)
{
	DBT key;
	DBT data;

	key.data = &sp->se_process;
	key.size = sizeof sp->se_process;
	data.data = &sp;
	data.size = sizeof sp;

	if ((*session_db->put)(session_db, &key, &data, 0))
		emergency("insert %d: %m", sp->se_process);
}

static void
del_session(session_t *sp)
{
	DBT key;

	key.data = &sp->se_process;
	key.size = sizeof sp->se_process;

	if ((*session_db->del)(session_db, &key, 0))
		emergency("delete %d: %m", sp->se_process);
}

static session_t *
find_session(pid_t pid)
{
	DBT key;
	DBT data;
	session_t *ret;

	if (session_db == NULL)
		return (NULL);
	key.data = &pid;
	key.size = sizeof pid;
	if ((*session_db->get)(session_db, &key, &data, 0) != 0)
		return (NULL);
	bcopy(data.data, (char *)&ret, sizeof(ret));
	return (ret);
}

static char **
construct_argv(char *command)
{
	int argc = 0;
	char **argv = (char **) malloc(((strlen(command) + 1) / 2 + 1)
						* sizeof (char *));

	if (argv == NULL)
		return (NULL);
	if ((argv[argc++] = strk(command)) == NULL) {
		free(argv);
		return (NULL);
	}
	while ((argv[argc++] = strk((char *) 0)) != NULL)
		continue;
	return argv;
}

static void
free_session(session_t *sp)
{
	free(sp->se_device);
	if (sp->se_getty) {
		free(sp->se_getty);
		free(sp->se_getty_argv_space);
		free(sp->se_getty_argv);
	}
	if (sp->se_window) {
		free(sp->se_window);
		free(sp->se_window_argv_space);
		free(sp->se_window_argv);
	}
	if (sp->se_type)
		free(sp->se_type);
	free(sp);
}

static session_t *
new_session(session_t *sprev, struct ttyent *typ)
{
	session_t *sp;

	if ((typ->ty_status & TTY_ON) == 0 ||
	    typ->ty_name == 0 ||
	    typ->ty_getty == 0)
		return 0;

	sp = (session_t *) calloc(1, sizeof (session_t));
	if (sp == NULL) {
		emergency("calloc: %m");
		return 0;
	}

	sp->se_flags |= SE_PRESENT;

	if ((typ->ty_status & TTY_IFEXISTS) != 0)
		sp->se_flags |= SE_IFEXISTS;

	if ((typ->ty_status & TTY_IFCONSOLE) != 0)
		sp->se_flags |= SE_IFCONSOLE;

	if (asprintf(&sp->se_device, "%s%s", _PATH_DEV, typ->ty_name) < 0) {
		emergency("asprintf: %m");
		free(sp);
		return 0;
	}

	if (setupargv(sp, typ) == 0) {
		free_session(sp);
		return (0);
	}

	sp->se_next = 0;
	if (sprev == NULL) {
		sessions = sp;
		sp->se_prev = 0;
	} else {
		sprev->se_next = sp;
		sp->se_prev = sprev;
	}

	return sp;
}

static int
setupargv(session_t *sp, struct ttyent *typ)
{

	if (sp->se_getty) {
		free(sp->se_getty);
		free(sp->se_getty_argv_space);
		free(sp->se_getty_argv);
	}
	if (asprintf(&sp->se_getty, "%s %s", typ->ty_getty, typ->ty_name) < 0) {
		emergency("asprintf: %m");
		sp->se_getty = NULL;
		sp->se_getty_argv_space = NULL;
		sp->se_getty_argv = NULL;
		return (0);
	}
	sp->se_getty_argv_space = strdup(sp->se_getty);
	sp->se_getty_argv = sp->se_getty_argv_space == NULL ? NULL :
	    construct_argv(sp->se_getty_argv_space);
	if (sp->se_getty_argv == NULL) {
		warning("can't parse getty for port %s", sp->se_device);
		free(sp->se_getty);
		free(sp->se_getty_argv_space);
		sp->se_getty = sp->se_getty_argv_space = 0;
		return (0);
	}
	if (sp->se_window) {
		free(sp->se_window);
		free(sp->se_window_argv_space);
		free(sp->se_window_argv);
	}
	sp->se_window = sp->se_window_argv_space = 0;
	sp->se_window_argv = 0;
	if (typ->ty_window) {
		sp->se_window = strdup(typ->ty_window);
		sp->se_window_argv_space = sp->se_window == NULL ? NULL :
		    strdup(sp->se_window);
		sp->se_window_argv = sp->se_window_argv_space == NULL ? NULL :
		    construct_argv(sp->se_window_argv_space);
		if (sp->se_window_argv == NULL) {
			warning("can't parse window for port %s",
			    sp->se_device);
			free(sp->se_window_argv_space);
			free(sp->se_window);
			sp->se_window = sp->se_window_argv_space = 0;
			return (0);
		}
	}
	if (sp->se_type)
		free(sp->se_type);
	sp->se_type = typ->ty_type ? strdup(typ->ty_type) : 0;
	return (1);
}

static struct state_next
read_ttys(void)
{
	session_t *sp, *snext;
	struct ttyent *typ;

	/*
	 * Destroy any previous session state.
	 * There shouldn't be any, but just in case...
	 */
	for (sp = sessions; sp; sp = snext) {
		snext = sp->se_next;
		free_session(sp);
	}
	sessions = 0;
	if (start_session_db())
		return (NEXT_STATE(single_user));

	/*
	 * Allocate a session entry for each active port.
	 * Note that sp starts at 0.
	 */
	while ((typ = getttyent()) != NULL)
		if ((snext = new_session(sp, typ)) != NULL)
			sp = snext;

	endttyent();

	return (NEXT_STATE(multi_user));
}

static void
start_window_system(session_t *sp)
{
	pid_t pid;
	sigset_t mask;
	char term[64], *env[2];
	int status;

	if ((pid = fork()) == -1) {
		emergency("can't fork for window system on port %s: %m",
		    sp->se_device);
		/* hope that getty fails and we can try again */
		return;
	}
	if (pid) {
		waitpid(-1, &status, 0);
		return;
	}

	/* reparent window process to PID 1 to not make a zombie on exit */
	if ((pid = fork()) == -1) {
		emergency("can't fork for window system on port %s: %m",
		    sp->se_device);
		_exit(1);
	}
	if (pid)
		_exit(0);

	sigemptyset(&mask);
	sigprocmask(SIG_SETMASK, &mask, NULL);

	if (setsid() < 0)
		emergency("setsid failed (window) %m");

	setprocresources(RESOURCE_WINDOW);
	if (sp->se_type) {
		/* Don't use malloc after fork */
		strcpy(term, "TERM=");
		strlcat(term, sp->se_type, sizeof(term));
		env[0] = term;
		env[1] = NULL;
	}
	else
		env[0] = NULL;
	execve(sp->se_window_argv[0], sp->se_window_argv, env);
	stall("can't exec window system '%s' for port %s: %m",
		sp->se_window_argv[0], sp->se_device);
	_exit(1);
}

/*
 * Retain the lookup channel supplied by the supervised SwitchBoard instance.
 * It must survive fork so the getty child can install its process context,
 * but remain CLOEXEC so no extra master descriptor leaks into the session.
 * Replacing this master affects future gettys, not existing sessions.
 */
int
capsule_set_ambient_lookup(int fd)
{
	bool replaced = (capsule_ambient_lookup_fd >= 0);
	int saved;

	if (capsule_ambient_pin(&capsule_ambient_lookup_fd, fd) == -1) {
		saved = errno;
		CAPSULE_PROBE_CAPSULE_AMBIENT_FAIL(saved);
		errno = saved;
		return (-1);
	}
	CAPSULE_PROBE_CAPSULE_AMBIENT_INSTALL(capsule_ambient_lookup_fd,
	    (int)replaced);
	return (0);
}

bool
capsule_rc_autoboot(void)
{

	return (!capsule_rc_fastboot);
}

int
capsule_ambient_lookup(void)
{

	return (capsule_ambient_lookup_fd);
}

static pid_t
start_getty(session_t *sp)
{
	pid_t pid;
	sigset_t mask;
	time_t current_time = time((time_t *) 0);
	int too_quick = 0;
	char term[64], *env[2];

	if (current_time >= sp->se_started &&
	    current_time - sp->se_started < GETTY_SPACING) {
		if (++sp->se_nspace > GETTY_NSPACE) {
			sp->se_nspace = 0;
			too_quick = 1;
		}
	} else
		sp->se_nspace = 0;

	/*
	 * fork(), not vfork() -- we can't afford to block.
	 */
	if ((pid = fork()) == -1) {
		emergency("can't fork for getty on port %s: %m",
		    sp->se_device);
		return -1;
	}

	if (pid)
		return pid;

	/*
	 * A login is responsible for itself, and everything it starts answers
	 * to it (responsibility_set(2); kernel-identity-and-coalitions.md
	 * 3.4): disclaim before the exec, after which the call answers EBUSY.
	 * A login that cannot be disclaimed still runs, answering to Capsule.
	 */
	if (responsibility_set(-1, NULL, 0) == -1)
		warning("getty on port %s: responsibility_set: %m",
		    sp->se_device);

	if (too_quick) {
		warning("getty repeating too quickly on port %s, sleeping %d secs",
		    sp->se_device, GETTY_SLEEP);
		sleep((unsigned) GETTY_SLEEP);
	}

	/* Install before either the window-system fork or getty exec. */
	if (capsule_ambient_lookup_fd >= 0) {
		CAPSULE_PROBE_CAPSULE_AMBIENT_CARRY(capsule_ambient_lookup_fd);
		if (service_install_ambient_lookup(capsule_ambient_lookup_fd) == -1)
			(void)service_clear_ambient_lookup();
	}

	if (sp->se_window) {
		start_window_system(sp);
		sleep(WINDOW_WAIT);
	}

	sigemptyset(&mask);
	sigprocmask(SIG_SETMASK, &mask, NULL);

	setprocresources(RESOURCE_GETTY);
	if (sp->se_type) {
		/* Don't use malloc after fork */
		strcpy(term, "TERM=");
		strlcat(term, sp->se_type, sizeof(term));
		env[0] = term;
		env[1] = NULL;
	} else
		env[0] = NULL;

	execve(sp->se_getty_argv[0], sp->se_getty_argv, env);
	stall("can't exec getty '%s' for port %s: %m",
		sp->se_getty_argv[0], sp->se_device);
	_exit(1);
}

/*
 * Return 1 if the session is defined as "onifexists"
 * or "onifconsole" and the device node does not exist.
 */
static int
session_has_no_tty(session_t *sp)
{
	int fd;

	if ((sp->se_flags & SE_IFEXISTS) == 0 &&
	    (sp->se_flags & SE_IFCONSOLE) == 0)
		return (0);

	fd = open(sp->se_device, O_RDONLY | O_NONBLOCK, 0);
	if (fd < 0) {
		if (errno == ENOENT)
			return (1);
		return (0);
	}

	close(fd);
	return (0);
}

static void
collect_child(pid_t pid)
{
	session_t *sp, *sprev, *snext;

	if (! sessions)
		return;

	if (! (sp = find_session(pid)))
		return;

	del_session(sp);
	sp->se_process = 0;

	if (sp->se_flags & SE_SHUTDOWN ||
	    session_has_no_tty(sp)) {
		if ((sprev = sp->se_prev) != NULL)
			sprev->se_next = sp->se_next;
		else
			sessions = sp->se_next;
		if ((snext = sp->se_next) != NULL)
			snext->se_prev = sp->se_prev;
		free_session(sp);
		return;
	}

	if ((pid = start_getty(sp)) == -1) {
		/* serious trouble */
		requested_transition = clean_ttys;
		return;
	}

	sp->se_process = pid;
	sp->se_started = time((time_t *) 0);
	add_session(sp);
}

static const char *
get_current_state(void)
{

	if (current_state == single_user)
		return ("single-user");
	if (current_state == runcom)
		return ("runcom");
	if (current_state == establish_capsule)
		return ("establish-capsule");
	if (current_state == read_ttys)
		return ("read-ttys");
	if (current_state == multi_user)
		return ("multi-user");
	if (current_state == clean_ttys)
		return ("clean-ttys");
	if (current_state == catatonia)
		return ("catatonia");
	if (current_state == death)
		return ("death");
	if (current_state == death_single)
		return ("death-single");
	return ("unknown");
}

static void
boottrace_transition(int sig)
{
	const char *action;

	switch (sig) {
	case SIGUSR2:
		action = "halt & poweroff";
		break;
	case SIGUSR1:
		action = "halt";
		break;
	case SIGINT:
		action = "reboot";
		break;
	case SIGWINCH:
		action = "powercycle";
		break;
	case SIGTERM:
		action = Reboot ? "reboot" : "single-user";
		break;
	default:
		BOOTTRACE("signal %d from %s", sig, get_current_state());
		return;
	}

	/* Trace the shutdown reason. */
	SHUTTRACE("%s from %s", action, get_current_state());
}

/*
 * Catch a legacy init(8) lifecycle signal (docs/lifecycle-capability-
 * design.md, P4b).  The signal-driven lifecycle ABI is retired for userland:
 * an administrator's transition goes through the capability plane
 * (capsulectl(8) -> switchboard -> capsule_lifecycle() ->
 * capsule_lifecycle_apply()) or, degraded, reboot(2), the kernel escape.
 * These signals are caught here, rather than left at SIG_DFL, which would
 * terminate or stop PID 1, so a userland kill(1, SIG*) never drives a
 * transition.  That closes the ambient signal door for everyone, including
 * root (whom the MAC signal shield cannot bind); root retains only the
 * reboot(2) authority the kernel already grants it.
 *
 * The kernel's own shutdown requests are not userland's: shutdown_nice(9)
 * signals init(8) for the ACPI power button, a critical temperature, the
 * console's halt, power-off and reboot keys and a hypervisor's shutdown
 * request.  They carry SI_KERNEL and are honoured with init(8)'s mapping
 * (capsule_lifecycle_signal_op()).  SI_KERNEL means kernel-originated, not
 * unrequested: root can also have the kernel send one, through an RCTL
 * signal action on PID 1 (and through pdkill(2), had anyone a descriptor
 * for PID 1).  init(8) receives the same signals, and they give root
 * nothing beyond its reboot(2) authority.
 *
 * The handler only posts the signal (capsule_lc_post()); the wait loop the
 * signal wakes applies it (capsule_lifecycle_take()), in the main context,
 * where a request SwitchBoard relayed is applied too.
 */
static void
transition_handler(int sig, siginfo_t *si, void *ctx __unused)
{

	capsule_lc_post(&lc_posted, sig, si->si_code);
}

/*
 * Take the system multiuser.  The wait loop is kqueue-driven so the
 * Capsule engine (control socket, switchboard procdesc/channel, restart
 * timers) is serviced by PID 1 alongside session reaping.
 */
static struct state_next
multi_user(void)
{
	static bool inmultiuser = false;
	struct kevent kev;
	pid_t pid;
	session_t *sp;
	int nev;

	requested_transition = 0;

	/*
	 * If the administrator has not set the security level to -1
	 * to indicate that the kernel should not run multiuser in secure
	 * mode, and the run script has not set a higher level of security
	 * than level 1, then put the kernel into secure mode.
	 */
	if (getsecuritylevel() == 0)
		setsecuritylevel(1);

	for (sp = sessions; sp; sp = sp->se_next) {
		if (sp->se_process)
			continue;
		if (session_has_no_tty(sp))
			continue;
		if ((pid = start_getty(sp)) == -1) {
			/* serious trouble */
			requested_transition = clean_ttys;
			break;
		}
		sp->se_process = pid;
		sp->se_started = time((time_t *) 0);
		add_session(sp);
	}

	if (requested_transition == 0 && !inmultiuser) {
		inmultiuser = true;
		/* This marks the change from boot-time tracing to run-time. */
		RUNTRACE("multi-user start");
	}

	while (capsule_transition_requested() == NULL) {
		if (capsule_kq < 0) {
			/* Degraded mode: no kqueue; stock init behavior. */
			if ((pid = waitpid(-1, (int *) 0, 0)) != -1)
				collect_child(pid);
			continue;
		}
		/*
		 * Block until the next event.  PID 1 is fully event-driven:
		 * child exits arrive as SIGCHLD, lifecycle requests over the
		 * bootstrap channel, and transitions as signals — there is
		 * nothing to poll for, so there is no timeout.
		 */
		nev = kevent(capsule_kq, NULL, 0, &kev, 1, NULL);
		if (nev == -1) {
			if (errno == EINTR) {
				/* A transition signal or SIGALRM. */
				capsule_drain_children();
				continue;
			}
			/*
			 * A persistent (non-EINTR) kevent error would spin
			 * PID 1 at full CPU and flood the log.  Reap what we
			 * can and pause a second so a degraded kqueue cannot
			 * livelock init.
			 */
			warning("kevent in multi-user: %m");
			capsule_drain_children();
			sleep(1);
			continue;
		}
		if (nev > 0) {
			if (kev.filter == EVFILT_SIGNAL &&
			    (int)kev.ident == SIGCHLD)
				capsule_drain_children();
			else
				capsule_dispatch(&kev);
		}
		capsule_drain_children();
	}

	return (NEXT_STATE(requested_transition));
}

/*
 * This is an (n*2)+(n^2) algorithm.  We hope it isn't run often...
 */
static struct state_next
clean_ttys(void)
{
	session_t *sp, *sprev;
	struct ttyent *typ;
	int devlen;
	char *old_getty, *old_window, *old_type;

	/*
	 * mark all sessions for death, (!SE_PRESENT)
	 * as we find or create new ones they'll be marked as keepers,
	 * we'll later nuke all the ones not found in /etc/ttys
	 */
	for (sp = sessions; sp != NULL; sp = sp->se_next)
		sp->se_flags &= ~SE_PRESENT;

	devlen = sizeof(_PATH_DEV) - 1;
	while ((typ = getttyent()) != NULL) {
		for (sprev = 0, sp = sessions; sp; sprev = sp, sp = sp->se_next)
			if (strcmp(typ->ty_name, sp->se_device + devlen) == 0)
				break;

		if (sp) {
			/* we want this one to live */
			sp->se_flags |= SE_PRESENT;
			if ((typ->ty_status & TTY_ON) == 0 ||
			    typ->ty_getty == 0) {
				sp->se_flags |= SE_SHUTDOWN;
				kill(sp->se_process, SIGHUP);
				continue;
			}
			sp->se_flags &= ~SE_SHUTDOWN;
			old_getty = sp->se_getty ? strdup(sp->se_getty) : 0;
			old_window = sp->se_window ? strdup(sp->se_window) : 0;
			old_type = sp->se_type ? strdup(sp->se_type) : 0;
			if (setupargv(sp, typ) == 0) {
				warning("can't parse getty for port %s",
					sp->se_device);
				sp->se_flags |= SE_SHUTDOWN;
				kill(sp->se_process, SIGHUP);
			}
			else if (   !old_getty
				 || (!old_type && sp->se_type)
				 || (old_type && !sp->se_type)
				 || (!old_window && sp->se_window)
				 || (old_window && !sp->se_window)
				 || (strcmp(old_getty, sp->se_getty) != 0)
				 || (old_window && strcmp(old_window, sp->se_window) != 0)
				 || (old_type && strcmp(old_type, sp->se_type) != 0)
				) {
				/* Don't set SE_SHUTDOWN here */
				sp->se_nspace = 0;
				sp->se_started = 0;
				kill(sp->se_process, SIGHUP);
			}
			if (old_getty)
				free(old_getty);
			if (old_window)
				free(old_window);
			if (old_type)
				free(old_type);
			continue;
		}

		new_session(sprev, typ);
	}

	endttyent();

	/*
	 * sweep through and kill all deleted sessions
	 * ones who's /etc/ttys line was deleted (SE_PRESENT unset)
	 */
	for (sp = sessions; sp != NULL; sp = sp->se_next) {
		if ((sp->se_flags & SE_PRESENT) == 0) {
			sp->se_flags |= SE_SHUTDOWN;
			kill(sp->se_process, SIGHUP);
		}
	}

	return (NEXT_STATE(multi_user));
}

/*
 * Block further logins.
 */
static struct state_next
catatonia(void)
{
	session_t *sp;

	for (sp = sessions; sp; sp = sp->se_next)
		sp->se_flags |= SE_SHUTDOWN;

	return (NEXT_STATE(multi_user));
}

static void
alrm_handler(int sig)
{

	(void)sig;
	clang = true;
}

/*
 * Bring the system down to single user.  Order (audit section 15 plus
 * the capability world): revoke ttys, run /etc/rc.shutdown while
 * switchboard remains available to migrated rc adapters, then stop the
 * managed capability world, then the global process sweep.
 */
static struct state_next
death(void)
{
	int block, blocked;
	size_t len;

	/* Temporarily block suspend. */
	len = sizeof(blocked);
	block = 1;
	if (sysctlbyname("kern.suspend_blocked", &blocked, &len,
	    &block, sizeof(block)) == -1)
		blocked = 0;

	/*
	 * Also revoke the TTY here.  Because runshutdown() may reopen
	 * the TTY whose getty we're killing here, there is no guarantee
	 * runshutdown() will perform the initial open() call, causing
	 * the terminal attributes to be misconfigured.
	 */
	revoke_ttys();

	/*
	 * Stop the managed capability world before rc.shutdown, not after.
	 * The capability services belong to switchboard; leaving the manager
	 * running lets it restart providers against a world that is being
	 * torn down, and the resulting crash-loop can stall rc.shutdown
	 * into its watchdog.  rc.shutdown owns only the rc daemons.
	 */
	capsule_world_stop();

	/* Try to run the rc.shutdown script within a period of time */
	runshutdown();

	/* Unblock suspend if we blocked it. */
	if (!blocked)
		sysctlbyname("kern.suspend_blocked", NULL, NULL,
		    &blocked, sizeof(blocked));

	return (NEXT_STATE(death_single));
}

/*
 * Do what is necessary to reinitialize single user mode or reboot
 * from an incomplete state.
 */
static struct state_next
death_single(void)
{
	int i;
	pid_t pid;
	static const int death_sigs[2] = { SIGTERM, SIGKILL };

	revoke(_PATH_CONSOLE);

	/* A shutdown request may arrive before boot completed;
	 * make sure the capability world is not left running. */
	capsule_world_stop();

	BOOTTRACE("start killing user processes");
	for (i = 0; i < 2; ++i) {
		if (kill(-1, death_sigs[i]) == -1 && errno == ESRCH)
			return (NEXT_STATE(single_user));

		clang = false;
		alarm(DEATH_WATCH);
		do
			if ((pid = waitpid(-1, (int *)0, 0)) != -1)
				collect_child(pid);
		while (!clang && errno != ECHILD);

		if (errno == ECHILD)
			return (NEXT_STATE(single_user));
	}

	warning("some processes would not die; ps axl advised");

	return (NEXT_STATE(single_user));
}

static void
revoke_ttys(void)
{
	session_t *sp;

	for (sp = sessions; sp; sp = sp->se_next) {
		sp->se_flags |= SE_SHUTDOWN;
		kill(sp->se_process, SIGHUP);
		revoke(sp->se_device);
	}
}

/*
 * Run the system shutdown script.
 *
 * Exit codes:
 * -2       shutdown script terminated abnormally
 * -1       fatal error - can't run script
 * 0        good.
 * >0       some error (exit code)
 */
static int
runshutdown(void)
{
	pid_t pid, wpid;
	int status;
	int shutdowntimeout;
	char *argv[SCRIPT_ARGV_SIZE];
	struct stat sb;

	BOOTTRACE("start rc.shutdown");

	/* A shutdown signal that arrived since: rc.shutdown's argument. */
	capsule_lifecycle_take();

	/*
	 * rc.shutdown is optional.
	 */
	if (stat(_PATH_RUNDOWN, &sb) == -1 && errno == ENOENT)
		return 0;

	if ((pid = fork()) == 0) {
		char _reboot[]	= "reboot";
		char _single[]	= "single";
		char _path_rundown[] = _PATH_RUNDOWN;

		argv[0] = _path_rundown;
		argv[1] = Reboot ? _reboot : _single;
		argv[2] = NULL;

		execute_script(argv);
		_exit(1);
	}

	if (pid == -1) {
		emergency("can't fork for %s: %m", _PATH_RUNDOWN);
		while (waitpid(-1, (int *) 0, WNOHANG) > 0)
			continue;
		sleep(STALL_TIMEOUT);
		return -1;
	}

	shutdowntimeout = shutdown_timeout();
	alarm(shutdowntimeout);
	clang = false;
	do {
		if ((wpid = waitpid(-1, &status, WUNTRACED)) != -1)
			collect_child(wpid);
		if (clang) {
			/* we were waiting for the sub-shell */
			kill(wpid, SIGTERM);
			warning("timeout expired for %s: %m; going to "
			    "single user mode", _PATH_RUNDOWN);
			BOOTTRACE("rc.shutdown's %d sec timeout expired",
				  shutdowntimeout);
			return -1;
		}
		if (wpid == -1) {
			if (errno == EINTR)
				continue;
			warning("wait for %s failed: %m; going to "
			    "single user mode", _PATH_RUNDOWN);
			return -1;
		}
		if (wpid == pid && WIFSTOPPED(status)) {
			warning("%s stopped, restarting\n",
			    _PATH_RUNDOWN);
			kill(pid, SIGCONT);
			wpid = -1;
		}
	} while (wpid != pid && !clang);

	/* Turn off the alarm */
	alarm(0);

	if (WIFSIGNALED(status) && WTERMSIG(status) == SIGTERM &&
	    requested_transition == catatonia) {
		/*
		 * /etc/rc.shutdown executed /sbin/reboot;
		 * wait for the end quietly
		 */
		sigset_t s;

		sigfillset(&s);
		for (;;)
			sigsuspend(&s);
	}

	if (!WIFEXITED(status)) {
		warning("%s terminated abnormally, going to "
		    "single user mode", _PATH_RUNDOWN);
		return -2;
	}

	if ((status = WEXITSTATUS(status)) != 0)
		warning("%s returned status %d", _PATH_RUNDOWN, status);

	return status;
}

/*
 * init(8)'s bound on the shutdown work it waits for: kern.init_shutdown_timeout
 * seconds, DEATH_SCRIPT when unset or below 2.
 */
static int
shutdown_timeout(void)
{
	int timeout;
	size_t len;

	len = sizeof(timeout);
	if (sysctlbyname("kern.init_shutdown_timeout", &timeout, &len,
	    NULL, 0) == -1 || timeout < 2)
		timeout = DEATH_SCRIPT;
	return (timeout);
}

static char *
strk(char *p)
{
	static char *t;
	char *q;
	int c;

	if (p)
		t = p;
	if (!t)
		return 0;

	c = *t;
	while (c == ' ' || c == '\t' )
		c = *++t;
	if (!c) {
		t = 0;
		return 0;
	}
	q = t;
	if (c == '\'') {
		c = *++t;
		q = t;
		while (c && c != '\'')
			c = *++t;
		if (!c)  /* unterminated string */
			q = t = 0;
		else
			*t++ = 0;
	} else {
		while (c && c != ' ' && c != '\t' )
			c = *++t;
		*t++ = 0;
		if (!c)
			t = 0;
	}
	return q;
}

static void
setprocresources(const char *cname)
{
	login_cap_t *lc;
	if ((lc = login_getclassbyname(cname, NULL)) != NULL) {
		setusercontext(lc, (struct passwd*)NULL, 0,
		    LOGIN_SETENV |
		    LOGIN_SETPRIORITY | LOGIN_SETRESOURCES |
		    LOGIN_SETLOGINCLASS | LOGIN_SETCPUMASK);
		login_close(lc);
	}
}

/*
 * Run /etc/rc.final to execute scripts after all user processes have
 * been terminated.
 */
static void
runfinal(void)
{
	struct stat sb;
	pid_t other_pid, pid;
	sigset_t mask;

	/* Avoid any surprises. */
	alarm(0);

	/* rc.final is optional. */
	if (stat(_PATH_RUNFINAL, &sb) == -1 && errno == ENOENT)
		return;
	if (access(_PATH_RUNFINAL, X_OK) != 0) {
		warning("%s exists, but not executable", _PATH_RUNFINAL);
		return;
	}

	pid = fork();
	if (pid == 0) {
		/*
		 * Reopen stdin/stdout/stderr so that scripts can write to
		 * console.
		 */
		close(0);
		open(_PATH_DEVNULL, O_RDONLY);
		close(1);
		close(2);
		open_console();
		dup2(1, 2);
		if (boot_failure[0] != '\0')
			child_no_route();
		sigemptyset(&mask);
		sigprocmask(SIG_SETMASK, &mask, NULL);
		signal(SIGCHLD, SIG_DFL);
		execl(_PATH_RUNFINAL, _PATH_RUNFINAL, NULL);
		perror("execl(" _PATH_RUNFINAL ") failed");
		exit(1);
	}

	/* Wait for rc.final script to exit */
	while ((other_pid = waitpid(-1, NULL, 0)) != pid && other_pid > 0) {
		continue;
	}
}
