/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * The attached capability-mode pins (D336 keeps the library directories):
 * a launch grant for dq_libdir_helper with /lib and /usr/lib as its library
 * directories, and the helper's report.  dq_execguard_test attaches the
 * exec with the exec guard, dq_follow_test with a follow.  The grants need
 * a test issuer: the stack tier (GENERIC-TEST,
 * kern.mac_capability.test_issuer=1, plane off), DEFERRED_STACK_TIER
 * elsewhere.
 */

#ifndef _DQ_LIBDIR_PINS_H_
#define	_DQ_LIBDIR_PINS_H_

#include <sys/param.h>
#include <sys/cap_authority.h>
#include <sys/capsicum.h>
#include <sys/mount.h>
#include <sys/sysctl.h>
#include <sys/user.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "dqt.h"

#define	LD_HELPER	"dq_libdir_helper"
#define	LD_IMAGE	"libdir_image"

/*
 * What the helper printed (reached is 0 when it printed nothing), and nnp:
 * whether its process had P2_NO_NEW_PRIVS (ki_flag2) while it waited.
 */
struct ld_report {
	int		reached;
	int		libdir;
	int		self;
	unsigned	valid;
	int		respset;
	int		nnp;
};

/*
 * The helper's standard input: a pipe whose write end only the test holds
 * (close-on-exec and close-on-fork), so the helper waits until
 * ld_gate_release().  ld_gate_open() puts the read end at descriptor 0 for
 * the children forked until ld_gate_restore().
 */
struct ld_gate {
	int	saved;
	int	w;
};

static __inline void
ld_gate_open(struct ld_gate *g)
{
	int p[2];

	ATF_REQUIRE_EQ(0, pipe(p));
	g->saved = fcntl(STDIN_FILENO, F_DUPFD_CLOEXEC, 0);
	ATF_REQUIRE_MSG(g->saved >= 0, "standard input: %s", strerror(errno));
	ATF_REQUIRE_EQ(0, fcntl(g->saved, F_SETFD, FD_CLOEXEC | FD_CLOFORK));
	ATF_REQUIRE_EQ(STDIN_FILENO, dup2(p[0], STDIN_FILENO));
	ATF_REQUIRE_EQ(0, close(p[0]));
	ATF_REQUIRE_EQ(0, fcntl(p[1], F_SETFD, FD_CLOEXEC | FD_CLOFORK));
	g->w = p[1];
}

static __inline void
ld_gate_restore(struct ld_gate *g)
{

	ATF_REQUIRE_EQ(STDIN_FILENO, dup2(g->saved, STDIN_FILENO));
	ATF_REQUIRE_EQ(0, close(g->saved));
	g->saved = -1;
}

static __inline void
ld_gate_release(struct ld_gate *g)
{

	ATF_REQUIRE_EQ(0, close(g->w));
	g->w = -1;
}

/* A command to the helper on its standard input (the gate). */
static __inline void
ld_cmd(struct ld_gate *g, char c)
{

	ATF_REQUIRE_EQ_MSG(1, write(g->w, &c, 1), "a command to the helper: %s",
	    strerror(errno));
}

static __inline void
ld_cmd_int(struct ld_gate *g, char c, int v)
{

	ld_cmd(g, c);
	ATF_REQUIRE_EQ((ssize_t)sizeof(v), write(g->w, &v, sizeof(v)));
}

static __inline void
ld_cmd_path(struct ld_gate *g, char c, const char *path)
{

	ld_cmd(g, c);
	ATF_REQUIRE_EQ((ssize_t)strlen(path) + 1,
	    write(g->w, path, strlen(path) + 1));
}

/* pid's P2_NO_NEW_PRIVS, from kern.proc.pid (pid waits, unreaped). */
static __inline int
ld_nnp(pid_t pid)
{
	struct kinfo_proc kp;
	size_t len;
	int mib[4];

	mib[0] = CTL_KERN;
	mib[1] = KERN_PROC;
	mib[2] = KERN_PROC_PID;
	mib[3] = (int)pid;
	len = sizeof(kp);
	ATF_REQUIRE_MSG(sysctl(mib, nitems(mib), &kp, &len, NULL, 0) == 0 &&
	    len == sizeof(kp), "kern.proc.pid.%d: %s", (int)pid,
	    strerror(errno));
	return ((kp.ki_flag2 & P2_NO_NEW_PRIVS) != 0);
}

/*
 * Read fd into buf until a whole "reached=" line, or the end of file;
 * buf holds what was read, NUL-terminated.
 */
static __inline void
ld_read_report(int fd, char *buf, size_t len)
{
	size_t got;
	ssize_t n;
	char *s;

	got = 0;
	buf[0] = '\0';
	for (;;) {
		s = strstr(buf, "reached=");
		if (s != NULL && strchr(s, '\n') != NULL)
			return;
		ATF_REQUIRE_MSG(got < len - 1, "the helper's output overflows");
		n = read(fd, buf + got, len - 1 - got);
		ATF_REQUIRE_MSG(n >= 0, "the helper's output: %s",
		    strerror(errno));
		if (n == 0)
			return;
		got += (size_t)n;
		buf[got] = '\0';
	}
}

static __inline int
ld_require_issuer(const atf_tc_t *tc)
{
	size_t len;
	int enabled, fd;
	bool stack_tier;

	stack_tier = strcmp(atf_tc_get_config_var_wd(tc, "stack_tier", "0"),
	    "1") == 0;
	len = sizeof(enabled);
	if (sysctlbyname("kern.mac_capability.test_issuer", &enabled, &len,
	    NULL, 0) != 0 || enabled != 1) {
		if (stack_tier)
			atf_tc_fail("the stack tier has no test issuer switch "
			    "(kern.mac_capability.test_issuer=1)");
		atf_tc_skip("DEFERRED_STACK_TIER: no test issuer: needs "
		    "GENERIC-TEST with kern.mac_capability.test_issuer=1, boot "
		    "not anchored (vm-provider.sh STACK_TIER=1 "
		    "KERNEL_TIER=test PLANE_OFF=1)");
	}
	fd = auth_issuer(0);
	if (fd == -1) {
		if (stack_tier)
			atf_tc_fail("the stack tier has no test issuer: "
			    "auth_issuer: %s", strerror(errno));
		atf_tc_skip("DEFERRED_STACK_TIER: no test issuer: "
		    "auth_issuer: %s (boot anchored?)", strerror(errno));
	}
	/* Only the test holds it: closing it revokes what it minted. */
	ATF_REQUIRE_EQ(0, fcntl(fd, F_SETFD, FD_CLOEXEC | FD_CLOFORK));
	return (fd);
}

/*
 * The helper copied to LD_IMAGE in the work directory (not nosuid: an exec
 * that selects a grant is an id change), opened for fexecve(2).
 */
static __inline int
ld_image(const atf_tc_t *tc)
{
	struct statfs sfs;
	int fd;

	ATF_REQUIRE_MSG(statfs(".", &sfs) == 0, "statfs: %s", strerror(errno));
	ATF_REQUIRE_MSG((sfs.f_flags & MNT_NOSUID) == 0,
	    "the work directory is on a nosuid mount (%s on %s)",
	    sfs.f_fstypename, sfs.f_mntonname);
	dqt_copy_helper(tc, LD_HELPER, LD_IMAGE);
	fd = open(LD_IMAGE, O_RDONLY);
	ATF_REQUIRE_MSG(fd >= 0, "%s: %s", LD_IMAGE, strerror(errno));
	return (fd);
}

/*
 * A single-use grant for image with role and the library directories /lib
 * and /usr/lib, opened as SwitchBoard opens a unit's (authority.c
 * grant_library_directories()): the helper needs libdq from /usr/lib.
 */
static __inline int
ld_grant(int issuer, int image, uint32_t role)
{
	struct launch_grant_spec spec;
	static const char *const dirs[] = { "/lib", "/usr/lib" };
	int dir[nitems(dirs)], grant;
	unsigned i;

	for (i = 0; i < nitems(dirs); i++) {
		dir[i] = open(dirs[i], O_RDONLY | O_DIRECTORY | O_CLOEXEC |
		    O_NOFOLLOW);
		ATF_REQUIRE_MSG(dir[i] >= 0, "%s: %s", dirs[i],
		    strerror(errno));
	}
	memset(&spec, 0, sizeof(spec));
	spec.version = LAUNCH_GRANT_VERSION;
	spec.mode = LG_SINGLE_USE;
	spec.role = role;
	spec.nimages = 1;
	spec.image_fds[0] = image;
	spec.nlibdirs = nitems(dirs);
	for (i = 0; i < nitems(dirs); i++)
		spec.libdir_fds[i] = dir[i];
	grant = auth_grant(issuer, &spec);
	ATF_REQUIRE_MSG(grant >= 0, "auth_grant: %s", strerror(errno));
	for (i = 0; i < nitems(dirs); i++)
		ATF_REQUIRE_EQ(0, close(dir[i]));
	return (grant);
}

/* The helper's line in out, if any; nnp is the caller's to fill. */
static __inline void
ld_parse(const char *out, struct ld_report *r)
{
	const char *s;

	memset(r, 0, sizeof(*r));
	s = strstr(out, "reached=");
	if (s == NULL)
		return;
	ATF_REQUIRE_MSG(sscanf(s, "reached=%d libdir=%d self=%d valid=%u "
	    "respset=%d", &r->reached, &r->libdir, &r->self, &r->valid,
	    &r->respset) == 5, "the helper's line is malformed");
}

/*
 * The attached image's report: it ran (its loader found libc), its grant's
 * library directory answers, and nothing else of the grant does: the grant
 * is reported invalid, P2_NO_NEW_PRIVS is set and the role
 * CAP_AUTH_ROLE_RESPONSIBILITY does not let it attribute a third process.
 */
static __inline void
ld_check_attached(const struct ld_report *r, const char *status,
    const char *what)
{

	ATF_REQUIRE_MSG(r->reached == 1, "%s: the attached capability-mode "
	    "image never reached main (%s): its run-time linker found no "
	    "library directory", what, status);
	ATF_CHECK_EQ_MSG(0, r->libdir, "%s: auth_libdir(0): errno %d", what,
	    r->libdir);
	ATF_CHECK_EQ_MSG(0, r->self, "%s: auth_self: errno %d", what,
	    r->self);
	ATF_CHECK_EQ_MSG(0u, r->valid, "%s: the stripped grant reads valid",
	    what);
	ATF_CHECK_EQ_MSG(1, r->nnp, "%s: no P2_NO_NEW_PRIVS", what);
	ATF_CHECK_EQ_MSG(EPERM, r->respset, "%s: a third-party "
	    "responsibility_set: errno %d, want EPERM (no role)", what,
	    r->respset);
}

/* (+) The same image and grant, unattached: everything answers. */
static __inline void
ld_check_unattached(const struct ld_report *r, const char *status,
    const char *what)
{

	ATF_REQUIRE_MSG(r->reached == 1, "%s: the unattached image never "
	    "reached main (%s)", what, status);
	ATF_CHECK_EQ_MSG(0, r->libdir, "%s: auth_libdir(0): errno %d", what,
	    r->libdir);
	ATF_CHECK_EQ_MSG(0, r->self, "%s: auth_self: errno %d", what,
	    r->self);
	ATF_CHECK_EQ_MSG(1u, r->valid, "%s: the grant reads invalid", what);
	ATF_CHECK_EQ_MSG(0, r->nnp, "%s: P2_NO_NEW_PRIVS set", what);
	ATF_CHECK_EQ_MSG(0, r->respset, "%s: a third-party "
	    "responsibility_set with the role: errno %d", what, r->respset);
}

#endif /* !_DQ_LIBDIR_PINS_H_ */
