/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 */

/*
 * Resource domains, slice E0a (rdom(4)): identity, descriptor rights, creation
 * authority, reclaim and jail binding.  Needs a kernel with kern_rdom.c.
 *
 * WARNING: RUN THESE ONLY IN A DISPOSABLE VM GUEST, NEVER ON A HOST.  They
 * create jails, change kern.rdom.* (restored by each cleanup), and every
 * case's cleanup retires EVERY child of the root domain (scrub_root), which
 * would destroy the domains of whatever else uses the host.  The suite skips
 * when /dev/rdom is absent.
 *
 * No process-membership case is here: E0a has no membership.  Retire racing
 * attach, and the retired-domain fence at attach, belong to E0b.
 */

#include <sys/param.h>
#include <sys/capsicum.h>
#include <sys/ioctl.h>
#include <sys/jail.h>
#include <sys/rdom.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <jail.h>
#include <libutil.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* The feature bits a kernel with nested CPU quotas reports (rdom.h). */
#ifndef RDOM_CAP_CPU_NESTED
#define	RDOM_CAP_CPU_NESTED	0x8ULL
#endif
#define	RDOM_CAPS_NOW	(RDOM_CAP_CPU_BANDWIDTH | RDOM_CAP_CPU_NESTED)

#define	NOBODY	65534

static int ctl = -1;
static uint64_t boot[2];

/* ------------------------------------------------------------ helpers --- */

static void
ctl_open(void)
{

	ctl = open("/dev/rdom", O_RDWR | O_CLOEXEC);
	if (ctl < 0 && errno == ENOENT)
		atf_tc_skip("/dev/rdom is absent: kernel without rdom");
	ATF_REQUIRE_MSG(ctl >= 0, "open /dev/rdom: %s", strerror(errno));
}

static int
root_fd(void)
{
	struct rdom_root r;

	memset(&r, 0, sizeof(r));
	r.version = RDOM_VERSION;
	r.size = sizeof(r);
	if (ioctl(ctl, RDOM_ROOT, &r) != 0)
		return (-1);
	memcpy(boot, r.boot, sizeof(boot));
	return (r.fd);
}

/* The new descriptor or -1 with errno; *idp is the identity. */
static int
open_key(int pfd, const char *key, uint32_t flags, uint64_t expected,
    uint64_t *idp)
{
	struct rdom_open o;

	memset(&o, 0, sizeof(o));
	o.version = RDOM_VERSION;
	o.size = sizeof(o);
	o.parent_fd = pfd;
	o.flags = flags;
	o.key_len = strlen(key);
	memcpy(o.boot, boot, sizeof(boot));
	o.expected_id = expected;
	memcpy(o.key, key, o.key_len);
	if (ioctl(ctl, RDOM_OPEN, &o) != 0)
		return (-1);
	if (idp != NULL)
		*idp = o.id;
	return (o.fd);
}

static int
create_key(int pfd, const char *key, uint64_t *idp)
{

	return (open_key(pfd, key, RDOM_CREATE, 0, idp));
}

static int
info(int fd, struct rdom_state *st)
{
	struct rdom_info i;

	memset(&i, 0, sizeof(i));
	i.version = RDOM_VERSION;
	i.size = sizeof(i);
	i.fd = fd;
	if (ioctl(ctl, RDOM_INFO, &i) != 0)
		return (-1);
	*st = i.state;
	return (0);
}

static int
retire(int fd, uint64_t id)
{
	struct rdom_retire r;

	memset(&r, 0, sizeof(r));
	r.version = RDOM_VERSION;
	r.size = sizeof(r);
	r.fd = fd;
	memcpy(r.boot, boot, sizeof(boot));
	r.id = id;
	return (ioctl(ctl, RDOM_RETIRE, &r));
}

static int
policy(int fd, uint32_t knob)
{
	struct rdom_policy p;

	memset(&p, 0, sizeof(p));
	p.version = RDOM_VERSION;
	p.size = sizeof(p);
	p.fd = fd;
	p.knob = knob;
	p.value = 1;
	return (ioctl(ctl, RDOM_POLICY, &p));
}

static void
limit_rights(int fd, uint64_t r0, uint64_t r1, uint64_t r2)
{
	cap_rights_t rights;

	cap_rights_init(&rights);
	if (r0 != 0)
		cap_rights_set(&rights, r0);
	if (r1 != 0)
		cap_rights_set(&rights, r1);
	if (r2 != 0)
		cap_rights_set(&rights, r2);
	ATF_REQUIRE_EQ_MSG(0, cap_rights_limit(fd, &rights),
	    "cap_rights_limit: %s", strerror(errno));
}

static u_int
sysctl_uint(const char *name)
{
	u_int v;
	size_t len = sizeof(v);

	ATF_REQUIRE_MSG(sysctlbyname(name, &v, &len, NULL, 0) == 0, "%s: %s",
	    name, strerror(errno));
	return (v);
}

static void
sysctl_set_uint(const char *name, u_int v)
{

	ATF_REQUIRE_MSG(sysctlbyname(name, NULL, NULL, &v, sizeof(v)) == 0,
	    "%s: %s", name, strerror(errno));
}

/* Remember a sysctl in ./saved.<n>; the cleanup puts it back. */
static void
save_sysctl(const char *name)
{
	char path[128];
	FILE *f;

	snprintf(path, sizeof(path), "saved.%s", name);
	f = fopen(path, "w");
	ATF_REQUIRE(f != NULL);
	fprintf(f, "%u\n", sysctl_uint(name));
	fclose(f);
}

static void
restore_sysctl(const char *name)
{
	char path[128];
	FILE *f;
	u_int v;

	snprintf(path, sizeof(path), "saved.%s", name);
	f = fopen(path, "r");
	if (f == NULL)
		return;
	if (fscanf(f, "%u", &v) == 1)
		(void)sysctlbyname(name, NULL, NULL, &v, sizeof(v));
	fclose(f);
}

static void
restore_all(void)
{

	restore_sysctl("kern.rdom.max");
	restore_sysctl("kern.rdom.max_per_uid");
	restore_sysctl("kern.rdom.max_per_prison");
}

/* Fork; the child runs fn and exits with its result; the parent checks 0. */
typedef int (*child_fn)(void *);

static void
run_child(child_fn fn, void *arg)
{
	pid_t pid;
	int status;

	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0)
		_exit(fn(arg));
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "child failed, status %#x (its exit code is the failing line "
	    "mod 256)", status);
}

#define	CK(cond) do {							\
	if (!(cond)) {							\
		dprintf(STDERR_FILENO, "FAIL line %d: %s (errno %d)\n",	\
		    __LINE__, #cond, errno);				\
		return (__LINE__ % 255 + 1);				\
	}								\
} while (0)

/* A jail by name with extra int parameters; -1/errno on failure. */
static int
jail_make(const char *name, int flags, int rdom_fd, int childmax)
{
	char fdstr[16], cm[16];

	snprintf(fdstr, sizeof(fdstr), "%d", rdom_fd);
	snprintf(cm, sizeof(cm), "%d", childmax);
	if (rdom_fd >= 0)
		return (jail_setv(flags, "name", name, "path", "/",
		    "children.max", cm, "persist", NULL, "rdom_fd", fdstr,
		    NULL));
	return (jail_setv(flags, "name", name, "path", "/",
	    "children.max", cm, "persist", NULL, NULL));
}

static uint64_t
jail_rdom_id(int jid)
{
	struct jailparam params[2];
	uint64_t id;

	if (jailparam_init(&params[0], "jid") != 0 ||
	    jailparam_import_raw(&params[0], &jid, sizeof(jid)) != 0 ||
	    jailparam_init(&params[1], "rdom_id") != 0)
		return (0);
	if (jailparam_get(params, 2, 0) < 0)
		return (0);
	id = *(uint64_t *)params[1].jp_value;
	jailparam_free(params, 2);
	return (id);
}

static void
jail_gone(const char *name)
{
	int jid = jail_getid(name);

	while (jid > 0) {
		(void)jail_remove(jid);
		jid = jail_getid(name);
	}
}

/* Current rdom_count: live domains. */
static u_int
live(void)
{

	return (sysctl_uint("kern.rdom.count"));
}


/* Retire every child of the root, so each case starts from nothing. */
static void
scrub_root(void)
{
	struct rdom_next n;
	struct rdom_state st[64];
	int c, rfd, fd, i, cnt;

	c = open("/dev/rdom", O_RDWR);
	if (c < 0)
		return;
	ctl = c;
	rfd = root_fd();
	if (rfd < 0)
		return;
	for (;;) {
		memset(&n, 0, sizeof(n));
		n.version = RDOM_VERSION;
		n.size = sizeof(n);
		n.fd = rfd;
		cnt = 0;
		while (cnt < 64 && ioctl(ctl, RDOM_NEXT, &n) == 0) {
			st[cnt++] = n.state;
			memset(&n.state, 0, sizeof(n.state));
		}
		for (i = 0; i < cnt; i++) {
			if (st[i].state != RDOM_STATE_ALIVE)
				continue;
			fd = -1;
			{
				struct rdom_open o;

				memset(&o, 0, sizeof(o));
				o.version = RDOM_VERSION;
				o.size = sizeof(o);
				o.parent_fd = rfd;
				o.key_len = st[i].key_len;
				memcpy(o.boot, boot, sizeof(boot));
				memcpy(o.key, st[i].key, st[i].key_len);
				if (ioctl(ctl, RDOM_OPEN, &o) == 0)
					fd = o.fd;
			}
			if (fd >= 0) {
				(void)retire(fd, st[i].id);
				(void)close(fd);
			}
		}
		if (cnt < 64)
			break;
	}
}

static const char *const jail_names[] = {
	"rdom_obs", "rdom_c", "rdom_a", "rdom_plain", "rdom_p.deeper",
	"rdom_p.inherit", "rdom_p.beside", "rdom_p", "rdom_late", "rdom_busy",
	"rdom_par.kid", "rdom_par", "rdom_ret.child", "rdom_ret", "rdom_ret2",
	"rdom_fail", "rdom_race", "rdom_race2", "rdom_jailed", "rdom_ubl", "rdom_ubl2", "rdom_rt", "rdom_jailed2", "rdom_jailed.sub", "rdom_cm", "rdom_cap", "rdom_d", NULL
};

static void
cleanup_common(void)
{
	int i;

	for (i = 0; jail_names[i] != NULL; i++)
		jail_gone(jail_names[i]);
	restore_all();
	scrub_root();
}

#define	RDOM_TC(n)							\
	ATF_TC_WITH_CLEANUP(n);						\
	ATF_TC_HEAD(n, tc)						\
	{								\
		atf_tc_set_md_var(tc, "require.user", "root");		\
	}								\
	ATF_TC_CLEANUP(n, tc)						\
	{								\
		cleanup_common();					\
	}

/* ----------------------------------------------------------- identity --- */

RDOM_TC(identity_never_reused);
ATF_TC_BODY(identity_never_reused, tc)
{
	uint64_t id, last;
	int rfd, fd, i;

	ctl_open();
	rfd = root_fd();
	ATF_REQUIRE_MSG(rfd >= 0, "RDOM_ROOT: %s", strerror(errno));
	last = 0;
	for (i = 0; i < 50; i++) {
		fd = create_key(rfd, "ident", &id);
		ATF_REQUIRE_MSG(fd >= 0, "create: %s", strerror(errno));
		ATF_CHECK_MSG(id > last, "id %ju not above %ju", (uintmax_t)id,
		    (uintmax_t)last);
		last = id;
		ATF_REQUIRE_EQ(0, retire(fd, id));
		ATF_REQUIRE_EQ(0, close(fd));
	}
}

RDOM_TC(stale_open);
ATF_TC_BODY(stale_open, tc)
{
	struct rdom_state st;
	uint64_t id1, id2;
	int rfd, fd1, fd2, fd;

	ctl_open();
	rfd = root_fd();
	ATF_REQUIRE(rfd >= 0);
	fd1 = create_key(rfd, "stale", &id1);
	ATF_REQUIRE(fd1 >= 0);
	/* The current identity opens with its expected id. */
	fd = open_key(rfd, "stale", 0, id1, NULL);
	ATF_REQUIRE_MSG(fd >= 0, "open: %s", strerror(errno));
	ATF_REQUIRE_EQ(0, info(fd, &st));
	ATF_CHECK_EQ(id1, st.id);
	ATF_CHECK_EQ(0, close(fd));
	/* Retired: the key is free again and the old identity is stale. */
	ATF_REQUIRE_EQ(0, retire(fd1, id1));
	ATF_CHECK_EQ(-1, open_key(rfd, "stale", 0, id1, NULL));
	ATF_CHECK_EQ(ESTALE, errno);
	fd2 = create_key(rfd, "stale", &id2);
	ATF_REQUIRE_MSG(fd2 >= 0, "recreate: %s", strerror(errno));
	ATF_CHECK(id2 > id1);
	ATF_CHECK_EQ(-1, open_key(rfd, "stale", 0, id1, NULL));
	ATF_CHECK_EQ(ESTALE, errno);
	/* Freed entirely: still ESTALE, not ENOENT, with no tombstone. */
	ATF_REQUIRE_EQ(0, close(fd1));
	ATF_REQUIRE_EQ(0, retire(fd2, id2));
	ATF_REQUIRE_EQ(0, close(fd2));
	ATF_CHECK_EQ(-1, open_key(rfd, "stale", 0, id2, NULL));
	ATF_CHECK_EQ(ESTALE, errno);
	/* Without an expected id a missing key is ENOENT. */
	ATF_CHECK_EQ(-1, open_key(rfd, "stale", 0, 0, NULL));
	ATF_CHECK_EQ(ENOENT, errno);
	/* An id never issued is invalid, and expected_id never creates. */
	ATF_CHECK_EQ(-1, open_key(rfd, "stale", 0, id2 + 1000000, NULL));
	ATF_CHECK_EQ(EINVAL, errno);
	ATF_CHECK_EQ(-1, open_key(rfd, "stale", RDOM_CREATE, id1, NULL));
	ATF_CHECK_EQ(EINVAL, errno);
	/* A wrong boot identity is stale. */
	boot[0] ^= 1;
	ATF_CHECK_EQ(-1, open_key(rfd, "stale", RDOM_CREATE, 0, NULL));
	ATF_CHECK_EQ(ESTALE, errno);
	boot[0] ^= 1;
}

RDOM_TC(structure_checks);
ATF_TC_BODY(structure_checks, tc)
{
	struct rdom_info i;
	struct rdom_open o;
	struct rdom_next n;
	struct rdom_state st;
	uint64_t ids[3];
	int rfd, fd, k;

	ctl_open();
	rfd = root_fd();
	ATF_REQUIRE(rfd >= 0);
	memset(&i, 0, sizeof(i));
	i.version = RDOM_VERSION + 1;
	i.size = sizeof(i);
	i.fd = rfd;
	ATF_CHECK_EQ(-1, ioctl(ctl, RDOM_INFO, &i));
	ATF_CHECK_EQ(EINVAL, errno);
	i.version = RDOM_VERSION;
	i.size = sizeof(i) - 1;
	ATF_CHECK_EQ(-1, ioctl(ctl, RDOM_INFO, &i));
	ATF_CHECK_EQ(EINVAL, errno);
	i.size = sizeof(i);
	i.reserved0 = 1;
	ATF_CHECK_EQ(-1, ioctl(ctl, RDOM_INFO, &i));
	ATF_CHECK_EQ(EINVAL, errno);
	/* A non-domain descriptor, and a bad one. */
	i.reserved0 = 0;
	i.fd = ctl;
	ATF_CHECK_EQ(-1, ioctl(ctl, RDOM_INFO, &i));
	ATF_CHECK_EQ(EINVAL, errno);
	i.fd = 1000;
	ATF_CHECK_EQ(-1, ioctl(ctl, RDOM_INFO, &i));
	ATF_CHECK_EQ(EBADF, errno);
	/* Keys: empty, too long, bytes after the key. */
	memset(&o, 0, sizeof(o));
	o.version = RDOM_VERSION;
	o.size = sizeof(o);
	o.parent_fd = rfd;
	o.flags = RDOM_CREATE;
	memcpy(o.boot, boot, sizeof(boot));
	ATF_CHECK_EQ(-1, ioctl(ctl, RDOM_OPEN, &o));	/* key_len 0 */
	ATF_CHECK_EQ(EINVAL, errno);
	o.key_len = RDOM_KEY_MAX + 1;
	ATF_CHECK_EQ(-1, ioctl(ctl, RDOM_OPEN, &o));
	ATF_CHECK_EQ(EINVAL, errno);
	o.key_len = 1;
	o.key[1] = 'x';
	ATF_CHECK_EQ(-1, ioctl(ctl, RDOM_OPEN, &o));
	ATF_CHECK_EQ(EINVAL, errno);
	/* A maximal key and keys with embedded NULs are distinct. */
	memset(&o, 0, sizeof(o));
	o.version = RDOM_VERSION;
	o.size = sizeof(o);
	o.parent_fd = rfd;
	o.flags = RDOM_CREATE;
	memcpy(o.boot, boot, sizeof(boot));
	o.key_len = RDOM_KEY_MAX;
	memset(o.key, 'm', RDOM_KEY_MAX);
	ATF_REQUIRE_EQ(0, ioctl(ctl, RDOM_OPEN, &o));
	fd = o.fd;
	ATF_REQUIRE_EQ(0, info(fd, &st));
	ATF_CHECK_EQ(RDOM_KEY_MAX, st.key_len);
	ATF_CHECK_EQ(0, retire(fd, st.id));
	ATF_CHECK_EQ(0, close(fd));
	/* RDOM_NEXT lists direct children in id order. */
	for (k = 0; k < 3; k++) {
		char nm[8];

		snprintf(nm, sizeof(nm), "n%d", k);
		fd = create_key(rfd, nm, &ids[k]);
		ATF_REQUIRE(fd >= 0);
	}
	memset(&n, 0, sizeof(n));
	n.version = RDOM_VERSION;
	n.size = sizeof(n);
	n.fd = rfd;
	n.cursor = ids[0] - 1;
	for (k = 0; k < 3; k++) {
		ATF_REQUIRE_EQ_MSG(0, ioctl(ctl, RDOM_NEXT, &n), "next %d: %s",
		    k, strerror(errno));
		ATF_CHECK_EQ(ids[k], n.state.id);
		ATF_CHECK_EQ(n.cursor, n.state.id);
		memset(&n.state, 0, sizeof(n.state));
	}
}

/* ------------------------------------------------------------- rights --- */

RDOM_TC(rights_observe_only);
ATF_TC_BODY(rights_observe_only, tc)
{
	struct rdom_state st;
	uint64_t id;
	int rfd, fd, dup;

	ctl_open();
	rfd = root_fd();
	ATF_REQUIRE(rfd >= 0);
	fd = create_key(rfd, "obs", &id);
	ATF_REQUIRE(fd >= 0);
	dup = open_key(rfd, "obs", 0, id, NULL);
	ATF_REQUIRE(dup >= 0);
	limit_rights(dup, CAP_RDOM_OBSERVE, 0, 0);
	ATF_CHECK_EQ(0, info(dup, &st));
	ATF_CHECK_EQ(id, st.id);
	ATF_CHECK_EQ(-1, create_key(dup, "child", NULL));
	ATF_CHECK_EQ(ENOTCAPABLE, errno);
	ATF_CHECK_EQ(-1, open_key(dup, "child", 0, 0, NULL));
	ATF_CHECK_EQ(ENOTCAPABLE, errno);
	ATF_CHECK_EQ(-1, retire(dup, id));
	ATF_CHECK_EQ(ENOTCAPABLE, errno);
	ATF_CHECK_EQ(-1, policy(dup, RDOM_KNOB_MEMORY));
	ATF_CHECK_EQ(ENOTCAPABLE, errno);
	/* Narrowing never widens. */
	{
		cap_rights_t r;

		cap_rights_init(&r, CAP_RDOM_OBSERVE, CAP_RDOM_DELETE);
		ATF_CHECK_EQ(-1, cap_rights_limit(dup, &r));
		ATF_CHECK_EQ(ENOTCAPABLE, errno);
	}
	/* Binding needs ATTACH. */
	ATF_CHECK_EQ(-1, jail_make("rdom_obs", JAIL_CREATE, dup, 0));
	ATF_CHECK_EQ(ENOTCAPABLE, errno);
	jail_gone("rdom_obs");
	/* The original is untouched. */
	ATF_CHECK_EQ(0, retire(fd, id));
}

RDOM_TC(rights_each);
ATF_TC_BODY(rights_each, tc)
{
	struct rdom_state st;
	uint64_t id, cid;
	int rfd, fd, a, c, d, o, cf;

	ctl_open();
	rfd = root_fd();
	ATF_REQUIRE(rfd >= 0);
	fd = create_key(rfd, "rights", &id);
	ATF_REQUIRE(fd >= 0);
	cf = create_key(fd, "kid", &cid);
	ATF_REQUIRE(cf >= 0);
	ATF_REQUIRE(cf >= 0);
	/* CONFIGURE alone: open and create children, policy; nothing else. */
	c = open_key(rfd, "rights", 0, id, NULL);
	limit_rights(c, CAP_RDOM_CONFIGURE, 0, 0);
	ATF_CHECK_EQ(0, close(open_key(c, "kid", 0, cid, NULL)));
	ATF_CHECK_EQ(-1, info(c, &st));
	ATF_CHECK_EQ(ENOTCAPABLE, errno);
	ATF_CHECK_EQ(-1, policy(c, RDOM_KNOB_CPU_WEIGHT));
	ATF_CHECK_EQ(EOPNOTSUPP, errno);
	ATF_CHECK_EQ(-1, retire(c, id));
	ATF_CHECK_EQ(ENOTCAPABLE, errno);
	ATF_CHECK_EQ(-1, jail_make("rdom_c", JAIL_CREATE, c, 0));
	ATF_CHECK_EQ(ENOTCAPABLE, errno);
	/* ATTACH alone binds a jail and nothing else. */
	a = open_key(rfd, "rights", 0, id, NULL);
	limit_rights(a, CAP_RDOM_ATTACH, 0, 0);
	ATF_CHECK_EQ(-1, info(a, &st));
	ATF_CHECK_EQ(ENOTCAPABLE, errno);
	ATF_CHECK_EQ(-1, open_key(a, "kid", 0, 0, NULL));
	ATF_CHECK_EQ(ENOTCAPABLE, errno);
	ATF_CHECK_EQ(-1, retire(a, id));
	ATF_CHECK_EQ(ENOTCAPABLE, errno);
	ATF_CHECK_EQ(-1, policy(a, RDOM_KNOB_MEMORY));
	ATF_CHECK_EQ(ENOTCAPABLE, errno);
	ATF_REQUIRE_MSG(jail_make("rdom_a", JAIL_CREATE, a, 0) > 0,
	    "jail with ATTACH: %s", strerror(errno));
	jail_gone("rdom_a");
	/* DELETE alone retires and nothing else. */
	d = open_key(rfd, "rights", 0, id, NULL);
	limit_rights(d, CAP_RDOM_DELETE, 0, 0);
	ATF_CHECK_EQ(-1, info(d, &st));
	ATF_CHECK_EQ(ENOTCAPABLE, errno);
	ATF_CHECK_EQ(-1, open_key(d, "kid", 0, 0, NULL));
	ATF_CHECK_EQ(ENOTCAPABLE, errno);
	ATF_CHECK_EQ(-1, policy(d, RDOM_KNOB_MEMORY));
	ATF_CHECK_EQ(ENOTCAPABLE, errno);
	ATF_CHECK_EQ(-1, jail_make("rdom_d", JAIL_CREATE, d, 0));
	ATF_CHECK_EQ(ENOTCAPABLE, errno);
	jail_gone("rdom_d");
	/* Narrowing a narrowed descriptor never adds a right back. */
	{
		cap_rights_t r;

		cap_rights_init(&r, CAP_RDOM_DELETE, CAP_RDOM_ATTACH);
		ATF_CHECK_EQ(-1, cap_rights_limit(d, &r));
		ATF_CHECK_EQ(ENOTCAPABLE, errno);
	}
	/* OBSERVE alone is covered by rights_observe_only. */
	o = open_key(rfd, "rights", 0, id, NULL);
	limit_rights(o, CAP_RDOM_OBSERVE, 0, 0);
	ATF_CHECK_EQ(0, info(o, &st));
	ATF_CHECK_EQ(0, retire(d, id));
	ATF_CHECK_EQ(0, info(o, &st));
	ATF_CHECK_EQ(RDOM_STATE_RETIRED, st.state);
}

struct pass_arg {
	int	sock;
	int	rights;		/* 0 observe, 1 configure, 2 delete, 3 attach */
	uint64_t id;
};

static int
pass_child(void *p)
{
	struct pass_arg *a = p;
	struct rdom_state st;
	struct msghdr m;
	struct iovec iov;
	char buf[1], cb[CMSG_SPACE(sizeof(int))];
	struct cmsghdr *cm;
	int fd, err;
	uint64_t id;

	CK(setuid(NOBODY) == 0);
	memset(&m, 0, sizeof(m));
	iov.iov_base = buf;
	iov.iov_len = 1;
	m.msg_iov = &iov;
	m.msg_iovlen = 1;
	m.msg_control = cb;
	m.msg_controllen = sizeof(cb);
	CK(recvmsg(a->sock, &m, 0) == 1);
	cm = CMSG_FIRSTHDR(&m);
	CK(cm != NULL && cm->cmsg_type == SCM_RIGHTS);
	memcpy(&fd, CMSG_DATA(cm), sizeof(fd));
	/* The device is world-openable; the rights are on the descriptor. */
	ctl = open("/dev/rdom", O_RDWR);
	CK(ctl >= 0);
	if (a->rights == 0) {
		CK(info(fd, &st) == 0);
		CK(create_key(fd, "x", NULL) == -1 && errno == ENOTCAPABLE);
		CK(retire(fd, st.id) == -1 && errno == ENOTCAPABLE);
	} else if (a->rights == 2) {
		/* DELETE alone: retire works for an unprivileged holder. */
		CK(info(fd, &st) == -1 && errno == ENOTCAPABLE);
		CK(open_key(fd, "kid", 0, 0, NULL) == -1 && errno == ENOTCAPABLE);
		CK(retire(fd, a->id) == 0);
	} else if (a->rights == 3) {
		/* ATTACH alone: nothing else (jail_set is a privilege). */
		CK(info(fd, &st) == -1 && errno == ENOTCAPABLE);
		CK(retire(fd, a->id) == -1 && errno == ENOTCAPABLE);
		CK(policy(fd, RDOM_KNOB_MEMORY) == -1 && errno == ENOTCAPABLE);
	} else {
		/* The passed rights are exactly CONFIGURE: no OBSERVE. */
		CK(info(fd, &st) == -1 && errno == ENOTCAPABLE);
		/* Existing children open; creation lacks PRIV_RDOM_CREATE. */
		CK(open_key(fd, "kid", 0, 0, &id) >= 0);
		err = create_key(fd, "new", NULL);
		CK(err == -1 && errno == EPERM);
		CK(root_fd() == -1 && errno == EPERM);
	}
	return (0);
}

static void
pass_test(int rights)
{
	struct pass_arg a;
	struct msghdr m;
	struct iovec iov;
	char buf[1] = { 'x' }, cb[CMSG_SPACE(sizeof(int))];
	struct cmsghdr *cm;
	int sv[2], rfd, fd, kid;
	pid_t pid;
	int status;

	ctl_open();
	rfd = root_fd();
	ATF_REQUIRE(rfd >= 0);
	fd = create_key(rfd, "passed", &a.id);
	ATF_REQUIRE(fd >= 0);
	kid = create_key(fd, "kid", NULL);
	ATF_REQUIRE(kid >= 0);
	if (rights == 0)
		limit_rights(fd, CAP_RDOM_OBSERVE, 0, 0);
	else if (rights == 2)
		limit_rights(fd, CAP_RDOM_DELETE, 0, 0);
	else if (rights == 3)
		limit_rights(fd, CAP_RDOM_ATTACH, 0, 0);
	else
		limit_rights(fd, CAP_RDOM_CONFIGURE, 0, 0);
	ATF_REQUIRE_EQ(0, socketpair(AF_UNIX, SOCK_STREAM, 0, sv));
	a.sock = sv[1];
	a.rights = rights;
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0)
		_exit(pass_child(&a));
	memset(&m, 0, sizeof(m));
	iov.iov_base = buf;
	iov.iov_len = 1;
	m.msg_iov = &iov;
	m.msg_iovlen = 1;
	m.msg_control = cb;
	m.msg_controllen = sizeof(cb);
	cm = CMSG_FIRSTHDR(&m);
	cm->cmsg_level = SOL_SOCKET;
	cm->cmsg_type = SCM_RIGHTS;
	cm->cmsg_len = CMSG_LEN(sizeof(int));
	memcpy(CMSG_DATA(cm), &fd, sizeof(fd));
	ATF_REQUIRE_EQ(1, sendmsg(sv[0], &m, 0));
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "receiver failed, status %#x", status);
}

RDOM_TC(rights_passed_observe);
ATF_TC_BODY(rights_passed_observe, tc)
{

	pass_test(0);
}

RDOM_TC(rights_passed_delete);
ATF_TC_BODY(rights_passed_delete, tc)
{

	pass_test(2);
}

RDOM_TC(rights_passed_attach);
ATF_TC_BODY(rights_passed_attach, tc)
{

	pass_test(3);
}

RDOM_TC(rights_passed_configure_unprivileged);
ATF_TC_BODY(rights_passed_configure_unprivileged, tc)
{

	pass_test(1);
}

static int
capmode_child(void *p)
{
	struct rdom_state st;
	struct rdom_next n;
	uint64_t id;
	int fd = *(int *)p;
	int kid, made;

	CK(cap_enter() == 0);
	/* The device descriptor and the domain descriptor were opened before. */
	CK(root_fd() == -1 && errno == ECAPMODE);	/* RDOM_ROOT */
	CK(info(fd, &st) == 0);				/* RDOM_INFO */
	CK(policy(fd, RDOM_KNOB_MEMORY) == -1 &&	/* RDOM_POLICY */
	    errno == EOPNOTSUPP);
	kid = open_key(fd, "kid", 0, 0, NULL);		/* RDOM_OPEN, open */
	CK(kid >= 0);
	CK(info(kid, &st) == 0);
	made = create_key(fd, "capmade", &id);		/* RDOM_OPEN, create */
	CK(made >= 0);
	memset(&n, 0, sizeof(n));			/* RDOM_NEXT */
	n.version = RDOM_VERSION;
	n.size = sizeof(n);
	n.fd = fd;
	CK(ioctl(ctl, RDOM_NEXT, &n) == 0);
	CK(retire(made, id) == 0);			/* RDOM_RETIRE */
	/* jail_set is not available in capability mode at all. */
	CK(jail_make("rdom_cap", JAIL_CREATE, fd, 0) == -1);
	/* No path to the device in capability mode. */
	CK(open("/dev/rdom", O_RDWR) == -1 && errno == ECAPMODE);
	return (0);
}

RDOM_TC(capability_mode);
ATF_TC_BODY(capability_mode, tc)
{
	int rfd, fd;

	ctl_open();
	rfd = root_fd();
	ATF_REQUIRE(rfd >= 0);
	fd = create_key(rfd, "capmode", NULL);
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE(create_key(fd, "kid", NULL) >= 0);
	run_child(capmode_child, &fd);
}

/* --------------------------------------------------------- exhaustion --- */

RDOM_TC(exhaust_uid);
ATF_TC_BODY(exhaust_uid, tc)
{
	uint64_t id[4];
	int rfd, fd[4], i;
	u_int base;
	char nm[8];

	save_sysctl("kern.rdom.max_per_uid");
	ctl_open();
	rfd = root_fd();
	ATF_REQUIRE(rfd >= 0);
	base = live();
	/* The case starts from nothing (cleanup scrubs), so root holds 0. */
	sysctl_set_uint("kern.rdom.max_per_uid", 4);
	for (i = 0; i < 4; i++) {
		snprintf(nm, sizeof(nm), "u%d", i);
		fd[i] = create_key(rfd, nm, &id[i]);
		ATF_REQUIRE_MSG(fd[i] >= 0, "create %d under a limit of 4: %s",
		    i, strerror(errno));
	}
	ATF_CHECK_EQ(-1, create_key(rfd, "overflow", NULL));
	ATF_CHECK_EQ(EDQUOT, errno);
	ATF_CHECK_EQ(base + 4, live());
	/* Opening an existing domain is not a creation. */
	ATF_CHECK(open_key(rfd, "u1", 0, id[1], NULL) >= 0);
	/* Retiring and closing one frees its charge. */
	ATF_REQUIRE_EQ(0, retire(fd[0], id[0]));
	ATF_REQUIRE_EQ(0, close(fd[0]));
	ATF_CHECK_EQ(base + 3, live());
	fd[0] = create_key(rfd, "again", &id[0]);
	ATF_CHECK_MSG(fd[0] >= 0, "after a free: %s", strerror(errno));
	/* A limit of 0 refuses all creation. */
	sysctl_set_uint("kern.rdom.max_per_uid", 0);
	ATF_CHECK_EQ(-1, create_key(rfd, "zero", NULL));
	ATF_CHECK_EQ(EDQUOT, errno);
}

RDOM_TC(exhaust_global);
ATF_TC_BODY(exhaust_global, tc)
{
	int rfd, i, fd;
	char nm[8];

	save_sysctl("kern.rdom.max");
	ctl_open();
	rfd = root_fd();
	ATF_REQUIRE(rfd >= 0);
	sysctl_set_uint("kern.rdom.max", live() + 3);
	for (i = 0; i < 3; i++) {
		snprintf(nm, sizeof(nm), "g%d", i);
		fd = create_key(rfd, nm, NULL);
		ATF_REQUIRE_MSG(fd >= 0, "create %d: %s", i, strerror(errno));
	}
	ATF_CHECK_EQ(-1, create_key(rfd, "g3", NULL));
	ATF_CHECK_EQ(ENOSPC, errno);
	/* Opening an existing one is not limited. */
	ATF_CHECK(open_key(rfd, "g0", 0, 0, NULL) >= 0);
}

RDOM_TC(exhaust_depth);
ATF_TC_BODY(exhaust_depth, tc)
{
	int fd, next, i;
	struct rdom_state st;

	ctl_open();
	fd = root_fd();
	ATF_REQUIRE(fd >= 0);
	for (i = 1; i <= RDOM_DEPTH_MAX; i++) {
		next = create_key(fd, "d", NULL);
		ATF_REQUIRE_MSG(next >= 0, "depth %d: %s", i, strerror(errno));
		fd = next;
	}
	ATF_REQUIRE_EQ(0, info(fd, &st));
	ATF_CHECK_EQ(RDOM_DEPTH_MAX, st.depth);
	ATF_CHECK_EQ(-1, create_key(fd, "d", NULL));
	ATF_CHECK_EQ(ENOSPC, errno);
}

static int
unpriv_child(void *p)
{
	int rfd = *(int *)p;
	int fd;

	CK(setuid(NOBODY) == 0);
	ctl = open("/dev/rdom", O_RDWR);
	CK(ctl >= 0);
	/* A full-rights descriptor in unprivileged hands creates nothing. */
	CK(create_key(rfd, "nobody", NULL) == -1 && errno == EPERM);
	CK(root_fd() == -1 && errno == EPERM);
	/* ...and so cannot move the count either way. */
	fd = open_key(rfd, "nobody", 0, 0, NULL);
	CK(fd == -1 && errno == ENOENT);
	return (0);
}

RDOM_TC(exhaust_unprivileged);
ATF_TC_BODY(exhaust_unprivileged, tc)
{
	u_int base;
	int rfd;

	ctl_open();
	rfd = root_fd();
	ATF_REQUIRE(rfd >= 0);
	base = live();
	run_child(unpriv_child, &rfd);
	ATF_CHECK_EQ(base, live());
}

/*
 * A jail is handed a descriptor for its own domain by a host opener; it never
 * gets the root.  The child keeps only the descriptors it is meant to have.
 */
struct jailed_arg {
	int	own;		/* the descriptor the jail may keep */
	int	closed;		/* a descriptor number that was closed */
	int	expect;		/* creations expected before EDQUOT */
	const char *name;
};

static int
jailed_root_child(void *p)
{
	struct jailed_arg *a = p;

	CK(jail_make(a->name, JAIL_CREATE | JAIL_ATTACH, -1, 0) > 0);
	/* PRIV_RDOM_CREATE is allowed here, but RDOM_ROOT is not a grant. */
	CK(root_fd() == -1 && errno == EPERM);
	return (0);
}

RDOM_TC(jail_root_refused);
ATF_TC_BODY(jail_root_refused, tc)
{
	struct jailed_arg a;

	ctl_open();
	a.name = "rdom_jailed";
	run_child(jailed_root_child, &a);
	jail_gone("rdom_jailed");
}

static int
jailed_child(void *p)
{
	struct jailed_arg *a = p;
	struct rdom_state st;
	char nm[16];
	int i, n, fd;

	(void)close(a->closed);
	CK(jail_make(a->name, JAIL_CREATE | JAIL_ATTACH, -1, 0) > 0);
	CK(root_fd() == -1 && errno == EPERM);
	/*
	 * NOT PINS (true by construction, kept as sanity): the other tenant's
	 * descriptor number is not ours, and a key in our domain's subtree
	 * cannot name a sibling of the domain.  The pin is that the other
	 * tenant is untouched afterwards (checked by the parent) and that the
	 * jail cannot obtain a descriptor over the root at all.
	 */
	CK(info(a->closed, &st) == -1 && errno == EBADF);
	CK(retire(a->closed, 1) == -1 && errno == EBADF);
	/* Nor can its key be reached from our domain. */
	CK(open_key(a->own, "other", 0, 0, NULL) == -1 && errno == ENOENT);
	/* Jail root creates beneath its own domain, up to the jail's cap. */
	n = 0;
	for (i = 0; i < a->expect + 50; i++) {
		snprintf(nm, sizeof(nm), "j%d", i);
		fd = create_key(a->own, nm, NULL);
		if (fd < 0)
			break;
		n++;
	}
	CK(n == a->expect);
	CK(errno == EDQUOT);
	return (0);
}

/* Default limits throughout: the jail's own cap trips first, alone. */
RDOM_TC(exhaust_jailed);
ATF_TC_BODY(exhaust_jailed, tc)
{
	struct jailed_arg a;
	struct rdom_state st;
	uint64_t tid, oid;
	int rfd, tenant, other;
	u_int base, cap;

	ctl_open();
	rfd = root_fd();
	ATF_REQUIRE(rfd >= 0);
	cap = sysctl_uint("kern.rdom.max_per_prison");
	ATF_REQUIRE_MSG(cap < sysctl_uint("kern.rdom.max_per_uid") &&
	    cap < sysctl_uint("kern.rdom.max"),
	    "the per-jail default must be below the per-uid and global caps");
	base = live();
	tenant = create_key(rfd, "tenant", &tid);
	other = create_key(rfd, "other", &oid);
	ATF_REQUIRE(tenant >= 0 && other >= 0);
	a.own = tenant;
	a.closed = other;
	a.expect = (int)cap;
	a.name = "rdom_jailed";
	run_child(jailed_child, &a);
	ATF_CHECK_EQ(base + 2 + cap, live());
	/* The other tenant is untouched. */
	ATF_REQUIRE_EQ(0, info(other, &st));
	ATF_CHECK_EQ(RDOM_STATE_ALIVE, st.state);
	ATF_CHECK_EQ(1, st.handles);
	ATF_CHECK_EQ(0, st.children);
	/* The jail did not spend the host root's per-uid quota: with a limit
	 * of exactly what the host holds plus one, one creation works. */
	save_sysctl("kern.rdom.max_per_uid");
	sysctl_set_uint("kern.rdom.max_per_uid", 3);
	ATF_CHECK_MSG(create_key(rfd, "host1", NULL) >= 0,
	    "host root cannot create after a jail used its own cap: %s",
	    strerror(errno));
	ATF_CHECK_EQ(-1, create_key(rfd, "host2", NULL));
	ATF_CHECK_EQ(EDQUOT, errno);
	jail_gone("rdom_jailed");
}

/* A jail's domains are still reclaimed through the creating jail's list. */
RDOM_TC(jail_creator_list_reclaim);
ATF_TC_BODY(jail_creator_list_reclaim, tc)
{
	struct jailed_arg a;
	uint64_t tid;
	u_int base;
	int rfd, tenant, other;

	ctl_open();
	rfd = root_fd();
	ATF_REQUIRE(rfd >= 0);
	base = live();
	tenant = create_key(rfd, "tenant", &tid);
	other = create_key(rfd, "other", NULL);
	ATF_REQUIRE(tenant >= 0 && other >= 0);
	save_sysctl("kern.rdom.max_per_prison");
	sysctl_set_uint("kern.rdom.max_per_prison", 5);
	a.own = tenant;
	a.closed = other;
	a.expect = 5;
	a.name = "rdom_jailed";
	run_child(jailed_child, &a);
	ATF_CHECK_EQ(base + 7, live());
	/* Domains freed while their creating jail is alive leave its list. */
	ATF_REQUIRE_EQ(0, retire(tenant, tid));
	ATF_REQUIRE_EQ(0, close(tenant));
	ATF_CHECK_EQ(base + 1, live());
	/* Then the jail's last free has nothing left to clear. */
	jail_gone("rdom_jailed");
	ATF_CHECK_EQ(base + 1, live());
}

/* ------------------------------------------------------------ reclaim --- */

RDOM_TC(reclaim_counts);
ATF_TC_BODY(reclaim_counts, tc)
{
	struct rdom_state st;
	uint64_t pid_, cid;
	int rfd, p, c, g, c2;
	u_int base;

	ctl_open();
	rfd = root_fd();
	ATF_REQUIRE(rfd >= 0);
	base = live();
	p = create_key(rfd, "rc_p", &pid_);
	c = create_key(p, "rc_c", &cid);
	g = create_key(c, "rc_g", NULL);
	ATF_REQUIRE(p >= 0 && c >= 0 && g >= 0);
	ATF_CHECK_EQ(base + 3, live());
	ATF_REQUIRE_EQ(0, info(p, &st));
	ATF_CHECK_EQ(1, st.handles);
	ATF_CHECK_EQ(1, st.children);
	c2 = open_key(p, "rc_c", 0, cid, NULL);
	ATF_REQUIRE(c2 >= 0);
	ATF_REQUIRE_EQ(0, info(c, &st));
	ATF_CHECK_EQ(2, st.handles);
	ATF_CHECK_EQ(1, st.children);
	ATF_CHECK_EQ(0, st.prisons);
	ATF_CHECK_EQ(pid_, st.parent_id);
	ATF_CHECK_EQ(RDOM_CAPS_NOW, st.capabilities);
	/* Retire the top: the whole subtree retires; nothing is freed yet. */
	ATF_REQUIRE_EQ(0, retire(p, pid_));
	ATF_CHECK_EQ(base + 3, live());
	ATF_REQUIRE_EQ(0, info(g, &st));
	ATF_CHECK_EQ(RDOM_STATE_RETIRED, st.state);
	/* Retiring again is idempotent. */
	ATF_CHECK_EQ(0, retire(p, pid_));
	ATF_CHECK_EQ(-1, create_key(p, "late", NULL));
	ATF_CHECK_EQ(ESTALE, errno);
	/* Handles go; the entries go with the last of each subtree. */
	ATF_REQUIRE_EQ(0, close(g));
	ATF_CHECK_EQ(base + 2, live());
	ATF_REQUIRE_EQ(0, close(c));
	ATF_CHECK_EQ(base + 2, live());
	ATF_REQUIRE_EQ(0, close(c2));
	ATF_CHECK_EQ(base + 1, live());
	ATF_REQUIRE_EQ(0, close(p));
	ATF_CHECK_EQ(base, live());
	/* A descriptor cannot be closed twice; the count cannot underflow. */
	ATF_CHECK_EQ(-1, close(p));
	ATF_CHECK_EQ(EBADF, errno);
	ATF_CHECK_EQ(base, live());
}

RDOM_TC(reclaim_alive_persists);
ATF_TC_BODY(reclaim_alive_persists, tc)
{
	uint64_t id;
	int rfd, fd;
	u_int base;

	ctl_open();
	rfd = root_fd();
	ATF_REQUIRE(rfd >= 0);
	base = live();
	fd = create_key(rfd, "persist", &id);
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE_EQ(0, close(fd));
	/* An ALIVE domain stays registered with no handle, until retired. */
	ATF_CHECK_EQ(base + 1, live());
	fd = open_key(rfd, "persist", 0, id, NULL);
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE_EQ(0, retire(fd, id));
	ATF_REQUIRE_EQ(0, close(fd));
	ATF_CHECK_EQ(base, live());
}

/* An rdom descriptor is a real kinfo type, not KF_TYPE_UNKNOWN. */
RDOM_TC(kinfo_type);
ATF_TC_BODY(kinfo_type, tc)
{
	struct kinfo_file *kif;
	int cnt, i, rfd, seen;

	ctl_open();
	rfd = root_fd();
	ATF_REQUIRE(rfd >= 0);
	kif = kinfo_getfile(getpid(), &cnt);
	ATF_REQUIRE(kif != NULL);
	seen = 0;
	for (i = 0; i < cnt; i++) {
		if (kif[i].kf_fd != rfd)
			continue;
		ATF_CHECK_EQ(KF_TYPE_RDOM, kif[i].kf_type);
		ATF_CHECK(strncmp(kif[i].kf_path, "rdom:", 5) == 0);
		seen = 1;
	}
	free(kif);
	ATF_CHECK(seen);
}

RDOM_TC(policy_rejected);
ATF_TC_BODY(policy_rejected, tc)
{
	struct rdom_state st;
	uint64_t feat;
	size_t len = sizeof(feat);
	int rfd;

	ctl_open();
	rfd = root_fd();
	ATF_REQUIRE(rfd >= 0);
	/* the quota is enforced since E2: policy() sends 1 ns, out of range */
	ATF_CHECK_EQ(-1, policy(rfd, RDOM_KNOB_CPU_BANDWIDTH));
	ATF_CHECK_EQ(EINVAL, errno);
	ATF_CHECK_EQ(-1, policy(rfd, RDOM_KNOB_CPU_WEIGHT));
	ATF_CHECK_EQ(EOPNOTSUPP, errno);
	ATF_CHECK_EQ(-1, policy(rfd, RDOM_KNOB_MEMORY));
	ATF_CHECK_EQ(EOPNOTSUPP, errno);
	ATF_CHECK_EQ(-1, policy(rfd, 99));
	ATF_CHECK_EQ(EINVAL, errno);
	ATF_REQUIRE_EQ(0, info(rfd, &st));
	ATF_CHECK_EQ(RDOM_CAPS_NOW, st.capabilities);
	ATF_REQUIRE_EQ(0, sysctlbyname("kern.rdom.features", &feat, &len, NULL,
	    0));
	ATF_CHECK_EQ(RDOM_CAPS_NOW, feat);
	/* The root cannot be retired. */
	ATF_CHECK_EQ(-1, retire(rfd, st.id));
	ATF_CHECK_EQ(EPERM, errno);
}

/* ------------------------------------------------------- jail binding --- */

RDOM_TC(jail_bind_inherit_subtree);
ATF_TC_BODY(jail_bind_inherit_subtree, tc)
{
	struct rdom_state st;
	uint64_t aid, bid, a1id;
	int rfd, a, b, a1, pjid, cjid, jid;
	struct jailparam *unused = NULL;

	(void)unused;
	ctl_open();
	rfd = root_fd();
	ATF_REQUIRE(rfd >= 0);
	a = create_key(rfd, "jb_a", &aid);
	b = create_key(rfd, "jb_b", &bid);
	a1 = create_key(a, "jb_a1", &a1id);
	ATF_REQUIRE(a >= 0 && b >= 0 && a1 >= 0);
	/* A jail with no parameter is in the root domain. */
	jid = jail_make("rdom_plain", JAIL_CREATE, -1, 0);
	ATF_REQUIRE_MSG(jid > 0, "%s", strerror(errno));
	ATF_CHECK_EQ(1, jail_rdom_id(jid));
	ATF_REQUIRE_EQ(0, jail_remove(jid));
	/* Bound to a; the domain counts it. */
	pjid = jail_make("rdom_p", JAIL_CREATE, a, 5);
	ATF_REQUIRE_MSG(pjid > 0, "bind a: %s", strerror(errno));
	ATF_CHECK_EQ(aid, jail_rdom_id(pjid));
	ATF_REQUIRE_EQ(0, info(a, &st));
	ATF_CHECK_EQ(1, st.prisons);
	/* A child jail inherits. */
	cjid = jail_make("rdom_p.inherit", JAIL_CREATE, -1, 0);
	ATF_REQUIRE_MSG(cjid > 0, "child: %s", strerror(errno));
	ATF_CHECK_EQ(aid, jail_rdom_id(cjid));
	ATF_REQUIRE_EQ(0, info(a, &st));
	ATF_CHECK_EQ(2, st.prisons);
	/* A child may be bound below its parent's domain, not beside it. */
	jid = jail_make("rdom_p.deeper", JAIL_CREATE, a1, 0);
	ATF_REQUIRE_MSG(jid > 0, "deeper: %s", strerror(errno));
	ATF_CHECK_EQ(a1id, jail_rdom_id(jid));
	ATF_CHECK_EQ(-1, jail_make("rdom_p.beside", JAIL_CREATE, b, 0));
	ATF_CHECK_EQ(EPERM, errno);
	ATF_CHECK_EQ(-1, jail_getid("rdom_p.beside"));
	ATF_REQUIRE_EQ(0, info(b, &st));
	ATF_CHECK_EQ(0, st.prisons);
	/* Removing the jails returns every count. */
	ATF_REQUIRE_EQ(0, jail_remove(jid));
	ATF_REQUIRE_EQ(0, jail_remove(cjid));
	ATF_REQUIRE_EQ(0, jail_remove(pjid));
	ATF_REQUIRE_EQ(0, info(a, &st));
	ATF_CHECK_EQ(0, st.prisons);
	ATF_REQUIRE_EQ(0, info(a1, &st));
	ATF_CHECK_EQ(0, st.prisons);
}

RDOM_TC(jail_bind_late);
ATF_TC_BODY(jail_bind_late, tc)
{
	struct rdom_state st;
	uint64_t aid;
	int rfd, a, jid, jid2, status, pfd[2];
	char fdstr[16], b;
	pid_t pid;

	ctl_open();
	rfd = root_fd();
	ATF_REQUIRE(rfd >= 0);
	a = create_key(rfd, "jl_a", &aid);
	ATF_REQUIRE(a >= 0);
	snprintf(fdstr, sizeof(fdstr), "%d", a);
	/* An existing empty jail binds once through an update. */
	jid = jail_make("rdom_late", JAIL_CREATE, -1, 0);
	ATF_REQUIRE(jid > 0);
	ATF_REQUIRE_EQ_MSG(jid, jail_setv(JAIL_UPDATE, "name", "rdom_late",
	    "rdom_fd", fdstr, NULL), "update: %s", strerror(errno));
	ATF_CHECK_EQ(aid, jail_rdom_id(jid));
	/* ...and not twice (immutable once set). */
	ATF_CHECK_EQ(-1, jail_setv(JAIL_UPDATE, "name", "rdom_late", "rdom_fd",
	    fdstr, NULL));
	ATF_CHECK_EQ(EBUSY, errno);
	ATF_REQUIRE_EQ(0, info(a, &st));
	ATF_CHECK_EQ(1, st.prisons);
	ATF_REQUIRE_EQ(0, jail_remove(jid));
	/* A jail with a process refuses the bind. */
	jid = jail_make("rdom_busy", JAIL_CREATE, -1, 0);
	ATF_REQUIRE(jid > 0);
	ATF_REQUIRE_EQ(0, pipe(pfd));
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		if (jail_attach(jid) != 0)
			_exit(1);
		b = 1;
		(void)write(pfd[1], &b, 1);
		for (;;)
			pause();
	}
	ATF_REQUIRE_EQ(1, read(pfd[0], &b, 1));	/* it is in the jail */
	/* DETERMINISTIC PIN: the process is in the jail (we read its byte). */
	ATF_CHECK_EQ(-1, jail_setv(JAIL_UPDATE, "name", "rdom_busy", "rdom_fd",
	    fdstr, NULL));
	ATF_CHECK_EQ(EBUSY, errno);
	ATF_CHECK_EQ(1, jail_rdom_id(jid));
	ATF_REQUIRE_EQ(0, info(a, &st));
	ATF_CHECK_EQ(0, st.prisons);
	ATF_CHECK_EQ(1, st.handles);
	ATF_CHECK_EQ(0, st.children);
	(void)kill(pid, SIGKILL);
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	ATF_REQUIRE_EQ(0, jail_remove(jid));
	/* A jail with a child jail refuses it too. */
	jid = jail_make("rdom_par", JAIL_CREATE, -1, 3);
	ATF_REQUIRE(jid > 0);
	jid2 = jail_make("rdom_par.kid", JAIL_CREATE, -1, 0);
	ATF_REQUIRE(jid2 > 0);
	ATF_CHECK_EQ(-1, jail_setv(JAIL_UPDATE, "name", "rdom_par", "rdom_fd",
	    fdstr, NULL));
	ATF_CHECK_EQ(EBUSY, errno);
	ATF_REQUIRE_EQ(0, jail_remove(jid2));
	ATF_REQUIRE_EQ(0, jail_remove(jid));
	ATF_REQUIRE_EQ(0, info(a, &st));
	ATF_CHECK_EQ(0, st.prisons);
}

RDOM_TC(jail_bind_retired);
ATF_TC_BODY(jail_bind_retired, tc)
{
	struct rdom_state st;
	uint64_t aid;
	int rfd, a, jid, cjid;
	u_int base;

	ctl_open();
	rfd = root_fd();
	ATF_REQUIRE(rfd >= 0);
	base = live();
	a = create_key(rfd, "jr_a", &aid);
	ATF_REQUIRE(a >= 0);
	jid = jail_make("rdom_ret", JAIL_CREATE, a, 2);
	ATF_REQUIRE(jid > 0);
	ATF_REQUIRE_EQ(0, retire(a, aid));
	/* Retiring fences an explicit bind to the retired domain... */
	ATF_CHECK_EQ(-1, jail_make("rdom_ret2", JAIL_CREATE, a, 0));
	ATF_CHECK_EQ(ENOENT, errno);
	ATF_CHECK_EQ(-1, jail_getid("rdom_ret2"));
	/* ...but the jail itself, and its binding, are left alone... */
	ATF_CHECK_EQ(aid, jail_rdom_id(jid));
	ATF_REQUIRE_EQ(0, info(a, &st));
	ATF_CHECK_EQ(1, st.prisons);
	/* ...and a child created under it inherits the retired binding. */
	cjid = jail_make("rdom_ret.child", JAIL_CREATE, -1, 0);
	ATF_REQUIRE_MSG(cjid > 0, "child of a retired binding: %s",
	    strerror(errno));
	ATF_CHECK_EQ(aid, jail_rdom_id(cjid));
	ATF_REQUIRE_EQ(0, info(a, &st));
	ATF_CHECK_EQ(2, st.prisons);
	ATF_REQUIRE_EQ(0, jail_remove(cjid));
	ATF_REQUIRE_EQ(0, info(a, &st));
	ATF_CHECK_EQ(1, st.prisons);
	/* The domain outlives its descriptor while the jail is bound, and
	 * is reclaimed after the jail's last free, never before. */
	ATF_REQUIRE_EQ(0, close(a));
	ATF_CHECK_EQ(base + 1, live());
	ATF_REQUIRE_EQ(0, jail_remove(jid));
	ATF_CHECK_EQ(base, live());
}

/* A creation that fails after the binding releases it. */
RDOM_TC(jail_create_failures);
ATF_TC_BODY(jail_create_failures, tc)
{
	struct rdom_state st;
	uint64_t aid;
	char fdstr[16];
	int rfd, a, i, jid;

	ctl_open();
	rfd = root_fd();
	ATF_REQUIRE(rfd >= 0);
	a = create_key(rfd, "jf_a", &aid);
	ATF_REQUIRE(a >= 0);
	snprintf(fdstr, sizeof(fdstr), "%d", a);
	/*
	 * Creations that fail: before the bind (a path that does not exist),
	 * and at the bind itself, where the prison already exists in the
	 * INVALID state (the domain is outside the parent's subtree).  Neither
	 * may leave a count behind.
	 */
	for (i = 0; i < 20; i++) {
		ATF_CHECK_EQ(-1, jail_setv(JAIL_CREATE, "name", "rdom_fail",
		    "path", "/does/not/exist", "persist", NULL, "rdom_fd",
		    fdstr, NULL));
		ATF_CHECK_EQ(-1, jail_getid("rdom_fail"));
	}
	ATF_REQUIRE_EQ(0, info(a, &st));
	ATF_CHECK_EQ(0, st.prisons);
	jid = jail_make("rdom_ret", JAIL_CREATE, a, 2);
	ATF_REQUIRE(jid > 0);
	for (i = 0; i < 20; i++) {
		ATF_CHECK_EQ(-1, jail_make("rdom_ret.x", JAIL_CREATE, rfd, 0)
		    < 0 ? -1 : 0);
		(void)jail_remove(jail_getid("rdom_ret.x"));
	}
	ATF_REQUIRE_EQ(0, jail_remove(jid));
	/* Create and remove, repeatedly: back to zero each time. */
	for (i = 0; i < 20; i++) {
		jid = jail_make("rdom_fail", JAIL_CREATE, a, 0);
		ATF_REQUIRE(jid > 0);
		ATF_REQUIRE_EQ(0, jail_remove(jid));
	}
	ATF_REQUIRE_EQ(0, info(a, &st));
	ATF_CHECK_EQ(0, st.prisons);
}

/* retire racing binding: each create either binds or sees ENOENT. */
struct race_arg {
	int	fd;
	int	stop;
	int	retired;	/* set after RDOM_RETIRE returned */
	int	made, refused, violations, other;
};

static void *
race_binder(void *p)
{
	struct race_arg *a = p;
	int jid, after;

	while (!__atomic_load_n(&a->stop, __ATOMIC_ACQUIRE)) {
		after = __atomic_load_n(&a->retired, __ATOMIC_ACQUIRE);
		jid = jail_make("rdom_race", JAIL_CREATE, a->fd, 0);
		if (jid > 0) {
			a->made++;
			if (after)
				a->violations++;
			(void)jail_remove(jid);
		} else if (errno == ENOENT)
			a->refused++;
		else
			a->other++;
	}
	return (NULL);
}

RDOM_TC(retire_races_bind);
ATF_TC_BODY(retire_races_bind, tc)
{
	struct rdom_state st;
	struct race_arg a;
	pthread_t th;
	uint64_t id;
	int rfd, fd, i;
	u_int base;

	ctl_open();
	rfd = root_fd();
	ATF_REQUIRE(rfd >= 0);
	base = live();
	for (i = 0; i < 20; i++) {
		fd = create_key(rfd, "race", &id);
		ATF_REQUIRE(fd >= 0);
		memset(&a, 0, sizeof(a));
		a.fd = fd;
		ATF_REQUIRE_EQ(0, pthread_create(&th, NULL, race_binder, &a));
		/* Let the binder run a while, then retire under it. */
		usleep(5000);
		ATF_REQUIRE_EQ(0, retire(fd, id));
		__atomic_store_n(&a.retired, 1, __ATOMIC_RELEASE);
		usleep(2000);
		__atomic_store_n(&a.stop, 1, __ATOMIC_RELEASE);
		ATF_REQUIRE_EQ(0, pthread_join(th, NULL));
		ATF_CHECK_EQ_MSG(0, a.violations, "a jail bound after the "
		    "retire had returned");
		ATF_CHECK_EQ_MSG(0, a.other, "unexpected errno in the binder");
		ATF_REQUIRE_EQ(0, info(fd, &st));
		ATF_CHECK_EQ(0, st.prisons);
		ATF_REQUIRE_EQ(0, close(fd));
		ATF_CHECK_EQ(base, live());
	}
}

/* Nested jails of one tenant share the one per-tree cap. */
static int
tree_child(void *p)
{
	struct jailed_arg *a = p;
	char nm[16];
	int i, fd, sub;

	CK(jail_make(a->name, JAIL_CREATE | JAIL_ATTACH, -1, 3) > 0);
	/* Half the cap in the top jail... */
	for (i = 0; i < a->expect / 2; i++) {
		snprintf(nm, sizeof(nm), "t%d", i);
		fd = create_key(a->own, nm, NULL);
		CK(fd >= 0);
	}
	/* ...then from a nested jail (a process in it): the cap is shared. */
	sub = fork();
	CK(sub >= 0);
	if (sub == 0) {
		CK(jail_make("sub", JAIL_CREATE | JAIL_ATTACH, -1, 0) > 0);
		for (i = 0; i < a->expect; i++) {
			snprintf(nm, sizeof(nm), "s%d", i);
			fd = create_key(a->own, nm, NULL);
			if (fd < 0)
				break;
		}
		/* Created here: expect - expect/2, then EDQUOT. */
		CK(errno == EDQUOT);
		CK(i == a->expect - a->expect / 2);
		_exit(0);
	}
	{
		int status;

		CK(waitpid(sub, &status, 0) == sub);
		CK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	}
	/* The top jail is at the cap too. */
	CK(create_key(a->own, "last", NULL) == -1 && errno == EDQUOT);
	return (0);
}

static int
second_tenant_child(void *p)
{
	struct jailed_arg *a = p;

	CK(jail_make(a->name, JAIL_CREATE | JAIL_ATTACH, -1, 0) > 0);
	CK(create_key(a->own, "mine", NULL) >= 0);
	return (0);
}

RDOM_TC(exhaust_jail_tree);
ATF_TC_BODY(exhaust_jail_tree, tc)
{
	struct jailed_arg a, b;
	uint64_t tid;
	int rfd, t1, t2;
	u_int base;

	save_sysctl("kern.rdom.max_per_prison");
	ctl_open();
	rfd = root_fd();
	ATF_REQUIRE(rfd >= 0);
	base = live();
	t1 = create_key(rfd, "tree1", &tid);
	t2 = create_key(rfd, "tree2", NULL);
	ATF_REQUIRE(t1 >= 0 && t2 >= 0);
	sysctl_set_uint("kern.rdom.max_per_prison", 20);
	a.own = t1;
	a.expect = 20;
	a.name = "rdom_jailed";
	run_child(tree_child, &a);
	ATF_CHECK_EQ(base + 2 + 20, live());
	/* Another tenant is not starved by the first one's nested jails. */
	b.own = t2;
	b.name = "rdom_jailed2";
	run_child(second_tenant_child, &b);
	ATF_CHECK_EQ(base + 2 + 20 + 1, live());
	/* Freed while the top jail lives: the charge is returned. */
	ATF_REQUIRE_EQ(0, retire(t1, tid));
	ATF_REQUIRE_EQ(0, close(t1));
	ATF_CHECK_EQ(base + 1 + 1, live());
	jail_gone("rdom_jailed.sub");
	jail_gone("rdom_jailed");
	jail_gone("rdom_jailed2");
}

/*
 * jail -cm: JAIL_CREATE|JAIL_UPDATE|JAIL_ATTACH with rdom_fd binds when the
 * call creates and attaches; when the jail exists the same call is EINVAL.
 * No path: jail_set refuses a path on any call that carries JAIL_UPDATE.
 */
static int
cm_child(void *p)
{
	struct jailed_arg *a = p;
	char fdstr[16];
	int jid, jailedflag;
	size_t len = sizeof(jailedflag);

	snprintf(fdstr, sizeof(fdstr), "%d", a->own);
	jid = jail_setv(JAIL_CREATE | JAIL_UPDATE | JAIL_ATTACH, "name",
	    a->name, "persist", NULL, "rdom_fd", fdstr, NULL);
	if (jid <= 0)
		fprintf(stderr, "jail -cm: %s\n", jail_errmsg);
	CK(jid > 0);
	CK(sysctlbyname("security.jail.jailed", &jailedflag, &len, NULL, 0) ==
	    0 && jailedflag == 1);
	return (0);
}

static int
cm_existing_child(void *p)
{
	struct jailed_arg *a = p;
	char fdstr[16];

	snprintf(fdstr, sizeof(fdstr), "%d", a->own);
	CK(jail_setv(JAIL_CREATE | JAIL_UPDATE | JAIL_ATTACH, "name", a->name,
	    "persist", NULL, "rdom_fd", fdstr, NULL) == -1);
	CK(errno == EINVAL);
	/* Not just any EINVAL: the kernel names the refused combination. */
	CK(strstr(jail_errmsg, "rdom_fd cannot be set by an updating call") !=
	    NULL);
	return (0);
}

RDOM_TC(jail_cm_create_attach);
ATF_TC_BODY(jail_cm_create_attach, tc)
{
	struct jailed_arg a;
	struct rdom_state st;
	uint64_t aid;
	int rfd, d, jid;

	ctl_open();
	rfd = root_fd();
	ATF_REQUIRE(rfd >= 0);
	d = create_key(rfd, "cm_a", &aid);
	ATF_REQUIRE(d >= 0);
	a.own = d;
	a.name = "rdom_cm";
	run_child(cm_child, &a);
	jid = jail_getid("rdom_cm");
	ATF_REQUIRE(jid > 0);
	ATF_CHECK_EQ(aid, jail_rdom_id(jid));
	ATF_REQUIRE_EQ(0, info(d, &st));
	ATF_CHECK_EQ(1, st.prisons);
	run_child(cm_existing_child, &a);
	ATF_CHECK_EQ(aid, jail_rdom_id(jid));
	ATF_REQUIRE_EQ(0, jail_remove(jid));
}

/*
 * A failed update leaves the one-shot binding unspent: the bind is the last
 * step of jail_set (after PR_METHOD_SET), so a call that fails earlier never
 * reached it.  A failure that is after the bind cannot happen for an update:
 * the only later step that can fail, the attach, is refused (EINVAL) when an
 * update carries rdom_fd.  A bind that fails (outside the subtree) after the
 * descriptor was taken changes no count and leaves the descriptor usable.
 */
RDOM_TC(jail_update_bind_last);
ATF_TC_BODY(jail_update_bind_last, tc)
{
	struct rdom_state st;
	uint64_t aid, bid;
	char fdstr[16], bstr[16];
	int rfd, a, b, jid;

	ctl_open();
	rfd = root_fd();
	ATF_REQUIRE(rfd >= 0);
	a = create_key(rfd, "jub_a", &aid);
	b = create_key(rfd, "jub_b", &bid);
	ATF_REQUIRE(a >= 0 && b >= 0);
	snprintf(fdstr, sizeof(fdstr), "%d", a);
	snprintf(bstr, sizeof(bstr), "%d", b);
	jid = jail_make("rdom_ubl", JAIL_CREATE, -1, 0);
	ATF_REQUIRE(jid > 0);
	/* An update that fails early (invalid enforce_statfs) with rdom_fd. */
	ATF_CHECK_EQ(-1, jail_setv(JAIL_UPDATE, "name", "rdom_ubl",
	    "enforce_statfs", "7", "rdom_fd", fdstr, NULL));
	ATF_CHECK_EQ(1, jail_rdom_id(jid));
	/*
	 * THE PIN: a failure inside PR_METHOD_SET, after the descriptor was
	 * taken.  jailmeta's SET method refuses a value over its hard limit
	 * with EFBIG, which is after the old bind position (before SET) and
	 * before the new one (after SET): had the bind stayed before SET, the
	 * one-shot would be spent here.
	 */
	{
		char big[5000];

		memset(big, 'x', sizeof(big) - 1);
		big[sizeof(big) - 1] = '\0';
		ATF_CHECK_EQ(-1, jail_setv(JAIL_UPDATE, "name", "rdom_ubl",
		    "meta", big, "rdom_fd", fdstr, NULL));
		ATF_CHECK_EQ(EFBIG, errno);
		/* The same failure of a creation leaves no count. */
		ATF_CHECK_EQ(-1, jail_setv(JAIL_CREATE, "name", "rdom_ubl2",
		    "path", "/", "persist", NULL, "meta", big, "rdom_fd",
		    fdstr, NULL));
		ATF_CHECK_EQ(EFBIG, errno);
		ATF_CHECK_EQ(-1, jail_getid("rdom_ubl2"));
	}
	ATF_CHECK_EQ(1, jail_rdom_id(jid));
	ATF_REQUIRE_EQ(0, info(a, &st));
	ATF_CHECK_EQ(0, st.prisons);
	ATF_REQUIRE_EQ(0, info(a, &st));
	ATF_CHECK_EQ(0, st.prisons);
	/* An updating call that attaches may not carry rdom_fd. */
	ATF_CHECK_EQ(-1, jail_setv(JAIL_UPDATE | JAIL_ATTACH, "name",
	    "rdom_ubl", "rdom_fd", fdstr, NULL));
	ATF_CHECK_EQ(EINVAL, errno);
	ATF_CHECK_EQ(1, jail_rdom_id(jid));
	/* The one-shot is still there. */
	ATF_REQUIRE_EQ_MSG(jid, jail_setv(JAIL_UPDATE, "name", "rdom_ubl",
	    "rdom_fd", fdstr, NULL), "bind after failures: %s", strerror(errno));
	ATF_CHECK_EQ(aid, jail_rdom_id(jid));
	/* A second bind, to b, is refused and changes nothing. */
	ATF_CHECK_EQ(-1, jail_setv(JAIL_UPDATE, "name", "rdom_ubl", "rdom_fd",
	    bstr, NULL));
	ATF_CHECK_EQ(EBUSY, errno);
	ATF_CHECK_EQ(aid, jail_rdom_id(jid));
	ATF_REQUIRE_EQ(0, info(a, &st));
	ATF_CHECK_EQ(1, st.prisons);
	ATF_CHECK_EQ(1, st.handles);
	ATF_REQUIRE_EQ(0, info(b, &st));
	ATF_CHECK_EQ(0, st.prisons);
	ATF_CHECK_EQ(1, st.handles);
	ATF_REQUIRE_EQ(0, jail_remove(jid));
	ATF_REQUIRE_EQ(0, info(a, &st));
	ATF_CHECK_EQ(0, st.prisons);
}

/*
 * STRESS, NOT A PIN: a bind racing a process attaching ends bound or EBUSY and
 * either is correct, so this cannot fail an implementation that is wrong in
 * the other direction.  It exists to exercise the window under WITNESS and
 * INVARIANTS.  The deterministic pins are jail_bind_late (a process already
 * inside: EBUSY and no count moves; an empty jail: binds) and
 * jail_update_bind_last.
 */
RDOM_TC(jail_bind_attach_race);
ATF_TC_BODY(jail_bind_attach_race, tc)
{
	struct rdom_state st;
	uint64_t aid;
	char fdstr[16];
	int rfd, a, jid, i, rc, status, bound, busy;
	pid_t pid;

	ctl_open();
	rfd = root_fd();
	ATF_REQUIRE(rfd >= 0);
	a = create_key(rfd, "jar_a", &aid);
	ATF_REQUIRE(a >= 0);
	snprintf(fdstr, sizeof(fdstr), "%d", a);
	bound = busy = 0;
	for (i = 0; i < 40; i++) {
		jid = jail_make("rdom_race", JAIL_CREATE, -1, 0);
		ATF_REQUIRE(jid > 0);
		pid = fork();
		ATF_REQUIRE(pid >= 0);
		if (pid == 0) {
			if (jail_attach(jid) != 0)
				_exit(1);
			for (;;)
				pause();
		}
		/* No synchronisation: the attach and the bind race. */
		rc = jail_setv(JAIL_UPDATE, "name", "rdom_race", "rdom_fd",
		    fdstr, NULL);
		if (rc == jid) {
			bound++;
			ATF_CHECK_EQ(aid, jail_rdom_id(jid));
		} else {
			ATF_CHECK_EQ(-1, rc);
			ATF_CHECK_EQ(EBUSY, errno);
			busy++;
			ATF_CHECK_EQ(1, jail_rdom_id(jid));
		}
		(void)kill(pid, SIGKILL);
		ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
		ATF_REQUIRE_EQ(0, jail_remove(jid));
		ATF_REQUIRE_EQ(0, info(a, &st));
		ATF_CHECK_EQ(0, st.prisons);
	}
	printf("bind won %d, attach won %d\n", bound, busy);
}

/* jail_get reports rdom_fd as -1; feeding it back must still work. */
RDOM_TC(jail_rdom_fd_roundtrip);
ATF_TC_BODY(jail_rdom_fd_roundtrip, tc)
{
	char got[32], fdstr[16];
	uint64_t aid;
	int rfd, a, jid;

	ctl_open();
	rfd = root_fd();
	ATF_REQUIRE(rfd >= 0);
	a = create_key(rfd, "jrt_a", &aid);
	ATF_REQUIRE(a >= 0);
	jid = jail_make("rdom_rt", JAIL_CREATE, -1, 0);
	ATF_REQUIRE(jid > 0);
	got[0] = '\0';
	ATF_REQUIRE_EQ_MSG(jid, jail_getv(0, "name", "rdom_rt", "rdom_fd", got,
	    NULL), "jail_getv: %s", jail_errmsg);
	ATF_CHECK_STREQ("-1", got);
	/* Read-modify-write: set what was read. */
	ATF_REQUIRE_EQ_MSG(jid, jail_setv(JAIL_UPDATE, "name", "rdom_rt",
	    "rdom_fd", got, NULL), "update with the read value: %s",
	    strerror(errno));
	ATF_CHECK_EQ(1, jail_rdom_id(jid));
	/* It did not spend the binding. */
	snprintf(fdstr, sizeof(fdstr), "%d", a);
	ATF_REQUIRE_EQ_MSG(jid, jail_setv(JAIL_UPDATE, "name", "rdom_rt",
	    "rdom_fd", fdstr, NULL), "bind: %s", strerror(errno));
	ATF_CHECK_EQ(aid, jail_rdom_id(jid));
}

/*
 * There is no module: kern_rdom.c is in every kernel, so there is no unload
 * and no stub to test.  This case pins that the root domain is as documented
 * on a system that never used it.
 */
RDOM_TC(present_and_default);
ATF_TC_BODY(present_and_default, tc)
{
	struct rdom_state st;
	int rfd;

	ctl_open();
	rfd = root_fd();
	ATF_REQUIRE(rfd >= 0);
	ATF_REQUIRE_EQ(0, info(rfd, &st));
	ATF_CHECK_EQ(1, st.id);
	ATF_CHECK_EQ(0, st.parent_id);
	ATF_CHECK_EQ(0, st.depth);
	ATF_CHECK_EQ(RDOM_STATE_ALIVE, st.state);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, present_and_default);
	ATF_TP_ADD_TC(tp, identity_never_reused);
	ATF_TP_ADD_TC(tp, stale_open);
	ATF_TP_ADD_TC(tp, structure_checks);
	ATF_TP_ADD_TC(tp, rights_observe_only);
	ATF_TP_ADD_TC(tp, rights_each);
	ATF_TP_ADD_TC(tp, rights_passed_observe);
	ATF_TP_ADD_TC(tp, rights_passed_configure_unprivileged);
	ATF_TP_ADD_TC(tp, capability_mode);
	ATF_TP_ADD_TC(tp, exhaust_uid);
	ATF_TP_ADD_TC(tp, exhaust_global);
	ATF_TP_ADD_TC(tp, exhaust_depth);
	ATF_TP_ADD_TC(tp, exhaust_unprivileged);
	ATF_TP_ADD_TC(tp, exhaust_jailed);
	ATF_TP_ADD_TC(tp, exhaust_jail_tree);
	ATF_TP_ADD_TC(tp, jail_cm_create_attach);
	ATF_TP_ADD_TC(tp, jail_root_refused);
	ATF_TP_ADD_TC(tp, jail_creator_list_reclaim);
	ATF_TP_ADD_TC(tp, rights_passed_delete);
	ATF_TP_ADD_TC(tp, rights_passed_attach);
	ATF_TP_ADD_TC(tp, jail_update_bind_last);
	ATF_TP_ADD_TC(tp, jail_bind_attach_race);
	ATF_TP_ADD_TC(tp, jail_rdom_fd_roundtrip);
	ATF_TP_ADD_TC(tp, reclaim_counts);
	ATF_TP_ADD_TC(tp, reclaim_alive_persists);
	ATF_TP_ADD_TC(tp, kinfo_type);
	ATF_TP_ADD_TC(tp, policy_rejected);
	ATF_TP_ADD_TC(tp, jail_bind_inherit_subtree);
	ATF_TP_ADD_TC(tp, jail_bind_late);
	ATF_TP_ADD_TC(tp, jail_bind_retired);
	ATF_TP_ADD_TC(tp, jail_create_failures);
	ATF_TP_ADD_TC(tp, retire_races_bind);
	return (atf_no_error());
}
