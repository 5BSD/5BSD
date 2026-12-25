/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * NS1 pin of vnet_create(2) against a sibling thread
 * (network-stacks-and-broker.md section 2.1): the jail whose descriptor the
 * call checked is the jail the stack is made under, whatever the descriptor
 * number names by then.  It needs the park points of the test kernel.
 */

#include <sys/param.h>
#include <sys/sysctl.h>

#include <net/vnet_desc.h>

#include <pthread.h>

#include "../ifdesc/ifdesc_test.h"

#define	PARK_CREATE	"debug.ifdesc.test_park_vnet_create"
#define	PARK_WAIT	"debug.ifdesc.test_park_wait"
#define	PARK_RELEASE	"debug.ifdesc.test_park_release"

static int
knob_write(const char *knob, int v)
{

	return (sysctlbyname(knob, NULL, NULL, &v, sizeof(v)) == 0 ? 0 :
	    errno);
}

static void
require_hooks(void)
{
	size_t len;

	len = 0;
	if (sysctlbyname(PARK_CREATE, NULL, &len, NULL, 0) != 0)
		atf_tc_skip("DEFERRED_TEST_KERNEL_TIER: needs the park points "
		    "of the test kernel (GENERIC-TEST, %s)", PARK_CREATE);
}

/* A descriptor of jail jid, or -1. */
static int
jail_desc(int jid)
{
	struct iovec iov[4];
	int fd;

	fd = -1;
	iov[0].iov_base = __DECONST(char *, "jid");
	iov[0].iov_len = sizeof("jid");
	iov[1].iov_base = &jid;
	iov[1].iov_len = sizeof(jid);
	iov[2].iov_base = __DECONST(char *, "desc");
	iov[2].iov_len = sizeof("desc");
	iov[3].iov_base = &fd;
	iov[3].iov_len = sizeof(fd);
	return (jail_get(iov, nitems(iov), JAIL_GET_DESC) == jid ? fd : -1);
}

/* The jid of jail jid's parent, or -1. */
static int
jail_parent(int jid)
{
	struct iovec iov[4];
	int parent;

	parent = -1;
	iov[0].iov_base = __DECONST(char *, "jid");
	iov[0].iov_len = sizeof("jid");
	iov[1].iov_base = &jid;
	iov[1].iov_len = sizeof(jid);
	iov[2].iov_base = __DECONST(char *, "parent");
	iov[2].iov_len = sizeof("parent");
	iov[3].iov_base = &parent;
	iov[3].iov_len = sizeof(parent);
	return (jail_get(iov, nitems(iov), 0) == jid ? parent : -1);
}

struct race_arg {
	struct ifd_res	*r;
	int		 num;		/* the number vnet_create(2) is given */
	int		 other;		/* the other jail's descriptor */
	int		 go[2];		/* host -> creating thread */
	int		 swap[2];	/* host -> child: replace num */
	int		 rep[2];	/* child -> host */
	int		 fd;		/* what vnet_create(2) returned */
	int		 error;
	int		 swapped;	/* num was replaced (atomic) */
};

static void *
race_create(void *arg)
{
	struct race_arg *c = arg;
	char g;

	c->fd = -1;
	c->error = IFD_UNSET;
	if (read(c->go[0], &g, 1) != 1)
		return (NULL);
	c->fd = vnet_create(c->num, VNR_INFO, 0);
	c->error = c->fd == -1 ? errno : 0;
	/*
	 * Parked, the call returns only after the host's release, which
	 * comes after the replacement.  Back before it, it never parked:
	 * exit, so the host's park wait ends (ESRCH) instead of hanging.
	 */
	if (!__atomic_load_n(&c->swapped, __ATOMIC_SEQ_CST))
		_exit(104);
	return (NULL);
}

/*
 * err[0]: vnet_create(2); val[0]: the parent of the stack's prison;
 * err[1]: the replacement of the number.
 */
static int
race_child(void *arg)
{
	struct race_arg *c = arg;
	struct vnet_info info;
	pthread_t t;
	char ch;

	/* The host's ends: its exit must end the reads below. */
	close(c->go[1]);
	close(c->swap[1]);
	close(c->rep[0]);
	if (pthread_create(&t, NULL, race_create, c) != 0)
		return (101);
	if (read(c->swap[0], &ch, 1) != 1)
		return (102);
	c->r->err[1] = dup2(c->other, c->num) == c->num ? 0 : errno;
	__atomic_store_n(&c->swapped, 1, __ATOMIC_SEQ_CST);
	ch = 's';
	if (write(c->rep[1], &ch, 1) != 1)
		return (103);
	if (pthread_join(t, NULL) != 0)
		return (105);
	c->r->err[0] = c->error;
	if (c->fd == -1)
		return (0);
	if (ioctl(c->fd, VNIOC_INFO, &info) != 0)
		return (106);
	c->r->val[0] = jail_parent(info.vni_jid);
	return (0);
}

ATF_TC_WITH_CLEANUP(create_parent_is_the_one_checked);
ATF_TC_HEAD(create_parent_is_the_one_checked, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "vnet_create makes the stack under the jail it checked, not under "
	    "the one a sibling thread put at the descriptor number since");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(create_parent_is_the_one_checked, tc)
{
	struct race_arg c;
	char name[MAXHOSTNAMELEN], ch;
	int ajid, bjid, status;
	pid_t pid;

	require_hooks();
	/* Both could take the stack, so only the checks' jail tells them. */
	ajid = ifd_jail(NULL, "checked", 1, name, sizeof(name));
	bjid = ifd_jail(NULL, "swapped", 1, name, sizeof(name));
	memset(&c, 0, sizeof(c));
	c.r = ifd_res_new();
	c.num = jail_desc(ajid);
	c.other = jail_desc(bjid);
	ATF_REQUIRE(c.num >= 0 && c.other >= 0);
	ATF_REQUIRE(pipe(c.go) == 0 && pipe(c.swap) == 0 && pipe(c.rep) == 0);
	pid = ifd_spawn(0, race_child, &c);
	close(c.go[0]);
	close(c.swap[0]);
	close(c.rep[1]);
	ATF_REQUIRE_EQ_MSG(0, knob_write(PARK_CREATE, pid), "arm: %s",
	    strerror(errno));
	ch = 'g';
	ATF_REQUIRE(write(c.go[1], &ch, 1) == 1);
	ATF_REQUIRE_EQ_MSG(0, knob_write(PARK_WAIT, 1), "park wait: %s",
	    strerror(errno));
	/* Every check of the call has been made; replace the number. */
	ch = 's';
	ATF_REQUIRE(write(c.swap[1], &ch, 1) == 1);
	ATF_REQUIRE_MSG(read(c.rep[0], &ch, 1) == 1,
	    "the child did not replace the descriptor");
	ATF_REQUIRE_EQ(0, knob_write(PARK_RELEASE, 1));
	status = ifd_wait(pid);
	ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "child status %#x", status);
	ATF_REQUIRE_EQ_MSG(0, c.r->err[1], "dup2: %s", strerror(c.r->err[1]));
	ATF_REQUIRE_EQ_MSG(0, c.r->err[0], "vnet_create: error %d",
	    c.r->err[0]);
	ATF_CHECK_EQ_MSG(ajid, c.r->val[0], "the stack is under jail %d; the "
	    "call checked jail %d, and jail %d replaced it", c.r->val[0],
	    ajid, bjid);
}
ATF_TC_CLEANUP(create_parent_is_the_one_checked, tc)
{

	(void)knob_write(PARK_RELEASE, 1);
	ifd_cleanup();
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, create_parent_is_the_one_checked);
	return (atf_no_error());
}
