/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard
 *
 * Functional PF descriptor checks in disposable network-only stacks.
 */
#include <sys/param.h>
#include <sys/capsicum.h>
#include <sys/ioctl.h>
#include <sys/jail.h>
#include <sys/uio.h>
#include <sys/socket.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <sys/sysctl.h>
#include <net/if.h>
#include <net/pfvar.h>
#include <net/vnet_desc.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <atf-c.h>

#ifndef SYS_vnet_create
#define SYS_vnet_create 1041
#endif
#ifndef SYS_vnet_open
#define SYS_vnet_open 1042
#endif

static int
stack(uint64_t rights)
{
	int fd;

	fd = syscall(SYS_vnet_create, -1, rights, 0);
	ATF_REQUIRE_MSG(fd >= 0, "vnet_create: %s", strerror(errno));
	return (fd);
}

static int
pfopen_readonly(void)
{
	int fd;

	fd = open("/dev/pf", O_RDONLY);
	ATF_REQUIRE_MSG(fd >= 0, "open pf: %s", strerror(errno));
	return (fd);
}

static int
bind_stack(int fd, int vfd, uint32_t scope)
{
	struct pfioc_bindvnet bind = { .pbv_vfd = vfd, .pbv_scope = scope };

	return (ioctl(fd, DIOCBINDVNET, &bind));
}

#define TC(name, description) \
	ATF_TC(name); \
	ATF_TC_HEAD(name, tc) { \
		atf_tc_set_md_var(tc, "descr", description); \
		atf_tc_set_md_var(tc, "require.user", "root"); \
	}

TC(bind_validation, "invalid binds stay fresh; scope and rebind are enforced");
ATF_TC_BODY(bind_validation, tc)
{
	struct pf_status status;
	struct pfioc_bindvnet bind;
	struct pfioc_rule rule;
	int fd, vfd, jid = 0;

	vfd = stack(VNR_PF);
	fd = pfopen_readonly();
	ATF_REQUIRE_ERRNO(EINVAL, bind_stack(fd, vfd, 0) == -1);
	ATF_REQUIRE_ERRNO(EINVAL, bind_stack(fd, vfd, PFS_ALL << 8) == -1);
	memset(&bind, 0, sizeof(bind));
	bind.pbv_vfd = vfd;
	bind.pbv_scope = PFS_READ;
	bind.pbv_spare[1] = 1;
	ATF_REQUIRE_ERRNO(EINVAL, ioctl(fd, DIOCBINDVNET, &bind) == -1);
	ATF_REQUIRE_ERRNO(EBADF, bind_stack(fd, -1, PFS_READ) == -1);
	ATF_REQUIRE_ERRNO(EINVAL, bind_stack(fd, fd, PFS_READ) == -1);
	ATF_REQUIRE_EQ(0, bind_stack(fd, vfd, PFS_READ));
	ATF_REQUIRE_ERRNO(EBUSY, bind_stack(fd, vfd, PFS_READ) == -1);
	ATF_REQUIRE_ERRNO(EBUSY, ioctl(fd, DIOCBINDJAIL, &jid) == -1);
	memset(&status, 0, sizeof(status));
	ATF_REQUIRE_EQ(0, ioctl(fd, DIOCGETSTATUS, &status));
	ATF_REQUIRE_ERRNO(EPERM, ioctl(fd, DIOCSTART) == -1);
	memset(&rule, 0, sizeof(rule));
	ATF_REQUIRE_ERRNO(EPERM, ioctl(fd, DIOCADDRULE, &rule) == -1);
	ATF_REQUIRE_ERRNO(EPERM, ioctl(fd, DIOCOSFPFLUSH) == -1);
	ATF_REQUIRE_EQ(0, close(fd));
	ATF_REQUIRE_EQ(0, close(vfd));
}

TC(source_rights, "PF binding requires both CAP_IOCTL and VNR_PF");
ATF_TC_BODY(source_rights, tc)
{
	cap_rights_t rights;
	int fd, vfd;

	fd = pfopen_readonly();
	vfd = stack(VNR_INFO);
	ATF_REQUIRE_ERRNO(ENOTCAPABLE, bind_stack(fd, vfd, PFS_READ) == -1);
	ATF_REQUIRE_EQ(0, close(vfd));
	vfd = stack(VNR_PF);
	ATF_REQUIRE_EQ(0, cap_rights_limit(vfd,
	    cap_rights_init(&rights, CAP_FSTAT)));
	ATF_REQUIRE_ERRNO(ENOTCAPABLE, bind_stack(fd, vfd, PFS_READ) == -1);
	ATF_REQUIRE_EQ(0, close(vfd));
	ATF_REQUIRE_EQ(0, close(fd));
}

TC(rules_readonly, "read-only PF open gains scoped IP transaction and ether write authority");
ATF_TC_BODY(rules_readonly, tc)
{
	struct pfioc_trans_e elems[2];
	struct pfioc_trans trans;
	struct pfioc_eth_rule ether;
	struct pfioc_rule rule;
	int fd, vfd, other, otherfd;

	vfd = stack(VNR_PF);
	fd = pfopen_readonly();
	ATF_REQUIRE_EQ(0, bind_stack(fd, vfd, PFS_RULES | PFS_READ));
	memset(elems, 0, sizeof(elems));
	elems[0].type = PF_TRANS_RULESET;
	elems[1].type = PF_TRANS_ETH;
	memset(&trans, 0, sizeof(trans));
	trans.size = nitems(elems);
	trans.esize = sizeof(elems[0]);
	trans.array = elems;
	ATF_REQUIRE_EQ(0, ioctl(fd, DIOCXBEGIN, &trans));
	memset(&ether, 0, sizeof(ether));
	ether.ticket = elems[1].ticket;
	ether.rule.action = PF_PASS;
	ATF_REQUIRE_EQ(0, ioctl(fd, DIOCADDETHRULE, &ether));
	/* The cross-stack jail resolver is unavailable on a scoped open. */
	memset(&rule, 0, sizeof(rule));
	rule.ticket = elems[0].ticket;
	rule.rule.jail.jid[0] = rule.rule.jail.jid[1] = PF_JAIL_NOJID;
	rule.rule.action = PF_PASS;
	rule.rule.af = AF_INET;
	rule.rule.rtableid = -1;
	rule.rule.onrdomain = -1;
	ATF_REQUIRE_EQ(0, ioctl(fd, DIOCADDRULE, &rule));
	rule.rule.jail.byname = 1;
	strlcpy(rule.rule.jail.name, "foreign", sizeof(rule.rule.jail.name));
	ATF_REQUIRE_ERRNO(EPERM, ioctl(fd, DIOCADDRULE, &rule) == -1);
	ATF_REQUIRE_ERRNO(EPERM, ioctl(fd, DIOCCHANGERULE, &rule) == -1);
	ATF_REQUIRE_EQ(0, ioctl(fd, DIOCXCOMMIT, &trans));
	memset(&rule, 0, sizeof(rule));
	ATF_REQUIRE_EQ(0, ioctl(fd, DIOCGETRULES, &rule));
	ATF_REQUIRE_EQ(1, rule.nr);
	memset(&ether, 0, sizeof(ether));
	ATF_REQUIRE_EQ(0, ioctl(fd, DIOCGETETHRULES, &ether));
	ATF_REQUIRE_EQ(1, ether.nr);
	/* A second stack sees neither committed ruleset. */
	other = stack(VNR_PF);
	otherfd = pfopen_readonly();
	ATF_REQUIRE_EQ(0, bind_stack(otherfd, other, PFS_READ));
	memset(&rule, 0, sizeof(rule));
	ATF_REQUIRE_EQ(0, ioctl(otherfd, DIOCGETRULES, &rule));
	ATF_REQUIRE_EQ(0, rule.nr);
	memset(&ether, 0, sizeof(ether));
	ATF_REQUIRE_EQ(0, ioctl(otherfd, DIOCGETETHRULES, &ether));
	ATF_REQUIRE_EQ(0, ether.nr);
	ATF_REQUIRE_EQ(0, close(otherfd));
	ATF_REQUIRE_EQ(0, close(other));
	/* An abandoned replacement transaction must not replace committed rules. */
	ATF_REQUIRE_EQ(0, ioctl(fd, DIOCXBEGIN, &trans));
	ATF_REQUIRE_EQ(0, close(fd));
	fd = pfopen_readonly();
	ATF_REQUIRE_EQ(0, bind_stack(fd, vfd, PFS_READ));
	memset(&rule, 0, sizeof(rule));
	ATF_REQUIRE_EQ(0, ioctl(fd, DIOCGETRULES, &rule));
	ATF_REQUIRE_EQ(1, rule.nr);
	memset(&ether, 0, sizeof(ether));
	ATF_REQUIRE_EQ(0, ioctl(fd, DIOCGETETHRULES, &ether));
	ATF_REQUIRE_EQ(1, ether.nr);
	ATF_REQUIRE_EQ(0, close(fd));
	ATF_REQUIRE_EQ(0, close(vfd));
}

TC(bound_unit_budget, "bound-unit limit refuses a fresh bind and close releases its charge");
ATF_TC_BODY(bound_unit_budget, tc)
{
	u_int limit, i;
	size_t size = sizeof(limit);
	int *fds, extra, vfd;

	ATF_REQUIRE_EQ(0, sysctlbyname("net.pf.bound_units_max", &limit,
	    &size, NULL, 0));
	ATF_REQUIRE(limit > 0 && limit < 1024);
	fds = calloc(limit, sizeof(*fds));
	ATF_REQUIRE(fds != NULL);
	vfd = stack(VNR_PF);
	for (i = 0; i < limit; i++) {
		fds[i] = pfopen_readonly();
		ATF_REQUIRE_EQ(0, bind_stack(fds[i], vfd, PFS_READ));
	}
	extra = pfopen_readonly();
	ATF_REQUIRE_ERRNO(EAGAIN, bind_stack(extra, vfd, PFS_READ) == -1);
	ATF_REQUIRE_EQ(0, close(fds[0]));
	ATF_REQUIRE_EQ(0, bind_stack(extra, vfd, PFS_READ));
	ATF_REQUIRE_EQ(0, close(extra));
	for (i = 1; i < limit; i++)
		ATF_REQUIRE_EQ(0, close(fds[i]));
	free(fds);
	ATF_REQUIRE_EQ(0, close(vfd));
}

TC(scope_classes, "each PF scope admits its class and refuses the other classes");
ATF_TC_BODY(scope_classes, tc)
{
	static const uint32_t scopes[] = {
		PFS_READ, PFS_RULES, PFS_TABLES, PFS_STATES, PFS_CONTROL
	};
	static const unsigned long commands[] = {
		DIOCGETSTATUS, DIOCXBEGIN, DIOCRADDTABLES, DIOCCLRSTATES, DIOCSTART
	};
	struct pf_status status;
	struct pfioc_trans_e entry;
	struct pfioc_trans trans;
	struct pfr_table table;
	struct pfioc_table tableio;
	struct pfioc_state_kill kill;
	void *args[nitems(scopes)];
	size_t i, j;
	int fd, vfd;

	for (i = 0; i < nitems(scopes); i++) {
		memset(&status, 0, sizeof(status));
		memset(&entry, 0, sizeof(entry));
		entry.type = PF_TRANS_RULESET;
		memset(&trans, 0, sizeof(trans));
		trans.size = 1;
		trans.esize = sizeof(entry);
		trans.array = &entry;
		memset(&table, 0, sizeof(table));
		strlcpy(table.pfrt_name, "ns4_scope", sizeof(table.pfrt_name));
		memset(&tableio, 0, sizeof(tableio));
		tableio.pfrio_buffer = &table;
		tableio.pfrio_size = 1;
		tableio.pfrio_esize = sizeof(table);
		memset(&kill, 0, sizeof(kill));
		args[0] = &status;
		args[1] = &trans;
		args[2] = &tableio;
		args[3] = &kill;
		args[4] = NULL;
		vfd = stack(VNR_PF);
		fd = pfopen_readonly();
		ATF_REQUIRE_EQ(0, bind_stack(fd, vfd, scopes[i]));
		for (j = 0; j < nitems(scopes); j++) {
			if (j == i)
				continue;
			ATF_REQUIRE_ERRNO(EPERM, ioctl(fd, commands[j], args[j]) == -1);
		}
		ATF_REQUIRE_ERRNO(EPERM, ioctl(fd, _IO('D', 239)) == -1);
		ATF_REQUIRE_EQ(0, ioctl(fd, commands[i], args[i]));
		if (scopes[i] == PFS_RULES)
			ATF_REQUIRE_EQ(0, ioctl(fd, DIOCXROLLBACK, &trans));
		if (scopes[i] == PFS_CONTROL)
			ATF_REQUIRE_EQ(0, ioctl(fd, DIOCSTOP));
		ATF_REQUIRE_EQ(0, close(fd));
		ATF_REQUIRE_EQ(0, close(vfd));
	}
}

TC(legacy_shared_budget, "legacy and VNET binds share a prison budget and cannot rebind");
ATF_TC_BODY(legacy_shared_budget, tc)
{
	struct iovec iov[10];
	char name[64];
	u_int limit, i;
	size_t size = sizeof(limit);
	int jid, jfd = -1, vfd, extra, *fds, vnet = JAIL_SYS_NEW;
	int persist = 1;

	snprintf(name, sizeof(name), "ns4_pf_%d", getpid());
	iov[0] = (struct iovec){ __DECONST(char *, JAIL_PARAM_NAME), sizeof(JAIL_PARAM_NAME) };
	iov[1] = (struct iovec){ name, strlen(name) + 1 };
	iov[2] = (struct iovec){ __DECONST(char *, JAIL_PARAM_PATH), sizeof(JAIL_PARAM_PATH) };
	iov[3] = (struct iovec){ __DECONST(char *, "/"), sizeof("/") };
	iov[4] = (struct iovec){ __DECONST(char *, JAIL_PARAM_VNET), sizeof(JAIL_PARAM_VNET) };
	iov[5] = (struct iovec){ &vnet, sizeof(vnet) };
	iov[6] = (struct iovec){ __DECONST(char *, JAIL_PARAM_DESC), sizeof(JAIL_PARAM_DESC) };
	iov[7] = (struct iovec){ &jfd, sizeof(jfd) };
	iov[8] = (struct iovec){ __DECONST(char *, JAIL_PARAM_PERSIST), sizeof(JAIL_PARAM_PERSIST) };
	iov[9] = (struct iovec){ &persist, sizeof(persist) };
	jid = jail_set(iov, nitems(iov), JAIL_CREATE | JAIL_OWN_DESC);
	ATF_REQUIRE_MSG(jid > 0 && jfd >= 0, "owning VNET jail: %s", strerror(errno));
	vfd = syscall(SYS_vnet_open, jfd, VNR_PF, 0);
	ATF_REQUIRE(vfd >= 0);
	ATF_REQUIRE_EQ(0, sysctlbyname("net.pf.bound_units_max", &limit, &size, NULL, 0));
	ATF_REQUIRE(limit > 0 && limit < 1024);
	fds = calloc(limit, sizeof(*fds));
	ATF_REQUIRE(fds != NULL);
	for (i = 0; i < limit; i++) {
		fds[i] = pfopen_readonly();
		if ((i & 1) == 0)
			ATF_REQUIRE_EQ(0, ioctl(fds[i], DIOCBINDJAIL, &jid));
		else
			ATF_REQUIRE_EQ(0, bind_stack(fds[i], vfd, PFS_READ));
	}
	ATF_REQUIRE_ERRNO(EBUSY, bind_stack(fds[0], vfd, PFS_READ) == -1);
	ATF_REQUIRE_ERRNO(EBUSY, ioctl(fds[0], DIOCBINDJAIL, &jid) == -1);
	extra = pfopen_readonly();
	ATF_REQUIRE_ERRNO(EAGAIN, ioctl(extra, DIOCBINDJAIL, &jid) == -1);
	ATF_REQUIRE_ERRNO(EAGAIN, bind_stack(extra, vfd, PFS_READ) == -1);
	ATF_REQUIRE_EQ(0, close(fds[0]));
	ATF_REQUIRE_EQ(0, ioctl(extra, DIOCBINDJAIL, &jid));
	ATF_REQUIRE_EQ(0, close(extra));
	for (i = 1; i < limit; i++)
		ATF_REQUIRE_EQ(0, close(fds[i]));
	free(fds);
	ATF_REQUIRE_EQ(0, close(vfd));
	ATF_REQUIRE_EQ(0, close(jfd));
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, bind_validation);
	ATF_TP_ADD_TC(tp, source_rights);
	ATF_TP_ADD_TC(tp, rules_readonly);
	ATF_TP_ADD_TC(tp, bound_unit_budget);
	ATF_TP_ADD_TC(tp, legacy_shared_budget);
	ATF_TP_ADD_TC(tp, scope_classes);
	return (atf_no_error());
}
