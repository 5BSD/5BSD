/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 */

/*
 * Scheduler pins, slice S0: what the rest of the system reads.  The
 * kern.sched sysctl surface, the selection of the instance by name, the
 * priority bands as ps(1), procstat(1) and top(1) show them, and CPU
 * percentages.  See sched_pins.h and
 * /home/koryheard/5bsd-designs/sched-s0-pins.md.
 */

#include "sched_pins.h"

#include <ctype.h>
#include <kenv.h>

static char *
sysctl_str(const char *name)
{
	size_t len = 0;
	char *buf;

	ATF_REQUIRE_MSG(sysctlbyname(name, NULL, &len, NULL, 0) == 0,
	    "sysctl %s: %s", name, strerror(errno));
	buf = malloc(len + 1);
	ATF_REQUIRE(buf != NULL);
	ATF_REQUIRE_MSG(sysctlbyname(name, buf, &len, NULL, 0) == 0,
	    "sysctl %s: %s", name, strerror(errno));
	buf[len] = '\0';
	return (buf);
}

static int
in_list(const char *list, const char *name)
{
	size_t n = strlen(name);
	const char *p = list;

	while (*p != '\0') {
		if (strncmp(p, name, n) == 0 && (p[n] == ',' || p[n] == '\0'))
			return (1);
		p = strchr(p, ',');
		if (p == NULL)
			break;
		p++;
	}
	return (0);
}

/* ------------------------------------------------------------------------ */

ATF_TC(sysctl_shim_surface);
ATF_TC_HEAD(sysctl_shim_surface, tc)
{
	atf_tc_set_md_var(tc, "descr", "class: must-keep (these nodes are "
	    "the shim's and every instance inherits them).  kern.sched.name "
	    "is a non-empty read-only string that is one of "
	    "kern.sched.available (a comma-separated list); "
	    "kern.sched.topology_spec is a well-formed <groups> document "
	    "whose top group lists every CPU, nests subgroups of fewer "
	    "CPUs and reads back identically; kern.ccpu and "
	    "kern.sched.cpusetsize exist.  catches: an instance that drops "
	    "or renames a node, or publishes a malformed topology.  "
	    "control: a write to kern.sched.name must fail (a writable "
	    "name would let a process change the instance), and a bogus "
	    "node must not exist.");
}
ATF_TC_BODY(sysctl_shim_surface, tc)
{
	char *name, *avail, *topo, *topo2, *p;
	size_t len;
	int ncpus, listed, nopen, nclose, v;
	long cur;

	name = sysctl_str("kern.sched.name");
	avail = sysctl_str("kern.sched.available");
	printf("sysctl_shim_surface: name '%s' available '%s'\n", name, avail);
	ATF_CHECK(strlen(name) > 0 && strlen(name) < 32);
	ATF_CHECK_MSG(in_list(avail, name), "name '%s' not in available '%s'",
	    name, avail);
	for (p = name; *p != '\0'; p++)
		ATF_CHECK(isprint((unsigned char)*p) && *p != ',');

	/* The name is read-only. */
	errno = 0;
	ATF_CHECK_MSG(sysctlbyname("kern.sched.name", NULL, NULL, "ULE", 4) ==
	    -1 && (errno == EPERM || errno == EACCES), "write to "
	    "kern.sched.name: errno %d", errno);
	/* control: an absent node is ENOENT */
	len = sizeof(v);
	errno = 0;
	ATF_CHECK(sysctlbyname("kern.sched.no_such_node_s0", &v, &len, NULL,
	    0) == -1 && errno == ENOENT);

	ncpus = sysctl_get_int("hw.ncpu");
	topo = sysctl_str("kern.sched.topology_spec");
	topo2 = sysctl_str("kern.sched.topology_spec");
	ATF_CHECK_STREQ(topo, topo2);
	ATF_CHECK(strncmp(topo, "<groups>\n", 9) == 0);
	len = strlen(topo);
	ATF_CHECK(len > 20 && strcmp(topo + len - 10, "</groups>\n") == 0);
	nopen = nclose = 0;
	for (p = topo; (p = strstr(p, "<group ")) != NULL; p++)
		nopen++;
	for (p = topo; (p = strstr(p, "</group>")) != NULL; p++)
		nclose++;
	ATF_CHECK_EQ(nopen, nclose);
	ATF_CHECK(nopen >= 1);
	/* The first <cpu count="N" ...>list</cpu> is the top group's. */
	p = strstr(topo, "<cpu count=\"");
	ATF_REQUIRE(p != NULL);
	listed = atoi(p + strlen("<cpu count=\""));
	ATF_CHECK_EQ(ncpus, listed);
	p = strchr(p, '>');
	ATF_REQUIRE(p != NULL);
	{
		int seen[256] = { 0 }, n = 0;
		char *q = p + 1;

		while (isdigit((unsigned char)*q)) {
			cur = strtol(q, &q, 10);
			ATF_REQUIRE(cur >= 0 && cur < 256);
			seen[cur]++;
			n++;
			while (*q == ',' || *q == ' ')
				q++;
		}
		ATF_CHECK_EQ(ncpus, n);
		for (v = 0; v < ncpus; v++)
			ATF_CHECK_MSG(seen[v] == 1, "CPU %d listed %d times",
			    v, seen[v]);
	}
	/* Every nested group lists no more CPUs than the top one. */
	for (p = topo + 1; (p = strstr(p, "<cpu count=\"")) != NULL; p++)
		ATF_CHECK(atoi(p + strlen("<cpu count=\"")) <= ncpus);
	printf("sysctl_shim_surface: topology has %d groups\n", nopen);

	(void)sysctl_get_int("kern.ccpu");
	ATF_CHECK(sysctl_get_int("kern.sched.cpusetsize") > 0);
	free(name);
	free(avail);
	free(topo);
	free(topo2);
}

/*
 * ULE's own node.  The values are ULE's tuning: a new instance publishes its
 * own nodes (kern.sched.<name>.*) and may choose its own values.
 */
ATF_TC_WITH_CLEANUP(sysctl_ule_knobs);
ATF_TC_HEAD(sysctl_ule_knobs, tc)
{
	atf_tc_set_md_var(tc, "descr", "class: may-differ (ULE's own "
	    "nodes, or a copy's under kern.sched.<name>).  The nodes "
	    "kern.sched.<name>.{interact,preempt_thresh,"
	    "static_boost,steal_idle,steal_thresh,trysteal_limit,"
	    "always_steal,affinity,balance,idlespins,quantum,slice} "
	    "exist on the running instance (on ULE, and on ROLE while it "
	    "is ULE's copy (slice S1), a missing node fails; on another "
	    "instance, whose node set is its own choice, it is deferred "
	    "with DEFERRED_GUEST_SETUP); on ULE and on ROLE they have "
	    "ULE's present defaults (printed, not pinned, elsewhere); "
	    "slice and quantum are consistent; "
	    "a write of slice = 0 is EINVAL; a write round-trips and is "
	    "restored.  catches: a change of ULE's defaults or of the "
	    "write checks while the instance code is copied or shared.  "
	    "control: the write check reads the value back after setting "
	    "a different one, and restores it.");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(sysctl_ule_knobs, tc)
{
	static const struct { const char *name; int def; } d[] = {
		{ "interact", 30 }, { "preempt_thresh", 40 },
		{ "static_boost", 115 }, { "steal_idle", 1 },
		{ "steal_thresh", 2 }, { "trysteal_limit", 2 },
		{ "always_steal", 0 }, { "affinity", 1 }, { "balance", 1 },
		{ "idlespins", 10000 },
	};
	static const char *const required[] = {
		"interact", "preempt_thresh", "static_boost", "steal_idle",
		"steal_thresh", "trysteal_limit", "always_steal", "affinity",
		"balance", "idlespins", "quantum", "slice",
	};
	struct knob k = { 0 };
	char path[96], spath[96], qpath[96], node[64], missing[512] = "";
	char absent[96];
	int mib[CTL_MAXNAME];
	size_t i;
	size_t mlen;
	bool ulep;
	int slice, quantum, v, stathz;
	size_t len;
	struct clockinfo ci;

	require_guest();
	/*
	 * The knobs are those of the running instance (kern.sched.<name>): a
	 * copy of ULE publishes the same names.  The defaults are ULE's tuning
	 * and are pinned on ULE and on ROLE, which is ULE's copy in slice S1 (S2
	 * drops ROLE from the pin when it changes the tuning); elsewhere they are
	 * printed, and the slice/quantum relation and the write checks are still
	 * asserted.  On ULE every node is ULE's own, and ROLE in S1 publishes
	 * the same nodes, so a missing one is the regression this case catches
	 * and fails.  Another instance chooses its own node set; a gap there is
	 * deferred, which is not a pass.
	 */
	ulep = sched_is_ule() || sched_is_role();
	sched_node(node, sizeof(node));
	for (i = 0; i < sizeof(required) / sizeof(required[0]); i++) {
		snprintf(absent, sizeof(absent), "%s.%s", node, required[i]);
		mlen = CTL_MAXNAME;
		if (sysctlnametomib(absent, mib, &mlen) != 0) {
			if (missing[0] != '\0')
				strlcat(missing, ", ", sizeof(missing));
			strlcat(missing, absent, sizeof(missing));
		}
	}
	if (missing[0] != '\0' && ulep)
		atf_tc_fail("ULE or its copy ROLE lacks required knobs: %s",
		    missing);
	if (missing[0] != '\0')
		atf_tc_skip("DEFERRED_GUEST_SETUP: scheduler instance lacks "
		    "required knobs: %s", missing);
	for (i = 0; i < sizeof(d) / sizeof(d[0]); i++) {
		knob_path_require(path, sizeof(path), d[i].name);
		v = sysctl_get_int(path);
		printf("sysctl_ule_knobs: %s = %d (ULE default %d%s)\n", path,
		    v, d[i].def, ulep ? ", pinned" : ", not pinned here");
		if (ulep)
			ATF_CHECK_MSG(v == d[i].def, "%s is %d, pinned %d",
			    path, v, d[i].def);
	}
	knob_path_require(spath, sizeof(spath), "slice");
	knob_path_require(qpath, sizeof(qpath), "quantum");
	slice = sysctl_get_int(spath);
	quantum = sysctl_get_int(qpath);
	len = sizeof(ci);
	ATF_REQUIRE_EQ(0, sysctlbyname("kern.clockrate", &ci, &len, NULL, 0));
	stathz = ci.stathz != 0 ? ci.stathz : ci.hz;
	printf("sysctl_ule_knobs: slice %d ticks, quantum %d us, stathz %d\n",
	    slice, quantum, stathz);
	ATF_CHECK(slice > 0 && quantum > 0);
	/* quantum is slice ticks in microseconds, up to rounding of a tick */
	ATF_CHECK_MSG(abs(quantum - (int)((int64_t)slice * 1000000 / stathz))
	    <= 1000000 / stathz + 1, "quantum %d us and slice %d ticks at "
	    "%d Hz disagree", quantum, slice, stathz);

	errno = 0;
	v = 0;
	ATF_CHECK(sysctlbyname(spath, NULL, NULL, &v,
	    sizeof(v)) == -1 && errno == EINVAL);
	knob_set(&k, spath, slice * 2);
	ATF_CHECK_EQ(slice * 2, sysctl_get_int(spath));
	ATF_CHECK(sysctl_get_int(qpath) > quantum);
	knob_restore(&k);
	ATF_CHECK_EQ(slice, sysctl_get_int(spath));
	ATF_CHECK_EQ(quantum, sysctl_get_int(qpath));
}
ATF_TC_CLEANUP(sysctl_ule_knobs, tc)
{

	knobs_cleanup();
}

/* ------------------------------------------------------------------------ */
/* Selecting the instance by name                                           */
/* ------------------------------------------------------------------------ */

static char *
kenv_name(void)
{
	static char buf[KENV_MVALLEN + 1];

	if (kenv(KENV_GET, "kern.sched.name", buf, sizeof(buf)) < 0)
		return (NULL);
	return (buf);
}

ATF_TC(sched_name_selection);
ATF_TC_HEAD(sched_name_selection, tc)
{
	atf_tc_set_md_var(tc, "descr", "class: must-keep.  The loader "
	    "tunable kern.sched.name selects the instance when it names one "
	    "that is compiled in: kern.sched.name reads back the tunable.  "
	    "When the tunable is unset the name is ULE, the default.  "
	    "A qualification run must set the Kyua test-suite variable "
	    "test_suites.FreeBSD.sched_expected_instance (ULE or ROLE); "
	    "missing or mismatched expectations cannot count as a pass.  "
	    "catches: a shim change that stops honouring the tunable.  "
	    "control: the second half of the check "
	    "(sched_name_unknown_falls_back) runs on a boot with an "
	    "unknown name; here the known-name half is the only one that "
	    "can run, and it skips when the tunable is unset and the name "
	    "is the default only.");
}
ATF_TC_BODY(sched_name_selection, tc)
{
	char *avail, *name, *want;
	const char *expected;

	avail = sysctl_str("kern.sched.available");
	name = sysctl_str("kern.sched.name");
	want = kenv_name();
	printf("sysctl_name_selection: kenv %s, name '%s', available '%s'\n",
	    want == NULL ? "(unset)" : want, name, avail);
	if (!atf_tc_has_config_var(tc, "sched_expected_instance"))
		atf_tc_skip("DEFERRED_GUEST_SETUP: set kyua -v "
		    "test_suites.FreeBSD.sched_expected_instance=ULE or ROLE "
		    "for a scheduler gate run");
	expected = atf_tc_get_config_var(tc, "sched_expected_instance");
	printf("sysctl_name_selection: qualification expects '%s'\n", expected);
	ATF_REQUIRE_MSG(in_list(avail, expected), "expected scheduler '%s' "
	    "is not compiled in (available: %s)", expected, avail);
	ATF_REQUIRE_STREQ_MSG(expected, name, "booted scheduler does not "
	    "match sched_expected_instance");
	if (want == NULL) {
		ATF_CHECK_STREQ("ULE", name);
		ATF_CHECK(in_list(avail, "ULE"));
	} else if (in_list(avail, want)) {
		ATF_CHECK_STREQ(want, name);
	} else {
		atf_tc_skip("DEFERRED_GUEST_SETUP: the tunable names an "
		    "unknown instance: see sched_name_unknown_falls_back");
	}
}

/*
 * The kernel's sched_name buffer: a longer tunable is cut to this length
 * minus one before the kernel prints it (sys/kern/sched_shim.c).
 */
#define	SCHED_NAME_KERNEL_LEN	32

/*
 * Whether the boot messages hold `line': /var/run/dmesg.boot, which rc
 * writes once at boot, or else the message buffer (which a long run of
 * suites may have wrapped past the boot).  `where' names the source read.
 */
static bool
boot_messages_have(const char *line, const char **where)
{
	FILE *f;
	char *buf = NULL, *msgbuf;
	size_t cap = 0;
	bool found = false;

	f = fopen("/var/run/dmesg.boot", "r");
	if (f != NULL) {
		*where = "/var/run/dmesg.boot";
		while (!found && getline(&buf, &cap, f) > 0)
			found = strstr(buf, line) != NULL;
		free(buf);
		fclose(f);
		return (found);
	}
	*where = "kern.msgbuf (no /var/run/dmesg.boot)";
	msgbuf = sysctl_str("kern.msgbuf");
	found = strstr(msgbuf, line) != NULL;
	free(msgbuf);
	return (found);
}

ATF_TC(sched_name_unknown_falls_back);
ATF_TC_HEAD(sched_name_unknown_falls_back, tc)
{
	atf_tc_set_md_var(tc, "descr", "class: must-keep (slice S1; S0 "
	    "pinned the silent fallback as a known defect).  When "
	    "kern.sched.name names no compiled-in instance, the kernel "
	    "boots the default instance ULE if it is compiled in, else the "
	    "first of kern.sched.available, and says so in the boot "
	    "messages: 'WARNING: kern.sched.name \"<tunable>\" names no "
	    "compiled-in scheduler; using <name> (available: <list>)'.  "
	    "kern.sched.name reads the instance booted, and the tunable in "
	    "the kernel environment keeps the unknown value.  catches: a "
	    "typo in loader.conf booting an arbitrary instance silently "
	    "(sched-instance-scope.md section 1, decision D14).  control: "
	    "run only on a boot whose loader sets kern.sched.name to a name "
	    "that is not available (LOADER_EXTRA); elsewhere it skips with "
	    "DEFERRED_GUEST_SETUP.  Red: red/sched-s1-silent-fallback.");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(sched_name_unknown_falls_back, tc)
{
	char *avail, *name, *want, *expect, *comma, line[512], cut[64];
	const char *where;

	avail = sysctl_str("kern.sched.available");
	name = sysctl_str("kern.sched.name");
	want = kenv_name();
	if (want == NULL || in_list(avail, want))
		atf_tc_skip("DEFERRED_GUEST_SETUP: boot with "
		    "kern.sched.name set to a name that is not in "
		    "kern.sched.available (LOADER_EXTRA)");
	printf("sched_name_unknown_falls_back: tunable '%s', name '%s', "
	    "available '%s'\n", want, name, avail);
	if (in_list(avail, "ULE")) {
		expect = strdup("ULE");
	} else {
		expect = strdup(avail);
		ATF_REQUIRE(expect != NULL);
		comma = strchr(expect, ',');
		if (comma != NULL)
			*comma = '\0';
	}
	ATF_REQUIRE(expect != NULL);
	ATF_CHECK_STREQ(expect, name);
	ATF_CHECK(strcmp(want, name) != 0);

	snprintf(cut, sizeof(cut), "%.*s", SCHED_NAME_KERNEL_LEN - 1, want);
	snprintf(line, sizeof(line), "WARNING: kern.sched.name \"%s\" names "
	    "no compiled-in scheduler; using %s (available: %s)", cut, name,
	    avail);
	ATF_CHECK_MSG(boot_messages_have(line, &where),
	    "no fallback report in %s: wanted '%s'", where, line);
}

/* ------------------------------------------------------------------------ */
/* Priority bands, ps, procstat, CPU percentage                             */
/* ------------------------------------------------------------------------ */

static void
spin_pinned(int arg)
{
	(void)arg;
	pin_self(test_cpu);
	for (;;)
		;
}

ATF_TC(priority_bands_in_kinfo);
ATF_TC_HEAD(priority_bands_in_kinfo, tc)
{
	atf_tc_set_md_var(tc, "descr", "class: must-keep.  The numbering of "
	    "the priority bands as the kernel reports them: every idle "
	    "thread (one per CPU) is class PRI_IDLE at the worst priority; "
	    "interrupt threads are class PRI_ITHD with a priority below "
	    "PRI_MIN_REALTIME; no user process reports a user priority in "
	    "the interrupt or kernel bands (0..55); user priorities are "
	    "realtime 8..39, timeshare 56..223 or idle 224..255.  catches: "
	    "an instance that renumbers the bands or lets a user thread "
	    "into the kernel band; ps, top, DTrace scripts and the "
	    "turnstile code rely on these numbers.  control: the counts of "
	    "threads examined in each class are asserted positive, and the "
	    "same predicate is applied to a realtime process and fails "
	    "(realtime is not in the timeshare band).");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(priority_bands_in_kinfo, tc)
{
	struct kinfo_proc *kp;
	size_t len = 0;
	int mib[3] = { CTL_KERN, KERN_PROC, KERN_PROC_PROC | KERN_PROC_INC_THREAD };
	int n, i, nidle = 0, nintr = 0, nuser = 0, nsys = 0, ncpus;
	int worst_idle = 255, max_ithd = 0;
	struct rtprio rtp = { RTP_PRIO_REALTIME, 9 };
	struct kinfo_proc me;

	pins_init(2);
	ncpus = sysctl_get_int("hw.ncpu");
	ATF_REQUIRE_EQ(0, sysctl(mib, 3, NULL, &len, NULL, 0));
	len += len / 4 + 64 * sizeof(*kp);
	kp = malloc(len);
	ATF_REQUIRE(kp != NULL);
	ATF_REQUIRE_EQ(0, sysctl(mib, 3, kp, &len, NULL, 0));
	n = len / sizeof(*kp);
	for (i = 0; i < n; i++) {
		struct kinfo_proc *k = &kp[i];

		if ((k->ki_flag & P_SYSTEM) != 0) {
			nsys++;
			if (strcmp(k->ki_comm, "idle") == 0) {
				nidle++;
				ATF_CHECK_EQ(PRI_IDLE, k->ki_pri.pri_class);
				if (k->ki_pri.pri_level < worst_idle)
					worst_idle = k->ki_pri.pri_level;
				ATF_CHECK_MSG(k->ki_pri.pri_level >=
				    PRI_MIN_IDLE, "idle thread at level %d",
				    k->ki_pri.pri_level);
			} else if (strcmp(k->ki_comm, "intr") == 0) {
				nintr++;
				ATF_CHECK_EQ(PRI_ITHD, k->ki_pri.pri_class);
				if (k->ki_pri.pri_native > max_ithd)
					max_ithd = k->ki_pri.pri_native;
				ATF_CHECK_MSG(k->ki_pri.pri_native <
				    PRI_MIN_REALTIME, "interrupt thread %s "
				    "native priority %d", k->ki_tdname,
				    k->ki_pri.pri_native);
			}
			continue;
		}
		nuser++;
		ATF_CHECK_MSG((k->ki_pri.pri_user >= PRI_MIN_REALTIME &&
		    k->ki_pri.pri_user < PRI_MIN_KERN) ||
		    k->ki_pri.pri_user >= PRI_MIN_TIMESHARE,
		    "pid %d (%s): user priority %d is in the interrupt or "
		    "kernel band", (int)k->ki_pid, k->ki_comm,
		    k->ki_pri.pri_user);
	}
	printf("priority_bands_in_kinfo: %d threads: %d system, %d idle "
	    "(worst level %d), %d interrupt (max native %d), %d user\n", n,
	    nsys, nidle, worst_idle, nintr, max_ithd, nuser);
	ATF_CHECK_EQ(ncpus, nidle);
	ATF_CHECK(nintr >= 1 && nuser >= 1);
	free(kp);

	/* control: a realtime process is not in the timeshare band */
	ATF_REQUIRE_EQ(0, rtprio(RTP_SET, 0, &rtp));
	kinfo_of(getpid(), &me);
	ATF_CHECK_MSG(!(me.ki_pri.pri_user >= PRI_MIN_TIMESHARE),
	    "control: a realtime process at user priority %d",
	    me.ki_pri.pri_user);
	rtp.type = RTP_PRIO_NORMAL;
	rtp.prio = 0;
	ATF_REQUIRE_EQ(0, rtprio(RTP_SET, 0, &rtp));
}

static void
read_cmd(const char *cmd, char *buf, size_t len)
{
	FILE *f;
	size_t n;

	f = popen(cmd, "r");
	ATF_REQUIRE_MSG(f != NULL, "popen %s", cmd);
	n = fread(buf, 1, len - 1, f);
	buf[n] = '\0';
	ATF_REQUIRE_MSG(pclose(f) == 0, "%s failed: %s", cmd, buf);
}

ATF_TC(ps_procstat_top_fields);
ATF_TC_HEAD(ps_procstat_top_fields, tc)
{
	atf_tc_set_md_var(tc, "descr", "class: must-keep.  What the "
	    "tools print agrees with the kernel for a process whose "
	    "priority is fixed (SCHED_FIFO, rtprio 12, pinned): ps -o pri "
	    "is pri_level - PUSER, ps -o upr is pri_user - PUSER, "
	    "procstat -t's PRI column is pri_level and its CPU column the "
	    "CPU it runs on, ps -o nice and kinfo agree, %cpu is positive "
	    "for the spinner after a few seconds and below the spinner's "
	    "for a stopped sibling (SIGSTOP, on the same CPU), and top -b lists the spinner.  catches: an "
	    "instance that changes what these fields mean (the scale, "
	    "the CPU, the windowed %cpu).  control: a sleeper pinned to "
	    "the same CPU is measured next to the spinner and must show "
	    "a clearly lower %cpu.");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "timeout", "300");
}
ATF_TC_BODY(ps_procstat_top_fields, tc)
{
	struct kinfo_proc ks, kz;
	char cmd[256], out[4096], *p;
	int s, z, ppri, pupr, pnice, tpri, tcpu;
	double pcpu_s, pcpu_z;

	pins_init(2);
	ATF_REQUIRE_EQ(0, pin_self(ctl_cpu));
	kids_forget();
	s = spawn(spin_pinned, 0);
	z = spawn(spin_pinned, 0);	/* is stopped below: the control */
	/* Make the first one realtime FIFO 12; the other is stopped. */
	{
		struct rtprio rtp = { RTP_PRIO_FIFO, 12 };

		ATF_REQUIRE_EQ(0, rtprio(RTP_SET, kids[s].pid, &rtp));
	}
	kill(kids[z].pid, SIGSTOP);
	nsleep_ms(4000);
	kinfo_of(kids[s].pid, &ks);
	kinfo_of(kids[z].pid, &kz);
	ATF_CHECK_EQ(PRI_FIFO, ks.ki_pri.pri_class);
	ATF_CHECK_EQ(test_cpu, (int)ks.ki_oncpu);

	snprintf(cmd, sizeof(cmd), "ps -o pri= -o upr= -o nice= -p %d",
	    (int)kids[s].pid);
	read_cmd(cmd, out, sizeof(out));
	ATF_REQUIRE_EQ(3, sscanf(out, "%d %d %d", &ppri, &pupr, &pnice));
	printf("ps_procstat_top_fields: ps pri/upr/nice = %d/%d/%d; kinfo "
	    "level %d user %d nice %d\n", ppri, pupr, pnice,
	    ks.ki_pri.pri_level, ks.ki_pri.pri_user, ks.ki_nice);
	ATF_CHECK_EQ(ks.ki_pri.pri_level - PUSER, ppri);
	ATF_CHECK_EQ(ks.ki_pri.pri_user - PUSER, pupr);
	ATF_CHECK_EQ(PRI_MIN_REALTIME + 12 - PUSER, pupr);
	ATF_CHECK_EQ((int)ks.ki_nice, pnice);

	snprintf(cmd, sizeof(cmd), "procstat -t %d", (int)kids[s].pid);
	read_cmd(cmd, out, sizeof(out));
	/* header, then: PID TID COMM TDNAME CPU PRI STATE WCHAN */
	p = strchr(out, '\n');
	ATF_REQUIRE(p != NULL);
	{
		int pid, tid;
		char comm[64], tdn[64], st[32];

		ATF_REQUIRE_EQ(7, sscanf(p + 1, "%d %d %63s %63s %d %d %31s",
		    &pid, &tid, comm, tdn, &tcpu, &tpri, st));
	}
	printf("ps_procstat_top_fields: procstat -t CPU %d PRI %d\n", tcpu,
	    tpri);
	ATF_CHECK_EQ(test_cpu, tcpu);
	ATF_CHECK_EQ(ks.ki_pri.pri_level, tpri);

	pcpu_s = (double)ks.ki_pctcpu / 2048.0 * 100.0;
	pcpu_z = (double)kz.ki_pctcpu / 2048.0 * 100.0;
	snprintf(cmd, sizeof(cmd), "ps -o pcpu= -p %d", (int)kids[s].pid);
	read_cmd(cmd, out, sizeof(out));
	printf("ps_procstat_top_fields: spinner pctcpu %.1f%% (ps %s), "
	    "stopped sibling %.1f%%\n", pcpu_s, out, pcpu_z);
	ATF_CHECK_MSG(pcpu_s > 10.0, "the spinner's %%cpu is %.1f after 4 s",
	    pcpu_s);
	ATF_CHECK_MSG(pcpu_s > pcpu_z + 5.0, "the spinner's %%cpu %.1f is "
	    "not above the stopped sibling's %.1f", pcpu_s, pcpu_z);
	ATF_CHECK(atof(out) > 5.0);

	snprintf(cmd, sizeof(cmd), "top -b -d 1 -s 1 -o cpu 200 | grep -c "
	    "' %d '", (int)kids[s].pid);
	read_cmd(cmd, out, sizeof(out));
	ATF_CHECK_MSG(atoi(out) >= 1, "top -b does not list pid %d",
	    (int)kids[s].pid);
	reap_all();
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, sysctl_shim_surface);
	ATF_TP_ADD_TC(tp, sysctl_ule_knobs);
	ATF_TP_ADD_TC(tp, sched_name_selection);
	ATF_TP_ADD_TC(tp, sched_name_unknown_falls_back);
	ATF_TP_ADD_TC(tp, priority_bands_in_kinfo);
	ATF_TP_ADD_TC(tp, ps_procstat_top_fields);
	return (atf_no_error());
}
