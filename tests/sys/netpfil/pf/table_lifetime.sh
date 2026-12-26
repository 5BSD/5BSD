#
# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c) 2026 Kory Heard
#
# A table change against a packet counting on the table.
#
# pf_counters_inc() updates the counters of a rule's tables after
# PF_UNLOCK(): pfr_update_stats() walks the table's radix tree, reads the
# entry it finds and writes the table and entry counters.  OpenBSD holds
# its shared NET_LOCK there, which every table change takes exclusively;
# 5BSD's packet path takes no NET_LOCK.  Every table change runs under
# PF_LOCK, so the packet holds pf_lock for reading around the update
# (contrib/openbsd-pf/sys/net/pf.c, pf_table.c, "5BSD: table lock").
#
# The case stops a packet with the packet pause of the test kernel
# (GENERIC-TEST, options PF_TEST_HOOKS; elsewhere it skips
# DEFERRED_TEST_KERNEL_TIER) at debug.pf.test_pause_point 4, in
# pfr_update_stats() once it has found its entry:
#
#   addr_delete_under_packet  the packet's destination is the only address
#                             of a table with counters; pfctl -T delete
#                             removes the entry and frees it.  The delete
#                             must wait for the packet: DTrace shows its
#                             thread blocking on pf_lock while pf_lock is
#                             held for reading (sched:::off-cpu, td_lockname
#                             "pf_lock", the lock word's reader count),
#                             and it is still running when the packet goes.
#                             A kernel without the read hold lets the
#                             delete finish, which fails the case; let go,
#                             its packet then reads the freed entry
#                             (INVARIANTS' trash pattern as the counter
#                             block pointer, or with DEBUG_MEMGUARD and
#                             vm.memguard.desc="pfrke_plain" the entry
#                             read) and faults.

. $(atf_get_srcdir)/utils.subr

PAUSE=debug.pf.test_pause
# debug.pf.test_pause_point: in pfr_update_stats(), holding a table entry
TABLE=4

pause_present()
{
	sysctl -n ${PAUSE}_wait > /dev/null 2>&1 ||
	    atf_skip "DEFERRED_TEST_KERNEL_TIER: needs the pf packet pause (options PF_TEST_HOOKS, GENERIC-TEST)"
	# A kernel whose pause has no point 4 refuses it.
	sysctl ${PAUSE}_point=${TABLE} > /dev/null 2>&1 ||
	    atf_fail "the pf packet pause has no point ${TABLE}"
	sysctl ${PAUSE}_point=0 > /dev/null
}

# pause_wait SENDER: return once a packet is stopped; fail if SENDER exits
# first without one having reached the point.
pause_wait()
{
	sysctl ${PAUSE}_wait=1 > /dev/null 2>&1 &
	waiter=$!
	pwait -o $1 ${waiter}
	if [ "$(sysctl -n ${PAUSE}_wait)" != 1 ]; then
		kill ${waiter}
		wait ${waiter}
		atf_fail "no packet reached the pause point"
	fi
	wait ${waiter}
}

# gated FIFO COMMAND...: start COMMAND in the background, held until "go"
# is written to FIFO.  It is exec'd (and jexec execs its command), so
# ${gated} is the pid of the process that runs it.
gated()
{
	fifo=$1
	shift
	mkfifo ${fifo}
	( read go < ${fifo}; exec "$@" ) > /dev/null 2>&1 &
	gated=$!
}

# A packet left stopped holds the net epoch and pf_lock: let it go before
# the interfaces are destroyed.
pause_cleanup()
{
	sysctl ${PAUSE}_ifname= > /dev/null 2>&1
	if [ "$(sysctl -n ${PAUSE}_wait 2> /dev/null)" = 1 ]; then
		sysctl ${PAUSE}_release=1 > /dev/null 2>&1
	fi
	sysctl ${PAUSE}_point=0 ${PAUSE}_pid=0 > /dev/null 2>&1
	pft_cleanup
}

atf_test_case "addr_delete_under_packet" "cleanup"
addr_delete_under_packet_head()
{
	atf_set descr 'Delete the table entry a packet is counting on: the delete waits for the packet'
	atf_set require.user root
	atf_set require.progs dtrace
}

addr_delete_under_packet_body()
{
	pause_present
	pft_init
	atf_check -s exit:0 -o ignore -e ignore kldload -n dtrace
	atf_check -s exit:0 -o ignore -e ignore kldload -n sdt

	epair=$(vnet_mkepair)
	ifconfig ${epair}a 192.0.2.1/24 up
	vnet_mkjail alcatraz ${epair}b
	# No IPv6 on the jail side: no neighbor discovery or MLD of its own.
	jexec alcatraz ifconfig ${epair}b inet6 ifdisabled
	jexec alcatraz ifconfig ${epair}b 192.0.2.2/24 up
	jexec alcatraz pfctl -e
	# Every echo request is counted on the entry 192.0.2.1 (no state).
	pft_set_rules alcatraz "table <t> counters { 192.0.2.1 }" "pass" \
	    "pass out to <t> no state"
	atf_check -s exit:0 -o ignore jexec alcatraz ping -c 1 192.0.2.1
	atf_check -o match:"192.0.2.1" jexec alcatraz pfctl -t t -T show

	# Stop an echo request in pfr_update_stats(), holding the entry.
	gated gate jexec alcatraz ping -c 1 192.0.2.1
	pinger=${gated}
	atf_check -o ignore sysctl ${PAUSE}_point=${TABLE} \
	    ${PAUSE}_pid=${pinger} ${PAUSE}_ifname=${epair}b
	echo go > gate
	pause_wait ${pinger}

	# Delete the entry.  DTrace is armed before the delete starts (dtrace
	# -c starts its command after enabling the probes), and ends at the
	# first of: the delete's thread blocking on pf_lock, or the delete
	# exiting.  The command is held on a fifo nobody writes, so dtrace
	# decides when it ends (exit() kills a command it started).
	gated delgate jexec alcatraz pfctl -t t -T delete 192.0.2.1
	deleter=${gated}
	mkfifo hold
	cat > delete.d <<EOF
#pragma D option quiet
/*
 * pf_lock is global: a purge or packet of any vnet holding it for writing
 * also blocks the delete.  Only a block on pf_lock while it is held for
 * reading (RW_LOCK_READ, readers > 0: sys/sys/rwlock.h) counts, which on
 * this quiet guest is the stopped packet's hold.
 */
/* The lock word of what the delete blocks on (its turnstile's lock). */
inline uintptr_t pf_lock_word = ((struct rwlock *)
    curthread->td_blocked->ts_lockobj)->rw_lock;

sched:::off-cpu
/pid == ${deleter} && curthread->td_lockname != NULL &&
    stringof(curthread->td_lockname) == "pf_lock" &&
    curthread->td_blocked != NULL &&
    (pf_lock_word & 1) != 0 && (pf_lock_word >> 5) > 0/
{
	printf("BLOCKED\n");
	exit(0);
}

proc:::exit
/pid == ${deleter}/
{
	printf("EXITED\n");
	exit(0);
}
EOF
	# dtrace -c splits its command at spaces: a script.
	printf '#!/bin/sh\necho go > delgate\nread x < hold\n' > open.sh
	chmod +x open.sh
	atf_check -s exit:0 -o ignore -e ignore dtrace -o delete.trace \
	    -s delete.d -c ./open.sh
	if ! grep -qx BLOCKED delete.trace; then
		atf_fail "the table delete did not wait for the packet counting on its entry: $(cat delete.trace)"
	fi
	# Ordering, not time: the delete is still waiting when the packet goes.
	kill -0 ${deleter} 2> /dev/null ||
	    atf_fail "the table delete finished before the packet was let go"

	# Let the packet go; the delete then runs.
	atf_check -o ignore sysctl ${PAUSE}_release=1
	wait ${deleter} || atf_fail "pfctl -T delete failed"
	kill ${pinger} 2> /dev/null
	wait ${pinger}

	atf_check -o not-match:"192.0.2.1" jexec alcatraz pfctl -t t -T show
	# pf goes on counting on the table.  pfctl reports the add on stderr;
	# "1/1" also says the delete removed the address.
	atf_check -s exit:0 -o ignore -e inline:"1/1 addresses added.\n" \
	    jexec alcatraz pfctl -t t -T add 192.0.2.1
	atf_check -s exit:0 -o ignore jexec alcatraz ping -c 1 192.0.2.1
	atf_check -o match:"Out/Pass:[[:space:]]+\[ Packets: [1-9]" \
	    jexec alcatraz pfctl -t t -T show -v
}

addr_delete_under_packet_cleanup()
{
	pause_cleanup
}

atf_init_test_cases()
{
	atf_add_test_case "addr_delete_under_packet"
}
