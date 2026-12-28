#
# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c) 2026 Kory Heard
#
# The lifetime of what a state holds (its source node and match rule items,
# and its source nodes) against a packet still in pf_test().
#
# A packet that matched a state holds a reference to the state and no pf
# lock for the rest of pf_test(): pf_counters_inc() walks the state's
# source node items (writing each source node's counters) and match rule
# items.  OpenBSD relies on its NET_LOCK to keep the state purge away
# meanwhile; 5BSD's packet path takes no NET_LOCK, and runs inside the net
# epoch.  A purge (pf_free_state(), pf_src_tree_remove_state()) or a source
# node kill (DIOCKILLSRCNODES: pf_state_rm_src_node(), pf_remove_src_node())
# takes those items off the state's lists and frees them, and the source
# nodes, under PF_LOCK: they must stay allocated until the packet's net
# epoch is over (contrib/openbsd-pf/sys/net/pf.c, pf_ioctl.c, pf_norm.c,
# "5BSD: state epoch").
#
# The cases stop a packet with the packet pause of the test kernel
# (GENERIC-TEST, options PF_TEST_HOOKS; elsewhere they skip
# DEFERRED_TEST_KERNEL_TIER) at debug.pf.test_pause_point 3, inside
# pf_counters_inc()'s walk of a state's list, holding its first item.  A
# pause before the walk proves nothing: the walk then starts from the
# emptied list.  The deciding kernel is GENERIC-TEST (std.debug, so
# QUEUE_MACRO_DEBUG_TRASH): there a remover that used SLIST_REMOVE_* would
# leave the held item's link at -1, and the walk would fault even with the
# memory kept; a kernel that frees at once leaves INVARIANTS' trash.
#
#   srcnode_kill_under_packet  the packet holds the item of its state's
#                              source node ("source-track rule"); pfctl -K
#                              frees the item and the source node at once.
#                              A kernel that frees them at once is caught
#                              when the packet goes on: the item's sn
#                              pointer is INVARIANTS' trash pattern (or,
#                              with DEBUG_MEMGUARD and vm.memguard.desc=
#                              "pfsnitem", the item read faults), and the
#                              counter write through it faults.
#   state_purge_under_packet   the packet holds the item of its state's
#                              match rule; the state is flushed and the
#                              purge frees it, which the case waits for
#                              with DTrace (pf:state:state:free).  A kernel
#                              that frees the item at once faults on ri->r
#                              in the same way ("pfruleitem" for memguard).

. $(atf_get_srcdir)/utils.subr

PAUSE=debug.pf.test_pause
# debug.pf.test_pause_point: in pf_counters_inc(), holding a state's item
STATEITEM=3

pause_present()
{
	sysctl -n ${PAUSE}_wait > /dev/null 2>&1 ||
	    atf_skip "DEFERRED_TEST_KERNEL_TIER: needs the pf packet pause (options PF_TEST_HOOKS, GENERIC-TEST)"
	# A kernel whose pause has no point 3 refuses it.
	sysctl ${PAUSE}_point=${STATEITEM} > /dev/null 2>&1 ||
	    atf_fail "the pf packet pause has no point ${STATEITEM}"
	sysctl ${PAUSE}_point=0 > /dev/null
}

# pause_arm IFNAME PID: the point and the sending process first, the name
# last.
pause_arm()
{
	atf_check -o ignore sysctl ${PAUSE}_point=${STATEITEM} \
	    ${PAUSE}_pid=$2 ${PAUSE}_ifname=$1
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

# gated COMMAND...: start COMMAND in the background, held until "go" is
# written to the fifo "gate".  It is exec'd (and jexec execs its command),
# so ${gated} is the pid of the process that sends.
gated()
{
	mkfifo gate
	( read go < gate; exec "$@" ) > /dev/null 2>&1 &
	gated=$!
}

# One epair, the b half in the jail alcatraz with pf enabled.
setup_jail()
{
	pft_init

	epair=$(vnet_mkepair)
	ifconfig ${epair}a 192.0.2.1/24 up
	vnet_mkjail alcatraz ${epair}b
	# No IPv6 on the jail side: no neighbor discovery or MLD of its own.
	jexec alcatraz ifconfig ${epair}b inet6 ifdisabled
	jexec alcatraz ifconfig ${epair}b 192.0.2.2/24 up
	jexec alcatraz pfctl -e
	pft_set_rules alcatraz "pass"
	# The path works, and the address is resolved before any pause.
	atf_check -s exit:0 -o ignore jexec alcatraz ping -c 1 192.0.2.1
}

# A packet left stopped holds the net epoch: let it go before the
# interfaces are destroyed (a destroy waits for the epoch).
pause_cleanup()
{
	sysctl ${PAUSE}_ifname= > /dev/null 2>&1
	if [ "$(sysctl -n ${PAUSE}_wait 2> /dev/null)" = 1 ]; then
		sysctl ${PAUSE}_release=1 > /dev/null 2>&1
	fi
	sysctl ${PAUSE}_point=0 ${PAUSE}_pid=0 > /dev/null 2>&1
	pft_cleanup
}

# stop_ping: send one echo request from the jail and stop it at the point.
stop_ping()
{
	gated jexec alcatraz ping -c 1 192.0.2.1
	pause_arm ${epair}b ${gated}
	echo go > gate
	pause_wait ${gated}
}

# release_ping: let the stopped packet go on and reap its sender (which may
# wait for a reply the flush no longer lets in).
release_ping()
{
	atf_check -o ignore sysctl ${PAUSE}_release=1
	kill ${gated} 2> /dev/null
	wait ${gated}
}

atf_test_case "srcnode_kill_under_packet" "cleanup"
srcnode_kill_under_packet_head()
{
	atf_set descr 'Kill the source node of the state a packet is counting on, while the packet holds the state item that names it'
	atf_set require.user root
}

srcnode_kill_under_packet_body()
{
	pause_present
	setup_jail

	# The echo request's state is tracked by a source node.
	pft_set_rules alcatraz "pass" \
	    "pass out proto icmp keep state (source-track rule)"
	atf_check -s exit:0 -o ignore jexec alcatraz ping -c 1 192.0.2.1
	atf_check -o match:"192.0.2.2" jexec alcatraz pfctl -s Sources

	stop_ping

	# DIOCKILLSRCNODES takes the item off every state that names the
	# source node, and frees both, while the packet holds the item.
	atf_check -o ignore -e match:"killed 1 src nodes" \
	    jexec alcatraz pfctl -K 192.0.2.2
	atf_check -o not-match:"192.0.2.2" jexec alcatraz pfctl -s Sources
	release_ping

	# pf goes on tracking sources.
	atf_check -s exit:0 -o ignore jexec alcatraz ping -c 1 192.0.2.1
	atf_check -o match:"192.0.2.2" jexec alcatraz pfctl -s Sources
}

srcnode_kill_under_packet_cleanup()
{
	pause_cleanup
}

atf_test_case "state_purge_under_packet" "cleanup"
state_purge_under_packet_head()
{
	atf_set descr 'Flush and purge the state a packet is counting on, while the packet holds the state item of its match rule'
	atf_set require.user root
	atf_set require.progs dtrace
}

state_purge_under_packet_body()
{
	pause_present
	setup_jail
	atf_check -s exit:0 -o ignore -e ignore kldload -n dtrace
	atf_check -s exit:0 -o ignore -e ignore kldload -n sdt

	# The echo request's state carries an item for the match rule.
	pft_set_rules alcatraz "match out proto icmp" "pass"

	stop_ping

	# Flush every state of the jail (in pfctl's ioctl) and wait for the
	# purge to free them.  The purge runs from a timer, so the end is the
	# free probe of every flushed state, not a time.  If they are not
	# freed: each purge run scans at least one state from its cursor on,
	# and the jail's list holds only the flushed states, so a run that
	# starts after the flush returned and more than one run per flushed
	# state (one more for a run that read a state before the flush
	# marked it) mean the purge passed them by.  The command is held on
	# a fifo nobody writes, so dtrace decides when it ends (exit() kills
	# a command it started).
	mkfifo hold
	cat > purge.d <<'EOF'
#pragma D option quiet
/* The flush runs in pfctl's ioctl and the purge in a task, each under
 * CURVNET_SET of the jail's vnet (pf_freebsd.c, openbsd_compat.c): only
 * that vnet's purge runs are counted. */
pf:state:state:remove
/execname == "pfctl"/
{
	jvnet = curthread->td_vnet;
	flushed[arg0] = 1;
	nflushed++;
}

pf:state:state:free
/flushed[arg0]/
{
	flushed[arg0] = 0;
	nfreed++;
}

/* A flush runs under PF_LOCK, as the purge does: no free comes between
 * its removes. */
pf:state:state:free
/nflushed > 0 && nfreed == nflushed/
{
	printf("FREED %d\n", nfreed);
	exit(0);
}

syscall::ioctl:return
/execname == "pfctl" && nflushed > 0 && !flushdone/
{
	flushdone = 1;
}

syscall::ioctl:return
/execname == "pfctl" && nflushed > 0 && nfreed == nflushed/
{
	printf("FREED %d\n", nfreed);
	exit(0);
}

pf:state:purge:run
/flushdone && curthread->td_vnet == jvnet/
{
	runs++;
}

pf:state:purge:run
/flushdone && curthread->td_vnet == jvnet && runs > nflushed + 1/
{
	printf("NOT_FREED %d of %d after %d purge runs\n", nfreed, nflushed,
	    runs - 1);
	exit(0);
}
EOF
	# dtrace -c splits its command at spaces: a script.
	printf '#!/bin/sh\njexec alcatraz pfctl -F states\nread x < hold\n' \
	    > flush.sh
	chmod +x flush.sh
	atf_check -s exit:0 -o ignore -e ignore dtrace -o purge.trace \
	    -s purge.d -c ./flush.sh
	cat purge.trace
	grep -q '^FREED [1-9]' purge.trace ||
	    atf_fail "the flushed states were not freed: $(cat purge.trace)"
	release_ping

	# pf goes on creating states with match rule items.
	atf_check -s exit:0 -o ignore jexec alcatraz ping -c 1 192.0.2.1
	atf_check -o match:"192.0.2.1" jexec alcatraz pfctl -s states
}

state_purge_under_packet_cleanup()
{
	pause_cleanup
}

atf_init_test_cases()
{
	atf_add_test_case "srcnode_kill_under_packet"
	atf_add_test_case "state_purge_under_packet"
}
