# SPDX-License-Identifier: BSD-2-Clause
# Owns only disposable VNET jails; never flushes the host PF state table.
. $(atf_get_srcdir)/../../../common/vnet.subr

load_owned()
{
	printf '%s\n' "match $direction inet proto udp from any to 192.0.2.100 port 5353 rdr-to 192.0.2.2 port 5353 label $1" |
	    atf_check -s exit:0 -o ignore -e ignore jexec "$pfjail" pfctl -a udp-owned -f -
}
load_long_owned()
{
	# Only the selected source matches fillers, so states_cur=1 is exact.
	: > long.rules
	if [ "$1" = long-single ]; then
		printf '%s\n' "match $direction inet proto udp from 192.0.2.1 port 41000 to 192.0.2.100 port 5353 rdr-to 192.0.2.2 port 5353 label old-generation" >> long.rules
	fi
	n=0
	while [ "$n" -lt 256 ]; do
		printf '%s\n' "match $direction inet proto udp from 192.0.2.1 port 41000 to any port 5353 label filler-$n" >> long.rules
		n=$((n+1))
	done
	if [ "$1" = long-ambiguous ]; then
		printf '%s\n' \
		    "match $direction inet proto udp from 192.0.2.1 port 41000 to 192.0.2.100 port 5353 rdr-to 192.0.2.2 port 5353 label old-generation" \
		    "match $direction inet proto udp from 192.0.2.1 port 41000 to 192.0.2.2 port 5353 rdr-to 192.0.2.2 port 5353 label second-owner" >> long.rules
	fi
	atf_check -s exit:0 -o ignore -e ignore jexec "$pfjail" pfctl -a udp-owned -f "$(pwd)/long.rules"
}
capture_owned()
{
	atf_check -s exit:0 -o match:'"captured":true' jexec "$pfjail" "$helper" capture "$1" udp-owned old-generation new-generation 192.0.2.1 41000 192.0.2.100 5353 192.0.2.2 5353
}
await_control_cycle()
{
	previous=$(cat ready)
	i=0
	while [ "$i" -lt 120 ]; do
		kill -0 "$client_pid" 2>/dev/null || atf_fail "client exited; see client.log"
		kill -0 "$server_pid" 2>/dev/null || atf_fail "server exited; see server.log"
		current=$(cat ready)
		[ "$current" != "$previous" ] && return
		sleep 1; i=$((i+1))
	done
	atf_fail "no successful full control cycle within bounded deadline"
}
setup_udp_cond()
{
	direction=${1:-in}
	shape=${2:-single}
	pfjail=udpcdst
	[ "$direction" = out ] && pfjail=udpcsrc
	vnet_init
	kldstat -q -m pf || atf_skip "pf is not loaded"
	helper=$(atf_get_srcdir)/udp_state_cond
	fixture=$(atf_get_srcdir)/udp_state_cond_fixture.py
	e=$(vnet_mkepair)
	vnet_mkjail udpcsrc ${e}a
	vnet_mkjail udpcdst ${e}b
	jexec udpcsrc ifconfig lo0 up
	jexec udpcdst ifconfig lo0 up
	atf_check -s exit:0 jexec udpcsrc ifconfig ${e}a inet 192.0.2.1/24 up
	atf_check -s exit:0 jexec udpcdst ifconfig ${e}b inet 192.0.2.2/24 up
	atf_check -s exit:0 jexec udpcdst ifconfig ${e}b inet 192.0.2.100/32 alias
	atf_check -s exit:0 jexec udpcdst ifconfig ${e}b inet 192.0.2.101/32 alias
	printf '%s\n' 'anchor "udp-owned"' 'anchor "udp-foreign"' 'pass all label old-generation' |
	    atf_check -s exit:0 -o ignore -e ignore jexec "$pfjail" pfctl -f -
	case "$shape" in
	single) load_owned old-generation ;;
	long-single|long-ambiguous) load_long_owned "$shape" ;;
	multiple)
		printf '%s\n' \
		    "match $direction inet proto udp from 192.0.2.1 port 41000 to 192.0.2.100 port 5353 rdr-to 192.0.2.2 port 5353 label old-generation" \
		    "match $direction inet proto udp from 192.0.2.1 port 41000 to 192.0.2.2 port 5353 rdr-to 192.0.2.2 port 5353 label second-owner" |
		    atf_check -s exit:0 -o ignore -e ignore jexec "$pfjail" pfctl -a udp-owned -f - ;;
	pass-rdr)
		printf '%s\n' \
		    "match $direction inet proto udp from 192.0.2.1 port 41000 to 192.0.2.100 port 5353 rdr-to 192.0.2.2 port 5353 label old-generation" \
		    "pass $direction quick inet proto udp from 192.0.2.1 port 41000 to 192.0.2.2 port 5353 rdr-to 192.0.2.2 port 5353 label pass-owner" |
		    atf_check -s exit:0 -o ignore -e ignore jexec "$pfjail" pfctl -a udp-owned -f - ;;
	*) atf_fail "unsupported fixture shape" ;;
	esac
	printf '%s\n' "match $direction inet proto udp from any to 192.0.2.101 port 5353 rdr-to 192.0.2.2 port 5353 label foreign-generation" |
	    atf_check -s exit:0 -o ignore -e ignore jexec "$pfjail" pfctl -a udp-foreign -f -
	atf_check -s exit:0 -o ignore -e ignore jexec "$pfjail" pfctl -e
	jexec udpcdst python3.12 "$fixture" server "$(pwd)/server.ready" >server.log 2>&1 &
	server_pid=$!
	i=0
	while [ "$i" -lt 120 ] && [ ! -f server.ready ]; do
		kill -0 "$server_pid" 2>/dev/null || atf_fail "server exited; see server.log"
		sleep 1; i=$((i+1))
	done
	[ -f server.ready ] || atf_fail "server startup deadline exhausted"
	jexec udpcsrc python3.12 "$fixture" client "$(pwd)/ready" "$(pwd)/stop-selected" >client.log 2>&1 &
	client_pid=$!
	i=0
	while [ "$i" -lt 120 ] && [ ! -f ready ]; do
		kill -0 "$client_pid" 2>/dev/null || atf_fail "client exited; see client.log"
		sleep 1; i=$((i+1))
	done
	[ -f ready ] || atf_fail "client startup deadline exhausted; see logs"
	capture_owned "$(pwd)/before.req"
}

atf_test_case conditional cleanup
conditional_head()
{
	atf_set descr 'Conditional UDP state mutation preserves foreign/control flows and rejects stale ownership/ABI/permissions'
	atf_set timeout 1200
	atf_set require.user root
	atf_set require.progs python3.12
}
conditional_body()
{
	setup_udp_cond
	atf_check -s exit:0 jexec "$pfjail" "$helper" stale "$(pwd)/before.req"
	load_owned new-generation
	capture_owned "$(pwd)/current.req"
	atf_check -s exit:0 -o inline:'matrix PASS\n' jexec "$pfjail" "$helper" matrix "$(pwd)/current.req"
	atf_check -s exit:0 -o inline:'transaction lifetime PASS\n' jexec "$pfjail" "$helper" transactions "$(pwd)/current.req"
	jexec "$pfjail" "$helper" held-fence "$(pwd)/current.req" >held-fence.log 2>&1 &
	held_pid=$!
	i=0
	while [ "$i" -lt 120 ] && [ ! -f current.req.fence-ready ]; do
		kill -0 "$held_pid" 2>/dev/null || atf_fail "held-fence helper exited; see log"
		sleep 1; i=$((i+1))
	done
	[ -f current.req.fence-ready ] || atf_fail "held-fence startup deadline exhausted"
	load_owned new-generation
	touch current.req.fence-go
	wait "$held_pid" || atf_fail "held-fence reload did not invalidate authorization"

	# Keep exact identities for direct backend, unrelated UDP and same-port TCP.
	atf_check -s exit:0 -o ignore jexec "$pfjail" "$helper" capture-tcp "$(pwd)/tcp.req" udp-owned old-generation new-generation 192.0.2.1 42000 192.0.2.100 5353 192.0.2.100 5353
	atf_check -s exit:0 -o ignore jexec "$pfjail" "$helper" capture "$(pwd)/direct.req" udp-owned old-generation new-generation 192.0.2.1 41001 192.0.2.2 5353 192.0.2.2 5353
	atf_check -s exit:0 -o ignore jexec "$pfjail" "$helper" capture "$(pwd)/foreign.req" udp-owned old-generation new-generation 192.0.2.1 41002 192.0.2.101 5353 192.0.2.2 5353
	atf_check -s exit:0 -o inline:'{"result":3,"dry_run":true}\n' jexec "$pfjail" "$helper" check "$(pwd)/direct.req"
	atf_check -s exit:0 -o inline:'{"result":3,"dry_run":true}\n' jexec "$pfjail" "$helper" check "$(pwd)/foreign.req"
	atf_check -s exit:0 -o ignore -e ignore jexec "$pfjail" pfctl -a udp-owned -F rules
	atf_check -s exit:0 jexec "$pfjail" "$helper" no-rules "$(pwd)/current.req"
	load_owned new-generation
	capture_owned "$(pwd)/reuse.req"
	# Retire only selected sender. The acknowledgement is emitted after a
	# complete control cycle that observes the stop file; no delay guess.
	touch stop-selected
	i=0
	while [ "$i" -lt 120 ] && [ ! -f stop-selected.ack ]; do
		kill -0 "$client_pid" 2>/dev/null || atf_fail "client exited; see client.log"
		sleep 1; i=$((i+1))
	done
	[ -f stop-selected.ack ] || atf_fail "selected sender did not stop"
	atf_check -s exit:0 -o inline:'reuse PASS\n' jexec "$pfjail" "$helper" reuse "$(pwd)/reuse.req"
	atf_check -s exit:0 -o ignore jexec "$pfjail" "$helper" inspect "$(pwd)/direct.req"
	atf_check -s exit:0 -o ignore jexec "$pfjail" "$helper" inspect "$(pwd)/foreign.req"
	atf_check -s exit:0 -o ignore jexec "$pfjail" "$helper" inspect "$(pwd)/tcp.req"
	await_control_cycle
}
conditional_cleanup() { vnet_cleanup; }

atf_test_case securelevel cleanup
securelevel_head()
{
	atf_set descr 'New conditional state ioctl remains forbidden at prison securelevel 2'
	atf_set timeout 1200
	atf_set require.user root
	atf_set require.progs python3.12
}
securelevel_body()
{
	setup_udp_cond
	atf_check -s exit:0 -o ignore jexec "$pfjail" sysctl kern.securelevel=2
	atf_check -s exit:0 jexec "$pfjail" "$helper" securelevel "$(pwd)/before.req"
}
securelevel_cleanup() { vnet_cleanup; }

capture_controls()
{
	atf_check -s exit:0 -o ignore jexec "$pfjail" "$helper" capture-tcp "$(pwd)/tcp.req" udp-owned old-generation new-generation 192.0.2.1 42000 192.0.2.100 5353 192.0.2.100 5353
	atf_check -s exit:0 -o ignore jexec "$pfjail" "$helper" capture "$(pwd)/direct.req" udp-owned old-generation new-generation 192.0.2.1 41001 192.0.2.2 5353 192.0.2.2 5353
	atf_check -s exit:0 -o ignore jexec "$pfjail" "$helper" capture "$(pwd)/foreign.req" udp-owned old-generation new-generation 192.0.2.1 41002 192.0.2.101 5353 192.0.2.2 5353
}
check_controls()
{
	for control in tcp direct foreign; do
		atf_check -s exit:0 -o ignore jexec "$pfjail" "$helper" inspect "$(pwd)/$control.req"
	done
	await_control_cycle
}

atf_test_case outbound cleanup
outbound_head()
{
	atf_set descr 'Real outbound-created UDP state supports exact conditional deletion'
	atf_set timeout 1200
	atf_set require.user root
	atf_set require.progs python3.12
}
outbound_body()
{
	setup_udp_cond out
	capture_controls
	atf_check -s exit:0 -o inline:'direction PASS\n' jexec "$pfjail" "$helper" direction-out "$(pwd)/before.req"
	load_owned new-generation
	capture_owned "$(pwd)/out.req"
	atf_check -s exit:0 -o inline:'matrix PASS\n' jexec "$pfjail" "$helper" matrix "$(pwd)/out.req"
	atf_check -s exit:0 -o inline:'{"result":1,"dry_run":false}\n' jexec "$pfjail" "$helper" delete "$(pwd)/out.req"
	check_controls
}
outbound_cleanup() { vnet_cleanup; }

ambiguous_body()
{
	setup_udp_cond in "$1"
	capture_controls
	atf_check -s exit:0 -o inline:'rule evidence PASS\n' jexec "$pfjail" "$helper" rule-evidence udp-owned old-generation match
	if [ "$1" = multiple ]; then
		atf_check -s exit:0 -o inline:'rule evidence PASS\n' jexec "$pfjail" "$helper" rule-evidence udp-owned second-owner match
	else
		atf_check -s exit:0 -o inline:'rule evidence PASS\n' jexec "$pfjail" "$helper" rule-evidence udp-owned pass-owner pass
	fi
	load_owned new-generation
	capture_owned "$(pwd)/ambiguous.req"
	atf_check -s exit:0 -o inline:'{"result":3,"dry_run":true}\n' jexec "$pfjail" "$helper" check "$(pwd)/ambiguous.req"
	atf_check -s exit:0 -o inline:'{"result":3,"dry_run":false}\n' jexec "$pfjail" "$helper" delete "$(pwd)/ambiguous.req"
	atf_check -s exit:0 -o ignore jexec "$pfjail" "$helper" inspect "$(pwd)/ambiguous.req"
	check_controls
}
atf_test_case multiple_rdr cleanup
multiple_rdr_head()
{
	atf_set descr 'Two retained RDR match owners cannot authorize conditional deletion'
	atf_set timeout 1200
	atf_set require.user root
	atf_set require.progs python3.12
}
multiple_rdr_body() { ambiguous_body multiple; }
multiple_rdr_cleanup() { vnet_cleanup; }

atf_test_case pass_rdr cleanup
pass_rdr_head()
{
	atf_set descr 'Pass-rule RDR plus retained match owner is rejected without deletion'
	atf_set timeout 1200
	atf_set require.user root
	atf_set require.progs python3.12
}
pass_rdr_body() { ambiguous_body pass-rdr; }
pass_rdr_cleanup() { vnet_cleanup; }

atf_test_case concurrent cleanup
concurrent_head()
{
	atf_set descr 'Bounded concurrent rule commits, fresh UDP creation and exact deletion preserve control identities'
	atf_set timeout 1200
	atf_set require.user root
	atf_set require.progs python3.12
}
concurrent_body()
{
	setup_udp_cond
	capture_controls
	load_owned new-generation
	capture_owned "$(pwd)/stress.req"
	jexec udpcsrc python3.12 "$fixture" churn "$(pwd)/churn.ready" "$(pwd)/churn.done" >churn.log 2>&1 &
	churn_pid=$!
	i=0
	while [ "$i" -lt 120 ] && [ ! -f churn.ready ]; do
		kill -0 "$churn_pid" 2>/dev/null || atf_fail "creation fixture exited; see churn.log"
		sleep 1; i=$((i+1))
	done
	[ -f churn.ready ] || atf_fail "creation startup deadline exhausted"
	jexec "$pfjail" "$helper" stress "$(pwd)/stress.req" >stress.json 2>stress.stderr &
	stress_pid=$!
	# Same unique generation, successive active versions. An operation racing
	# a commit may return STALE; no particular scheduling order is asserted.
	(
		for round in 1 2 3 4 5 6 7 8; do
			load_owned new-generation || exit 1
			sleep .1
		done
	) >commits.log 2>&1 &
	commit_pid=$!
	wait "$stress_pid" || atf_fail "conditional stress failed; see evidence"
	wait "$commit_pid" || atf_fail "concurrent anchor commit failed"
	wait "$churn_pid" || atf_fail "fresh creation fixture failed; see churn.log"
	[ -f churn.done ] || atf_fail "creation fixture omitted completion evidence"
	check_controls
}
concurrent_cleanup() { vnet_cleanup; }

atf_test_case no_rules cleanup
no_rules_head()
{
	atf_set descr 'Empty-anchor deletion rejects nonempty anchors and preserves unrelated state identities'
	atf_set timeout 1200
	atf_set require.user root
	atf_set require.progs python3.12
}
no_rules_body()
{
	setup_udp_cond
	capture_controls
	atf_check -s exit:0 -o inline:'nonempty anchor preserved\n' jexec "$pfjail" "$helper" no-rules-blocked "$(pwd)/before.req"
	# Acknowledge selected-sender retirement before deletion, so a new packet
	# cannot obscure repeat-ABSENT or recreate an unowned direct mapping.
	touch stop-selected
	i=0
	while [ "$i" -lt 120 ] && [ ! -f stop-selected.ack ]; do
		kill -0 "$client_pid" 2>/dev/null || atf_fail "client exited; see client.log"
		sleep 1; i=$((i+1))
	done
	[ -f stop-selected.ack ] || atf_fail "selected sender did not stop"
	atf_check -s exit:0 -o ignore -e ignore jexec "$pfjail" pfctl -a udp-owned -F rules
	atf_check -s exit:0 -o inline:'no-rules deletion PASS\n' jexec "$pfjail" "$helper" no-rules-delete "$(pwd)/before.req"
	check_controls
}
no_rules_cleanup() { vnet_cleanup; }

long_matches_body()
{
	setup_udp_cond in "long-$1"
	capture_controls
	atf_check -s exit:0 -o inline:'long rule evidence PASS\n' jexec "$pfjail" "$helper" long-rule-evidence udp-owned "$1"
	load_owned new-generation
	capture_owned "$(pwd)/long.req"
	if [ "$1" = ambiguous ]; then
		atf_check -s exit:0 -o inline:'{"result":3,"dry_run":true}\n' jexec "$pfjail" "$helper" check "$(pwd)/long.req"
		atf_check -s exit:0 -o inline:'{"result":3,"dry_run":false}\n' jexec "$pfjail" "$helper" delete "$(pwd)/long.req"
		atf_check -s exit:0 -o ignore jexec "$pfjail" "$helper" inspect "$(pwd)/long.req"
	else
		atf_check -s exit:0 -o inline:'{"result":5,"dry_run":true}\n' jexec "$pfjail" "$helper" check "$(pwd)/long.req"
		atf_check -s exit:0 -o inline:'{"result":1,"dry_run":false}\n' jexec "$pfjail" "$helper" delete "$(pwd)/long.req"
	fi
	check_controls
}
atf_test_case long_ambiguous cleanup
long_ambiguous_head()
{
	atf_set descr 'Two RDR owners plus 256 retained non-RDR matches remain undeletable'
	atf_set timeout 1200
	atf_set require.user root
	atf_set require.progs python3.12
}
long_ambiguous_body() { long_matches_body ambiguous; }
long_ambiguous_cleanup() { vnet_cleanup; }
atf_test_case long_single cleanup
long_single_head()
{
	atf_set descr 'Single RDR owner remains deletable behind 256 retained non-RDR matches'
	atf_set timeout 1200
	atf_set require.user root
	atf_set require.progs python3.12
}
long_single_body() { long_matches_body single; }
long_single_cleanup() { vnet_cleanup; }

atf_test_case imported_ownership cleanup
imported_ownership_head()
{
	atf_set descr 'Imported local-creator UDP state retains exact identity after dryrun and delete ownership rejection'
	atf_set timeout 1200
	atf_set require.user root
	atf_set require.progs python3.12
}
imported_ownership_body()
{
	setup_udp_cond
	capture_controls
	load_owned new-generation
	touch stop-selected
	i=0
	while [ "$i" -lt 120 ] && [ ! -f stop-selected.ack ]; do
		kill -0 "$client_pid" 2>/dev/null || atf_fail "client exited; see client.log"
		sleep 1; i=$((i+1))
	done
	[ -f stop-selected.ack ] || atf_fail "selected sender did not stop"
	atf_check -s exit:0 -o inline:'imported ownership PASS\n' jexec "$pfjail" "$helper" imported-ownership "$(pwd)/before.req"
	check_controls
}
imported_ownership_cleanup() { vnet_cleanup; }

atf_init_test_cases()
{
	atf_add_test_case conditional
	atf_add_test_case securelevel
	atf_add_test_case outbound
	atf_add_test_case multiple_rdr
	atf_add_test_case pass_rdr
	atf_add_test_case concurrent
	atf_add_test_case long_ambiguous
	atf_add_test_case long_single
	atf_add_test_case no_rules
	atf_add_test_case imported_ownership
}
