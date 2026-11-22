# SPDX-License-Identifier: BSD-2-Clause
# Parameter/lifecycle checks only; these do not qualify scheduler fairness.
weight_setup()
{
	[ "$(sysctl -n security.jail.jailed)" = 0 ] ||
	    atf_skip 'requires host jail ownership'
	sysctl -n security.jail.param.sched.weight >/dev/null 2>&1 ||
	    atf_skip 'kernel lacks SCHED_JAIL_WEIGHTS'
	prefix=kw_$(uuidgen)
	: > weight-jails
}

weight_create()
{
	name=$1
	shift
	if jls -j "$name" jid >/dev/null 2>&1; then
		atf_fail "refusing preexisting jail $name"
	fi
	atf_check -s exit:0 -o save:created-jid \
	    jail -ci name="$name" path=/ persist "$@"
	jid=$(cat created-jid)
	case "$jid" in
	''|*[!0-9]*) atf_fail 'missing created jail identifier' ;;
	esac
	echo "$name $jid" >> weight-jails
}

weight_cleanup()
{
	[ -f weight-jails ] || return 0
	tail -r weight-jails | while read -r name jid; do
		# Enumeration succeeds for an empty jail set. A failed targeted
		# lookup alone cannot distinguish absence from a broken query.
		jls -d jid name > cleanup-jails 2> cleanup-jails-error ||
		    atf_fail 'cannot enumerate jails during owned cleanup'
		current=$(awk -v target="$name" '$2 == target { print $1 }' cleanup-jails)
		[ -n "$current" ] || continue
		[ "$current" = "$jid" ] ||
		    atf_fail "refusing reused jail name $name"
		jail -r "$name" || atf_fail "failed to remove owned jail $name"
	done
}

atf_test_case parameters cleanup
parameters_head()
{
	atf_set descr 'Host can read and update bounded jail CPU weights'
	atf_set require.user root
	atf_set timeout 600
}
parameters_body()
{
	weight_setup
	weight_create "$prefix"
	atf_check -o inline:'1024\n' jls -j "$prefix" sched.weight
	for value in 2 512 262144 1024; do
		atf_check -s exit:0 jail -m name="$prefix" sched.weight=$value
		atf_check -o inline:"$value\n" jls -j "$prefix" sched.weight
	done
}
parameters_cleanup()
{
	weight_cleanup
}

atf_test_case rejected_parameters cleanup
rejected_parameters_head()
{
	atf_set descr 'Invalid weight updates preserve existing controls and failed creation leaves no jail'
	atf_set require.user root
	atf_set timeout 600
}
rejected_parameters_body()
{
	weight_setup
	weight_create "$prefix" sched.weight=512
	for value in 0 1 262145 4294967295; do
		atf_check -s not-exit:0 -e ignore jail -m name="$prefix" sched.weight=$value
		atf_check -o inline:'512\n' jls -j "$prefix" sched.weight
		failed=${prefix}_failed
		if jls -j "$failed" jid >/dev/null 2>&1; then
			atf_fail "refusing preexisting jail $failed"
		fi
		if jail -ci name="$failed" path=/ persist sched.weight=$value \
		    > rejected-jid 2> rejected-error; then
			jid=$(cat rejected-jid)
			case "$jid" in
			''|*[!0-9]*) atf_fail 'invalid create succeeded without identifier' ;;
			esac
			echo "$failed $jid" >> weight-jails
			atf_fail "invalid weight $value created a jail"
		fi
		atf_check -s not-exit:0 -e ignore -o ignore jls -j "$failed" jid
	done
}
rejected_parameters_cleanup()
{
	weight_cleanup
}

atf_test_case hierarchy_lifecycle cleanup
hierarchy_lifecycle_head()
{
	atf_set descr 'Nested weights remain host-owned and teardown allows reuse'
	atf_set require.user root
	atf_set timeout 600
}
hierarchy_lifecycle_body()
{
	weight_setup
	weight_create "$prefix" children.max=2 sched.weight=2048
	weight_create "$prefix.child" sched.weight=512
	atf_check -o inline:'2048\n' jls -j "$prefix" sched.weight
	atf_check -o inline:'512\n' jls -j "$prefix.child" sched.weight
	atf_check -s not-exit:0 -e match:'only the host may set sched.weight' \
	    jexec "$prefix" jail -m name=child sched.weight=1024
	atf_check -o inline:'512\n' jls -j "$prefix.child" sched.weight
	atf_check -s exit:0 jail -r "$prefix.child"
	atf_check -s exit:0 jail -r "$prefix"
	# Repeated successful creation after parent/child teardown must not retain
	# a dangling hierarchy. Eight cycles are a smoke test, not a proof against
	# gradual slot leaks at the 256-group limit.
	for iteration in 1 2 3 4 5 6 7 8; do
		weight_create "$prefix" children.max=2 sched.weight=2048
		weight_create "$prefix.child" sched.weight=2
		atf_check -s exit:0 jail -r "$prefix.child"
		atf_check -s exit:0 jail -r "$prefix"
	done
}
hierarchy_lifecycle_cleanup()
{
	weight_cleanup
}

atf_init_test_cases()
{
	atf_add_test_case parameters
	atf_add_test_case rejected_parameters
	atf_add_test_case hierarchy_lifecycle
}
