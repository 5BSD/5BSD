#!/usr/libexec/atf-sh
#
# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c) 2026 Kory Heard
#
# Observability contract for software attributes (docs/book/src/plane/attributes.md):
# the switchboard anoint-* probes, the shipped share/dtrace/switchboard-anoint
# script, and the bsdinstruments profile clauses that consume them.  The
# mint-domain / mint-deny / mint-anoint probes belonged to the retired
# SVC_OP_MINT_DOMAIN login-principal operation (2026-10-05); they stay
# declared for compatibility but must never fire.  Source greps against
# copies the test package installs beneath srctree/, so no build machine
# source tree is needed.

require_srctree()
{
	SRCTREE="$(atf_get_srcdir)/srctree"
	test -d "${SRCTREE}" ||
	    atf_skip "staged source files (${SRCTREE}) required for contract checks"
}

# The declaration of one probe in a provider .d joined onto one line
# (declarations wrap), so its arity can be pinned by counting commas.
probe_decl()
{
	# $1 = provider file, $2 = probe name (with the double underscore)
	awk -v probe="probe $2(" '
		index($0, probe) { collecting = 1 }
		collecting { printf "%s ", $0 }
		collecting && /;/ { exit }
	' "$1"
}

check_arity()
{
	# $1 = provider file, $2 = probe, $3 = expected argument count
	local decl nargs

	decl=$(probe_decl "$1" "$2")
	test -n "${decl}" || atf_fail "$2 is not declared in $1"
	nargs=$(( $(printf '%s' "${decl}" | tr -cd ',' | wc -c) + 1 ))
	test "${nargs}" -eq "$3" ||
	    atf_fail "$2 declares ${nargs} args, expected $3: ${decl}"
}

atf_test_case probe_contract
probe_contract_head()
{
	atf_set "descr" \
	    "anoint-allow/-deny/-set/-visibility are declared, stubbed, fired at their documented sites, and profiled; the retired mint probes are declared but never fired"
}
probe_contract_body()
{
	local header profile provider src

	require_srctree
	src="${SRCTREE}/usr.sbin/switchboard"
	provider="${src}/switchboard_provider.d"
	header="${src}/switchboard_probes.h"
	profile="${SRCTREE}/cddl/usr.sbin/bsdinstruments/profiles/capability-services.d"

	# Declared, with the documented arity.
	check_arity "${provider}" anoint__deny 3
	check_arity "${provider}" anoint__allow 3
	check_arity "${provider}" anoint__set 4
	check_arity "${provider}" mint__anoint 5
	check_arity "${provider}" anoint__visibility 2
	atf_check -s exit:0 -o ignore grep -F \
	    'probe anoint__allow(const char *name, const char *requester,' \
	    "${provider}"
	atf_check -s exit:0 -o ignore grep -F \
	    'probe anoint__set(const char *label, unsigned int count, int all,' \
	    "${provider}"
	atf_check -s exit:0 -o ignore grep -F \
	    'probe mint__anoint(uid_t uid, unsigned int count, int all,' \
	    "${provider}"
	atf_check -s exit:0 -o ignore grep -F \
	    'probe anoint__visibility(const char *name, uid_t uid);' \
	    "${provider}"

	# The macro header maps each onto DTRACE_PROBEn, and the no-DTrace
	# arm defines every arity used (5 for mint-anoint).
	for macro in 'SWITCHBOARD_PROBE_ANOINT_DENY(name, label, missing)' \
	    'SWITCHBOARD_PROBE_ANOINT_ALLOW(name, requester, nrequires)' \
	    'SWITCHBOARD_PROBE_ANOINT_SET(label, count, all, admin_rights)' \
	    'SWITCHBOARD_PROBE_MINT_ANOINT(uid, count, all, admin_rights, status)' \
	    'SWITCHBOARD_PROBE_ANOINT_VISIBILITY(name, uid)'; do
		atf_check -s exit:0 -o ignore grep -F "#define	${macro}" \
		    "${header}"
	done
	atf_check -s exit:0 -o ignore grep -F \
	    'DTRACE_PROBE3(switchboard, anoint__allow, name, requester, nrequires)' \
	    "${header}"
	atf_check -s exit:0 -o ignore grep -F \
	    'DTRACE_PROBE4(switchboard, anoint__set, label, count, all, admin_rights)' \
	    "${header}"
	atf_check -s exit:0 -o ignore grep -F \
	    'DTRACE_PROBE5(switchboard, mint__anoint, uid, count, all, admin_rights,' \
	    "${header}"
	atf_check -s exit:0 -o ignore grep -F \
	    'DTRACE_PROBE2(switchboard, anoint__visibility, name, uid)' \
	    "${header}"
	atf_check -s exit:0 -o ignore grep -E \
	    '^#define[[:space:]]+DTRACE_PROBE5\(provider, name, arg1, arg2, arg3, arg4, arg5\)' \
	    "${header}"

	# Fired at the documented sites, and only there.
	#  deny: the single refusal function in anoint.c.
	atf_check -o inline:'1\n' sh -c \
	    "grep -c 'SWITCHBOARD_PROBE_ANOINT_DENY(' '${src}/anoint.c'"
	#  allow: the resolve (naming_lookup, gated names only) and the
	#  self-served control names; never the on-demand pre-check.
	atf_check -o inline:'2\n' sh -c \
	    "grep -c 'SWITCHBOARD_PROBE_ANOINT_ALLOW(' '${src}/naming.c'"
	atf_check -s exit:0 -o ignore grep -B1 -F \
	    'SWITCHBOARD_PROBE_ANOINT_ALLOW(name, (requester != NULL ?' \
	    "${src}/naming.c"
	atf_check -s exit:0 -o ignore grep -F 'if (nrequires > 0)' \
	    "${src}/naming.c"
	atf_check -s exit:0 -o ignore grep -F \
	    'SWITCHBOARD_PROBE_ANOINT_ALLOW(name, NAMING_SESSION_LABEL,' \
	    "${src}/naming.c"
	atf_check -s exit:1 -o empty grep -F 'SWITCHBOARD_PROBE_ANOINT_ALLOW' \
	    "${src}/anoint.c"
	atf_check -s exit:1 -o empty grep -F 'SWITCHBOARD_PROBE_ANOINT_ALLOW' \
	    "${src}/on_demand.c"
	#  set: a unit at exec (execute.c).  Since channel S4b no session
	#  channel is minted (domain.c serves lines, whose scope is their
	#  listener's), so domain.c fires it nowhere.
	atf_check -s exit:0 -o ignore grep -F \
	    'SWITCHBOARD_PROBE_ANOINT_SET(m->label, svc->domain.anoint.n,' \
	    "${src}/execute.c"
	atf_check -s exit:1 -o empty grep -F \
	    'SWITCHBOARD_PROBE_ANOINT_SET(' "${src}/domain.c"
	#  mint-domain/-deny/-anoint: SVC_OP_MINT_DOMAIN is retired.  Both
	#  dispatchers refuse it (unit control channel: ENOTSUP; lookup
	#  channel: EPERM), the handler that fired these probes is gone, and
	#  no staged source fires them any more.
	atf_check -s exit:1 -o empty grep -F 'handle_mint_domain' \
	    "${src}/svc_proto.c"
	atf_check -s exit:0 -o ignore sh -c \
	    "awk '/case SVC_OP_MINT_DOMAIN:/ { getline; print; exit }' \
	    '${src}/svc_proto.c' | grep -F 'ENOTSUP'"
	atf_check -s exit:0 -o ignore sh -c \
	    "awk '/if \\(op == SVC_OP_MINT_DOMAIN\\)/,/goto out;/' \
	    '${src}/domain.c' | grep -F 'lookup_channel_reply(lc, request, EPERM'"
	for f in anoint.c domain.c execute.c naming.c on_demand.c \
	    svc_proto.c; do
		atf_check -s exit:1 -o empty grep -E \
		    'SWITCHBOARD_PROBE_MINT_(DOMAIN|DENY|ANOINT)\(' "${src}/${f}"
	done
	#  visibility: the USER-kind gated-name rule in svc_domain_resolves.
	atf_check -s exit:0 -o ignore sh -c \
	    "awk '/^svc_domain_resolves\(/,/^}/' '${src}/domain.c' |
	     grep -F 'SWITCHBOARD_PROBE_ANOINT_VISIBILITY(name, domain->uid);'"

	# The session label is one constant, shared by every site that
	# names a login session as the requester.
	atf_check -s exit:0 -o ignore grep -F \
	    '#define	SVC_SESSION_LABEL		"org.5bsd.user-session"' \
	    "${src}/switchboard.h"
	atf_check -s exit:0 -o ignore grep -F \
	    '#define	NAMING_SESSION_LABEL	SVC_SESSION_LABEL' "${src}/naming.c"
	atf_check -s exit:0 -o ignore grep -F \
	    'requester->manifest.label : SVC_SESSION_LABEL,' \
	    "${src}/on_demand.c"

	# The bsdinstruments profile consumes allow and deny.
	for clause in 'switchboard*:::anoint-allow' \
	    'switchboard*:::anoint-deny' anoint_allow anoint_deny; do
		atf_check -s exit:0 -o ignore grep -F "${clause}" "${profile}"
	done
	atf_check -s exit:0 -o ignore grep -F \
	    '@anoint_deny[copyinstr(arg0), copyinstr(arg1), copyinstr(arg2)]' \
	    "${profile}"
	# ...and no longer consumes the never-firing mint probes.
	atf_check -s exit:1 -o empty grep -F 'switchboard*:::mint-' \
	    "${profile}"

	# One refusal, one AUE_SWITCHBOARD_ANOINT record: the invariant is
	# stated at the refusal function, and the C anoint_test drives it.
	atf_check -s exit:0 -o ignore grep -F 'One refusal, one record.' \
	    "${src}/anoint.c"
	atf_check -s exit:0 -o ignore grep -F \
	    'switchboard_audit(AUE_SWITCHBOARD_ANOINT, uid, EACCES,' \
	    "${src}/anoint.c"
}

atf_test_case anoint_script_shipped
anoint_script_shipped_head()
{
	atf_set "descr" \
	    "share/dtrace/switchboard-anoint is installed and traces every anoint probe"
}
anoint_script_shipped_body()
{
	local makefile script

	require_srctree
	script="${SRCTREE}/share/dtrace/switchboard-anoint"
	makefile="${SRCTREE}/share/dtrace/Makefile"

	test -r "${script}" || atf_fail "missing ${script}"
	atf_check -s exit:0 -o ignore grep -E \
	    '^[[:space:]]+switchboard-anoint[[:space:]]+\\$' "${makefile}"
	atf_check -s exit:0 -o inline:'#!/usr/sbin/dtrace -s\n' head -n 1 \
	    "${script}"
	for probe in anoint-allow anoint-deny anoint-set anoint-visibility; do
		atf_check -s exit:0 -o ignore grep -F \
		    "switchboard*:::${probe}" "${script}"
	done
	# mint-anoint never fires since SVC_OP_MINT_DOMAIN was retired.
	atf_check -s exit:1 -o empty grep -F 'switchboard*:::mint-' "${script}"
	atf_check -s exit:0 -o ignore grep -F 'dtrace:::BEGIN' "${script}"
	atf_check -s exit:0 -o ignore grep -F 'dtrace:::END' "${script}"
	# The deny clause prints the missing names, matching the provider's
	# argument order.
	atf_check -s exit:0 -o ignore grep -F 'missing=%s' "${script}"
	# Every other shipped switchboard script is still listed too (the
	# SCRIPTS list is alphabetical; a drop would be a packaging change).
	for other in switchboard-capabilities switchboard-connections \
	    switchboard-exec-latency; do
		atf_check -s exit:0 -o ignore grep -E \
		    "^[[:space:]]+${other}[[:space:]]+\\\\$" "${makefile}"
	done
}

atf_test_case anoint_script_parses
anoint_script_parses_head()
{
	atf_set "descr" \
	    "dtrace -C -e -s share/dtrace/switchboard-anoint compiles (skips without dtrace)"
	atf_set "timeout" "60"
}
anoint_script_parses_body()
{
	local script zflag

	require_srctree
	script="${SRCTREE}/share/dtrace/switchboard-anoint"
	test -r "${script}" || atf_fail "missing ${script}"
	[ "@MK_DTRACE@" = "yes" ] || atf_skip "built without DTrace"
	command -v dtrace >/dev/null 2>&1 || atf_skip "dtrace(1) not available"
	# -e: compile and exit before enabling anything.  With a live
	# switchboard its probes exist, so -Z is withheld and a clause naming
	# a probe the provider does not define is a compile error.  Without a
	# live switchboard (the plane-off image) no USDT probe is registered
	# and every clause would fail to match, so -Z is the only way to
	# check the script's syntax and actions.
	zflag=-Z
	if dtrace -l -P 'switchboard*' 2>/dev/null | grep -q anoint; then
		zflag=
	fi
	if ! dtrace ${zflag} -C -e -s "${script}" >dtrace.out 2>dtrace.err; then
		if grep -qi 'privileges\|permission denied\|/dev/dtrace' \
		    dtrace.err; then
			atf_skip "dtrace needs privileges: $(head -n 1 dtrace.err)"
		fi
		cat dtrace.err >&2
		atf_fail "switchboard-anoint does not compile"
	fi
	# A broken script (a nonexistent action) is rejected the same way,
	# proving the parse above is a real check and not a no-op.
	sed 's/printf(/no_such_action(/' "${script}" >broken.d
	atf_check -s not-exit:0 -o ignore -e ignore \
	    dtrace ${zflag} -C -e -s broken.d
}

atf_init_test_cases()
{
	atf_add_test_case probe_contract
	atf_add_test_case anoint_script_shipped
	atf_add_test_case anoint_script_parses
}
