#
# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
#
# Redistribution and use in source and binary forms, with or without
# modification, are permitted provided that the following conditions
# are met:
# 1. Redistributions of source code must retain the above copyright
#    notice, this list of conditions and the following disclaimer.
# 2. Redistributions in binary form must reproduce the above copyright
#    notice, this list of conditions and the following disclaimer in the
#    documentation and/or other materials provided with the distribution.
#
# THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
# ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
# IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
# ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
# FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
# DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
# OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
# HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
# LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
# OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
# SUCH DAMAGE.
#
# rtsold(8) changes its interfaces from capability mode through interface
# descriptors (ifnet(2)) minted before it enters capability mode
# (network-interface-descriptors.md, Q9 and the rtsold slice).  Since ID3 a
# change by name is refused there with ECAPMODE, so each case fails on a
# rtsold without the descriptors at its first change made in capability
# mode: rtsold logs "Not permitted in capability mode".
#
# Each case runs rtsold -f -D in its own vnet jail and reads rtsold's log
# (stderr, through a FIFO) line by line: every wait ends at a line rtsold
# writes, or at end of file when rtsold exits.  rtsold retries a waiting
# interface on its own timer (rtsol_timer_update()): every second for its
# first DADRETRY (10) tries, then every PROBE_INTERVAL (60 s) (rtsold.c).
# The longest wait, two retries after the back-off in renamed_not_followed,
# is about 130 s, so the cases keep ATF's default timeout of 300 s.

. $(atf_get_srcdir)/../../common/vnet.subr

RTSOLD=/usr/sbin/rtsold
RTS_JAIL=ifdesc_rtsold

rts_init()
{
	vnet_init
	if [ ! -x ${RTSOLD} ]; then
		atf_skip "${RTSOLD} is not installed"
	fi
}

# rts_start jail args...: start rtsold in the jail; its log is read on fd 3.
rts_start()
{
	_jail=$1
	shift
	rm -f rtsold.fifo
	mkfifo rtsold.fifo || atf_fail "mkfifo failed"
	jexec ${_jail} ${RTSOLD} -f -D "$@" 2>rtsold.fifo &
	echo $! > rtsold.pid
	exec 3<rtsold.fifo
}

# rts_line: read one line of rtsold's log into $line; fail at end of file,
# on a change refused in capability mode, and on any other failed interface
# request except ENXIO, which rtsold logs while the interface is away from
# its stack.
rts_line()
{
	if ! IFS= read -r line <&3; then
		atf_fail "rtsold exited; log: $(tr '\n' '|' < rtsold.log)"
	fi
	echo "${line}" >> rtsold.log
	case "${line}" in
	*"Not permitted in capability mode"*)
		atf_fail "refused in capability mode: ${line}"
		;;
	*"ioctl(SIOC"*"Device not configured"*)
		;;
	*"ioctl(SIOC"*)
		atf_fail "interface request failed: ${line}"
		;;
	esac
}

# rts_wait_up ifname: wait until interface_up() succeeds for ifname, that is
# until rtsold has made every change -F asks for and reads the link-local
# address state.
rts_wait_up()
{
	while :; do
		rts_line
		case "${line}" in
		*"$1 is ready"|*"$1 is tentative"|*"$1 is duplicated"|\
		*"cap_llflags_get() failed, anyway I'll try"*)
			return 0
			;;
		esac
	done
}

# rts_wait_glob glob: wait for a line matching glob.
rts_wait_glob()
{
	while :; do
		rts_line
		case "${line}" in
		$1)
			return 0
			;;
		esac
	done
}

rts_flags()
{
	ifconfig -j ${RTS_JAIL} $1 | head -n 1
}

# 5BSD's ifconfig prints the nd6 options line only with -v (af_nd6.c).
rts_nd6()
{
	ifconfig -v -j ${RTS_JAIL} $1 | grep 'nd6 options'
}

rts_require_up()
{
	case "$(rts_flags $1)" in
	*"<UP,"*)
		;;
	*)
		atf_fail "$1 is not up: $(rts_flags $1)"
		;;
	esac
}

rts_require_nd6()
{
	_nd6=$(rts_nd6 $1)
	case "${_nd6}" in
	*IFDISABLED*)
		atf_fail "$1 is IPv6-disabled: ${_nd6}"
		;;
	esac
	case "${_nd6}" in
	*ACCEPT_RTADV*)
		;;
	*)
		atf_fail "$1 does not accept router advertisements: ${_nd6}"
		;;
	esac
}

rts_require_host_down()
{
	case "$(ifconfig $1 | head -n 1)" in
	*"<UP,"*)
		atf_fail "setup: $1 is still up after leaving the jail"
		;;
	esac
}

# rts_mark text: put a line into rtsold's log, after every line rtsold has
# written so far.  The write end is closed again at once, so that the log
# still ends when rtsold exits.
rts_mark()
{
	exec 4>rtsold.fifo
	echo "ifdesc_rtsold_test: $1" >&4
	exec 4>&-
}

rts_cleanup()
{
	if [ -f rtsold.pid ]; then
		kill $(cat rtsold.pid) 2>/dev/null
	fi
	vnet_cleanup
}

# E1, first case: an interface that is down and IPv6-disabled when rtsold
# -F starts.  The start brings it up (before capability mode) and returns;
# the next try clears ND6_IFF_IFDISABLED from capability mode.
atf_test_case "down_ifdisabled_F" "cleanup"
down_ifdisabled_F_head()
{
	atf_set descr 'rtsold -F clears ifdisabled in capability mode on an interface down at start'
	atf_set require.user root
}

down_ifdisabled_F_body()
{
	rts_init
	epair=$(vnet_mkepair)
	vnet_mkjail ${RTS_JAIL} ${epair}a
	ifconfig -j ${RTS_JAIL} ${epair}a inet6 ifdisabled
	ifconfig -j ${RTS_JAIL} ${epair}a down
	case "$(rts_nd6 ${epair}a)" in
	*IFDISABLED*)
		;;
	*)
		atf_fail "setup: ${epair}a is not IPv6-disabled"
		;;
	esac

	rts_start ${RTS_JAIL} -F ${epair}a
	rts_wait_up ${epair}a
	rts_require_up ${epair}a
	rts_require_nd6 ${epair}a

	# The changes went through a descriptor rtsold holds.
	ndesc=$(procstat -f $(cat rtsold.pid) | awk '$4 == "I"' | wc -l | tr -d ' ')
	atf_check_equal 1 ${ndesc}
}

down_ifdisabled_F_cleanup()
{
	rts_cleanup
}

# The interface departs (moved out of the jail's stack, IFAN_DEPARTURE) and
# comes back down: rtsold brings it up again.  No -F: the jail's default
# accept_rtadv keeps the ND6 flags as rtsold needs them, so the only change
# is SIOCSIFFLAGS.
atf_test_case "departed_comes_back" "cleanup"
departed_comes_back_head()
{
	atf_set descr 'rtsold brings up a departed interface that came back, in capability mode'
	atf_set require.user root
}

departed_comes_back_body()
{
	rts_init
	epair=$(vnet_mkepair)
	vnet_mkjail ${RTS_JAIL} ${epair}a
	jexec ${RTS_JAIL} sysctl net.inet6.ip6.accept_rtadv=1 >/dev/null
	ifconfig -j ${RTS_JAIL} ${epair}a inet6 -ifdisabled accept_rtadv up

	rts_start ${RTS_JAIL} ${epair}a
	rts_wait_up ${epair}a

	ifconfig ${epair}a -vnet ${RTS_JAIL}
	rts_wait_glob "*interface ${epair}a removed"
	# The move took it down (if_detach_internal()) and freed its IPv6
	# state: it comes back with the jail's defaults (IPv6 disabled, and
	# accept_rtadv from net.inet6.ip6.accept_rtadv, set to 1 above), so
	# nothing is set on it here.  rtsold cannot reach it
	# while it is in this stack, so the check does not race rtsold.
	rts_require_host_down ${epair}a
	ifconfig ${epair}a vnet ${RTS_JAIL}

	rts_wait_up ${epair}a
	rts_require_up ${epair}a
}

departed_comes_back_cleanup()
{
	rts_cleanup
}

# E1, second case: the interface departs and comes back with accept_rtadv
# cleared and IPv6 disabled while rtsold -F waits for it; rtsold brings it
# up and sets both ND6 flags from capability mode.
atf_test_case "departed_comes_back_F" "cleanup"
departed_comes_back_F_head()
{
	atf_set descr 'rtsold -F restores up, accept_rtadv and -ifdisabled on a departed interface, in capability mode'
	atf_set require.user root
}

departed_comes_back_F_body()
{
	rts_init
	epair=$(vnet_mkepair)
	vnet_mkjail ${RTS_JAIL} ${epair}a
	ifconfig -j ${RTS_JAIL} ${epair}a inet6 -ifdisabled accept_rtadv up

	rts_start ${RTS_JAIL} -F ${epair}a
	rts_wait_up ${epair}a

	ifconfig ${epair}a -vnet ${RTS_JAIL}
	rts_wait_glob "*interface ${epair}a removed"
	# It comes back with the jail's defaults: IPv6 disabled and, with
	# net.inet6.ip6.accept_rtadv at its default 0, accept_rtadv cleared.
	rts_require_host_down ${epair}a
	ifconfig ${epair}a vnet ${RTS_JAIL}

	rts_wait_up ${epair}a
	rts_require_up ${epair}a
	rts_require_nd6 ${epair}a
}

departed_comes_back_F_cleanup()
{
	rts_cleanup
}

# rtsold names its interfaces.  A descriptor follows its interface through a
# rename, so rtsold must not use it once the interface has another name: the
# interface comes back renamed, and rtsold's requests for the old name fail
# by name (ENXIO) instead of bringing the renamed interface up.  Kept
# behaviour: this case passes without the descriptors too.
atf_test_case "renamed_not_followed" "cleanup"
renamed_not_followed_head()
{
	atf_set descr 'rtsold does not change a renamed interface through its descriptor'
	atf_set require.user root
}

renamed_not_followed_body()
{
	rts_init
	epair=$(vnet_mkepair)
	vnet_mkjail ${RTS_JAIL} ${epair}a
	ifconfig -j ${RTS_JAIL} ${epair}a inet6 -ifdisabled accept_rtadv up

	rts_start ${RTS_JAIL} -F ${epair}a
	rts_wait_up ${epair}a

	newname=rtsr${epair#epair}
	ifconfig ${epair}a -vnet ${RTS_JAIL}
	rts_wait_glob "*interface ${epair}a removed"
	ifconfig ${epair}a name ${newname} >/dev/null
	rts_require_host_down ${newname}
	ifconfig ${newname} vnet ${RTS_JAIL}
	sed -i "" "/^${RTS_JAIL}/s/${epair}a/${newname}/" created_jails.lst
	rts_mark "moved back"
	rts_wait_glob "*ifdesc_rtsold_test: moved back"

	# Every ENXIO logged while the interface was away came before the
	# mark.  A try that started before the move back may still log one
	# after it; the second one after the mark comes from a try that saw
	# the renamed interface in the jail.  A rtsold that followed the
	# descriptor would instead bring it up and then read its ND6 flags.
	n=0
	while [ ${n} -lt 2 ]; do
		rts_line
		case "${line}" in
		*"checking if ${epair}a is ready"*)
			atf_fail "the renamed interface was changed: ${line}"
			;;
		*"ioctl(SIOCGIFFLAGS): Device not configured"*)
			n=$((n + 1))
			;;
		esac
	done
	case "$(rts_flags ${newname})" in
	*"<UP,"*)
		atf_fail "the renamed interface was brought up: $(rts_flags ${newname})"
		;;
	esac
}

renamed_not_followed_cleanup()
{
	rts_cleanup
}

atf_init_test_cases()
{
	atf_add_test_case "down_ifdisabled_F"
	atf_add_test_case "departed_comes_back"
	atf_add_test_case "departed_comes_back_F"
	atf_add_test_case "renamed_not_followed"
}
