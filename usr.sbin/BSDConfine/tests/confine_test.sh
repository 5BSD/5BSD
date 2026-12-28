#
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
#
# confine(1) and BSDConfine(8), slices CF2a, CF2b and CF2c
# (confine-and-learning-mode.md section 10; CF2c rev 3.7 handoff).  Every
# case needs the plane on: confine reaches BSDConfine through SwitchBoard,
# which starts it on demand.  Each
# case makes the staging root /var/db/confine a file system of its own
# (a ZFS dataset on a ZFS root, an md(4) UFS otherwise) and removes it,
# with every session, in its cleanup.
#

HELPER=$(atf_get_srcdir)/confine_helper
STAGING=/var/db/confine
CONF=/etc/confine.ucl
TUSER=tests

# --- setup -----------------------------------------------------------------

need_plane()
{
	local out

	# The plane is on when this process has discovery: its own line
	# connects (MAC_CAP_PROCESS_GET).  Since channel S4b that is usually
	# the system route, which INFO does not report as present.
	$HELPER origin | grep -q '^line=ok$' ||
	    atf_skip "DEFERRED_PLANEON_TIER: no discovery line: confine reaches BSDConfine through SwitchBoard"
	out=$(confine list 2>&1) ||
	    atf_fail "confine list: $out; BSDConfine: $(grep BSDConfine /var/log/capability.log 2>/dev/null | tail -3 | tr '\n' ' ')"
}

# "staging_up suid" leaves it set-user-ID capable (a refusal case).
staging_up()
{
	local root pool md setuid=off opt=nosuid
	[ "$1" = suid ] && { setuid=on; opt=rw; }
	root=$(df -T / | awk 'NR == 2 { print $2 }')
	if [ "$root" = zfs ]; then
		pool=$(df / | awk 'NR == 2 { print $1 }' | cut -d/ -f1)
		zfs create -o mountpoint=$STAGING -o setuid=$setuid $pool/cf2a_staging ||
		    atf_fail "zfs create"
		echo "zfs $pool/cf2a_staging" > staging.kind
	else
		md=$(mdconfig -a -t swap -s 2g) || atf_fail "mdconfig"
		newfs -U /dev/$md > /dev/null || atf_fail "newfs"
		mount -o $opt /dev/$md $STAGING || atf_fail "mount staging"
		echo "md $md" > staging.kind
	fi
	chmod 700 $STAGING
}

# Restart the daemon (its unit protects it from signals): SwitchBoard
# stops it, which ends its controllers, and once the unit's cleanup is
# done (SwitchBoard logs "service L: stopped" then) starts it again.
# switchboardctl restart refuses the start while the cleanup is pending.
kill_daemon()
{
	local u=org.5bsd.confine/bsdconfine off
	off=$(stat -f %z /var/log/daemon.log)
	switchboardctl stop $u > /dev/null || atf_fail "switchboardctl stop $u"
	$HELPER waitlog /var/log/daemon.log $off 1 "service $u: stopped" \
	    > /dev/null
	switchboardctl start $u > /dev/null || atf_fail "switchboardctl start $u"
}

set_conf()
{
	[ -e $CONF.cf2a-saved ] || { [ -e $CONF ] && cp -p $CONF $CONF.cf2a-saved || : > $CONF.cf2a-none; }
	# BSDConfine reads it for every request.
	printf '%s\n' "$@" > $CONF
}

common_cleanup()
{
	local s kind arg
	for s in $(confine list 2>/dev/null | awk '$3 == "running" { print $1 }'); do
		confine stop $s 2>/dev/null
	done
	for s in $(confine list 2>/dev/null | awk '{ print $1 }'); do
		confine reject $s 2>/dev/null
	done
	if [ -e $CONF.cf2a-saved ]; then
		mv $CONF.cf2a-saved $CONF
	elif [ -e $CONF.cf2a-none ]; then
		rm -f $CONF $CONF.cf2a-none
	fi
	# Whatever a failed case left under the staging root.
	mount -p | awk -v s=$STAGING '$2 ~ "^" s "/" { print length($2), $2 }' |
	    sort -rn | while read _ m; do umount -f $m; done
	if [ -e staging.kind ]; then
		read kind arg < staging.kind
		case $kind in
		zfs)	zfs destroy -r -f $arg ;;
		md)	umount -f $STAGING; mdconfig -d -u $arg ;;
		esac
	fi
	return 0
}

# Mounts under the staging root (each session's R, its dataset).
staging_mounts()
{
	mount -p | awk -v s=$STAGING '$2 ~ "^" s "/"' | wc -l | tr -d ' '
}

sid_of()	# the session id confine printed on $1 (its stderr)
{
	sed -n 's/^confine: session \([0-9a-f]\{32\}\)$/\1/p' "$1" | head -1
}

# Read lines from descriptor $1 until one matches $2 (grep -E); fail at
# EOF.  The line is left in LINE.
expect_line()
{
	while read -r LINE <&$1; do
		LINE=$(printf "%s" "$LINE" | tr -d '\r')
		# Every line read shows in the case's stderr (a timeout's too).
		printf "read: %s\n" "$LINE" >&2
		printf "%s\n" "$LINE" | grep -Eq "$2" && return 0
	done
	atf_fail "end of output before \"$2\""
}

# Start a held session: its stdin is the FIFO in.$1, held open by fd 6+$1
# (7 for the first session, 8 for the second);
# its stdout the FIFO out.$1, read on fd 5; its stderr a FIFO whose first
# line is the session id, the rest copied to err.$1.  Sets SID and CPID.
held_session()
{
	local n=$1; shift
	mkfifo in.$n out.$n errf.$n
	# The FIFOs other sessions hold stay out of this one.
	confine -- "$@" < in.$n > out.$n 2> errf.$n 5<&- 6<&- 7>&- 8>&- &
	CPID=$!
	eval "exec $((6 + n))> in.$n"
	exec 5< out.$n
	exec 6< errf.$n
	expect_line 6 "^confine: session [0-9a-f]{32}$"
	SID=${LINE#confine: session }
	cat <&6 > err.$n 5<&- 7>&- 8>&- &
	exec 6<&-
}

# The controller's mirror pause point (BSDConfine, test kernels only:
# options DQ_TEST_OPEN, debug.dq.unverified_open): with the FIFOs
# $PAUSE/<sid>.at and .go made, the session's controller stops between
# its walk of a host mount's root and its mount, writes the mount's name
# and its pid to .at, and goes on at a byte on .go.
PAUSE=/var/run/confine-test
need_test_kernel()
{
	sysctl -n debug.dq.unverified_open > /dev/null 2>&1 ||
	    atf_skip "DEFERRED_TEST_KERNEL_TIER: the mirror pause point needs a test kernel"
}
pause_arm()	# sid
{
	mkdir -p $PAUSE
	mkfifo $PAUSE/$1.at $PAUSE/$1.go
}
pause_wait()	# sid: until that session's controller stops; disarms
{
	read PAUSED PAUSED_PID < $PAUSE/$1.at
	rm -f $PAUSE/$1.at
}
pause_go()	# sid
{
	echo go > $PAUSE/$1.go
	rm -f $PAUSE/$1.go
}

# The staging pause point (test kernels, as above): with the FIFOs
# $PAUSE/staging.at and .go made, the next session's controller stops after
# making its ZFS session dataset and before its first header write, writes
# its session id and pid to .at, and goes on at a byte on .go.
need_zfs_staging()
{
	[ "$(df -T / | awk 'NR == 2 { print $2 }')" = zfs ] ||
	    atf_skip "DEFERRED_ZFS_ROOT_TIER: a session dataset needs ZFS staging"
}
# Start "confine -q -- true" (CPID, its status in st.1 when it ends) and
# wait until its controller stops at the staging pause point: SID and
# STAGED_PID.  A confine that ends first writes "exit <status>" to .at, so
# the read ends either way.
staging_paused_session()
{
	mkdir -p $PAUSE
	mkfifo $PAUSE/staging.at $PAUSE/staging.go
	( confine -q -- true > /dev/null 2> err.1; s=$?; echo $s > st.1
	  echo "exit $s" > $PAUSE/staging.at ) &
	CPID=$!
	read SID STAGED_PID < $PAUSE/staging.at
	rm -f $PAUSE/staging.at
	[ "$SID" != exit ] ||
	    atf_fail "confine ended ($STAGED_PID) before the staging pause point: $(cat err.1 | tr '\n' ' ')"
	read _ STAGEDS < staging.kind
	zfs list -H -o name $STAGEDS/$SID > /dev/null ||
	    atf_fail "no session dataset $STAGEDS/$SID at the pause"
	[ -e $STAGING/$SID/session.ucl ] &&
	    atf_fail "a header before the staging pause point"
	return 0
}
# Reject the aborted session SID: its dataset and staging tree go.
reject_staged()
{
	atf_check -o match:"$SID 0 aborted" confine list
	atf_check confine reject $SID
	zfs list -H -o name $STAGEDS/$SID > /dev/null 2>&1 &&
	    atf_fail "the session dataset $STAGEDS/$SID is left"
	[ -e $STAGING/$SID ] && atf_fail "$STAGING/$SID is left"
	return 0
}
staging_cleanup()
{
	rm -f $PAUSE/staging.at $PAUSE/staging.go
	common_cleanup
}

# --- cases -----------------------------------------------------------------

atf_test_case root_session cleanup
root_session_head()
{
	atf_set "descr" "A root session runs the command and returns its status"
	atf_set "require.user" "root"
	atf_set "is.exclusive" "true"
}
root_session_body()
{
	need_plane
	staging_up
	atf_check -o inline:"0\n" confine -q -- id -u
	atf_check -s exit:7 confine -q -- sh -c 'exit 7'
	atf_check -s exit:137 confine -q -- sh -c 'kill -9 $$'
	atf_check -s exit:127 -e match:"No such file" confine -q -- /nonexistent/cmd
	atf_check -o inline:"$(hostname)\n" confine -q -- hostname
	atf_check -s exit:125 -e match:"directory" confine -q -- true < /
	# The session's processes are gone with it; only datasets remain.
	atf_check -o inline:"0\n" -x "jls name | grep -c '^confine_' || true"
}
root_session_cleanup()
{
	common_cleanup
}

atf_test_case stdio_bytes cleanup
stdio_bytes_head()
{
	atf_set "descr" "Passed descriptors are used as they are (H7)"
	atf_set "require.user" "root"
	atf_set "is.exclusive" "true"
}
stdio_bytes_body()
{
	need_plane
	staging_up
	dd if=/dev/random of=in bs=1m count=1 status=none
	cat in | confine -q -- cat > out.pipe || atf_fail "piped stdin"
	atf_check cmp in out.pipe
	confine -q -- cat < in > out.file || atf_fail "file stdin"
	atf_check cmp in out.file
}
stdio_bytes_cleanup()
{
	common_cleanup
}

atf_test_case staging_refused cleanup
staging_refused_head()
{
	atf_set "descr" "A staging root that is not its own file system is refused (Q12)"
	atf_set "require.user" "root"
	atf_set "is.exclusive" "true"
}
staging_refused_body()
{
	need_plane
	mount -p | awk -v s=$STAGING '$2 == s' | grep -q . &&
	    atf_skip "the guest mounts $STAGING already"
	atf_check -s exit:125 -e match:"not a file system of its own" \
	    confine -q -- true
}
staging_refused_cleanup()
{
	common_cleanup
}

atf_test_case refused_callers cleanup
refused_callers_head()
{
	atf_set "descr" "Jailed, no-new-privs and capability-mode callers are refused (5.2.1, CF0-20)"
	atf_set "require.user" "root"
	atf_set "is.exclusive" "true"
}
refused_callers_body()
{
	need_plane
	staging_up
	atf_check -s exit:125 -e match:"no-new-privs" \
	    $HELPER nnp confine -q -- true
	atf_check -o match:"open errno=1 reason=a jailed caller is refused" \
	    $HELPER jailed
	atf_check -o match:"open errno=1 reason=a caller in capability mode is refused" \
	    $HELPER capmode
}
refused_callers_cleanup()
{
	common_cleanup
}

atf_test_case nonroot_admission cleanup
nonroot_admission_head()
{
	atf_set "descr" "Non-root sessions wait for max_sessions_uid (R2-M4)"
	atf_set "require.user" "root"
	atf_set "is.exclusive" "true"
}
nonroot_admission_body()
{
	need_plane
	staging_up
	set_conf ""
	atf_check -s exit:125 \
	    -e match:"non-root sessions are not enabled; set max_sessions_uid in /etc/confine.ucl" \
	    su -m $TUSER -c "confine -q -- true"
	set_conf "max_sessions_uid = 1;"
	atf_check -o inline:"$(id -u $TUSER)\n" \
	    su -m $TUSER -c "confine -q -- id -u"
}
nonroot_admission_cleanup()
{
	common_cleanup
}

atf_test_case credential_order cleanup
credential_order_head()
{
	atf_set "descr" "A non-root session has the caller's ids, groups, class, login, limits and label (R2-M1, TA2)"
	atf_set "require.user" "root"
	atf_set "is.exclusive" "true"
}
credential_order_body()
{
	local probe
	need_plane
	staging_up
	set_conf "max_sessions_uid = 1;"
	cat > /tmp/cf2a_probe.sh <<'EOF'
id -u; id -G; id -p | grep -E "^(uid|groups|class)"; logname
getpmac 2>/dev/null || true
echo --limits--
limits | sed 1d
EOF
	chmod 755 /tmp/cf2a_probe.sh
	# The ids, login and label as the caller has them (su -m keeps the
	# caller's limits, not the class's); the limits the login class sets
	# over them (limits -C), what a session applies (step 7).
	su -m $TUSER -c "sh /tmp/cf2a_probe.sh" | sed '/^--limits--$/q' > host.out 2>&1
	limits -C "$(pw usershow $TUSER | cut -d: -f5 | sed 's/^$/default/')" \
	    sh -c "limits | sed 1d" >> host.out
	su -m $TUSER -c "confine -q -- sh /tmp/cf2a_probe.sh" > session.out 2>&1 ||
	    atf_fail "session: $(cat session.out | tr "\n" " ")"
	atf_check -o file:host.out cat session.out
}
credential_order_cleanup()
{
	rm -f /tmp/cf2a_probe.sh
	common_cleanup
}

atf_test_case class_priority cleanup
class_priority_head()
{
	atf_set "descr" "A login class with priority=-5 gives the session nice -5 (U4, CF0-28)"
	atf_set "require.user" "root"
	atf_set "is.exclusive" "true"
}
class_priority_body()
{
	need_plane
	staging_up
	set_conf "max_sessions_uid = 1;"
	cp -p /etc/login.conf login.conf.saved
	pw usershow $TUSER | cut -d: -f5 > class.saved
	printf 'cf2aprio:\\\n\t:priority=-5:\\\n\t:tc=default:\n' >> /etc/login.conf
	cap_mkdb /etc/login.conf
	pw usermod $TUSER -L cf2aprio
	printf 'ps -o nice= -p $$ | tr -d " "\n' > /tmp/cf2a_nice.sh
	chmod 755 /tmp/cf2a_nice.sh
	atf_check -o inline:"-5\n" su -m $TUSER -c "confine -q -- sh /tmp/cf2a_nice.sh"
}
class_priority_cleanup()
{
	[ -e class.saved ] && pw usermod $TUSER -L "$(cat class.saved)"
	rm -f /tmp/cf2a_nice.sh
	if [ -e login.conf.saved ]; then
		cp -p login.conf.saved /etc/login.conf
		cap_mkdb /etc/login.conf
	fi
	common_cleanup
}

atf_test_case discovery_cleared cleanup
discovery_cleared_head()
{
	atf_set "descr" "Gate CF0-12: the session has no discovery route; its responsible process is the caller (responsibility_set(2))"
	atf_set "require.user" "root"
	atf_set "is.exclusive" "true"
}
discovery_cleared_body()
{
	local pid
	need_plane
	staging_up
	# The control: this process, whose line connects (the system route
	# since channel S4b, or a route installed for it), and whose lookup
	# finds a route.
	$HELPER origin > control.out
	grep -q '^line=ok$' control.out ||
	    atf_fail "control: no discovery line: $(cat control.out | tr "\n" " ")"
	if grep -q '^service_open=-1 errno=2$' control.out; then
		atf_fail "control: service_open has no route: $(cat control.out | tr "\n" " ")"
	fi
	# The session: no route installed and no line (ENOENT), so its lookup
	# finds no route either.
	sh -c 'echo $$ > caller.pid; exec confine -q -- '"$HELPER"' origin' \
	    > session.out || atf_fail "session: $(cat session.out | tr "\n" " ")"
	pid=$(cat caller.pid)
	atf_check -o match:"^present=0$" -o match:"^line errno=2$" \
	    -o match:"^service_open=-1 errno=2$" \
	    -o match:"^responsible_pid=$pid$" cat session.out
}
discovery_cleared_cleanup()
{
	common_cleanup
}

atf_test_case supervised_caller cleanup
supervised_caller_head()
{
	atf_set "descr" "A caller attached to a dq(4) queue (dqpass) is refused" \
	    "at admission, as a no-new-privs caller (exit 125, the reason" \
	    "named), never later at the session's attach (kernel identity R2" \
	    "review 1 M2)"
	atf_set "require.user" "root"
	atf_set "is.exclusive" "true"
}
supervised_caller_body()
{
	local dqpass v pid rc

	need_plane
	dqpass="$(atf_get_srcdir)/../../sys/dq/dqpass"
	[ -x "$dqpass" ] || atf_fail "dqpass is not installed: $dqpass"
	[ -c /dev/dq ] || atf_fail "/dev/dq is missing"
	# Only a test kernel has the knob, and there it must be on.
	if v=$(sysctl -n debug.dq.unverified_open 2>/dev/null) &&
	    [ "$v" != 1 ]; then
		atf_fail "test kernel without test access to dq(4): set" \
		    "debug.dq.unverified_open=\"1\" in LOADER_EXTRA (it reads $v)"
	fi
	staging_up
	# dqpass attaches its child (the caller) to its queue before the
	# child executes, and answers every consultation PASS; its exit
	# status is the caller's.
	rc=0
	"$dqpass" -v -o dqpass.report sh -c \
	    'echo $$ > caller.pid; exec confine -q -- /usr/bin/true' \
	    > session.out 2> dqpass.events || rc=$?
	pid=$(cat caller.pid)
	grep -Eq "^dqpass: pid $pid exec .*confine" dqpass.events ||
	    atf_fail "the caller $pid was not attached"
	[ "$rc" -eq 125 ] ||
	    atf_fail "the attached caller exited $rc, want 125 (refused)"
	grep -q "a caller with no-new-privs (or attached to a supervisor) is refused" \
	    dqpass.events ||
	    atf_fail "the refusal is not admission's: $(grep -v '^dqpass:' dqpass.events | tr '\n' ' ')"
	! grep -q "attach: " dqpass.events ||
	    atf_fail "the session reached its attach"
}
supervised_caller_cleanup()
{
	common_cleanup
	rm -f dqpass.report dqpass.events
}

atf_test_case session_shm cleanup
session_shm_head()
{
	atf_set "descr" "CF0-13 path=R: the session cannot open a host POSIX shm object"
	atf_set "require.user" "root"
	atf_set "is.exclusive" "true"
}
session_shm_body()
{
	need_plane
	staging_up
	posixshmcontrol create -m 600 /cf2a_shm || atf_fail "host shm"
	atf_check -o match:"^shm_open errno=0$" $HELPER shm /cf2a_shm
	atf_check -o match:"^shm_open errno=2$" -o match:"^mq_open errno=2$" \
	    confine -q -- $HELPER shm /cf2a_shm
}
session_shm_cleanup()
{
	posixshmcontrol rm /cf2a_shm 2>/dev/null
	common_cleanup
}

atf_test_case session_dev cleanup
session_dev_head()
{
	atf_set "descr" "The session devfs shows devfsrules_confine's nodes only, also those made later (R2-L7, R3-M2, TA8, R5-M5)"
	atf_set "require.user" "root"
	atf_set "is.exclusive" "true"
}
session_dev_body()
{
	local md
	need_plane
	staging_up
	# The host makes a device while the session runs (TA8: a node made
	# after the session's devfs is mounted is hidden too).
	held_session 1 sh -c 'echo started; read md; ls /dev; echo ---;
	    ls -A /proc; echo ---; test -e /proc/1 && echo proc1;
	    test -e /dev/fd/5 && echo fd5; cat /dev/$md 2>&1; echo end'
	expect_line 5 "^started$"
	md=$(mdconfig -a -t swap -s 1m) || atf_fail "mdconfig"
	echo $md >&7
	exec 7>&-
	cat <&5 > dev.out
	exec 5<&-
	wait $CPID || atf_fail "session: $(cat err.1 | tr "\n" " ")"
	mdconfig -d -u $md
	sed -n '1,/^---$/p' dev.out | grep -v '^---$' | sort > names
	for n in $(cat names); do
		case $n in
		null|zero|random|urandom|crypto|fd|stdin|stdout|stderr|ptmx|pts) ;;
		*) atf_fail "/dev in the session lists $n" ;;
		esac
	done
	grep -qx null names || atf_fail "no /dev/null in the session"
	grep -qx "$md" names && atf_fail "the host's new $md is listed"
	grep -q "/dev/$md: No such file or directory" dev.out ||
	    atf_fail "open(/dev/$md) is not ENOENT: $(cat dev.out | tr "\n" " ")"
	# /proc: the host's empty directory, nothing beneath (rev 3.3).
	atf_check -o inline:"" -x "sed -n '/^---\$/,/^---\$/p' dev.out | grep -v '^---\$' || true"
	atf_check -s exit:1 grep -qx proc1 dev.out
	if [ "$(df -T /dev/fd | awk 'NR == 2 { print $2 }')" = fdescfs ]; then
		atf_check -o inline:"$(head -1 /etc/motd)\n" \
		    confine -q -- sh -c 'exec 5< /etc/motd; head -1 /dev/fd/5'
	else
		atf_check -s exit:1 grep -qx fd5 dev.out
		atf_check -o inline:"0 1 2\n" -x \
		    "confine -q -- ls /dev/fd | tr '\n' ' ' | sed 's/ \$//'; echo"
	fi
}
session_dev_cleanup()
{
	common_cleanup
}

atf_test_case lazy_mirror cleanup
lazy_mirror_head()
{
	atf_set "descr" "A host mount made after the session started is mirrored on first use and its mirror goes at its unmount (D18, 5.3.1)"
	atf_set "require.user" "root"
	atf_set "is.exclusive" "true"
}
lazy_mirror_body()
{
	local md r off
	need_plane
	staging_up
	mkdir -p /mnt/cf2a_x /mnt/cf2a_untouched
	held_session 1 sh -c 'read a; cat /mnt/cf2a_x/hello; read b; cat /mnt/cf2a_x/hello; echo done'
	r=$STAGING/$SID/root
	md=$(mdconfig -a -t swap -s 16m)
	newfs /dev/$md > /dev/null
	mount /dev/$md /mnt/cf2a_x
	echo hello > /mnt/cf2a_x/hello
	echo a >&7
	expect_line 5 "^hello$"
	mount -p | awk -v m=$r/mnt/cf2a_x '$2 == m' | grep -q . ||
	    atf_fail "no mirror of /mnt/cf2a_x at $r/mnt/cf2a_x"
	# R10: while the session holds its mirror, a host forced unmount is
	# EBUSY by default; with vfs.recursive_forced_unmount the kernel
	# unmounts the mirror too, and the controller's EVFILT_FS event drops
	# its record of it.
	atf_check -s not-exit:0 -e match:"busy" umount -f /mnt/cf2a_x
	sysctl -n vfs.recursive_forced_unmount > rfu.saved
	sysctl vfs.recursive_forced_unmount=1 > /dev/null
	off=$(stat -f %z /var/log/capability.log)
	umount -f /mnt/cf2a_x || atf_fail "recursive forced unmount"
	$HELPER waitgone $r/mnt/cf2a_x
	# The controller's EVFILT_FS event drops the mirror and has the
	# overlay ask for that device again (review 1, M3).
	$HELPER waitlog /var/log/capability.log $off 1 \
	    "host mount /mnt/cf2a_x or its mirror is gone" > /dev/null
	# A new host mount there is mirrored afresh on first use.
	mount /dev/$md /mnt/cf2a_x
	echo b >&7
	expect_line 5 "^hello$"
	expect_line 5 "^done$"
	# The session holds its new mirror until it has ended (the seal runs
	# before the teardown unmounts mirrors, and on ZFS it snapshots), so
	# the host's own unmount comes after the session, and then no mirror
	# keeps it busy: confine(1) exits only after the daemon's teardown has
	# unmounted the session's mounts (mount_count pins "none after it
	# ends but its dataset").
	exec 7>&-
	wait $CPID || atf_fail "session: $(cat err.1 | tr "\n" " ")"
	umount /mnt/cf2a_x || atf_fail "host unmount after the session ended"
	mdconfig -d -u $md
}
lazy_mirror_cleanup()
{
	[ -e rfu.saved ] && sysctl vfs.recursive_forced_unmount=$(cat rfu.saved) > /dev/null
	umount -f /mnt/cf2a_x 2>/dev/null
	rmdir /mnt/cf2a_x /mnt/cf2a_untouched 2>/dev/null
	common_cleanup
}

atf_test_case mount_count cleanup
mount_count_head()
{
	atf_set "descr" "CF0-25: each running session holds at most M' + H + P + 3 (+1 on ZFS) mounts; none after it ends but its dataset"
	atf_set "require.user" "root"
	atf_set "is.exclusive" "true"
}
mount_count_body()
{
	local m0 m1 m2 p z h bound sid1 sid2
	need_plane
	staging_up
	m0=$(staging_mounts)
	p=0
	[ "$(df -T /dev/fd | awk 'NR == 2 { print $2 }')" = fdescfs ] && p=1
	z=0
	grep -q '^zfs' staging.kind && z=1
	# A session that touched nothing: M' = 1 (R); H = 1 when the default
	# allowed socket /var/run/log exists (its hsock mount, CF2b).
	h=0
	[ -S /var/run/log ] && h=1
	bound=$((1 + h + p + 3 + z))
	held_session 1 sh -c 'read x'
	sid1=$SID
	m1=$(staging_mounts)
	[ $((m1 - m0)) -le $bound ] ||
	    atf_fail "one session holds $((m1 - m0)) mounts, bound $bound"
	held_session 2 sh -c 'read x'
	sid2=$SID
	m2=$(staging_mounts)
	[ $((m2 - m1)) -le $bound ] ||
	    atf_fail "the second session holds $((m2 - m1)) mounts, bound $bound"
	# Neither session's mounts lie under the other's R.
	mount -p | awk -v r=$STAGING/$sid1/root '$2 ~ "^" r' | grep $sid2 &&
	    atf_fail "a mount of $sid2 under $sid1's R"
	# A host mount neither session touched has no mirror.
	mount -p | grep -q "/root/mnt/cf2a_untouched" && atf_fail "untouched mount mirrored"
	exec 7>&- 8>&-
	wait
	[ $(staging_mounts) -le $((m0 + 2 * z)) ] ||
	    atf_fail "ended sessions left $(( $(staging_mounts) - m0 )) mounts"
}
mount_count_cleanup()
{
	common_cleanup
}

atf_test_case killed_controller cleanup
killed_controller_head()
{
	atf_set "descr" "A killed controller takes its jails and mounts with it; the session is aborted (5.12)"
	atf_set "require.user" "root"
	atf_set "is.exclusive" "true"
}
killed_controller_body()
{
	local cpid st
	need_plane
	staging_up
	held_session 1 sh -c 'read x'
	cpid=$($HELPER ctlpid $SID) || atf_fail "no controller for $SID"
	jls name | grep -q "^confine_$SID\$" || atf_fail "no session jail"
	kill -9 $cpid
	wait $CPID; st=$?
	[ $st -eq 125 ] || atf_fail "confine exited $st"
	atf_check -o match:"$SID 0 aborted" confine list
	jls name | grep -q "^confine_$SID" && atf_fail "a jail is left"
	mount -p | grep -q "$STAGING/$SID/root" && atf_fail "a mount is left"
	# Reject right after the abort (review 4, L6).
	atf_check confine reject $SID
	[ -e $STAGING/$SID ] && atf_fail "$STAGING/$SID is left"
	return 0
}
killed_controller_cleanup()
{
	common_cleanup
}

atf_test_case stop_hung cleanup
stop_hung_head()
{
	atf_set "descr" "confine stop ends a session whose controller is stopped (R5-M6)"
	atf_set "require.user" "root"
	atf_set "is.exclusive" "true"
}
stop_hung_body()
{
	local cpid st
	need_plane
	staging_up
	held_session 1 sh -c 'read x; cat /etc/motd'
	cpid=$($HELPER ctlpid $SID) || atf_fail "no controller for $SID"
	# A hang, by a test hook: the controller answers nothing more.
	kill -STOP $cpid
	echo x >&7
	atf_check confine stop $SID
	wait $CPID; st=$?
	[ $st -eq 125 ] || atf_fail "confine exited $st"
	grep -q "aborted" err.1 || atf_fail "not reported aborted: $(cat err.1 | tr "\n" " ")"
	atf_check -o match:"$SID 0 aborted" confine list
	jls name | grep -q "^confine_$SID" && atf_fail "a jail is left"
	mount -p | grep -q "$STAGING/$SID/root" && atf_fail "a mount is left"
	atf_check confine reject $SID
	[ -e $STAGING/$SID ] && atf_fail "$STAGING/$SID is left"
	return 0
}
stop_hung_cleanup()
{
	common_cleanup
}

atf_test_case daemon_restart cleanup
daemon_restart_head()
{
	atf_set "descr" "A daemon exit aborts its sessions; the next daemon leaves no mount (5.12)"
	atf_set "require.user" "root"
	atf_set "is.exclusive" "true"
}
daemon_restart_body()
{
	local st
	need_plane
	staging_up
	held_session 1 sh -c 'read x'
	kill_daemon
	wait $CPID; st=$?
	[ $st -eq 125 ] || atf_fail "confine exited $st"
	# The next request starts a new daemon, which marks it aborted.
	atf_check -o match:"$SID 0 aborted" confine list
	jls name | grep -q "^confine_$SID" && atf_fail "a jail is left"
	mount -p | grep -q "$STAGING/$SID/root" && atf_fail "a mount is left"
	return 0
}
daemon_restart_cleanup()
{
	common_cleanup
}

atf_test_case dataset_before_header_abort cleanup
dataset_before_header_abort_head()
{
	atf_set "descr" "A controller killed between making the session dataset and its first header write: the session is aborted and reject destroys the dataset (CF2a r4 review 1, L1)"
	atf_set "require.user" "root"
	atf_set "is.exclusive" "true"
}
dataset_before_header_abort_body()
{
	need_plane
	need_test_kernel
	need_zfs_staging
	staging_up
	staging_paused_session
	kill -9 $STAGED_PID
	wait $CPID
	[ "$(cat st.1)" = 125 ] || atf_fail "confine exited $(cat st.1)"
	reject_staged
}
dataset_before_header_abort_cleanup()
{
	staging_cleanup
}

atf_test_case dataset_before_header_recover cleanup
dataset_before_header_recover_head()
{
	atf_set "descr" "A daemon restarted after a controller left a session dataset and no readable header: recovery aborts the session and reject destroys the dataset (CF2a r4 review 1, L1)"
	atf_set "require.user" "root"
	atf_set "is.exclusive" "true"
}
dataset_before_header_recover_body()
{
	local u=org.5bsd.confine/bsdconfine off
	need_plane
	need_test_kernel
	need_zfs_staging
	staging_up
	staging_paused_session
	# kill_daemon, with the header made unreadable while no daemon runs
	# (the stopping daemon may have written one, aborting the session).
	off=$(stat -f %z /var/log/daemon.log)
	switchboardctl stop $u > /dev/null || atf_fail "switchboardctl stop $u"
	$HELPER waitlog /var/log/daemon.log $off 1 "service $u: stopped" \
	    > /dev/null
	echo '{' > $STAGING/$SID/session.ucl
	switchboardctl start $u > /dev/null || atf_fail "switchboardctl start $u"
	wait $CPID
	[ "$(cat st.1)" = 125 ] || atf_fail "confine exited $(cat st.1)"
	reject_staged
}
dataset_before_header_recover_cleanup()
{
	staging_cleanup
}

atf_test_case terminal cleanup
terminal_head()
{
	atf_set "descr" "With a terminal the session has a pty with the caller's size (D20, U5)"
	atf_set "require.user" "root"
	atf_set "is.exclusive" "true"
}
terminal_body()
{
	need_plane
	staging_up
	$HELPER pty confine -q -- sh -c 'tty; stty size; test -c /dev/tty && echo ttyok' \
	    < /dev/null > pty.out
	atf_check -o match:"^/dev/pts/[0-9]+" -o match:"^33 101" \
	    -o match:"^ttyok" -o match:"^EXIT 0$" tr -d '\r' < pty.out
}
terminal_cleanup()
{
	common_cleanup
}

atf_test_case stop_prompt cleanup
stop_prompt_head()
{
	atf_set "descr" "With ECHOCTL on, the second ^C asks to stop a hung session; N then two more ask again; y stops it (R6-1)"
	atf_set "require.user" "root"
	atf_set "is.exclusive" "true"
}
stop_prompt_body()
{
	local sid cpid
	need_plane
	staging_up
	mkfifo kin kout
	$HELPER pty confine -- sh -c 'stty echoctl; echo ready; read x; cat /etc/motd' \
	    < kin > kout &
	exec 8> kin
	exec 9< kout
	# The id, then the session's "ready".
	expect_line 9 "^confine: session "
	sid=${LINE#confine: session }
	expect_line 9 "^ready"
	cpid=$($HELPER ctlpid $sid) || atf_fail "no controller"
	kill -STOP $cpid
	echo go >&8
	printf '^C\n^C\n' >&8
	expect_line 9 "stop the session"
	printf 'N\n^C\n^C\n' >&8
	expect_line 9 "stop the session"
	printf 'y\n' >&8
	exec 8>&-
	expect_line 9 "^EXIT"
	[ "$LINE" = "EXIT 125" ] || atf_fail "$LINE"
	wait
	atf_check -o match:"$sid 0 aborted" confine list
}
stop_prompt_cleanup()
{
	common_cleanup
}

atf_test_case stop_prompt_piped cleanup
stop_prompt_piped_head()
{
	atf_set "descr" "With stdin a pipe, two ^C at the user's terminal (SIGINT to confine) ask to stop (R6-1)"
	atf_set "require.user" "root"
	atf_set "is.exclusive" "true"
}
stop_prompt_piped_body()
{
	local sid cpid
	need_plane
	staging_up
	mkfifo kin kout
	# stdin a character device that is not a terminal: confine execs in
	# place of the shell, so ^C at the terminal signals confine alone.
	$HELPER pty sh -c 'exec confine -- sh -c "echo ready; cat /dev/tty" < /dev/zero' \
	    < kin > kout &
	exec 8> kin
	exec 9< kout
	expect_line 9 "^confine: session "
	sid=${LINE#confine: session }
	expect_line 9 "^ready"
	cpid=$($HELPER ctlpid $sid) || atf_fail "no controller"
	kill -STOP $cpid
	printf '^C\n' >&8
	printf '^C\n' >&8
	expect_line 9 "stop the session"
	printf 'y\n' >&8
	exec 8>&-
	expect_line 9 "^EXIT"
	wait
	atf_check -o match:"$sid 0 aborted" confine list
}
stop_prompt_piped_cleanup()
{
	common_cleanup
}

atf_test_case sender_binding cleanup
sender_binding_head()
{
	atf_set "descr" "The request's token must be its sender as the kernel stamped it: another process's token, and a token naming the sender's own next (set-user-ID) exec, are refused (review 1, H1)"
	atf_set "require.user" "root"
	atf_set "is.exclusive" "true"
}
sender_binding_body()
{
	local p off n hpid
	need_plane
	staging_up
	set_conf "max_sessions_uid = 9;"
	atf_check -o match:"open errno=1 reason=the request's audit token is not its sender's" \
	    $HELPER notsender
	# H1: a non-root caller sends an Open whose token names its own next
	# exec, of a set-user-ID root copy of the helper, and execs it.  The
	# daemon is held, by another Open, in its per-request read of
	# confine.ucl (a FIFO: libucl refuses it once let go) until that exec
	# has happened, so the racing Open is read after it.  The next exec
	# generation is predicted from a probe's; a fork or exec elsewhere in
	# between makes the token name no process, and the attempt is made
	# again.
	cp $HELPER /var/tmp/cf2a_suid
	chown root:wheel /var/tmp/cf2a_suid
	chmod 4755 /var/tmp/cf2a_suid
	confine list | sort > list.before
	mount -p | awk -v m="$(df /var/tmp | awk 'NR == 2 { print $6 }')" \
	    '$2 == m' | grep -q nosuid &&
	    atf_skip "/var/tmp is on a nosuid file system in this guest"
	n=0
	while :; do
		n=$((n + 1))
		cp -p $CONF $CONF.real
		mkfifo $CONF.fifo
		ln -f $CONF.fifo $CONF
		off=$(stat -f %z /var/log/capability.log)
		mkfifo hold.$n race.in.$n race.out.$n
		$HELPER hold > hold.$n 2>&1 &
		hpid=$!
		exec 5< hold.$n
		expect_line 5 "^held$"
		su -m $TUSER -c "exec $HELPER suidrace /var/tmp/cf2a_suid" \
		    < race.in.$n > race.out.$n 2>&1 &
		exec 4> race.in.$n
		exec 3< race.out.$n
		expect_line 3 "^execd pid=[0-9]+ euid=0$"
		p=${LINE#execd pid=}; p=${p% euid=0}
		# Still held: the holding Open has no answer yet.
		ps -p $hpid > /dev/null || atf_fail "the daemon was not held"
		# Later requests read the file; the held one gets the FIFO's
		# end (opened read-write, so this never blocks).
		mv $CONF.real $CONF
		exec 9<> $CONF.fifo
		cat $CONF >&9
		exec 9>&-
		rm -f $CONF.fifo
		expect_line 5 "^answer "
		# The racing Open's verdict: a refusal naming the pid, or a
		# root session.
		$HELPER waitlog /var/log/capability.log $off 1 \
		    "refused pid $p:" " for uid 0: /usr/bin/true" > verdict
		exec 3<&- 4>&- 5<&-
		wait
		grep -q " for uid 0: /usr/bin/true" verdict &&
		    atf_fail "admitted as root: $(cat verdict | tr "\n" " ")"
		grep -q "refused pid $p: the request's audit token is not its sender's" verdict &&
		    break
		grep -q "refused pid $p: the request's audit token names no live process" verdict ||
		    atf_fail "unexpected verdict: $(cat verdict | tr "\n" " ")"
		echo "attempt $n: another fork or exec came between" >&2
	done
	confine list | sort | comm -13 list.before - > list.new
	awk '$2 == 0' list.new | grep -q . &&
	    atf_fail "a root session: $(awk '$2 == 0' list.new | head -1)"
	return 0
}
sender_binding_cleanup()
{
	# The file back first, then a daemon still waiting in its read of
	# the FIFO gets one too.
	[ -e $CONF.real ] && mv $CONF.real $CONF
	if [ -p $CONF.fifo ]; then
		exec 9<> $CONF.fifo
		echo "max_sessions_uid = 9;" >&9
		exec 9>&-
	fi
	rm -f $CONF.fifo
	rm -f /var/tmp/cf2a_suid
	common_cleanup
}

atf_test_case cli_hangup cleanup
cli_hangup_head()
{
	atf_set "descr" "A terminated confine restores its terminal and its session is hung up (5.12, review 1, M1)"
	atf_set "require.user" "root"
	atf_set "is.exclusive" "true"
}
cli_hangup_body()
{
	local sid cli
	need_plane
	staging_up
	mkfifo kin kout
	$HELPER pty confine -- sh -c 'echo ready; read x' < kin > kout &
	exec 8> kin
	exec 9< kout
	expect_line 9 "^CHILD [0-9]+$"
	cli=${LINE#CHILD }
	expect_line 9 "^confine: session "
	sid=${LINE#confine: session }
	expect_line 9 "^ready"
	[ "$(ps -o comm= -p $cli)" = confine ] || atf_fail "$cli is not confine"
	kill -TERM $cli
	expect_line 9 "^EXIT"
	[ "$LINE" = "EXIT 143" ] || atf_fail "$LINE"
	expect_line 9 "^ICANON"
	[ "$LINE" = "ICANON 1" ] || atf_fail "the terminal stays raw: $LINE"
	exec 8>&- 9<&-
	wait
	# The session's shell got SIGHUP: wait(2) status 1.
	atf_check -o match:"^how=0 status=1 reason=" $HELPER wait $sid
}
cli_hangup_cleanup()
{
	common_cleanup
}

atf_test_case ownership cleanup
ownership_head()
{
	atf_set "descr" "Another uid gets ENOENT from Wait, Signal, Stop and Reject on a session it does not own, and list hides it (5.2.1)"
	atf_set "require.user" "root"
	atf_set "is.exclusive" "true"
}
ownership_body()
{
	need_plane
	staging_up
	set_conf "max_sessions_uid = 1;"
	held_session 1 sh -c 'read x; exit 0'
	# Signal first: it answers at once either way (review 2, L8).
	atf_check -o inline:"signal errno=2\n" \
	    su -m $TUSER -c "$HELPER signal $SID 15"
	atf_check -s exit:1 -e match:"stop $SID: No such file or directory" \
	    su -m $TUSER -c "confine stop $SID"
	atf_check -s exit:1 -e match:"reject $SID: No such file or directory" \
	    su -m $TUSER -c "confine reject $SID"
	atf_check -o not-match:"$SID" su -m $TUSER -c "confine list"
	atf_check -o inline:"wait errno=2\n" su -m $TUSER -c "$HELPER wait $SID"
	atf_check -o match:"^$SID 0 running" confine list
	exec 7>&-
	wait $CPID || atf_fail "session: $(cat err.1 | tr "\n" " ")"
	# Ended: still not the other uid's.
	atf_check -s exit:1 -e match:"reject $SID: No such file or directory" \
	    su -m $TUSER -c "confine reject $SID"
	atf_check -o match:"^$SID 0 ended" confine list
}
ownership_cleanup()
{
	common_cleanup
}

atf_test_case session_bounds cleanup
session_bounds_head()
{
	atf_set "descr" "max_sessions_uid and max_sessions count running sessions (5.2.1)"
	atf_set "require.user" "root"
	atf_set "is.exclusive" "true"
}
session_bounds_body()
{
	need_plane
	staging_up
	set_conf "max_sessions_uid = 1;" "max_sessions = 2;"
	mkfifo u.in u.out
	su -m $TUSER -c "exec confine -q -- sh -c 'echo up; read x'" \
	    < u.in > u.out 2>&1 &
	exec 4> u.in
	exec 3< u.out
	expect_line 3 "^up$"
	atf_check -s exit:125 -e match:"max_sessions_uid sessions running" \
	    su -m $TUSER -c "confine -q -- true"
	held_session 1 sh -c 'read x'
	atf_check -s exit:125 -e match:"max_sessions sessions are" \
	    confine -q -- true
	exec 4>&- 3<&- 7>&-
	wait
	# The bounds count running sessions only.
	atf_check -o inline:"$(id -u $TUSER)\n" \
	    su -m $TUSER -c "confine -q -- id -u"
}
session_bounds_cleanup()
{
	common_cleanup
}

atf_test_case allow_lists cleanup
allow_lists_head()
{
	atf_set "descr" "allow_users and allow_groups admit only the users and groups they name (5.2.1)"
	atf_set "require.user" "root"
	atf_set "is.exclusive" "true"
}
allow_lists_body()
{
	need_plane
	staging_up
	set_conf "max_sessions_uid = 1;" "allow_users = [\"nobody\"];"
	atf_check -s exit:125 -e match:"is not in allow_users or allow_groups" \
	    su -m $TUSER -c "confine -q -- true"
	set_conf "max_sessions_uid = 1;" "allow_groups = [\"wheel\"];"
	id -Gn $TUSER | tr ' ' '\n' | grep -qx wheel &&
	    atf_fail "$TUSER is in wheel"
	atf_check -s exit:125 -e match:"is not in allow_users or allow_groups" \
	    su -m $TUSER -c "confine -q -- true"
	set_conf "max_sessions_uid = 1;" "allow_users = [\"$TUSER\"];"
	atf_check -o inline:"$(id -u $TUSER)\n" \
	    su -m $TUSER -c "confine -q -- id -u"
	set_conf "max_sessions_uid = 1;" \
	    "allow_groups = [\"$(id -gn $TUSER)\"];"
	atf_check -o inline:"$(id -u $TUSER)\n" \
	    su -m $TUSER -c "confine -q -- id -u"
}
allow_lists_cleanup()
{
	common_cleanup
}

atf_test_case staging_suid_refused cleanup
staging_suid_refused_head()
{
	atf_set "descr" "A staging root of its own that is not mounted nosuid is refused (Q12)"
	atf_set "require.user" "root"
	atf_set "is.exclusive" "true"
}
staging_suid_refused_body()
{
	need_plane
	staging_up suid
	atf_check -s exit:125 -e match:"is not mounted nosuid" \
	    confine -q -- true
}
staging_suid_refused_cleanup()
{
	common_cleanup
}

atf_test_case reject_deep cleanup
reject_deep_head()
{
	atf_set "descr" "confine reject removes a staging tree deeper than the daemon's descriptor limit (review 1, M6)"
	atf_set "require.user" "root"
	atf_set "is.exclusive" "true"
}
reject_deep_body()
{
	local sid
	need_plane
	staging_up
	confine -- true 2> err.out || atf_fail "session: $(cat err.out | tr "\n" " ")"
	sid=$(sid_of err.out)
	[ -n "$sid" ] || atf_fail "no session id: $(cat err.out | tr "\n" " ")"
	# What a session's index can hold, made directly on the staging
	# file system (upper is the session dataset on ZFS): deeper than the
	# daemon's nofile.
	$HELPER deeptree $STAGING/$sid/meta 5000
	atf_check confine reject $sid
	[ -e $STAGING/$sid ] && atf_fail "$STAGING/$sid is left"
	atf_check -o not-match:"$sid" confine list
}
reject_deep_cleanup()
{
	common_cleanup
}

atf_test_case mirror_stale_name cleanup
mirror_stale_name_head()
{
	atf_set "descr" "A host mount whose recorded name went stale (a renamed parent, a symlink in its place) is never mirrored through that name (review 1, M2)"
	atf_set "require.user" "root"
	atf_set "is.exclusive" "true"
}
mirror_stale_name_body()
{
	local md
	need_plane
	staging_up
	mkdir -p /mnt/cf2a_m/a/mp
	md=$(mdconfig -a -t swap -s 16m) || atf_fail "mdconfig"
	echo $md > m2.md
	newfs /dev/$md > /dev/null
	mount /dev/$md /mnt/cf2a_m/a/mp || atf_fail "mount"
	echo hello > /mnt/cf2a_m/a/mp/file
	# A user who owns the parent renames it and puts a link in its
	# place: the mount's recorded name now leads through the link (here
	# relative, back to the renamed directory), so a walk of the stale
	# name that follows links finds the device, and a mount point walked
	# the same way is wherever the link says.  (An absolute link makes
	# the source and the mount point the same vnode, which nullfs refuses
	# with EDEADLK.)  A mirror is placed only where the recorded name
	# leads without a link: here, nowhere.
	mv /mnt/cf2a_m/a /mnt/cf2a_m/b
	ln -s b /mnt/cf2a_m/a
	mount -p | awk -v s=$STAGING '$3 == "nullfs" && index($2, s "/") != 1' |
	    sort > nullfs.before
	mount -p | awk '$2 == "/mnt/cf2a_m/a/mp"' | grep -q . ||
	    atf_fail "the premise: the mount's name is not stale"
	held_session 1 sh -c 'cat /mnt/cf2a_m/b/mp/file; echo checked; read x'
	expect_line 5 "^checked$"
	# No nullfs appeared outside the staging root.
	mount -p | awk -v s=$STAGING '$3 == "nullfs" && index($2, s "/") != 1' |
	    sort > nullfs.during
	comm -13 nullfs.before nullfs.during > landed
	[ -s landed ] && atf_fail "a mirror landed on the host: $(cat landed | tr "\n" " ")"
	mount -p | awk -v r=$STAGING/$SID/root '$3 == "nullfs" && index($2, r "/mnt/cf2a_m/") == 1' > linked
	[ -s linked ] && atf_fail "a mirror placed through a link: $(cat linked | tr "\n" " ")"
	exec 7>&-
	wait $CPID
	return 0
}
mirror_stale_name_cleanup()
{
	[ -e nullfs.before ] && mount -p |
	    awk -v s=$STAGING '$3 == "nullfs" && index($2, s "/") != 1' |
	    sort | comm -13 nullfs.before - | while read _ m _; do
		umount -f $m
	done
	[ -e m2.md ] && { umount -f /dev/$(cat m2.md); mdconfig -d -u $(cat m2.md); }
	rm -rf /mnt/cf2a_m
	common_cleanup
}

atf_test_case unmount_decoy cleanup
unmount_decoy_head()
{
	atf_set "descr" "A mirror's unmount never follows a host user's link to another host mount (review 2, H1)"
	atf_set "require.user" "root"
	atf_set "is.exclusive" "true"
}
unmount_decoy_body()
{
	local md
	need_plane
	staging_up
	# The decoy: a host mount a user must not be able to have unmounted.
	mkdir -p /var/tmp/cf2a_victim /mnt/cf2a_u/d/cf2a_victim
	mount -t tmpfs tmpfs /var/tmp/cf2a_victim || atf_fail "decoy mount"
	echo decoy > decoy.mounted
	md=$(mdconfig -a -t swap -s 16m) || atf_fail "mdconfig"
	echo $md > m.md
	newfs /dev/$md > /dev/null
	mount /dev/$md /mnt/cf2a_u/d/cf2a_victim || atf_fail "mount"
	echo hello > /mnt/cf2a_u/d/cf2a_victim/f
	held_session 1 sh -c 'cat /mnt/cf2a_u/d/cf2a_victim/f; echo checked; read x; exit 0'
	expect_line 5 "^hello$"
	expect_line 5 "^checked$"
	# The user renames the directory above their mount and links its old
	# name to /var/tmp: the mirror's recorded name now leads, through
	# the link, to the decoy.
	mv /mnt/cf2a_u/d /mnt/cf2a_u/d2
	ln -s /var/tmp /mnt/cf2a_u/d
	exec 7>&-
	wait $CPID || atf_fail "session: $(cat err.1 | tr "\n" " ")"
	mount -p | awk '$2 == "/var/tmp/cf2a_victim"' | grep -q . ||
	    atf_fail "the session's end unmounted the host's /var/tmp/cf2a_victim"
	mount -p | awk -v s=$STAGING '$2 ~ "^" s "/[0-9a-f]+/root/"' > left
	[ -s left ] && atf_fail "mounts left under R: $(cat left | tr "\n" " ")"
	return 0
}
unmount_decoy_cleanup()
{
	[ -e decoy.mounted ] && umount -f /var/tmp/cf2a_victim
	[ -e m.md ] && { umount -f /dev/$(cat m.md); mdconfig -d -u $(cat m.md); }
	rm -rf /mnt/cf2a_u
	rmdir /var/tmp/cf2a_victim 2>/dev/null
	common_cleanup
}

atf_test_case mirror_two_sessions cleanup
mirror_two_sessions_head()
{
	atf_set "descr" "A session paused between its mount table snapshots takes its own new mirror, not another session's (review 2, M2)"
	atf_set "require.user" "root"
	atf_set "is.exclusive" "true"
}
mirror_two_sessions_body()
{
	local md n sid1 sid2 r c
	need_plane
	need_test_kernel
	staging_up
	mkdir -p /mnt/cf2a_t
	for n in 1 2; do
		mkfifo in.$n errf.$n
		confine -- sh -c 'read a; cat /mnt/cf2a_t/f; echo done; read b' \
		    < in.$n > o.$n 2> errf.$n 7>&- 8>&- &
		eval "exec $((6 + n))> in.$n"
		exec 3< errf.$n
		expect_line 3 "^confine: session [0-9a-f]{32}$"
		eval "sid$n=\${LINE#confine: session }"
		cat <&3 > e.$n 7>&- 8>&- &
		exec 3<&-
	done
	md=$(mdconfig -a -t swap -s 16m) || atf_fail "mdconfig"
	echo $md > m.md
	newfs /dev/$md > /dev/null
	mount /dev/$md /mnt/cf2a_t || atf_fail "mount"
	echo hello > /mnt/cf2a_t/f
	# Session 1 stops after reading the mount table, before its mount;
	# session 2 mounts its own mirror meanwhile; then session 1 goes on
	# and must take its own new mirror, not session 2's.
	pause_arm $sid1
	echo go >&7
	pause_wait $sid1
	echo go >&8
	$HELPER waitlog o.2 0 1 done > /dev/null
	pause_go $sid1
	$HELPER waitlog o.1 0 1 done > /dev/null
	for n in 1 2; do
		grep -qx hello o.$n ||
		    atf_fail "session $n did not read the file: $(cat o.$n e.$n | tr "\n" " ")"
	done
	for sid in $sid1 $sid2; do
		r=$STAGING/$sid/root/mnt/cf2a_t
		c=$(mount -p | awk -v r=$r '$2 == r' | wc -l | tr -d ' ')
		[ "$c" = 1 ] || atf_fail "session $sid has $c mirrors of /mnt/cf2a_t: $(mount -p | grep cf2a_t)"
	done
	exec 7>&- 8>&-
	wait
	umount /mnt/cf2a_t
	return 0
}
mirror_two_sessions_cleanup()
{
	rm -rf $PAUSE
	[ -e m.md ] && { umount -f /dev/$(cat m.md); mdconfig -d -u $(cat m.md); }
	rmdir /mnt/cf2a_t 2>/dev/null
	common_cleanup
}

atf_test_case mirror_root_landing cleanup
mirror_root_landing_head()
{
	atf_set "descr" "A mirror whose name resolves to R's root is refused and the session's root stays R (review 3, H1)"
	atf_set "require.user" "root"
	atf_set "is.exclusive" "true"
}
mirror_root_landing_body()
{
	local md st
	need_plane
	need_test_kernel
	staging_up
	mkdir -p /mnt/cf2a_h/d/x /mnt/cf2a_h/t
	md=$(mdconfig -a -t swap -s 16m) || atf_fail "mdconfig"
	echo $md > m.md
	newfs /dev/$md > /dev/null
	mount /dev/$md /mnt/cf2a_h/d/x || atf_fail "mount"
	echo hello > /mnt/cf2a_h/d/x/f
	held_session 1 sh -c 'read a; cat /mnt/cf2a_h/d/x/f; echo after;
	    if test -x /bin/sh; then echo rootok; else echo rootgone; fi'
	pause_arm $SID
	echo go >&7
	pause_wait $SID
	[ "$PAUSED" = /mnt/cf2a_h/d/x ] || atf_fail "paused at $PAUSED"
	# Between the walk and the mount, the name is made to resolve, in
	# the mounter's chroot, to "/": R's own root.
	mv /mnt/cf2a_h/d /mnt/cf2a_h/d.x
	ln -s / /mnt/cf2a_h/t/x
	ln -s /mnt/cf2a_h/t /mnt/cf2a_h/d
	pause_go $SID
	expect_line 5 "^after$"
	expect_line 5 "^root"
	[ "$LINE" = rootok ] || atf_fail "the session's root moved: $LINE"
	exec 7>&-
	wait $CPID; st=$?
	[ $st -eq 0 ] || atf_fail "session exited $st: $(cat err.1 | tr "\n" " ")"
	mount -p | awk -v r=$STAGING/$SID/root '$2 == r' > atR
	[ "$(wc -l < atR | tr -d ' ')" -le 1 ] ||
	    atf_fail "a second mount at R: $(cat atR | tr "\n" " ")"
	return 0
}
mirror_root_landing_cleanup()
{
	rm -rf $PAUSE
	[ -e m.md ] && { umount -f /dev/$(cat m.md); mdconfig -d -u $(cat m.md); }
	rm -rf /mnt/cf2a_h
	common_cleanup
}

atf_test_case mirror_misplaced_ends cleanup
mirror_misplaced_ends_head()
{
	atf_set "descr" "A mirror that lands elsewhere in R, through a link swapped in after the walk, is undone and ends the session (review 2, M1; review 3, H1)"
	atf_set "require.user" "root"
	atf_set "is.exclusive" "true"
}
mirror_misplaced_ends_body()
{
	local md st
	need_plane
	need_test_kernel
	staging_up
	mkdir -p /mnt/cf2a_l/d/x /mnt/cf2a_l/e/x
	md=$(mdconfig -a -t swap -s 16m) || atf_fail "mdconfig"
	echo $md > m.md
	newfs /dev/$md > /dev/null
	mount /dev/$md /mnt/cf2a_l/d/x || atf_fail "mount"
	echo hello > /mnt/cf2a_l/d/x/f
	held_session 1 sh -c 'read a; cat /mnt/cf2a_l/d/x/f; echo after'
	pause_arm $SID
	echo go >&7
	pause_wait $SID
	# A relative link: in the mounter's chroot the name now leads to
	# another directory inside R.
	mv /mnt/cf2a_l/d /mnt/cf2a_l/d.x
	ln -s e /mnt/cf2a_l/d
	pause_go $SID
	exec 7>&-
	wait $CPID; st=$?
	[ $st -eq 125 ] ||
	    atf_fail "the session went on after a misplaced mirror (exit $st): $(cat err.1 | tr "\n" " ")"
	mount -p | awk -v s=$STAGING '$2 ~ "^" s "/[0-9a-f]+/root"' > left
	[ -s left ] && atf_fail "mounts left under R: $(cat left | tr "\n" " ")"
	return 0
}
mirror_misplaced_ends_cleanup()
{
	rm -rf $PAUSE
	[ -e m.md ] && { umount -f /dev/$(cat m.md); mdconfig -d -u $(cat m.md); }
	rm -rf /mnt/cf2a_l
	common_cleanup
}

atf_test_case mirror_stale_later_mount cleanup
mirror_stale_later_mount_head()
{
	atf_set "descr" "The mount a walk of a name meets is mirrored, not a later mount whose recorded name went stale (review 4, L2)"
	atf_set "require.user" "root"
	atf_set "is.exclusive" "true"
}
mirror_stale_later_mount_body()
{
	local v s
	need_plane
	staging_up
	mkdir -p /mnt/cf2a_s/a/b
	v=$(mdconfig -a -t swap -s 16m) || atf_fail "mdconfig"
	s=$(mdconfig -a -t swap -s 16m) || atf_fail "mdconfig"
	echo "$v $s" > m.mds
	newfs /dev/$v > /dev/null
	newfs /dev/$s > /dev/null
	# V at /mnt/cf2a_s/a/b; S mounted later at a new /mnt/cf2a_s/a/b;
	# then the directories are swapped back: V is visible at the name,
	# and S, mounted after it, has the same recorded name, now stale.
	mount /dev/$v /mnt/cf2a_s/a/b || atf_fail "mount V"
	echo visible > /mnt/cf2a_s/a/b/f
	mv /mnt/cf2a_s/a /mnt/cf2a_s/a2
	mkdir -p /mnt/cf2a_s/a/b
	mount /dev/$s /mnt/cf2a_s/a/b || atf_fail "mount S"
	echo stale > /mnt/cf2a_s/a/b/f
	mv /mnt/cf2a_s/a /mnt/cf2a_s/a3
	mv /mnt/cf2a_s/a2 /mnt/cf2a_s/a
	[ "$(cat /mnt/cf2a_s/a/b/f)" = visible ] || atf_fail "the premise"
	atf_check -o inline:"visible\n" confine -q -- cat /mnt/cf2a_s/a/b/f
}
mirror_stale_later_mount_cleanup()
{
	local m
	if [ -e m.mds ]; then
		for m in $(cat m.mds); do
			umount -f /dev/$m 2>/dev/null
			mdconfig -d -u $m
		done
	fi
	rm -rf /mnt/cf2a_s
	common_cleanup
}

# --- slice CF2b: the policy and the allowed sockets -----------------------

CFU=cf2bu	# a user with a home (TUSER "tests" has none)
CFV=cf2bv	# another user, whose home is other_homes for CFU

user_up()	# name [mode of its home]
{
	pw useradd $1 -m -d /home/$1 -s /bin/sh || atf_fail "pw useradd $1"
	echo $1 >> users.made
	[ -n "$2" ] && chmod $2 /home/$1
	return 0
}
users_cleanup()
{
	local u
	[ -e users.made ] && while read u; do pw userdel $u -r; done < users.made
	rm -f users.made
}
# atf_check executes its command, so a session as user U is run as
#	su -m U -c 'exec "$0" "$@"' confine ...
# (su(1) hands the words after the command to the shell as $0, $1, ...).

atf_test_case hidden_secret cleanup
hidden_secret_head()
{
	atf_set "descr" "A caller secret is ENOENT and unlisted, also after its directory is renamed; the end hint names --expose, which lifts it (5.3.7, D6)"
	atf_set "require.user" "root"
	atf_set "is.exclusive" "true"
}
hidden_secret_body()
{
	need_plane
	staging_up
	set_conf "max_sessions_uid = 1;"
	user_up $CFU
	install -d -o $CFU -m 700 /home/$CFU/.ssh
	echo cf2b-secret > /home/$CFU/.ssh/id_ed25519
	echo cf2b-config > /home/$CFU/.ssh/config
	chown $CFU /home/$CFU/.ssh/id_ed25519 /home/$CFU/.ssh/config
	atf_check -s exit:1 -e match:"id_ed25519: No such file or directory" \
	    -e match:"--expose /home/$CFU/.ssh/id_ed25519 \(caller_secrets\)" \
	    su -m $CFU -c 'exec "$0" "$@"' confine -q -- cat /home/$CFU/.ssh/id_ed25519
	atf_check -o inline:"config\n" -e empty \
	    su -m $CFU -c 'exec "$0" "$@"' confine -q -- ls /home/$CFU/.ssh
	# D1: the lower node shows under a new name; its host path decides.
	atf_check -s exit:1 -e match:"No such file or directory" \
	    su -m $CFU -c 'exec "$0" "$@"' confine -q -- sh -c \
	    "mv /home/$CFU/.ssh /home/$CFU/.s2 && cat /home/$CFU/.s2/id_ed25519"
	atf_check -o inline:"cf2b-secret\n" -e empty \
	    su -m $CFU -c 'exec "$0" "$@"' confine -q --expose /home/$CFU/.ssh/id_ed25519 -- \
	    cat /home/$CFU/.ssh/id_ed25519
	# A name the session made at a secret's place is its own.
	atf_check -o inline:"mine\n" su -m $CFU -c 'exec "$0" "$@"' confine -q -- sh -c \
	    "mkdir -p /home/$CFU/.aws && echo mine > /home/$CFU/.aws/c && cat /home/$CFU/.aws/c"
}
hidden_secret_cleanup()
{
	common_cleanup
	users_cleanup
}

atf_test_case hidden_readable_only cleanup
hidden_readable_only_head()
{
	atf_set "descr" "TB3: the credential-dependent classes hide only what the caller could read; other_jails and .confine-sock hide for every credential (5.3.7)"
	atf_set "require.user" "root"
	atf_set "is.exclusive" "true"
}
hidden_readable_only_body()
{
	need_plane
	staging_up
	set_conf "max_sessions_uid = 1;"
	user_up $CFU
	user_up $CFV 755
	echo v > /home/$CFV/f
	mkdir -p /etc/ssl/private && chmod 700 /etc/ssl/private
	# host_secrets the caller cannot read: the kernel's EACCES.
	atf_check -s not-exit:0 -e match:"Permission denied" \
	    su -m $CFU -c 'exec "$0" "$@"' confine -q -- ls /etc/ssl/private
	# ... and hidden from root, who could read it.
	atf_check -s not-exit:0 -e match:"No such file or directory" \
	    confine -q -- ls /etc/ssl/private
	atf_check -o not-match:"^private$" confine -q -- ls /etc/ssl
	# other_homes: hidden when readable, the kernel's answer otherwise.
	atf_check -s exit:1 -e match:"No such file or directory" \
	    su -m $CFU -c 'exec "$0" "$@"' confine -q -- cat /home/$CFV/f
	# Review 1, M2: a search-only home (0711) still lets cf2bu open the
	# readable files under it, so they are hidden too.
	chmod 711 /home/$CFV
	atf_check -s exit:1 -e match:"No such file or directory" \
	    su -m $CFU -c 'exec "$0" "$@"' confine -q -- cat /home/$CFV/f
	chmod 700 /home/$CFV
	atf_check -s exit:1 -e match:"Permission denied" \
	    su -m $CFU -c 'exec "$0" "$@"' confine -q -- cat /home/$CFV/f
	# A system account's home (uid below pw.conf's minuid) stays visible:
	# man's /usr/share/man.
	atf_check -o inline:"ok\n" \
	    su -m $CFU -c 'exec "$0" "$@"' confine -q -- $HELPER stat /usr/share/man
	# /root for another caller: hidden, or the kernel's EACCES (0700).
	atf_check -o match:"^(No such file or directory|Permission denied)$" \
	    -e ignore \
	    su -m $CFU -c 'exec "$0" "$@"' confine -q -- $HELPER stat /root/.profile
	# host_secrets' /root is not applied to root's own session, but
	# caller_secrets still hides root's own secrets there, with the hint.
	install -d -m 700 /root/.ssh
	echo s > /root/.ssh/id_cf2b_home
	echo /root/.ssh/id_cf2b_home >> secrets.made
	atf_check -o inline:"ok\n" confine -q -- $HELPER stat /root
	atf_check -o inline:"No such file or directory\n" \
	    -e match:"--expose /root/.ssh/id_cf2b_home \(caller_secrets\)" \
	    confine -q -- $HELPER stat /root/.ssh/id_cf2b_home
	# other_jails: every credential (rev 3).
	mkdir -p /var/tmp/cf2b_oj && chmod 700 /var/tmp/cf2b_oj
	jail -c name=cf2b_oj path=/var/tmp/cf2b_oj persist || atf_fail "jail"
	echo cf2b_oj > jail.made
	atf_check -o inline:"No such file or directory\n" \
	    -e match:"--expose /var/tmp/cf2b_oj \(other_jails\)" \
	    su -m $CFU -c 'exec "$0" "$@"' confine -q -- $HELPER stat /var/tmp/cf2b_oj
	atf_check -o inline:"No such file or directory\n" \
	    -e match:"--expose /var/tmp/cf2b_oj \(other_jails\)" \
	    confine -q -- $HELPER stat /var/tmp/cf2b_oj
	# Review 1, L6: --expose lifts other_jails for the jail's exact path
	# only, as mirror_include names a jail.
	atf_check -o inline:"No such file or directory\n" \
	    -e match:"--expose /var/tmp/cf2b_oj \(other_jails\)" \
	    confine -q --expose /var/tmp -- $HELPER stat /var/tmp/cf2b_oj
	atf_check -o inline:"ok\n" \
	    confine -q --expose /var/tmp/cf2b_oj -- $HELPER stat /var/tmp/cf2b_oj
	# Review 1, L3: a host_secrets name that is a symbolic link hides its
	# target, the node the view reaches.
	mkdir -p /var/tmp/cf2b_tgt && ln -sfh /var/tmp/cf2b_tgt /var/tmp/cf2b_lnk
	set_conf "max_sessions_uid = 1;" \
	    'hidden { host_secrets = ["/var/tmp/cf2b_lnk"]; }'
	atf_check -o inline:"No such file or directory\n" \
	    -e match:"--expose /var/tmp/cf2b_tgt \(host_secrets\)" \
	    confine -q -- $HELPER stat /var/tmp/cf2b_tgt
	# Review 1, L4: caller_secrets cannot drop the .ssh entries the
	# home exception relies on.
	set_conf "max_sessions_uid = 1;" 'hidden { caller_secrets = [".aws"]; }'
	atf_check -s exit:125 -e match:"must keep" confine -q -- true
}
hidden_readable_only_cleanup()
{
	rm -f /var/tmp/cf2b_lnk
	rmdir /var/tmp/cf2b_tgt 2>/dev/null
	[ -e secrets.made ] && xargs rm -f < secrets.made
	[ -e jail.made ] && jail -r cf2b_oj
	rmdir /var/tmp/cf2b_oj 2>/dev/null
	common_cleanup
	users_cleanup
}

atf_test_case pw_useradd cleanup
pw_useradd_head()
{
	atf_set "descr" "M11: as root, pw useradd works in the session and the host's master.passwd is unchanged"
	atf_set "require.user" "root"
	atf_set "is.exclusive" "true"
}
pw_useradd_body()
{
	local before
	need_plane
	staging_up
	before=$(sha256 -q /etc/master.passwd)
	atf_check -o match:"^cftest:" confine -q -- sh -c \
	    'pw useradd cftest && pw usershow cftest'
	[ "$(sha256 -q /etc/master.passwd)" = "$before" ] ||
	    atf_fail "the host's master.passwd changed"
	pw usershow cftest > /dev/null 2>&1 && atf_fail "cftest on the host"
	return 0
}
pw_useradd_cleanup()
{
	common_cleanup
}

atf_test_case unix_sockets cleanup
unix_sockets_head()
{
	atf_set "descr" "5.5.2: a host socket not allowed is ECONNREFUSED; logger reaches the host syslogd through the allowed /var/run/log"
	atf_set "require.user" "root"
	atf_set "is.exclusive" "true"
}
unix_sockets_body()
{
	local off tag
	need_plane
	staging_up
	mkfifo lin lout
	$HELPER listen /var/run/cf2b.sock < lin > lout &
	exec 9> lin
	exec 8< lout
	read l <&8
	[ "$l" = listening ] || atf_fail "the host socket: $l"
	atf_check -o inline:"ok\n" $HELPER connect /var/run/cf2b.sock
	atf_check -o inline:"Connection refused\n" \
	    confine -q -- $HELPER connect /var/run/cf2b.sock
	if [ -S /var/run/devd.pipe ]; then
		atf_check -o inline:"Connection refused\n" \
		    confine -q -- $HELPER connect /var/run/devd.pipe
	fi
	exec 9>&- 8<&-
	# The allowed socket: a definite answer first (a regression fails
	# here instead of waiting for a line that never comes) ...
	tag=cf2b-logger-$$
	off=$(stat -f %z /var/log/messages)
	atf_check -o inline:"ok\n" confine -q -- $HELPER dsend /var/run/log \
	    "<13>$tag: dsend"
	$HELPER waitlog /var/log/messages $off 1 "$tag: dsend" > /dev/null
	# ... then logger(1) itself, through syslog(3) (it adds its pid to
	# the tag, so the line is found by its message).
	off=$(stat -f %z /var/log/messages)
	atf_check confine -q -- logger -t $tag logger-$tag
	$HELPER waitlog /var/log/messages $off 1 ": logger-$tag" > /dev/null
}
unix_sockets_cleanup()
{
	rm -f /var/run/cf2b.sock
	common_cleanup
}

atf_test_case lower_fd_rules cleanup
lower_fd_rules_head()
{
	atf_set "descr" "D14, D19: a root session's fchmod of an O_RDONLY /etc/passwd is EROFS; its flock of master.passwd does not block the host"
	atf_set "require.user" "root"
	atf_set "is.exclusive" "true"
}
lower_fd_rules_body()
{
	local mode
	need_plane
	staging_up
	mode=$(stat -f %p /etc/passwd)
	atf_check -o inline:"Read-only file system\n" \
	    confine -q -- $HELPER fchmodro /etc/passwd
	[ "$(stat -f %p /etc/passwd)" = "$mode" ] ||
	    atf_fail "the host's /etc/passwd mode changed"
	held_session 1 $HELPER flockhold /etc/master.passwd
	expect_line 5 "^locked$"
	# K1 privlocks: the lock stays on the mirror; the host's is free.
	atf_check -o inline:"ok\n" $HELPER flocktry /etc/master.passwd
	exec 7>&-
	wait $CPID || atf_fail "session: $(cat err.1 | tr "\n" " ")"
}
lower_fd_rules_cleanup()
{
	common_cleanup
}

# The session's hsock mounts (under its R/.confine/hsock).
hsock_mounts()
{
	mount -p | awk -v h=$STAGING/$SID/root/.confine/hsock/ \
	    'index($2, h) == 1 { print substr($2, length(h) + 1) }'
}

atf_test_case hsock_layout cleanup
hsock_layout_head()
{
	atf_set "descr" "TB2, TB4, TA9: hsock names are 128-bit random; a link directory holds only the allowed socket; a raced bind to / or /.confine is EROFS"
	atf_set "require.user" "root"
	atf_set "is.exclusive" "true"
}
hsock_layout_body()
{
	local h j m
	need_plane
	staging_up
	[ -S /var/run/log ] || atf_skip "DEFERRED_GUEST_SETUP: no /var/run/log"
	held_session 1 sh -c 'read x'
	h=$(hsock_mounts)
	[ $(echo "$h" | wc -l) -eq 1 ] || atf_fail "hsock mounts: $h"
	echo "$h" | grep -Eq '^[0-9a-f]{32}$' || atf_fail "hsock name $h"
	atf_check -o inline:"log\n" ls $STAGING/$SID/root/.confine/hsock/$h
	# A REAL walk from R (the jail's own view) of a sibling of log.
	j=confine_$SID
	atf_check -o inline:"No such file or directory\n" \
	    jexec $j $HELPER stat /.confine/hsock/$h/devd.pipe
	atf_check -o inline:"ok\n" jexec $j $HELPER stat /.confine/hsock/$h/log
	# TA9: a socket race that resolves to / or /.confine.
	atf_check -o inline:"Read-only file system\n" \
	    jexec $j $HELPER bind /cf2b.sock
	atf_check -o inline:"Read-only file system\n" \
	    jexec $j $HELPER bind /.confine/cf2b.sock
	# The link directory is on the socket's file system, root 0711.
	m=$(df /var/run | awk 'NR == 2 { print $NF }')
	[ "$m" = / ] && m=
	atf_check -o inline:"0 40711\n" stat -f "%u %p" $m/.confine-sock/$SID
	exec 7>&-
	wait $CPID
	[ -e $m/.confine-sock/$SID ] && atf_fail "the link directory is left"
	return 0
}
hsock_layout_cleanup()
{
	common_cleanup
}

atf_test_case revoke_rules cleanup
revoke_rules_head()
{
	atf_set "descr" "TB5, TB7, CF0-26: revoke of a session device is EPERM and a host holder of /dev/null is untouched; absent or hidden names ENOENT; other names EINVAL; .confine-sock unseen"
	atf_set "require.user" "root"
	atf_set "is.exclusive" "true"
}
revoke_rules_body()
{
	need_plane
	staging_up
	mkfifo nin nout
	$HELPER holdnull < nin > nout &
	exec 9> nin
	exec 8< nout
	read l <&8
	[ "$l" = held ] || atf_fail "holdnull: $l"
	atf_check -o inline:"Operation not permitted\n" \
	    confine -q -- $HELPER revoke /dev/null
	exec 9>&-
	read l <&8
	exec 8<&-
	[ "$l" = "read=0 write=ok" ] ||
	    atf_fail "the host's /dev/null after the session's revoke: $l"
	install -d -m 700 /root/.ssh
	echo s > /root/.ssh/id_cf2b
	atf_check -o inline:"No such file or directory\n" \
	    confine -q -- $HELPER revoke /nonexistent
	atf_check -o inline:"No such file or directory\n" \
	    -e match:"--expose /root/.ssh/id_cf2b \(caller_secrets\)" \
	    confine -q -- $HELPER revoke /root/.ssh/id_cf2b
	atf_check -o inline:"Invalid argument\n" \
	    confine -q -- $HELPER revoke /etc/passwd
	# TB7: the link directories exist on the host and are not shown.
	[ -d /.confine-sock ] || atf_skip "DEFERRED_GUEST_SETUP: /var/run is not on the root file system"
	atf_check -o not-match:"\.confine-sock" confine -q -- ls -a /
	atf_check -o inline:"No such file or directory\n" \
	    confine -q -- $HELPER stat /.confine-sock
}
revoke_rules_cleanup()
{
	rm -f /root/.ssh/id_cf2b
	common_cleanup
}

atf_test_case socket_relink cleanup
socket_relink_head()
{
	atf_set "descr" "TB6, D7: a host syslogd restart during a session re-links /var/run/log by its EVFILT_VNODE watch; logger then reaches it"
	atf_set "require.user" "root"
	atf_set "is.exclusive" "true"
}
socket_relink_body()
{
	local off tag ctl
	need_plane
	staging_up
	tag=cf2b-relink-$$
	held_session 1 sh -c 'read x; "$1" dsend /var/run/log "<13>$2: relinked"' \
	    sh $HELPER $tag
	off=$(stat -f %z /var/log/capability.log)
	service syslogd restart > /dev/null || atf_fail "syslogd restart"
	$HELPER waitlog /var/log/capability.log $off 1 \
	    "allowed socket /var/run/log linked again" > /dev/null
	# No polling: the controller waits in kevent(2).
	ctl=$($HELPER ctlpid $SID)
	# Its main thread (named cf-main), not just any of its threads.
	procstat -kk $ctl | awk '$4 == "cf-main"' | grep -q kqueue ||
	    atf_fail "the controller's main thread is not in kqueue: $(procstat -kk $ctl | tr '\n' ' ')"
	off=$(stat -f %z /var/log/messages)
	echo go >&7
	expect_line 5 "^ok$"
	$HELPER waitlog /var/log/messages $off 1 "$tag: relinked" > /dev/null
	exec 7>&-
	wait $CPID
}
socket_relink_cleanup()
{
	common_cleanup
}

atf_test_case signaller_hardened cleanup
signaller_hardened_head()
{
	atf_set "descr" "CF2a review 2 L1: a root session cannot trace the signaller beside it (tracing disabled)"
	atf_set "require.user" "root"
	atf_set "is.exclusive" "true"
}
signaller_hardened_body()
{
	need_plane
	staging_up
	atf_check -o match:"disabled" confine -q -- sh -c \
	    'proccontrol -m trace -q -p $(pgrep -f "session [0-9a-f]{32}: signaller$")'
}
signaller_hardened_cleanup()
{
	common_cleanup
}

# --- CF2c: seal and review (confine-and-learning-mode.md rev 3.7) ----------

# Run "confine -- $@" as user $U (root when U is empty), saving its stderr
# in err.$TAG; SID is the session id it printed.
review_session()	# tag user command...
{
	local tag=$1 u=$2
	shift 2
	if [ -z "$u" ]; then
		confine -- "$@" 2> err.$tag
	else
		su -m $u -c 'exec "$0" "$@"' confine -- "$@" 2> err.$tag
	fi
	SID=$(sid_of err.$tag)
	[ -n "$SID" ] || atf_fail "no session id: $(cat err.$tag | tr '\n' ' ')"
}

atf_test_case review_created_home cleanup
review_created_home_head()
{
	atf_set "descr" "Rev 1 CF2 row: a file a user's session writes in the home is listed as created; the host has none (5.8.1, C2, C4)"
	atf_set "require.user" "root"
	atf_set "is.exclusive" "true"
}
review_created_home_body()
{
	local h
	need_plane
	staging_up
	set_conf "max_sessions_uid = 1;"
	user_up $CFU
	# The view resolves links (/home is often /usr/home).
	h=$(realpath /home/$CFU)
	review_session 1 $CFU sh -c "echo hi > /home/$CFU/f"
	[ -e /home/$CFU/f ] && atf_fail "the host has /home/$CFU/f"
	[ -e $STAGING/$SID/meta/SEAL ] || atf_fail "no meta/SEAL"
	atf_check -o match:"^confine: 1 created, 0 modified, 0 deleted, 0 renamed; 0 items need attention$" \
	    -o match:"^  $h:$" -o match:"^    created +f$" \
	    -o not-match:"NOT SEALED" \
	    su -m $CFU -c 'exec "$0" "$@"' confine review $SID
	atf_check -o match:"\"kind\":\"created\",\"path\":\"$h/f\"" \
	    -o match:"\"sealed\":true" \
	    su -m $CFU -c 'exec "$0" "$@"' confine review --json $SID
	# The seal names the change set's hash (C2).
	atf_check -o inline:"sealed $SID $(sha256 -q $STAGING/$SID/meta/changes)\n" \
	    cat $STAGING/$SID/meta/SEAL
}
review_created_home_cleanup()
{
	common_cleanup
	users_cleanup
}

atf_test_case review_hidden_secret cleanup
review_hidden_secret_head()
{
	atf_set "descr" "A hidden secret the session reached for is a refusals item (5.8.2, CF2b notice, C3)"
	atf_set "require.user" "root"
	atf_set "is.exclusive" "true"
}
review_hidden_secret_body()
{
	local h
	need_plane
	staging_up
	set_conf "max_sessions_uid = 1;"
	user_up $CFU
	install -d -o $CFU -m 700 /home/$CFU/.ssh
	echo cf2c-secret > /home/$CFU/.ssh/id_ed25519
	chown $CFU /home/$CFU/.ssh/id_ed25519
	h=$(realpath /home/$CFU)
	review_session 1 $CFU sh -c "cat /home/$CFU/.ssh/id_ed25519; true"
	atf_check -o match:"^  warn +refusals +hidden +$h/.ssh/id_ed25519$" \
	    su -m $CFU -c 'exec "$0" "$@"' confine review $SID
}
review_hidden_secret_cleanup()
{
	common_cleanup
	users_cleanup
}

atf_test_case review_setid cleanup
review_setid_head()
{
	atf_set "descr" "Rev 1 CF2 row: chmod u+s in a root session is a critical setid item; the host file keeps its mode (5.8.2, C3)"
	atf_set "require.user" "root"
	atf_set "is.exclusive" "true"
}
review_setid_body()
{
	need_plane
	staging_up
	install -d /usr/local/bin
	install -m 0755 /usr/bin/true /usr/local/bin/cf2c_tool
	echo /usr/local/bin/cf2c_tool >> files.made
	review_session 1 "" chmod u+s /usr/local/bin/cf2c_tool
	[ "$(stat -f %Lp /usr/local/bin/cf2c_tool)" = 755 ] ||
	    atf_fail "the host file's mode changed"
	atf_check -o match:"^  critical +setid +(modified|meta) +/usr/local/bin/cf2c_tool$" \
	    confine review $SID
}
review_setid_cleanup()
{
	common_cleanup
	[ -e files.made ] && xargs rm -f < files.made
	return 0
}

atf_test_case review_escape_name cleanup
review_escape_name_head()
{
	atf_set "descr" "A created name with ESC, newline and tab reaches neither meta/changes nor the review raw (C1, C4)"
	atf_set "require.user" "root"
	atf_set "is.exclusive" "true"
}
review_escape_name_body()
{
	need_plane
	staging_up
	review_session 1 "" sh -c "mkdir -p /root/cf2c && touch \"\$(printf '/root/cf2c/a\\033[2Jb\\nc\\td')\""
	confine review $SID > review.out 2>&1 || atf_fail "review: $(cat review.out)"
	confine review --json $SID > review.json 2>&1 || atf_fail "review --json"
	for f in review.out review.json $STAGING/$SID/meta/changes; do
		[ "$(tr -d -c '\033\t' < $f | wc -c | tr -d ' ')" = 0 ] ||
		    atf_fail "$f holds a raw ESC or tab"
	done
	# The name is one line, encoded (vis(3) C style).
	atf_check -o match:'a\\033\[2Jb\\nc\\td' cat review.out
	atf_check -o match:'"kind":"created","path":"/root/cf2c/a\\\\033\[2Jb\\\\nc\\\\td"' \
	    cat review.json
}
review_escape_name_cleanup()
{
	common_cleanup
}

atf_test_case review_identical_dropped cleanup
review_identical_dropped_head()
{
	atf_set "descr" "5.8.1: a lower file rewritten with its own bytes is no change (libdq TO7, end to end)"
	atf_set "require.user" "root"
	atf_set "is.exclusive" "true"
}
review_identical_dropped_body()
{
	need_plane
	staging_up
	review_session 1 "" sh -c 'cp /etc/hosts /tmp/h && cat /tmp/h > /etc/hosts'
	atf_check -o match:"^confine: 0 created, 0 modified, 0 deleted" \
	    -o not-match:"hosts" confine review $SID
}
review_identical_dropped_cleanup()
{
	common_cleanup
}

atf_test_case review_ephemeral cleanup
review_ephemeral_head()
{
	atf_set "descr" "5.8.1: names under the ephemeral paths are left out unless --all, and marked not applied"
	atf_set "require.user" "root"
	atf_set "is.exclusive" "true"
}
review_ephemeral_body()
{
	need_plane
	staging_up
	# ZFS staging under a non-ZFS host /tmp (the guest's tmpfs): the copy-up
	# of /tmp fails ovl_meta_equal, so the write is EIO and nothing is
	# staged.  Expected to fail there until the CF1 fix; the case then
	# reports the unexpected pass.
	if grep -q '^zfs' staging.kind &&
	    [ "$(df -T /tmp | awk 'NR == 2 { print $2 }')" != zfs ]; then
		atf_expect_fail "2026-12-28-confine-zfs-staging-tmpfs-dir-copy-up-unrepresentable.md: a non-ZFS directory copied up to ZFS staging is unrepresentable (EIO)"
	fi
	review_session 1 "" sh -c 'echo x > /tmp/cf2c_eph'
	atf_check -o not-match:"cf2c_eph" confine review $SID
	atf_check -o match:"^    created +cf2c_eph \(ephemeral: not applied\)$" \
	    confine review --all $SID
}
review_ephemeral_cleanup()
{
	common_cleanup
}

atf_test_case review_users_groups cleanup
review_users_groups_head()
{
	atf_set "descr" "Rev 1 5.8.2: pw useradd in a root session gives a critical users_groups item and a new-user line"
	atf_set "require.user" "root"
	atf_set "is.exclusive" "true"
}
review_users_groups_body()
{
	need_plane
	staging_up
	review_session 1 "" pw useradd cf2cnew -u 4242 -d /nonexistent -s /usr/sbin/nologin
	atf_check -o match:"^  critical +users_groups +modified +/etc/master.passwd$" \
	    -o match:"^  new user cf2cnew uid 4242 gid [0-9]+ home /nonexistent shell /usr/sbin/nologin$" \
	    confine review $SID
}
review_users_groups_cleanup()
{
	common_cleanup
}

atf_test_case review_diff cleanup
review_diff_head()
{
	atf_set "descr" "--diff: text as diff -u against the host's file, binary as sizes, hashes and file(1)'s type (5.8.3)"
	atf_set "require.user" "root"
	atf_set "is.exclusive" "true"
}
review_diff_body()
{
	need_plane
	staging_up
	review_session 1 "" sh -c 'echo cf2c-added >> /etc/hosts && cp /bin/ls /root/cf2c_bin'
	atf_check -o match:"^\\+cf2c-added$" -o match:"^--- modified /etc/hosts$" \
	    confine review --diff /etc/hosts $SID
	atf_check -o match:"^    staged: [0-9]+ bytes, sha256 $(sha256 -q /bin/ls), ELF" \
	    confine review --diff /root/cf2c_bin $SID
}
review_diff_cleanup()
{
	common_cleanup
}

atf_test_case review_not_owner cleanup
review_not_owner_head()
{
	atf_set "descr" "5.1: another user's session is not found (ENOENT, as reject), for review and for confine shell"
	atf_set "require.user" "root"
	atf_set "is.exclusive" "true"
}
review_not_owner_body()
{
	need_plane
	staging_up
	set_conf "max_sessions_uid = 1;"
	user_up $CFU
	user_up $CFV
	review_session 1 $CFU true
	atf_check -s exit:1 -e match:"No such file or directory" \
	    su -m $CFV -c 'exec "$0" "$@"' confine review $SID
	atf_check -s exit:125 -e match:"confine shell: the session does not exist" \
	    su -m $CFV -c 'exec "$0" "$@"' confine shell $SID
	atf_check -o match:"^confine: session $SID" confine review $SID
}
review_not_owner_cleanup()
{
	common_cleanup
	users_cleanup
}

atf_test_case review_seal_snapshot cleanup
review_seal_snapshot_head()
{
	atf_set "descr" "5.7 step 8 on ZFS staging: the session dataset has @seal, taken before meta/SEAL"
	atf_set "require.user" "root"
	atf_set "is.exclusive" "true"
}
review_seal_snapshot_body()
{
	local ds
	need_plane
	need_zfs_staging
	staging_up
	review_session 1 "" sh -c 'echo z > /root/cf2c_z'
	read _ ds < staging.kind
	atf_check -o inline:"$ds/$SID@seal\n" zfs list -H -o name -t snapshot $ds/$SID@seal
	[ -e $STAGING/$SID/meta/SEAL ] || atf_fail "no meta/SEAL"
	atf_check -o inline:"z\n" cat $STAGING/$SID/upper/.zfs/snapshot/seal/root/cf2c_z
}
review_seal_snapshot_cleanup()
{
	common_cleanup
}

atf_test_case shell_readonly cleanup
shell_readonly_head()
{
	atf_set "descr" "5.8.3: confine shell shows the sealed view, refuses every change with EROFS, leaves the staged hash and records nothing"
	atf_set "require.user" "root"
	atf_set "is.exclusive" "true"
}
shell_readonly_body()
{
	local rec staged shsid
	need_plane
	staging_up
	review_session 1 "" sh -c 'echo staged > /root/cf2c_s'
	# The record's hash (field 6) and the staged file itself (M7).
	rec=$(awk '$2 == "/root/cf2c_s" { print $6 }' $STAGING/$SID/meta/changes)
	[ -n "$rec" ] || atf_fail "no record of /root/cf2c_s"
	staged=$STAGING/$SID/upper/root/cf2c_s
	[ -d $STAGING/$SID/upper/.zfs ] &&
	    staged=$STAGING/$SID/upper/.zfs/snapshot/seal/root/cf2c_s
	echo 'cat /root/cf2c_s; echo x >> /root/cf2c_s; echo w=$?; touch /root/cf2c_new; echo t=$?; cat /root/cf2c_s' > sh.in
	SHELL=/bin/sh confine shell $SID < sh.in > sh.out 2> sh.err ||
	    atf_fail "confine shell: $(cat sh.err | tr '\n' ' ')"
	# A failed redirection is sh's status 2, touch's failure 1.
	atf_check -o match:"^staged$" -o match:"^w=[1-9]$" -o match:"^t=1$" \
	    -o not-match:"^x$" cat sh.out
	atf_check -o match:"Read-only file system" cat sh.err
	[ "$(sha256 -q $staged)" = "$rec" ] ||
	    atf_fail "the staged file no longer matches its record"
	atf_check -o match:"^    created +cf2c_s$" -o not-match:"cf2c_new" \
	    confine review $SID
	# confine shell returns once its staging is gone (Wait waits for it).
	shsid=$(sid_of sh.err)
	[ -n "$shsid" ] || atf_fail "no shell session id: $(cat sh.err | tr '\n' ' ')"
	[ -e $STAGING/$shsid ] && atf_fail "the shell's staging $shsid is left"
	return 0
}
shell_readonly_cleanup()
{
	common_cleanup
}

# A shell held on its stdin FIFO in.$1 (fd 6+$1 holds it open), over the
# sealed session $2; SHSID is its id.
held_shell()
{
	local n=$1 base=$2
	mkfifo in.$n errf.$n
	SHELL=/bin/sh confine shell $base < in.$n > out.$n 2> errf.$n 5<&- 6<&- 7>&- 8>&- &
	CPID=$!
	eval "exec $((6 + n))> in.$n"
	exec 6< errf.$n
	expect_line 6 "^confine: session [0-9a-f]{32}$"
	SHSID=${LINE#confine: session }
	cat <&6 > err.$n 7>&- 8>&- &
	exec 6<&-
}

atf_test_case shell_holds_base cleanup
shell_holds_base_head()
{
	atf_set "descr" "M3: a running confine shell keeps its base from reject (EBUSY); its upper is mounted read-only; reject works once it ends"
	atf_set "require.user" "root"
	atf_set "is.exclusive" "true"
}
shell_holds_base_body()
{
	need_plane
	staging_up
	review_session 1 "" sh -c 'echo staged > /root/cf2c_s'
	held_shell 1 $SID
	atf_check -o match:"(^|,)ro(,|$)" -x \
	    "mount -p | awk '\$2 == \"$STAGING/$SHSID/root/.confine/upper\" { print \$4 }'"
	atf_check -s exit:1 -e match:"busy" confine reject $SID
	exec 7>&-
	wait $CPID || atf_fail "confine shell: $(cat err.1 | tr '\n' ' ')"
	[ -e $STAGING/$SHSID ] && atf_fail "the shell's staging is left"
	atf_check confine reject $SID
}
shell_holds_base_cleanup()
{
	exec 7>&- 2>/dev/null
	common_cleanup
}

atf_test_case shell_crash_cleanup cleanup
shell_crash_cleanup_head()
{
	atf_set "descr" "M7: a shell's staging left by a daemon restart is removed at the next start"
	atf_set "require.user" "root"
	atf_set "is.exclusive" "true"
}
shell_crash_cleanup_body()
{
	local off
	need_plane
	staging_up
	review_session 1 "" sh -c 'echo staged > /root/cf2c_s'
	held_shell 1 $SID
	[ -e $STAGING/$SHSID ] || atf_fail "no shell staging while it runs"
	off=$(stat -f %z /var/log/daemon.log)
	kill_daemon
	exec 7>&-
	# The daemon's next start rejects the shell's staging; its own log
	# line is the event (the record is never listed).
	confine list > /dev/null || atf_fail "the daemon did not start again"
	$HELPER waitlog /var/log/daemon.log $off 1 "session $SHSID rejected" \
	    > /dev/null
	[ -e $STAGING/$SHSID ] && atf_fail "the shell's staging is left"
	atf_check confine reject $SID
}
shell_crash_cleanup_cleanup()
{
	exec 7>&- 2>/dev/null
	common_cleanup
}

atf_test_case review_unreadable_file cleanup
review_unreadable_file_head()
{
	atf_set "descr" "M1: a copy-up of a file the user may write but not read is not handed out by --diff (EACCES)"
	atf_set "require.user" "root"
	atf_set "is.exclusive" "true"
}
review_unreadable_file_body()
{
	local h
	need_plane
	staging_up
	set_conf "max_sessions_uid = 1;"
	user_up $CFU
	user_up $CFV
	h=$(realpath /home/$CFU)
	echo cf2c-not-yours > /home/$CFU/w0222
	chown $CFV /home/$CFU/w0222
	chmod 0222 /home/$CFU/w0222
	review_session 1 $CFU sh -c "echo appended >> /home/$CFU/w0222"
	atf_check -o match:"staged file: Permission denied" \
	    -o not-match:"cf2c-not-yours" \
	    su -m $CFU -c 'exec "$0" "$@"' confine review --diff $h/w0222 $SID
	# Root reads it, as root does on the host.
	atf_check -o match:"cf2c-not-yours" confine review --diff $h/w0222 $SID
}
review_unreadable_file_cleanup()
{
	common_cleanup
	users_cleanup
}

atf_test_case review_not_owner_open cleanup
review_not_owner_open_head()
{
	atf_set "descr" "L9: ReviewOpen (--diff) of another user's session is ENOENT; the staged descriptor is read-only (a write through it fails)"
	atf_set "require.user" "root"
	atf_set "is.exclusive" "true"
}
review_not_owner_open_body()
{
	local h
	need_plane
	staging_up
	set_conf "max_sessions_uid = 1;"
	user_up $CFU
	user_up $CFV
	h=$(realpath /home/$CFU)
	review_session 1 $CFU sh -c "echo mine > /home/$CFU/f"
	atf_check -s exit:1 -e match:"No such file or directory" \
	    su -m $CFV -c 'exec "$0" "$@"' confine review --diff $h/f $SID
	# The helper asks ReviewOpen and tries a write and an fchmod on the
	# descriptor it gets: both must fail (CAP_READ|CAP_SEEK|CAP_FSTAT).
	atf_check -o inline:"read=mine write=ENOTCAPABLE fchmod=ENOTCAPABLE\n" \
	    su -m $CFU -c 'exec "$0" "$@"' $HELPER reviewopen $SID $h/f
}
review_not_owner_open_cleanup()
{
	common_cleanup
	users_cleanup
}

atf_test_case seal_waits_for_copy_jobs cleanup
seal_waits_for_copy_jobs_head()
{
	atf_set "descr" "H1 (TC0): the seal starts only after every queued copy and rename fill has finished; the held rename is in the change set"
	atf_set "require.user" "root"
	atf_set "is.exclusive" "true"
}
seal_waits_for_copy_jobs_body()
{
	local what pid
	need_plane
	need_test_kernel
	staging_up
	echo src > /root/cf2c_fill_src
	echo /root/cf2c_fill_src >> files.made
	mkdir -p $PAUSE
	mkfifo $PAUSE/copyjob.at $PAUSE/copyjob.go \
	    $PAUSE/teardown.at $PAUSE/teardown.go in.1
	# The session's first process waits on its stdin, so the test ends
	# it once the rename's fill is held on the copy thread.
	( confine -- sh -c 'mv /root/cf2c_fill_src /root/cf2c_fill_dst & read x' \
	    < in.1 2> err.1; echo $? > st.1 ) &
	exec 7> in.1
	read what pid < $PAUSE/copyjob.at
	# Disarmed: a second copy job passes instead of hanging (RC2).
	rm -f $PAUSE/copyjob.at
	echo end >&7
	exec 7>&-
	read what pid < $PAUSE/teardown.at
	if [ "$what" = seal ]; then
		echo go > $PAUSE/teardown.go
		echo go > $PAUSE/copyjob.go
		atf_fail "the seal started while a copy job was held"
	fi
	[ "$what" = quiesce ] || atf_fail "teardown pause point: $what"
	echo go > $PAUSE/teardown.go
	echo go > $PAUSE/copyjob.go
	read what pid < $PAUSE/teardown.at
	[ "$what" = seal ] || atf_fail "expected the seal, got $what"
	rm -f $PAUSE/teardown.at
	echo go > $PAUSE/teardown.go
	wait
	SID=$(sid_of err.1)
	[ -n "$SID" ] || atf_fail "no session id: $(cat err.1 | tr '\n' ' ')"
	atf_check -o match:"^    created +cf2c_fill_dst$" \
	    -o match:"^    deleted +cf2c_fill_src$" -o not-match:"NOT SEALED" \
	    confine review $SID
}
seal_waits_for_copy_jobs_cleanup()
{
	exec 7>&- 2>/dev/null
	rm -f $PAUSE/copyjob.at $PAUSE/copyjob.go $PAUSE/teardown.at \
	    $PAUSE/teardown.go
	common_cleanup
	[ -e files.made ] && xargs rm -f < files.made
	return 0
}

atf_test_case review_seal_tampered cleanup
review_seal_tampered_head()
{
	atf_set "descr" "C2: a SEAL that does not name the change set's hash reads as not sealed, and --diff is refused"
	atf_set "require.user" "root"
	atf_set "is.exclusive" "true"
}
review_seal_tampered_body()
{
	need_plane
	staging_up
	review_session 1 "" sh -c 'echo t > /root/cf2c_t'
	atf_check -o not-match:"NOT SEALED" confine review $SID
	# Replaced (a new inode), so the daemon judges it again.
	printf 'sealed %s %064d\n' $SID 0 > $STAGING/$SID/meta/SEAL.new
	mv $STAGING/$SID/meta/SEAL.new $STAGING/$SID/meta/SEAL
	atf_check -o match:"NOT SEALED" confine review $SID
	atf_check -s exit:1 -e match:"not sealed" confine review --diff $SID
}
review_seal_tampered_cleanup()
{
	common_cleanup
}

atf_test_case review_open_stale cleanup
review_open_stale_head()
{
	atf_set "descr" "ReviewOpen hands only the node the change set records: a staged file changed after the seal is ESTALE (UFS staging)"
	atf_set "require.user" "root"
	atf_set "is.exclusive" "true"
}
review_open_stale_body()
{
	need_plane
	staging_up
	[ "$(df -T $STAGING | awk 'NR == 2 { print $2 }')" = zfs ] &&
	    atf_skip "DEFERRED_UFS_ROOT_TIER: on ZFS staging the @seal snapshot cannot change"
	review_session 1 "" sh -c 'echo s > /root/cf2c_st'
	echo changed >> $STAGING/$SID/upper/root/cf2c_st
	atf_check -o match:"staged file: Stale NFS file handle" \
	    confine review --diff /root/cf2c_st $SID
}
review_open_stale_cleanup()
{
	common_cleanup
}

atf_init_test_cases()
{
	atf_add_test_case root_session
	atf_add_test_case sender_binding
	atf_add_test_case cli_hangup
	atf_add_test_case ownership
	atf_add_test_case session_bounds
	atf_add_test_case allow_lists
	atf_add_test_case staging_suid_refused
	atf_add_test_case reject_deep
	atf_add_test_case mirror_stale_name
	atf_add_test_case unmount_decoy
	atf_add_test_case mirror_two_sessions
	atf_add_test_case mirror_root_landing
	atf_add_test_case mirror_misplaced_ends
	atf_add_test_case mirror_stale_later_mount
	atf_add_test_case stdio_bytes
	atf_add_test_case staging_refused
	atf_add_test_case refused_callers
	atf_add_test_case nonroot_admission
	atf_add_test_case credential_order
	atf_add_test_case class_priority
	atf_add_test_case discovery_cleared
	atf_add_test_case supervised_caller
	atf_add_test_case session_shm
	atf_add_test_case session_dev
	atf_add_test_case lazy_mirror
	atf_add_test_case mount_count
	atf_add_test_case killed_controller
	atf_add_test_case stop_hung
	atf_add_test_case daemon_restart
	atf_add_test_case dataset_before_header_abort
	atf_add_test_case dataset_before_header_recover
	atf_add_test_case terminal
	atf_add_test_case stop_prompt
	atf_add_test_case stop_prompt_piped
	atf_add_test_case hidden_secret
	atf_add_test_case hidden_readable_only
	atf_add_test_case pw_useradd
	atf_add_test_case unix_sockets
	atf_add_test_case lower_fd_rules
	atf_add_test_case hsock_layout
	atf_add_test_case revoke_rules
	atf_add_test_case socket_relink
	atf_add_test_case signaller_hardened
	atf_add_test_case review_created_home
	atf_add_test_case review_hidden_secret
	atf_add_test_case review_setid
	atf_add_test_case review_escape_name
	atf_add_test_case review_identical_dropped
	atf_add_test_case review_ephemeral
	atf_add_test_case review_users_groups
	atf_add_test_case review_diff
	atf_add_test_case review_not_owner
	atf_add_test_case review_seal_snapshot
	atf_add_test_case shell_readonly
	atf_add_test_case shell_holds_base
	atf_add_test_case shell_crash_cleanup
	atf_add_test_case review_unreadable_file
	atf_add_test_case review_not_owner_open
	atf_add_test_case seal_waits_for_copy_jobs
	atf_add_test_case review_seal_tampered
	atf_add_test_case review_open_stale
}
