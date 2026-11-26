#!/bin/sh
#
# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c) 2026 Kory Heard
#
# A single-user shell asked for (shutdown now) still follows /etc/ttys under
# Capsule as PID 1: a console marked secure gives the shell without root's
# password, as init(8) does, also when root has a password (capsule(8)).
#
# EXTRA_SCRIPT of a plane-on vm-provider.sh run, which is also the
# single-user shell: SINGLE_USER_SHELL=/root/vm-extra.sh (no
# SINGLE_USER_PASSWORDS: a password prompt would go unanswered and the run
# would end at its deadline).
#   first pass   gives root a password, marks the console secure, and runs
#                shutdown now;
#   single-user  (the shell the monitor starts at the shell prompt) saves
#                the results so that the login after it runs the guest
#                script again, and exits;
#   second pass  reports the pass.
set -u
M=/var/db/pin-secure-single.state
echo "PIN_SECURE: pass ${VM_REROOT:-single-user} state $(cat $M 2>/dev/null || echo none)"
if [ -z "${VM_REROOT:-}" ]; then
	[ "$(cat $M 2>/dev/null)" = shutdown ] ||
	    { echo "PIN_SECURE_FAIL: single-user in state $(cat $M 2>/dev/null)"; exit 1; }
	# The login after single-user runs the guest script again.
	tar -cf /var/db/vm-provider-reroot.tar -C /tmp kyua-results
	echo single > $M
	echo SINGLE_USER_SHELL_PASS
	exit 0
fi
case $(cat $M 2>/dev/null) in
'')
	echo pinpw1 | pw usermod root -h 0 || { echo "PIN_SECURE_FAIL: pw"; exit 1; }
	grep -q '^console[[:space:]]' /etc/ttys ||
	    printf 'console\tnone\tunknown\toff\tsecure\n' >> /etc/ttys
	echo "PIN_SECURE: ttys console: $(grep '^console' /etc/ttys)"
	echo shutdown > $M
	sync
	shutdown now || { echo "PIN_SECURE_FAIL: shutdown now"; exit 1; }
	# The shutdown's process sweep ends this script.
	exec sleep 2147483647
	;;
single)
	rm -f $M /var/db/vm-provider-reroot.tar
	echo PIN_SECURE_SINGLE_PASS
	;;
*)
	echo "PIN_SECURE_FAIL: state $(cat $M)"
	exit 1
	;;
esac
