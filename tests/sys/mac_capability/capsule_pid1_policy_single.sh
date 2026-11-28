#!/bin/sh
#
# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c) 2026 Kory Heard
#
# A failed boot under Capsule as PID 1 enters single-user with the reason,
# and that single-user asks for root's password even though /etc/ttys marks
# the console secure (capsule(8), capsule.conf(5)).  The loader variable
# pin_case selects the failure: "badconf" (an unparsable /etc/capsule.conf,
# the default), "nosm" (service_manager = "") or "smexit" (a service manager
# that starts and exits with status 1 before it reports READY, as a
# SwitchBoard that fails early does).
#
# EXTRA_SCRIPT of a vm-provider.sh reroot run, which is also the single-user
# shell: REROOT=1 KERNEL_TIER=test PLANE_OFF=1
# SINGLE_USER_SHELL=/root/vm-extra.sh SINGLE_USER_PASSWORDS="wrongpw pinpw1".
#   before       (plane-off boot) gives root the password pinpw1, marks the
#                console secure and breaks /etc/capsule.conf; the guest then
#                reroots into Capsule;
#   single-user  (the shell the monitor starts after the wrong and then the
#                right password) restores the file and exits, which tries
#                the boot again;
#   after        the boot that follows: Capsule is PID 1.
# The host reads the reason, "The root password is required", one "single-
# user login failed" and CONSOLE_PASSWORD_SENT 2 from the console.  Before
# this behaviour, the bad file rebooted the guest (capsule_fatal()) and the
# empty service_manager left PID 1 waiting to the deadline: no password
# prompt, no single-user shell.
set -u
case=$(kenv -q pin_case || echo badconf)
SAVE=/var/db/pin-capsule.conf
echo "PIN_SINGLE: pass ${VM_REROOT:-single-user} case $case pid1=$(ps -o comm= -p 1 | tr -d ' ')"
if [ -z "${VM_REROOT:-}" ]; then
	# The single-user shell: root is read-only after the reroot.
	mount -u -o rw / || { echo "PIN_SINGLE_FAIL: mount -u"; exit 1; }
	if [ -e $SAVE ]; then
		cp -p $SAVE /etc/capsule.conf
	else
		rm -f /etc/capsule.conf
	fi
	rm -f $SAVE
	echo "PIN_SINGLE: /etc/capsule.conf restored; leaving single-user"
	echo SINGLE_USER_SHELL_PASS
	exit 0
fi
case $VM_REROOT in
before)
	echo pinpw1 | pw usermod root -h 0 || { echo "PIN_SINGLE_FAIL: pw"; exit 1; }
	grep -q '^console[[:space:]]' /etc/ttys ||
	    printf 'console\tnone\tunknown\toff\tsecure\n' >> /etc/ttys
	echo "PIN_SINGLE: ttys console: $(grep '^console' /etc/ttys)"
	rm -f $SAVE
	[ ! -e /etc/capsule.conf ] || cp -p /etc/capsule.conf $SAVE
	case $case in
	badconf) printf 'service_manager = "/usr/libexec/switchboard" {{{ not ucl\n' ;;
	nosm) printf 'service_manager = "";\n' ;;
	smexit) printf 'service_manager = "/usr/bin/false";\n' ;;
	*) echo "PIN_SINGLE_FAIL: unknown pin_case $case"; exit 1 ;;
	esac > /etc/capsule.conf
	sync
	echo "PIN_SINGLE: /etc/capsule.conf broken ($case)"
	;;
after)
	[ "$(ps -o comm= -p 1 | tr -d ' ')" = capsule ] ||
	    { echo "PIN_SINGLE_FAIL: PID 1 is not capsule"; exit 1; }
	[ ! -e $SAVE ] || { echo "PIN_SINGLE_FAIL: the single-user shell did not run"; exit 1; }
	echo PIN_SINGLE_AFTER_PASS
	;;
*)
	echo "PIN_SINGLE_FAIL: run with vm-provider.sh REROOT=1"
	exit 1
	;;
esac
