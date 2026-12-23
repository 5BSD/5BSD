# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Kory Heard
#
# Each case builds linux_signalfd_wake.c and runs one of its subtests.  No
# case sets a timeout: no subtest waits on anything but its own events.
signalfd_wake_head()
{
	atf_set "descr" "$1"
	atf_set "require.arch" "amd64"
	atf_set "require.progs" "clang ld.lld"
	atf_set "require.kmods" "linux64"
}
signalfd_wake_run()
{
	atf_check -s exit:0 -o empty -e empty clang --target=x86_64-linux-gnu \
	    -fuse-ld=lld -nostdlib -static -fno-stack-protector -fno-builtin \
	    -O2 -Wall -Wextra -Werror -o signalfd_wake \
	    "$(atf_get_srcdir)/linux_signalfd_wake.c"
	./signalfd_wake "$1" 2>stderr.txt; rc=$?
	cat stderr.txt >&2
	[ $rc -eq 0 ] || atf_fail "$1: exit status $rc"
}
atf_test_case ready_after_create
ready_after_create_head() { signalfd_wake_head "Linux signalfd reports a signal sent right after it was created"; }
ready_after_create_body() { signalfd_wake_run ready_after_create; }
atf_test_case wake_epoll
wake_epoll_head() { signalfd_wake_head "A signal activates an epoll registration made on a Linux signalfd before it"; }
wake_epoll_body() { signalfd_wake_run wake_epoll; }
atf_test_case wake_epoll_after_close
wake_epoll_after_close_head() { signalfd_wake_head "Closing one Linux signalfd keeps the epoll wakeups of another"; }
wake_epoll_after_close_body() { signalfd_wake_run wake_epoll_after_close; }
atf_test_case wake_poll
wake_poll_head() { signalfd_wake_head "A signal wakes a thread asleep in poll on a Linux signalfd"; }
wake_poll_body() { signalfd_wake_run wake_poll; }
atf_init_test_cases()
{
	atf_add_test_case ready_after_create
	atf_add_test_case wake_epoll
	atf_add_test_case wake_epoll_after_close
	atf_add_test_case wake_poll
}
