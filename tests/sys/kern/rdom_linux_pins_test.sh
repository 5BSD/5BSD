# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
#
# P6 of the rdom(4) slice E0b pins (design rdom-e0b-membership.md, section
# 9.1): Linux64 fork, clone, vfork-style clone, clone(CLONE_VM), threads,
# exit_group, wait4 and waitid, the paths E0b edits underneath.  No new
# interface: this runs on an unmodified dev kernel (the PRE stage) and must
# give the same answers on the branch.  The helper is rdom_linux_forms.c, a
# freestanding static Linux binary (the model is linux_statx2_test.sh); it is
# not branded with brandelf and relies on the same kernel brand detection.
# The module is preloaded with LOADER_EXTRA (the plane refuses a late kldload).
atf_test_case forms
forms_head()
{
	atf_set "descr" "Linux64 fork/clone/vfork/thread/exit_group/wait forms"
	atf_set "require.arch" "amd64"
	atf_set "require.progs" "clang ld.lld"
	atf_set "require.kmods" "linux64"
	atf_set "require.user" "root"
	atf_set "timeout" "300"
}
forms_body()
{
	atf_check -s exit:0 -o empty -e empty clang --target=x86_64-linux-gnu \
	    -fuse-ld=lld -nostdlib -static -fno-stack-protector -fno-builtin \
	    -O2 -Wall -Wextra -Werror -o rdom_linux_forms \
	    "$(atf_get_srcdir)/rdom_linux_forms.c"
	for mode in fork clone vfork clone_vm clone_thread exit_group wait4 \
	    waitid; do
		./rdom_linux_forms $mode 2>stderr.txt; rc=$?
		cat stderr.txt >&2
		[ $rc -eq 0 ] || atf_fail "mode $mode: exit status $rc"
	done
}
atf_init_test_cases()
{
	atf_add_test_case forms
}
