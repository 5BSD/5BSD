# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
#
# X1 of the rdom(4) slice E0b matrix (design rdom-e0b-membership.md, section
# 9.2), the Linux64 half: a child made by Linux fork, clone, a vfork-style
# clone or clone(CLONE_VM) is in its parent's resource domain and counted
# there.  The helper rdom_linux_member.c is a freestanding static Linux binary
# (the model is linux_statx2_test.sh); it runs under the native driver
# rdom_linux_native, which joins a domain first and reads the helper's child's
# domain while the child exists.  A missing module is KMOD_SKIPPED and a
# missing clang STAGE_PREREQ_SKIPPED: neither is a pass.  The module is
# preloaded with LOADER_EXTRA (the plane refuses a late kldload).
atf_test_case forms cleanup
forms_head()
{
	atf_set "descr" "Linux64 process-creating forms inherit the resource domain"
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
	    -O2 -Wall -Wextra -Werror -o rdom_linux_member \
	    "$(atf_get_srcdir)/rdom_linux_member.c"
	for mode in fork clone vfork clone_vm; do
		"$(atf_get_srcdir)/rdom_linux_native" ./rdom_linux_member $mode \
		    2>stderr.txt; rc=$?
		cat stderr.txt >&2
		[ $rc -eq 0 ] || atf_fail "mode $mode: exit status $rc"
	done
}
forms_cleanup()
{
	# the driver's domain is retired with every other by the next rdom case
	:
}
atf_init_test_cases()
{
	atf_add_test_case forms
}
