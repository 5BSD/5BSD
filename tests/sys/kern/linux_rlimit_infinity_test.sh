# SPDX-License-Identifier: BSD-2-Clause
atf_test_case infinity
infinity_head()
{
 atf_set "descr" "Linux getrlimit preserves native infinite core limits"
 atf_set "require.arch" "amd64"
 atf_set "require.progs" "clang ld.lld brandelf"
 atf_set "require.kmods" "linux64"
 atf_set "timeout" "300"
}
infinity_body()
{
 # A finite hard limit cannot be raised by an unprivileged test process.
 # Report the missing prerequisite as a skip, never as a pass.
 [ "$(ulimit -H -c)" = unlimited ] || atf_skip "unlimited core hard limit required"
 atf_check -s exit:0 -o empty -e empty clang --target=x86_64-linux-gnu \
     -fuse-ld=lld -nostdlib -static -fno-stack-protector -fno-builtin \
     -O2 -Wall -Wextra -Werror -o rlimit_infinity \
     "$(atf_get_srcdir)/linux_rlimit_infinity.c"
 atf_check -s exit:0 -o empty -e empty brandelf -t Linux rlimit_infinity
 ./rlimit_infinity 2>stderr.txt; rc=$?
 cat stderr.txt >&2
 [ $rc -eq 0 ] || atf_fail "exit status $rc"
}
atf_init_test_cases()
{
 atf_add_test_case infinity
}
