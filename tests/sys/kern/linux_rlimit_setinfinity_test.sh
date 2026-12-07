# SPDX-License-Identifier: BSD-2-Clause
atf_test_case setinfinity
setinfinity_head()
{
 atf_set "descr" "Linux setrlimit(~0UL) is infinite on resources without a dummy path"
 atf_set "require.arch" "amd64"
 atf_set "require.progs" "clang ld.lld brandelf"
 atf_set "require.kmods" "linux64"
 atf_set "timeout" "300"
}
setinfinity_body()
{
 atf_check -s exit:0 -o empty -e empty clang --target=x86_64-linux-gnu \
     -fuse-ld=lld -nostdlib -static -fno-stack-protector -fno-builtin \
     -O2 -Wall -Wextra -Werror -o rlimit_setinfinity \
     "$(atf_get_srcdir)/linux_rlimit_setinfinity.c"
 atf_check -s exit:0 -o empty -e empty brandelf -t Linux rlimit_setinfinity
 ./rlimit_setinfinity 2>stderr.txt; rc=$?
 cat stderr.txt >&2
 # 77: an infinite hard limit is required and was not inherited.
 [ $rc -ne 77 ] || atf_skip "infinite CPU/FSIZE hard limits required"
 [ $rc -eq 0 ] || atf_fail "exit status $rc"
}
atf_init_test_cases()
{
 atf_add_test_case setinfinity
}
