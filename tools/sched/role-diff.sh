#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
#
# Show what sys/kern/sched_role.c changes relative to sys/kern/sched_ule.c
# after the mechanical renames of role-from-ule.sed (scheduler slice S1,
# sched-instance-scope.md, "S1 review and scope").  The output is the
# review surface of the copy: every hunk is one of the differences listed
# in sched_role.c's header comment.  After a change to sched_ule.c (an
# upstream sync), a hunk that is not in that list is ULE's change, to be
# carried into sched_role.c by hand (owner decision D6).
#
# usage: role-diff.sh [SRCTOP]     (default: the tree this script is in)
# exit:  diff(1)'s status: 1 when there is a difference, which is normal.

set -eu
top=${1:-$(cd "$(dirname "$0")/../.." && pwd)}
sed -f "$top/tools/sched/role-from-ule.sed" "$top/sys/kern/sched_ule.c" |
    diff -u -L 'sched_ule.c (renamed by role-from-ule.sed)' \
    -L sched_role.c - "$top/sys/kern/sched_role.c"
