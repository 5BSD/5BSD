# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
#
# The mechanical renames that turn sys/kern/sched_ule.c into the base of
# sys/kern/sched_role.c (scheduler slice S1, sched-instance-scope.md).
# tools/sched/role-diff.sh applies them and shows what sched_role.c adds.
# Every other identifier of the copy keeps ULE's name: its functions and
# data are static, and the instance is reached only through its
# DECLARE_SCHEDULER_CAPS() selector.
s/sched_ule_/sched_role_/g
s/_kern_sched_ule/_kern_sched_role/g
s/^SYSCTL_NODE(_kern_sched, OID_AUTO, ule,/SYSCTL_NODE(_kern_sched, OID_AUTO, role,/
s/"ULE Scheduler"/"ROLE Scheduler"/
s/"ULE: setup cpu/"ROLE: setup cpu/
s/^DECLARE_SCHEDULER_CAPS(ule, "ULE",/DECLARE_SCHEDULER_CAPS(role, "ROLE",/
# SCHED_STAT_DEFINE() makes an external per-CPU counter (sys/sched.h), so a
# kernel with options SCHED_STATS needs ROLE's own names; its counters show
# as kern.sched.stats.role_pickcpu_*.
s/\([^A-Za-z0-9_]\)pickcpu_/\1role_pickcpu_/g
