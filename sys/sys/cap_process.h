/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#ifndef _SYS_CAP_PROCESS_H_
#define _SYS_CAP_PROCESS_H_
#include <sys/types.h>
#define MAC_CAP_PROCESS_SET	      1
#define MAC_CAP_PROCESS_GET	      2
#define MAC_CAP_PROCESS_CLEAR	      3
#define MAC_CAP_PROCESS_INFO	      4
#define MAC_CAP_PROCESS_ORIGIN_EXPORT 5
#define MAC_CAP_PROCESS_ORIGIN_SET    6
#define MAC_CAP_PROCESS_SET_NONE      7	/* explicit, inherited "no route" */
struct mac_cap_process_info {
	uint64_t uniqueid;		/* p_uniqueid (audit_token(3)) */
	uint64_t responsible_uniqueid;	/* the origin's, or 0 */
	uint64_t generation;
	int32_t pid;
	int32_t responsible_pid;
	uint32_t uid;
	uint32_t present;
};
_Static_assert(sizeof(struct mac_cap_process_info) == 40 &&
    __offsetof(struct mac_cap_process_info, uniqueid) == 0 &&
    __offsetof(struct mac_cap_process_info, responsible_uniqueid) == 8,
    "mac_cap_process_info layout is part of the cap_process(2) ABI");
#ifndef _KERNEL
__BEGIN_DECLS
int cap_process(int op, int fd, uid_t uid, void *data);
__END_DECLS
#endif
#ifdef _KERNEL
struct proc;
void mac_capability_process_info(struct proc *, struct mac_cap_process_info *);
#endif
#endif
