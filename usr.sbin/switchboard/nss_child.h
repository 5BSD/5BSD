/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#ifndef SWITCHBOARD_NSS_CHILD_H
#define SWITCHBOARD_NSS_CHILD_H
#include <sys/cdefs.h>
/* Child of pdfork only. All three descriptors must be distinct and >= 3.
 * The caller supplies private request/reply pipes and a harmless stderr fd.
 * Never returns: failed isolation or exec exits with status 126. */
void sb_nss_child_exec(const char *, int, int, int) __dead2;
/*
 * The directory switchboard started in, open O_DIRECTORY|O_CLOEXEC, or -1:
 * what switchboard starts begins there.  switchboard.c sets it, then
 * changes to /var/crash (where its own core lands), just before it sends
 * READY; it is -1 until then, and stays -1 if either step fails.
 * sb_nss_child_exec() changes to it before it closes inherited descriptors.
 */
extern int sb_launch_cwd_fd;
#endif
