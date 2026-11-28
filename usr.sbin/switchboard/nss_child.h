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
 * what switchboard starts begins there.  switchboard.c sets it before it
 * changes to /var/crash (where its own core lands) once /etc/rc has run;
 * a test-local switchboard never changes directory and leaves it -1.
 */
extern int sb_launch_cwd_fd;
#endif
