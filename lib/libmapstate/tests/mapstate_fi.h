/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * libmapstate_fi: counted fault injection for the libmapstate tests
 * (mapped-state design 13.3).  The shim interposes the calls that change
 * a store on disk: pwrite, pwritev, write, writev, fsync, fdatasync,
 * ftruncate, msync, mkdirat, renameat and unlinkat.  Linked into a test
 * program it is driven by fi_arm(); preloaded into another program
 * (LD_PRELOAD of libmapstate_fi.so) by the environment variable
 * MAPSTATE_FI, read once at load:
 *
 *	count:FD	count, and write the count to descriptor FD at exit
 *	trace:FD	write one line per call ("op path-or-fd") to FD
 *	crash:N		_exit(FI_EXIT_CRASH) before call N
 *	fail:N:ERRNO	call N fails with ERRNO, nothing done
 *	torn:N:BYTES	call N, a write, writes its first BYTES, then _exit
 *
 * Calls are numbered from 1 in the order they are made; the numbering
 * comes from a counting run, never a constant.  The calls on a descriptor
 * are counted when it is a regular file or a directory other than the
 * shim's own; msync, mkdirat, renameat and unlinkat are counted whatever
 * they name.  The programs that load the shim make those calls only on
 * the store and its epoch file, and the counting run counts whatever
 * they make, so the numbering holds either way.
 */

#ifndef _MAPSTATE_FI_H_
#define	_MAPSTATE_FI_H_

#include <stdint.h>

#define	FI_EXIT_CRASH	77	/* the status of an injected crash */

enum fi_mode {
	FI_OFF,
	FI_COUNT,
	FI_CRASH,
	FI_FAIL,
	FI_TORN,
};

/* One logged write or sync, for crash-state images (13.3). */
enum fi_op {
	FI_OP_WRITE,		/* data at off; a sync too on an O_DSYNC fd */
	FI_OP_TRUNC,		/* the file's size becomes off */
	FI_OP_SYNC,		/* fsync, fdatasync or msync */
	FI_OP_MARK,		/* fi_mark(): a commit returned */
};

struct fi_rec {
	uint32_t	fr_op;
	uint32_t	fr_dsync;	/* the write was on an O_DSYNC fd */
	uint64_t	fr_ino;		/* the file, by inode */
	uint64_t	fr_off;
	uint64_t	fr_len;		/* bytes of data that follow */
};

void	 fi_arm(enum fi_mode, uint64_t, int);
uint64_t fi_count(void);
void	 fi_log(int);
void	 fi_mark(uint64_t);

#endif /* !_MAPSTATE_FI_H_ */
