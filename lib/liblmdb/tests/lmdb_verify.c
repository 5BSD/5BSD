/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * lmdb_verify datafile
 *
 * Run mdb_env_verify_fd() on both snapshots of an LMDB data file and print
 * the reports.  Exit 0 when both pass and every page below the snapshot's
 * end is either in use or free (LMDB leaks none), 1 otherwise, 2 on a
 * usage or open error.
 */

#include <err.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#include "lmdb.h"

int
main(int argc, char **argv)
{
	static const struct {
		const char	*name;
		unsigned int	flag;
	} metas[] = {
		{ "latest", MDB_VERIFY_META_LATEST },
		{ "prev", MDB_VERIFY_META_PREV },
	};
	MDB_verify_report r;
	unsigned int i;
	int fd, rc, status = 0;

	if (argc != 2) {
		fprintf(stderr, "usage: lmdb_verify datafile\n");
		return (2);
	}
	if ((fd = open(argv[1], O_RDONLY)) < 0)
		err(2, "%s", argv[1]);
	for (i = 0; i < sizeof(metas) / sizeof(metas[0]); i++) {
		rc = mdb_env_verify_fd(fd, 0, metas[i].flag, &r);
		printf("%s: %s reason %d errno %d pgno %jd meta %u txnid %ju "
		    "last %ju tree %ju free %ju lost %ju entries %ju named %u\n",
		    metas[i].name, rc ? mdb_strerror(rc) : "ok", r.mvr_reason,
		    r.mvr_errno, (intmax_t)r.mvr_pgno, r.mvr_meta,
		    (uintmax_t)r.mvr_txnid, (uintmax_t)r.mvr_last_pgno,
		    (uintmax_t)r.mvr_tree_pages, (uintmax_t)r.mvr_free_pages,
		    (uintmax_t)r.mvr_lost_pages, (uintmax_t)r.mvr_entries,
		    r.mvr_named_dbs);
		if (rc != 0 || r.mvr_lost_pages != 0)
			status = 1;
	}
	close(fd);
	return (status);
}
