/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * Capability mode (mapped-state design rev 2.2.1, section 7.3): a store
 * opens, creates, rebuilds and serves in capability mode on a directory
 * descriptor limited to exactly the rights the design lists, and a
 * descriptor lacking any one of them is refused with ENOTCAPABLE and the
 * right named.  cap_enter(2) is for life, so each case runs in a child.
 */

#include <sys/param.h>
#include <sys/capsicum.h>

#include "mapstate_test.h"

static const struct {
	uint64_t	right;
	const char	*name;
	bool		rdonly;		/* also needed read-only */
} rights[] = {
	{ CAP_LOOKUP, "CAP_LOOKUP", true },
	{ CAP_CREATE, "CAP_CREATE", true },
	{ CAP_READ, "CAP_READ", true },
	{ CAP_WRITE, "CAP_WRITE", true },
	{ CAP_PREAD, "CAP_PREAD", true },
	{ CAP_PWRITE, "CAP_PWRITE", true },
	{ CAP_FTRUNCATE, "CAP_FTRUNCATE", true },
	{ CAP_FSTAT, "CAP_FSTAT", true },
	{ CAP_FSTATFS, "CAP_FSTATFS", true },
	{ CAP_FSYNC, "CAP_FSYNC", true },
	{ CAP_MMAP_RW, "CAP_MMAP_RW", true },
	{ CAP_FLOCK, "CAP_FLOCK", true },
	{ CAP_FCNTL, "CAP_FCNTL", true },
	{ CAP_MKDIRAT, "CAP_MKDIRAT", false },
	{ CAP_RENAMEAT_SOURCE, "CAP_RENAMEAT_SOURCE", false },
	{ CAP_RENAMEAT_TARGET, "CAP_RENAMEAT_TARGET", false },
	{ CAP_UNLINKAT, "CAP_UNLINKAT", false },
};

/*
 * A directory descriptor with the design's rights, less those of entry
 * skip (or none).  Several rights share bits (CAP_PREAD is CAP_SEEK and
 * CAP_READ), so clearing one may take others with it.
 */
static int
limited_dirfd(int skip, bool rdonly, cap_rights_t *rp)
{
	cap_rights_t r;
	size_t i;
	int fd;

	fd = mt_dirfd();
	cap_rights_init(&r);
	for (i = 0; i < nitems(rights); i++)
		if (!rdonly || rights[i].rdonly)
			cap_rights_set(&r, rights[i].right);
	if (skip >= 0)
		cap_rights_clear(&r, rights[skip].right);
	ATF_REQUIRE(cap_rights_limit(fd, &r) == 0);
	if (rp != NULL)
		*rp = r;
	return (fd);
}

static void
child_wait(pid_t pid)
{
	int status;

	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_REQUIRE_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "child status %#x", status);
}

ATF_TC_WITHOUT_HEAD(capability_mode_lifecycle);
ATF_TC_BODY(capability_mode_lifecycle, tc)
{
	struct mapstate_schema s = mt_schema(0);
	pid_t pid;

	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		struct mapstate *ms, *anon;
		struct mapstate_frozen *fz;
		struct mapstate_txn *tx;
		struct mapstate_view *v;
		const void *p;
		size_t vlen;
		uint8_t ep[EPT_SIZE];
		int fd, rc, efd;

		fd = limited_dirfd(-1, false, NULL);
		if (cap_enter() != 0)
			_exit(2);
		MT_CHILD_OK(mapstate_open(fd, &s, MAPSTATE_O_CREATE, &ms));
		MT_CHILD_OK(mapstate_txn_begin(ms, &tx));
		MT_CHILD_OK(mapstate_put(tx, T_KV, "k", 1, "v", 1));
		MT_CHILD_OK(mapstate_frozen_begin(tx, T_FROZEN, &fz));
		MT_CHILD_OK(mapstate_frozen_add(fz, "f", 1, "z", 1, 0));
		MT_CHILD_OK(mapstate_frozen_commit(fz));
		MT_CHILD_OK(mapstate_txn_commit(tx));
		MT_CHILD_OK(mapstate_close(ms));
		/* Clean reopen. */
		MT_CHILD_OK(mapstate_open(fd, &s, 0, &ms));
		MT_CHILD_OK(mapstate_view_alloc(ms, &v));
		MT_CHILD_OK(mapstate_view_begin(v));
		MT_CHILD_OK(mapstate_get(v, T_FROZEN, "f", 1, &p, &vlen));
		mapstate_view_end(v);
		mapstate_view_free(v);
		MT_CHILD_OK(mapstate_close(ms));
		/* A garbled epoch: the rebuild renames and removes. */
		efd = openat(fd, MT_EPOCH, O_RDWR);
		if (efd < 0 || pread(efd, ep, sizeof(ep), 0) != sizeof(ep))
			_exit(3);
		ep[EPT_OPEN] ^= 1;
		if (pwrite(efd, ep, sizeof(ep), 0) != sizeof(ep))
			_exit(4);
		(void)close(efd);
		rc = mapstate_open(fd, &s, 0, &ms);
		if (rc != MAPSTATE_REBUILD)
			_exit(5);
		MT_CHILD_OK(mapstate_close(ms));
		rc = mapstate_open(fd, &s, 0, &ms);	/* clean again */
		MT_CHILD_OK(rc);
		MT_CHILD_OK(mapstate_close(ms));
		MT_CHILD_OK(mapstate_open_anon(&s, &anon));
		MT_CHILD_OK(mapstate_close(anon));
		_exit(0);
	}
	child_wait(pid);
}

ATF_TC_WITHOUT_HEAD(each_missing_right_named);
ATF_TC_BODY(each_missing_right_named, tc)
{
	struct mapstate_schema s = mt_schema(0);
	cap_rights_t have, one;
	struct mapstate *ms;
	size_t i, j;
	int fd;

	ms = mt_open(&s, MAPSTATE_O_CREATE, 0);
	MT_OK(mapstate_close(ms));
	for (i = 0; i < nitems(rights); i++) {
		fd = limited_dirfd((int)i, false, &have);
		ATF_REQUIRE_EQ_MSG(ENOTCAPABLE, mapstate_open(fd, &s, 0, &ms),
		    "without %s", rights[i].name);
		/* The right named is one the descriptor lacks. */
		for (j = 0; j < nitems(rights); j++)
			if (strcmp(mapstate_errdetail() + strlen("dirfd lacks "),
			    rights[j].name) == 0)
				break;
		ATF_REQUIRE_MSG(j < nitems(rights), "detail \"%s\" without %s",
		    mapstate_errdetail(), rights[i].name);
		cap_rights_init(&one, rights[j].right);
		ATF_REQUIRE_MSG(!cap_rights_contains(&have, &one),
		    "%s named, but held, without %s", rights[j].name,
		    rights[i].name);
		(void)close(fd);
	}
	/* The positive control: all of them. */
	fd = limited_dirfd(-1, false, NULL);
	MT_OK(mapstate_open(fd, &s, 0, &ms));
	MT_OK(mapstate_close(ms));
	(void)close(fd);
}

ATF_TC_WITHOUT_HEAD(rdonly_needs_fewer_rights);
ATF_TC_BODY(rdonly_needs_fewer_rights, tc)
{
	struct mapstate_schema s = mt_schema(0);
	struct mapstate *ms;
	int fd;

	ms = mt_open(&s, MAPSTATE_O_CREATE, 0);
	mt_put(ms, T_KV, "k", "v");
	MT_OK(mapstate_close(ms));
	fd = limited_dirfd(-1, true, NULL);
	MT_OK(mapstate_open(fd, &s, MAPSTATE_O_RDONLY, &ms));
	mt_expect(ms, T_KV, "k", "v");
	MT_OK(mapstate_close(ms));
	/* Not enough for a writer. */
	ATF_REQUIRE_EQ(ENOTCAPABLE, mapstate_open(fd, &s, 0, &ms));
	(void)close(fd);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, capability_mode_lifecycle);
	ATF_TP_ADD_TC(tp, each_missing_right_named);
	ATF_TP_ADD_TC(tp, rdonly_needs_fewer_rights);
	return (atf_no_error());
}
