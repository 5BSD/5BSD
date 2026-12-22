/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * Unit tests for the descriptor hygiene of the system connector a test or
 * daemon personality Capsule keeps for CTL_OP_LOOKUP (capsule_ambient.h
 * capsule_ambient_pin, the body of capsule_set_system_connector()):
 *  - fd < 0 is rejected with EBADF and nothing is stored;
 *  - a second install closes the descriptor the first one pinned;
 *  - the kept descriptor has FD_CLOEXEC and FD_CLOFORK set: no child of
 *    Capsule inherits it (until channel S7 it survived fork, for getty).
 */
#include <sys/capsicum.h>

#include <errno.h>
#include <fcntl.h>
#include <unistd.h>

#include <atf-c.h>

#include "capsule_ambient.h"

/* A live descriptor to pin; the read end of a pipe is convenient and real. */
static int
make_fd(void)
{
	int p[2];

	ATF_REQUIRE_EQ(0, pipe(p));
	(void)close(p[1]);
	return (p[0]);
}

/* fd < 0 must be rejected with EBADF and leave the slot untouched. */
ATF_TC_WITHOUT_HEAD(negative_fd_rejected);
ATF_TC_BODY(negative_fd_rejected, tc)
{
	int slot = -1;

	errno = 0;
	ATF_CHECK_EQ(-1, capsule_ambient_pin(&slot, -1));
	ATF_CHECK_EQ(EBADF, errno);
	ATF_CHECK_EQ_MSG(-1, slot, "slot must stay empty on rejection");

	/* A non-empty slot must also survive a rejected install unchanged. */
	slot = make_fd();
	errno = 0;
	ATF_CHECK_EQ(-1, capsule_ambient_pin(&slot, -5));
	ATF_CHECK_EQ(EBADF, errno);
	ATF_CHECK(fcntl(slot, F_GETFD) != -1);	/* still open */
	(void)close(slot);
}

/*
 * A successful pin must leave the descriptor with FD_CLOEXEC and FD_CLOFORK
 * set, so no child of Capsule inherits it.
 */
ATF_TC_WITHOUT_HEAD(pin_sets_cloexec_and_clofork);
ATF_TC_BODY(pin_sets_cloexec_and_clofork, tc)
{
	int slot = -1;
	int fd = make_fd();
	int flags;

	ATF_REQUIRE_EQ(0, capsule_ambient_pin(&slot, fd));
	ATF_CHECK_EQ_MSG(fd, slot, "the pinned fd must be stored in the slot");

	flags = fcntl(slot, F_GETFD);
	ATF_REQUIRE(flags != -1);
	ATF_CHECK_MSG((flags & FD_CLOEXEC) != 0,
	    "the descriptor must have FD_CLOEXEC so it closes on execve");

	ATF_CHECK_MSG((flags & FD_CLOFORK) != 0,
	    "the descriptor must have FD_CLOFORK so no child inherits it");

	(void)close(slot);
}

/* Installing a second channel must close the descriptor the first one pinned. */
ATF_TC_WITHOUT_HEAD(second_install_closes_first);
ATF_TC_BODY(second_install_closes_first, tc)
{
	int slot = -1;
	int first = make_fd();
	int second = make_fd();

	ATF_REQUIRE_EQ(0, capsule_ambient_pin(&slot, first));
	ATF_REQUIRE_EQ(first, slot);

	ATF_REQUIRE_EQ(0, capsule_ambient_pin(&slot, second));
	ATF_CHECK_EQ_MSG(second, slot, "slot must now hold the replacement");

	/* The first descriptor must have been closed by the replacement. */
	errno = 0;
	ATF_CHECK_EQ_MSG(-1, fcntl(first, F_GETFD),
	    "the previously pinned fd must be closed on replace");
	ATF_CHECK_EQ(EBADF, errno);

	(void)close(slot);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, negative_fd_rejected);
	ATF_TP_ADD_TC(tp, pin_sets_cloexec_and_clofork);
	ATF_TP_ADD_TC(tp, second_install_closes_first);
	return (atf_no_error());
}
