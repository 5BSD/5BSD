/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard
 */
#include <sys/types.h>
#include <sys/stat.h>
#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <unistd.h>
#include "switchboard.h"

static bool fail_alloc;
static void *
test_reallocarray(void *ptr, size_t n, size_t size)
{
	if (fail_alloc) {
		errno = ENOMEM;
		return (NULL);
	}
	return (reallocarray(ptr, n, size));
}
#define reallocarray test_reallocarray
#include "../reclaim_publish.c"
#undef reallocarray

struct switchboard_state sd;
const char *switchboard_run_dir = "run";
/* The one installed bundle claims this group; NULL installs no bundle. */
static const char *installed_group;
struct capbundle *bundle_registry_get(unsigned idx __unused)
{
	return ((struct capbundle *)(uintptr_t)1);
}
unsigned bundle_registry_count(void)
{
	return (installed_group != NULL ? 1 : 0);
}
uid_t bundle_registry_owner_uid(unsigned idx __unused) { return ((uid_t)-1); }
const char *capbundle_id(const struct capbundle *b __unused) { return ("Owner"); }
const char *capbundle_name(const struct capbundle *b __unused)
{
	return ("Owner.cap");
}
unsigned capbundle_ngroups(const struct capbundle *b __unused)
{
	return (installed_group != NULL ? 1 : 0);
}
const char *capbundle_group(const struct capbundle *b __unused,
    unsigned idx __unused) { return (installed_group); }

static void
create_file(const char *path)
{
	int fd;

	fd = open(path, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600);
	ATF_REQUIRE_MSG(fd != -1, "create %s: %s", path, strerror(errno));
	ATF_REQUIRE_EQ(0, close(fd));
}

ATF_TC_WITHOUT_HEAD(incomplete_publication_preserves_owners);
ATF_TC_BODY(incomplete_publication_preserves_owners, tc)
{
	struct svc_runtime svc = { .owner_uid = (uid_t)-1 };
	struct svc_runtime *unit = &svc;

	sd.services = &unit;
	sd.nservices = 1;
	svc.state = SVC_STATE_RUNNING;
	svc_reclaim_publish_live();
	ATF_REQUIRE_EQ(0, access("run/live/Owner", F_OK));
	fail_alloc = true;
	svc_reclaim_publish_live();
	ATF_CHECK_EQ(0, access("run/live/Owner", F_OK));
	ATF_CHECK(publish_dirty);
	fail_alloc = false;
	svc_reclaim_publish_if_dirty();
	ATF_CHECK(!publish_dirty);
	svc.state = SVC_STATE_STOPPING;
	svc_reclaim_publish_live();
	ATF_CHECK_EQ(0, access("run/live/Owner", F_OK));
	svc.state = SVC_STATE_STOPPED;
	svc_reclaim_publish_live();
	ATF_CHECK_EQ(-1, access("run/live/Owner", F_OK));
}

/*
 * A publication that fails before it reaches the markers is published again on
 * the next event, with no further change to the running set.
 */
ATF_TC_WITHOUT_HEAD(failed_publication_is_published_again);
ATF_TC_BODY(failed_publication_is_published_again, tc)
{
	struct svc_runtime svc = { .owner_uid = (uid_t)-1 };
	struct svc_runtime *unit = &svc;

	sd.services = &unit;
	sd.nservices = 1;
	svc.state = SVC_STATE_RUNNING;
	ATF_REQUIRE_EQ(0, mkdir("run", 0700));
	/* Not a directory, so Run/live cannot be opened. */
	create_file("run/live");
	svc_reclaim_mark_dirty();
	svc_reclaim_publish_if_dirty();
	ATF_CHECK(publish_dirty);
	ATF_REQUIRE_EQ(0, unlink("run/live"));
	svc_reclaim_publish_if_dirty();
	ATF_CHECK_EQ(0, access("run/live/Owner", F_OK));
	ATF_CHECK(!publish_dirty);
}

/*
 * No group marker is pruned while a claimed group's marker is missing, and the
 * groups are published again on the next event.
 */
ATF_TC_WITHOUT_HEAD(incomplete_group_publication_prunes_nothing);
ATF_TC_BODY(incomplete_group_publication_prunes_nothing, tc)
{
	installed_group = "claimed";
	ATF_REQUIRE_EQ(0, mkdir("run", 0700));
	ATF_REQUIRE_EQ(0, mkdir("run/groups", 0700));
	create_file("run/groups/stale");
	/* Opening a directory for writing fails with EISDIR, for root too. */
	ATF_REQUIRE_EQ(0, mkdir("run/groups/claimed", 0700));
	svc_reclaim_publish_live();
	ATF_CHECK_EQ(0, access("run/groups/stale", F_OK));
	ATF_CHECK(publish_dirty);
	ATF_REQUIRE_EQ(0, rmdir("run/groups/claimed"));
	svc_reclaim_publish_if_dirty();
	ATF_CHECK_EQ(0, access("run/groups/claimed", F_OK));
	ATF_CHECK_EQ(-1, access("run/groups/stale", F_OK));
	ATF_CHECK(!publish_dirty);
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, incomplete_publication_preserves_owners);
	ATF_TP_ADD_TC(tp, failed_publication_is_published_again);
	ATF_TP_ADD_TC(tp, incomplete_group_publication_prunes_nothing);
	return (atf_no_error());
}
