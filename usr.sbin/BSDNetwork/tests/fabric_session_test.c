/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <unistd.h>
#include <libservice.h>
#include "fabric_sessions.h"

struct fidl_bsd_connection { int fd, error; };
struct fabric_dispatch { int unused; };
static int admission_error, harden_error, create_error, bind_error;
static unsigned admitted, hardened, created, bound, destroyed, freed, closed;
static struct networkcmp_config config;
static struct service_identity identity;
static struct fidl_bsd_options options = FIDL_BSD_OPTIONS_INITIALIZER;
static struct bsd_network_v1_NetworkFabric_server operations;
static int cookie;

int
fabric_admission_from_service(const struct networkcmp_config *cfg,
    const char *listener, const struct service_identity *id, struct fabric_admission *out)
{
	ATF_CHECK(cfg == &config); ATF_CHECK(id == &identity);
	ATF_CHECK_STREQ("system.Network.Fabric", listener);
	admitted++;
	if (admission_error != 0) return (admission_error);
	*out = (struct fabric_admission){.role = NETWORKCMP_FABRIC_ROLE_AGENT,
	    .identity = {true, 10, 20, 3}};
	return (0);
}
int
service_harden_fd(int fd, unsigned flags)
{
	ATF_CHECK_EQ(admitted, hardened + 1); ATF_CHECK_EQ(0, flags);
	ATF_CHECK(fcntl(fd, F_GETFD) >= 0); hardened++;
	if (harden_error != 0) { errno = harden_error; return (-1); }
	return (0);
}
int
fidl_bsd_connection_create_with_options(int fd, enum fidl_bsd_role role,
    const struct fidl_bsd_options *opts, struct fidl_bsd_connection **out)
{
	ATF_CHECK_EQ(hardened, created + 1); ATF_CHECK_EQ(FIDL_BSD_SERVER, role);
	ATF_CHECK(opts == &options); created++;
	if (create_error != 0) return (create_error);
	*out = calloc(1, sizeof(**out)); ATF_REQUIRE(*out != NULL);
	(*out)->fd = fd;
	return (0);
}
int
fabric_dispatch_bind(struct fidl_bsd_connection *connection,
    const struct fabric_admission *admission,
    const struct bsd_network_v1_NetworkFabric_server *ops, void *context,
    struct fabric_dispatch **out)
{
	ATF_CHECK_EQ(created, bound + 1); ATF_CHECK(connection != NULL);
	ATF_CHECK_EQ(10, admission->identity.uniqueid); ATF_CHECK(ops == &operations);
	ATF_CHECK(context == &cookie); bound++;
	if (bind_error != 0) return (bind_error);
	*out = calloc(1, sizeof(**out)); ATF_REQUIRE(*out != NULL);
	return (0);
}
int
fidl_bsd_connection_error(const struct fidl_bsd_connection *connection)
{
	return (connection->error);
}
void
fidl_bsd_connection_close(struct fidl_bsd_connection *connection, int error)
{
	connection->error = error; closed++;
	if (connection->fd >= 0) {
		ATF_REQUIRE_EQ(0, close(connection->fd)); connection->fd = -1;
	}
}
void
fidl_bsd_connection_destroy(struct fidl_bsd_connection *connection)
{
	ATF_REQUIRE(connection != NULL);
	if (connection->fd >= 0) ATF_REQUIRE_EQ(0, close(connection->fd));
	destroyed++; free(connection);
}
void
fabric_dispatch_destroy(struct fabric_dispatch *dispatch)
{
	ATF_REQUIRE(dispatch != NULL); ATF_CHECK_EQ(destroyed, freed + 1);
	freed++; free(dispatch);
}
static void
reset(void)
{
	admission_error = harden_error = create_error = bind_error = 0;
	admitted = hardened = created = bound = destroyed = freed = closed = 0;
}
static int
make_session(int fd, struct fabric_session **out)
{
	return (fabric_session_create(fd, &config, "system.Network.Fabric", &identity,
	    &options, &operations, &cookie, out));
}

ATF_TC_WITHOUT_HEAD(fd_ownership);
ATF_TC_BODY(fd_ownership, tc)
{
	struct fabric_session *session;
	int pair[2];
	(void)tc;
	for (unsigned stage = 0; stage < 4; stage++) {
		reset(); ATF_REQUIRE_EQ(0, pipe(pair)); session = NULL;
		if (stage == 0) admission_error = EACCES;
		if (stage == 1) harden_error = EACCES;
		if (stage == 2) create_error = EACCES;
		if (stage == 3) bind_error = EACCES;
		ATF_CHECK_EQ(EACCES, make_session(pair[0], &session));
		ATF_CHECK(session == NULL);
		ATF_CHECK_ERRNO(EBADF, fcntl(pair[0], F_GETFD) == -1);
		ATF_CHECK_EQ(stage >= 1, hardened);
		ATF_CHECK_EQ(stage >= 2, created);
		ATF_CHECK_EQ(stage >= 3, bound);
		ATF_CHECK_EQ(stage == 3, destroyed); ATF_CHECK_EQ(0, freed);
		ATF_REQUIRE_EQ(0, close(pair[1]));
	}
	reset(); ATF_REQUIRE_EQ(0, pipe(pair));
	ATF_CHECK_EQ(EINVAL, make_session(pair[0], NULL));
	ATF_CHECK_ERRNO(EBADF, fcntl(pair[0], F_GETFD) == -1);
	ATF_CHECK_EQ(0, admitted); ATF_REQUIRE_EQ(0, close(pair[1]));
	ATF_CHECK_EQ(EINVAL, make_session(-1, &session)); ATF_CHECK(session == NULL);
}

ATF_TC_WITHOUT_HEAD(disconnect_drains_work);
ATF_TC_BODY(disconnect_drains_work, tc)
{
	struct fabric_session *session = NULL;
	struct fidl_bsd_connection *connection;
	int pair[2];
	(void)tc;
	reset(); ATF_REQUIRE_EQ(0, pipe(pair));
	ATF_REQUIRE_EQ(0, make_session(pair[0], &session));
	ATF_REQUIRE(session != NULL); connection = fabric_session_connection(session);
	ATF_CHECK(connection != NULL); ATF_CHECK_EQ(10, fabric_session_identity(session)->identity.uniqueid);
	ATF_REQUIRE_EQ(0, fabric_session_hold(session));
	ATF_REQUIRE_EQ(0, fabric_session_hold(session));
	ATF_CHECK_EQ(EBUSY, fabric_session_destroy(session));
	ATF_CHECK_EQ(0, destroyed); ATF_CHECK(fcntl(pair[0], F_GETFD) >= 0);
	fabric_session_disconnect(session, ECONNRESET);
	fabric_session_disconnect(session, EIO);
	ATF_CHECK_EQ(1, closed); ATF_CHECK_EQ(ECONNRESET, connection->error);
	ATF_CHECK_ERRNO(EBADF, fcntl(pair[0], F_GETFD) == -1);
	ATF_CHECK_EQ(ESHUTDOWN, fabric_session_hold(session));
	ATF_CHECK_EQ(EBUSY, fabric_session_destroy(session));
	ATF_REQUIRE_EQ(0, fabric_session_release(session));
	ATF_CHECK_EQ(EBUSY, fabric_session_destroy(session));
	ATF_REQUIRE_EQ(0, fabric_session_release(session));
	ATF_CHECK_EQ(EINVAL, fabric_session_release(session));
	ATF_REQUIRE_EQ(0, fabric_session_destroy(session));
	ATF_CHECK_EQ(1, destroyed); ATF_CHECK_EQ(1, freed);
	ATF_REQUIRE_EQ(0, close(pair[1]));
	ATF_CHECK(fabric_session_connection(NULL) == NULL);
	ATF_CHECK(fabric_session_identity(NULL) == NULL);
	ATF_CHECK_EQ(EINVAL, fabric_session_hold(NULL));
	ATF_CHECK_EQ(EINVAL, fabric_session_release(NULL));
	ATF_CHECK_EQ(EINVAL, fabric_session_destroy(NULL));
	fabric_session_disconnect(NULL, 0);
}
static int
adopt_session(struct fabric_sessions *table, uint64_t id, struct fabric_session **out)
{
	int pair[2], error;

	ATF_REQUIRE_EQ(0, pipe(pair));
	error = fabric_sessions_adopt(table, id, pair[0], &config,
	    "system.Network.Fabric", &identity, &options, &operations, &cookie, out);
	if (error != 0)
		ATF_CHECK_ERRNO(EBADF, fcntl(pair[0], F_GETFD) == -1);
	else
		ATF_CHECK(fcntl(pair[0], F_GETFD) >= 0);
	ATF_REQUIRE_EQ(0, close(pair[1]));
	return (error);
}

ATF_TC_WITHOUT_HEAD(table_drain_notifications);
ATF_TC_BODY(table_drain_notifications, tc)
{
	struct fabric_sessions *table;
	struct fabric_session *first, *second;
	uint64_t id = 99;
	(void)tc;
	reset();
	ATF_REQUIRE_EQ(0, fabric_sessions_create(&table));
	ATF_REQUIRE_EQ(0, adopt_session(table, 1, &first));
	ATF_REQUIRE_EQ(0, adopt_session(table, 2, &second));
	ATF_REQUIRE_EQ(0, fabric_session_hold(first));
	ATF_REQUIRE_EQ(0, fabric_session_hold(first));
	ATF_CHECK_EQ(EAGAIN, fabric_sessions_next_drained(table, &id));
	ATF_CHECK_EQ(99, id);
	ATF_CHECK_EQ(EBUSY, fabric_sessions_reported(table, 1));
	ATF_REQUIRE_EQ(0, fabric_sessions_disconnect(table, 1, ECONNRESET));
	ATF_REQUIRE_EQ(0, fabric_sessions_disconnect(table, 2, ECONNRESET));
	ATF_CHECK_EQ(ESHUTDOWN, fabric_session_hold(first));
	ATF_CHECK_EQ(EBUSY, fabric_sessions_destroy(table));
	/* A busy disconnected session does not prevent retiring another one. */
	ATF_REQUIRE_EQ(0, fabric_sessions_next_drained(table, &id));
	ATF_CHECK_EQ(2, id);
	ATF_CHECK_EQ(1, destroyed);
	ATF_CHECK(fabric_sessions_get(table, 1) == first);
	ATF_CHECK(fabric_sessions_get(table, 2) == NULL);
	/* Failed sends leave the report pending and consume its table slot. */
	ATF_REQUIRE_EQ(0, fabric_sessions_next_drained(table, &id));
	ATF_CHECK_EQ(2, id); ATF_CHECK_EQ(1, destroyed);
	ATF_CHECK_EQ(EBUSY, fabric_sessions_destroy(table));
	ATF_REQUIRE_EQ(0, fabric_sessions_reported(table, 2));
	ATF_CHECK_EQ(ENOENT, fabric_sessions_reported(table, 2));
	ATF_REQUIRE_EQ(0, fabric_session_release(first));
	ATF_CHECK_EQ(EAGAIN, fabric_sessions_next_drained(table, &id));
	ATF_REQUIRE_EQ(0, fabric_session_release(first));
	ATF_REQUIRE_EQ(0, fabric_sessions_next_drained(table, &id));
	ATF_CHECK_EQ(1, id); ATF_CHECK_EQ(2, destroyed);
	ATF_REQUIRE_EQ(0, fabric_sessions_disconnect(table, 1, EIO));
	ATF_REQUIRE_EQ(0, fabric_sessions_reported(table, 1));
	ATF_CHECK_EQ(ENOENT, fabric_sessions_disconnect(table, 1, EIO));
	ATF_REQUIRE_EQ(0, fabric_sessions_destroy(table));
}

ATF_TC_WITHOUT_HEAD(table_adoption_errors);
ATF_TC_BODY(table_adoption_errors, tc)
{
	struct fabric_sessions *table;
	struct fabric_session *session;
	uint64_t id = 99;
	(void)tc;
	reset();
	ATF_CHECK_EQ(EINVAL, fabric_sessions_create(NULL));
	ATF_REQUIRE_EQ(0, fabric_sessions_create(&table));
	ATF_CHECK_EQ(EINVAL, adopt_session(NULL, 1, &session));
	ATF_CHECK(session == NULL);
	ATF_CHECK_EQ(EINVAL, adopt_session(table, 0, &session));
	ATF_CHECK_EQ(EINVAL, adopt_session(table, 1, NULL));
	admission_error = EACCES;
	ATF_CHECK_EQ(EACCES, adopt_session(table, 10, &session));
	ATF_CHECK(session == NULL);
	reset();
	ATF_CHECK_EQ(ESTALE, adopt_session(table, 10, &session));
	ATF_CHECK_EQ(0, admitted);
	ATF_REQUIRE_EQ(0, adopt_session(table, 11, &session));
	ATF_CHECK_EQ(ESTALE, adopt_session(table, 9, &session));
	ATF_CHECK(session == NULL);
	ATF_CHECK_EQ(EINVAL, fabric_sessions_next_drained(NULL, &id));
	ATF_CHECK_EQ(EINVAL, fabric_sessions_next_drained(table, NULL));
	ATF_CHECK_EQ(EINVAL, fabric_sessions_reported(NULL, 1));
	ATF_CHECK_EQ(EINVAL, fabric_sessions_reported(table, 0));
	ATF_CHECK_EQ(ENOENT, fabric_sessions_reported(table, 12));
	ATF_CHECK_EQ(EINVAL, fabric_sessions_disconnect(NULL, 1, EIO));
	ATF_CHECK_EQ(EINVAL, fabric_sessions_disconnect(table, 0, EIO));
	ATF_CHECK(fabric_sessions_get(NULL, 1) == NULL);
	ATF_CHECK(fabric_sessions_get(table, 0) == NULL);
	ATF_REQUIRE_EQ(0, fabric_sessions_disconnect(table, 11, EIO));
	ATF_REQUIRE_EQ(0, fabric_sessions_next_drained(table, &id));
	ATF_CHECK_EQ(11, id);
	ATF_REQUIRE_EQ(0, fabric_sessions_reported(table, id));
	ATF_REQUIRE_EQ(0, adopt_session(table, UINT64_MAX, &session));
	ATF_REQUIRE_EQ(0, fabric_sessions_disconnect(table, UINT64_MAX, EIO));
	ATF_REQUIRE_EQ(0, fabric_sessions_next_drained(table, &id));
	ATF_CHECK_EQ(UINT64_MAX, id);
	ATF_REQUIRE_EQ(0, fabric_sessions_reported(table, id));
	ATF_CHECK_EQ(ESTALE, adopt_session(table, UINT64_MAX, &session));
	ATF_CHECK_EQ(ESTALE, adopt_session(table, 1, &session));
	ATF_REQUIRE_EQ(0, fabric_sessions_destroy(table));
	ATF_CHECK_EQ(EINVAL, fabric_sessions_destroy(NULL));
}

ATF_TC_WITHOUT_HEAD(table_capacity);
ATF_TC_BODY(table_capacity, tc)
{
	struct fabric_sessions *table;
	struct fabric_session *session;
	uint64_t id, next = NETWORKCMP_MAX_WORKERS + 1;
	(void)tc;
	reset();
	ATF_REQUIRE_EQ(0, fabric_sessions_create(&table));
	for (unsigned i = 1; i <= NETWORKCMP_MAX_WORKERS; i++) {
		ATF_REQUIRE_EQ(0, adopt_session(table, i, &session));
		/* Close the ordinary pipe so this case needs only two open FDs.
		 * The errored session stays tracked until reaped and reported.
		 */
		fidl_bsd_connection_close(fabric_session_connection(session), EIO);
	}
	ATF_CHECK_EQ(ENOSPC, adopt_session(table, next++, &session));
	ATF_CHECK(session == NULL);
	ATF_REQUIRE_EQ(0, fabric_sessions_next_drained(table, &id));
	ATF_CHECK_EQ(1, id);
	/* Destroying the session does not yet return the report's slot. */
	ATF_CHECK_EQ(ENOSPC, adopt_session(table, next++, &session));
	ATF_REQUIRE_EQ(0, fabric_sessions_reported(table, id));
	ATF_REQUIRE_EQ(0, adopt_session(table, next++, &session));
	fidl_bsd_connection_close(fabric_session_connection(session), EIO);
	ATF_CHECK_EQ(ENOENT, fabric_sessions_reported(table, 1));
	ATF_CHECK_EQ(ENOSPC, adopt_session(table, next++, &session));
	for (unsigned i = 0; i < NETWORKCMP_MAX_WORKERS; i++) {
		ATF_REQUIRE_EQ(0, fabric_sessions_next_drained(table, &id));
		ATF_REQUIRE_EQ(0, fabric_sessions_reported(table, id));
	}
	ATF_CHECK_EQ(EAGAIN, fabric_sessions_next_drained(table, &id));
	ATF_REQUIRE_EQ(0, fabric_sessions_destroy(table));
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, fd_ownership);
	ATF_TP_ADD_TC(tp, disconnect_drains_work);
	ATF_TP_ADD_TC(tp, table_drain_notifications);
	ATF_TP_ADD_TC(tp, table_adoption_errors);
	ATF_TP_ADD_TC(tp, table_capacity);
	return (atf_no_error());
}
