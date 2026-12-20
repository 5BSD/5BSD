/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#include <atf-c.h>
int quota_daemon_main(void);
/* Fault injection at the storage boundary; grant() itself is production code. */
#define bsdfilesystem_destroy_tree quota_destroy
#define tzfs_get_one_prop quota_getprop
#define tzfs_set_prop_string quota_setstring
#define tzfs_promote quota_promote
#define tzfs_rename quota_rename
#define tzfs_snapshot quota_snapshot
#define tzfs_clone quota_clone
#define bsdfilesystem_count_snapshots quota_snapshots
#define tzfs_openat quota_openat
#define tzfs_derive quota_derive
#define tzfs_mount quota_mount
#define tzfs_mount_wait quota_mount_wait
#define tzfs_destroy quota_claim_destroy
#define tzfs_unmount quota_unmount
#define tzfs_set_prop_uint64 quota_setprop
#define tzfs_limit_dataset_ioctls_by_rights quota_limit
#define bsdfilesystem_ensure_path quota_ensure
#define bsdfilesystem_ensure_path_created quota_ensure_created
#define bsdfilesystem_count_children quota_children
#define main quota_daemon_main
#include "../request.c"
#undef main

static int mount_error;
static int property_error, property_calls, mount_calls, open_calls;
static int issued[16], issued_count;
static bool missing_leaf;
static int child_count, count_error, count_calls, ensure_calls;
static int snapshot_calls, snapshot_error, clone_calls;
static uint64_t property_value;
static int marker_error, marker_calls, promote_calls, rename_calls;
static int origin_error, destroy_calls;
static const char *origin_value = "records";
/* G0: mount waits, claim local properties, undo of a new claim. */
static int mount_wait_calls, local_calls, local_error, local_fail_index;
static int refquota_after_local, claim_destroy_calls, claim_destroy_error;
static char local_names[4][16], claim_destroyed[BSDFILESYSTEM_NAME_MAX];
static uint64_t local_values[4];
static bool leaf_raced;
static int local_get_calls, local_get_error, local_before_promote;
static uint32_t local_source;
static int base_calls, local_before_mount;
static bool clone_ok;

int quota_destroy(int fd, const char *name)
{
	ATF_REQUIRE(fcntl(fd, F_GETFD) >= 0);
	ATF_REQUIRE(name[0] != '\0');
	destroy_calls++;
	return (errno = ENOTSUP, -1);
}

int
quota_getprop(int fd, const char *name, char *value, size_t length,
    uint64_t *number, int *is_string, uint32_t *source)
{
	ATF_REQUIRE(fcntl(fd, F_GETFD) >= 0);
	if (strcmp(name, BSDFILESYSTEM_TXN_BASE_PROP) != 0) {
		/* A local property's source (claim_ensure_local_properties()). */
		local_get_calls++;
		if (local_get_error != 0)
			return (errno = local_get_error, -1);
		*number = 0;
		*is_string = 0;
		*source = local_source;
		return (0);
	}
	if (origin_error != 0)
		return (errno = origin_error, -1);
	strlcpy(value, origin_value, length);
	*number = 0;
	*is_string = 1;
	*source = 0;
	return (0);
}
int
quota_setstring(int fd, const char *name, const char *value)
{
	ATF_REQUIRE(fcntl(fd, F_GETFD) >= 0);
	ATF_CHECK_STREQ(BSDFILESYSTEM_TXN_BASE_PROP, name);
	if (value[0] != '\0') {
		/* TXN_BEGIN records the base claim on the staging clone. */
		ATF_CHECK_STREQ("records", value);
		base_calls++;
		return (0);
	}
	marker_calls++;
	return (marker_error == 0 ? 0 : (errno = marker_error, -1));
}
int quota_promote(int fd __unused)
{
	promote_calls++;
	local_before_promote = local_calls;
	return (errno = ENOTSUP, -1);
}
int quota_rename(int fd __unused, const char *from __unused, const char *to __unused)
{
	rename_calls++;
	return (errno = ENOTSUP, -1);
}


static int
quota_fd(void)
{
	int fd = open(".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);

	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE(issued_count < (int)nitems(issued));
	issued[issued_count++] = fd;
	return (fd);
}
int
quota_openat(int fd __unused, const char *name __unused,
    uint64_t rights __unused, uint32_t flags __unused)
{
	open_calls++;
	if (missing_leaf && open_calls == 1)
		return (errno = ENOENT, -1);
	return (quota_fd());
}
int quota_derive(int fd __unused, uint64_t rights __unused) { return (quota_fd()); }
int
quota_ensure(int fd __unused, const char *name __unused, uint64_t rights __unused)
{
	ensure_calls++;
	return (quota_fd());
}
int
quota_ensure_created(int fd __unused, const char *name __unused,
    uint64_t rights __unused, bool *createdp)
{
	ensure_calls++;
	*createdp = !leaf_raced;
	return (quota_fd());
}
int
quota_children(int fd)
{
	ATF_REQUIRE(fcntl(fd, F_GETFD) >= 0);
	count_calls++;
	return (count_error != 0 ? (errno = count_error, -1) : child_count);
}
int quota_snapshots(int fd) { return (quota_children(fd)); }
int
quota_snapshot(int fd, const char *name)
{
	ATF_REQUIRE(fcntl(fd, F_GETFD) >= 0);
	ATF_REQUIRE(name[0] != '\0');
	snapshot_calls++;
	return (snapshot_error == 0 ? 0 : (errno = snapshot_error, -1));
}
int
quota_clone(int fd __unused, int origin __unused,
    const char *snapshot __unused, const char *name __unused)
{
	clone_calls++;
	if (clone_ok)	/* tzfs_clone() returns the clone's handle */
		return (quota_fd());
	return (errno = ENOTSUP, -1);
}
int
quota_setprop(int fd, const char *name, uint64_t value)
{
	ATF_REQUIRE(fcntl(fd, F_GETFD) >= 0);
	if (strcmp(name, "refquota") != 0) {
		/* A claim's local property (claim_ensure_local_properties()). */
		int i = local_calls++;

		ATF_REQUIRE(i < (int)nitems(local_names));
		strlcpy(local_names[i], name, sizeof(local_names[i]));
		local_values[i] = value;
		return (local_error != 0 && i == local_fail_index ?
		    (errno = local_error, -1) : 0);
	}
	property_calls++;
	property_value = value;
	refquota_after_local = local_calls;
	return (property_error == 0 ? 0 : (errno = property_error, -1));
}
int
quota_mount(int fd __unused, bool ro __unused)
{
	mount_calls++;
	local_before_mount = local_calls;
	if (mount_error != 0) return (errno = mount_error, -1);
	return (quota_fd());
}
/* The claim path's only mount: one ZFD_MOUNT_F_WAIT call, never a retry. */
int
quota_mount_wait(int fd __unused, bool ro __unused)
{
	mount_calls++;
	mount_wait_calls++;
	if (mount_error != 0) return (errno = mount_error, -1);
	return (quota_fd());
}
int
quota_claim_destroy(int fd, const char *name)
{
	ATF_REQUIRE(fcntl(fd, F_GETFD) >= 0);
	claim_destroy_calls++;
	strlcpy(claim_destroyed, name, sizeof(claim_destroyed));
	return (claim_destroy_error == 0 ? 0 :
	    (errno = claim_destroy_error, -1));
}
int quota_unmount(int fd __unused) { return (0); }
int quota_limit(int fd __unused, uint64_t rights __unused, uint32_t flags __unused)
{ return (0); }

static void
quota_setup(struct bsdfilesystem_state *st, struct tzfs_conn *conn,
    struct bsdfilesystem_request *rq)
{
	memset(st, 0, sizeof(*st));
	memset(conn, 0, sizeof(*conn));
	/* Open logging before tracking descriptors: a lazy syslog socket can
	 * reuse a correctly closed fixture fd and invalidate the F_GETFD test. */
	openlog("quota_test", LOG_NDELAY, LOG_USER);
	memset(rq, 0, sizeof(*rq));
	st->boot_fd = 42; /* Never dereferenced by the injected storage boundary. */
	st->cfg.default_refquota = BSDFILESYSTEM_MIN_REFQUOTA;
	strlcpy(st->cfg.ephemeral, "selected/ephemeral", sizeof(st->cfg.ephemeral));
	strlcpy(st->boot_name, "boot", sizeof(st->boot_name));
	strlcpy(conn->client, "org.test.quota.client", sizeof(conn->client));
	strlcpy(rq->dataset, "records", sizeof(rq->dataset));
	rq->lifetime = BSDFILESYSTEM_BOOT;
	rq->rights = ZH_MOUNT;
	rq->deliver = BSDFILESYSTEM_DELIVER_MOUNTED;
	property_error = property_calls = mount_calls = open_calls = issued_count = 0;
	property_value = 0;
	marker_error = marker_calls = promote_calls = rename_calls = 0;
	origin_error = destroy_calls = 0;
	origin_value = "records";
	snapshot_calls = snapshot_error = clone_calls = 0;
	missing_leaf = false;
	child_count = count_error = count_calls = ensure_calls = 0;
	mount_error = 0;
	mount_wait_calls = local_calls = local_error = local_fail_index = 0;
	refquota_after_local = -1;
	claim_destroy_calls = claim_destroy_error = 0;
	memset(local_names, 0, sizeof(local_names));
	memset(local_values, 0, sizeof(local_values));
	claim_destroyed[0] = '\0';
	leaf_raced = false;
	local_get_calls = local_get_error = 0;
	local_before_promote = -1;
	/* The default source of a local property: inherited. */
	local_source = BSDFILESYSTEM_ZPROP_SRC_INHERITED;
	base_calls = 0;
	local_before_mount = -1;
	clone_ok = false;
}

ATF_TC_WITHOUT_HEAD(commit_marker_failure);
ATF_TC_BODY(commit_marker_failure, tc)
{
	struct bsdfilesystem_state st;
	struct tzfs_conn conn;
	struct bsdfilesystem_request rq;
	struct bsdfilesystem_version_request version;
	struct tzfs_msg message;
	char ns[BSDFILESYSTEM_MAXPATH];
	const int errors[] = { EPERM, ENOSPC, EIO, 0 };

	for (unsigned i = 0; i < nitems(errors); i++) {
		quota_setup(&st, &conn, &rq);
		conn_anchors_init(&conn);
		st.persistent_fd = 42;
		strlcpy(st.cfg.persistent, "selected/persistent", sizeof(st.cfg.persistent));
		strlcpy(conn.container, "org.test.quota/client", sizeof(conn.container));
		memset(&version, 0, sizeof(version));
		version.op = BSDFILESYSTEM_OP_TXN_COMMIT;
		version.lifetime = BSDFILESYSTEM_PERSISTENT;
		version.scope = BSDFILESYSTEM_SCOPE_UNIT;
		strlcpy(version.dataset, "records", sizeof(version.dataset));
		gen_version_id(version.version, sizeof(version.version));
		ATF_REQUIRE(storage_namespace_scope(conn.container, (const char (*)[64])conn.groups,
		    version.scope, version.group, version.lifetime, ns, sizeof(ns)));
		for (unsigned j = 0; j < 2; j++) {
			conn.anchors[j].fd = quota_fd();
			snprintf(conn.anchors[j].dataset, sizeof(conn.anchors[j].dataset),
			    "%s/%s/%s", st.cfg.persistent, ns,
			    j == 0 ? version.dataset : version.version);
		}
		memset(&message, 0, sizeof(message));
		message.reply_fd = -1;
		marker_error = errors[i];
		bsdfilesystem_serve_version(&st, &conn, &version, &message);
		ATF_REQUIRE(message.replied);
		ATF_CHECK_EQ(sizeof(struct bsdfilesystem_reply), message.reply_length);
		ATF_CHECK_EQ(-1, message.reply_fd);
		ATF_CHECK_EQ(errors[i] != 0 ? errors[i] : ENOTSUP, message.reply.rp.status);
		ATF_CHECK_EQ(1, marker_calls);
		ATF_CHECK_EQ(errors[i] == 0 ? 1 : 0, promote_calls);
		ATF_CHECK_EQ(0, rename_calls);
		for (int j = 0; j < issued_count; j++) {
			if (j < 2 && errors[i] != 0) {
				ATF_CHECK_EQ(issued[j], conn.anchors[j].fd);
				ATF_CHECK(fcntl(issued[j], F_GETFD) >= 0);
				close(issued[j]);
			} else
				ATF_CHECK_ERRNO(EBADF, fcntl(issued[j], F_GETFD) == -1);
		}
	}
}

ATF_TC_WITHOUT_HEAD(abort_origin_binding);
ATF_TC_BODY(abort_origin_binding, tc)
{
	struct bsdfilesystem_state st;
	struct tzfs_conn conn;
	struct bsdfilesystem_request rq;
	struct bsdfilesystem_version_request version;
	struct tzfs_msg message;
	char ns[BSDFILESYSTEM_MAXPATH];
	const char *origins[] = { "other", "", "records", "records" };

	for (unsigned i = 0; i < nitems(origins); i++) {
		quota_setup(&st, &conn, &rq);
		conn_anchors_init(&conn);
		st.persistent_fd = 42;
		strlcpy(st.cfg.persistent, "selected/persistent", sizeof(st.cfg.persistent));
		strlcpy(conn.container, "org.test.quota/client", sizeof(conn.container));
		memset(&version, 0, sizeof(version));
		version.op = BSDFILESYSTEM_OP_TXN_ABORT;
		version.lifetime = BSDFILESYSTEM_PERSISTENT;
		version.scope = BSDFILESYSTEM_SCOPE_UNIT;
		strlcpy(version.dataset, "records", sizeof(version.dataset));
		gen_version_id(version.version, sizeof(version.version));
		ATF_REQUIRE(storage_namespace_scope(conn.container, (const char (*)[64])conn.groups,
		    version.scope, version.group, version.lifetime, ns, sizeof(ns)));
		conn.anchors[0].fd = quota_fd();
		snprintf(conn.anchors[0].dataset, sizeof(conn.anchors[0].dataset),
		    "%s/%s/%s", st.cfg.persistent, ns, version.version);
		origin_value = origins[i];
		origin_error = i == 2 ? EIO : 0;
		memset(&message, 0, sizeof(message));
		message.reply_fd = -1;
		bsdfilesystem_serve_version(&st, &conn, &version, &message);
		ATF_REQUIRE(message.replied);
		ATF_CHECK_EQ(sizeof(struct bsdfilesystem_reply), message.reply_length);
		ATF_CHECK_EQ(-1, message.reply_fd);
		ATF_CHECK_EQ(i == 3 ? ENOTSUP : (i == 2 ? EIO : EINVAL),
		    message.reply.rp.status);
		ATF_CHECK_EQ(i == 3 ? 1 : 0, destroy_calls);
		for (int j = 0; j < issued_count; j++) {
			if (j == 0 && i != 3) {
				ATF_CHECK_EQ(issued[j], conn.anchors[0].fd);
				ATF_CHECK(fcntl(issued[j], F_GETFD) >= 0);
				close(issued[j]);
			} else
				ATF_CHECK_ERRNO(EBADF, fcntl(issued[j], F_GETFD) == -1);
		}
	}
}

ATF_TC_WITHOUT_HEAD(version_count_admission);
ATF_TC_BODY(version_count_admission, tc)
{
	struct bsdfilesystem_state st;
	struct tzfs_conn conn;
	struct bsdfilesystem_request rq;
	struct bsdfilesystem_version_request version;
	struct tzfs_msg message;
	const int errors[] = { EIO, EINVAL, ENOMEM, 0, 0 };

	for (unsigned transaction = 0; transaction < 2; transaction++) {
		for (unsigned i = 0; i < nitems(errors); i++) {
			quota_setup(&st, &conn, &rq);
			st.persistent_fd = 42;
			strlcpy(conn.container, "org.test.quota/client", sizeof(conn.container));
			memset(&version, 0, sizeof(version));
			version.op = transaction ? BSDFILESYSTEM_OP_TXN_BEGIN :
			    BSDFILESYSTEM_OP_SNAPSHOT;
			version.lifetime = BSDFILESYSTEM_PERSISTENT;
			version.scope = BSDFILESYSTEM_SCOPE_UNIT;
			strlcpy(version.dataset, "records", sizeof(version.dataset));
			memset(&message, 0, sizeof(message));
			message.reply_fd = -1;
			count_error = errors[i];
			child_count = (transaction ? BSDFILESYSTEM_NS_MAX_CLAIMS :
			    BSDFILESYSTEM_MAX_SNAPSHOTS) - (i == 4 ? 1 : 0);
			/* Below-limit transactions reach snapshot, then stop there.
			 * No fixture operation pretends to create a real ZFS clone. */
			snapshot_error = transaction ? ENOTSUP : 0;
			bsdfilesystem_serve_version(&st, &conn, &version, &message);
			ATF_REQUIRE(message.replied);
			ATF_CHECK_EQ(sizeof(message.reply.vrp), message.reply_length);
			ATF_CHECK_EQ(-1, message.reply_fd);
			ATF_CHECK_EQ(i < 3 ? errors[i] : i == 3 ? EDQUOT :
			    transaction ? ENOTSUP : 0, message.reply.vrp.status);
			ATF_CHECK_EQ(1, count_calls);
			ATF_CHECK_EQ(i == 4 ? 1 : 0, snapshot_calls);
			ATF_CHECK_EQ(0, clone_calls);
			ATF_CHECK_EQ(0, mount_calls);
			ATF_CHECK_EQ(0, property_calls);
			if (i != 4 || transaction)
				ATF_CHECK_STREQ("", message.reply.vrp.version);
			else
				ATF_CHECK(message.reply.vrp.version[0] != '\0');
			for (int j = 0; j < issued_count; j++)
				ATF_CHECK_ERRNO(EBADF, fcntl(issued[j], F_GETFD) == -1);
		}
	}
}

ATF_TC_WITHOUT_HEAD(claim_count_admission);
ATF_TC_BODY(claim_count_admission, tc)
{
	struct bsdfilesystem_state st;
	struct tzfs_conn conn;
	struct bsdfilesystem_request rq;
	char dataset[BSDFILESYSTEM_MAXPATH];
	int keep, result, saved;
	const int errors[] = { EIO, EINVAL, ENOMEM, 0, 0, EIO };

	for (unsigned i = 0; i < nitems(errors); i++) {
		quota_setup(&st, &conn, &rq);
		missing_leaf = i != 5;
		count_error = errors[i];
		child_count = i == 3 ? BSDFILESYSTEM_NS_MAX_CLAIMS :
		    BSDFILESYSTEM_NS_MAX_CLAIMS - 1;
		result = grant(&st, &conn, &rq, dataset, sizeof(dataset), &keep);
		saved = errno;
		if (i < 4) {
			ATF_CHECK_EQ(-1, result);
			ATF_CHECK_EQ(i == 3 ? EDQUOT : errors[i], saved);
			ATF_CHECK_EQ(-1, keep);
			ATF_CHECK_EQ(1, ensure_calls); /* Namespace only; no new leaf. */
			ATF_CHECK_EQ(0, property_calls);
			ATF_CHECK_EQ(0, mount_calls);
		} else {
			ATF_REQUIRE_MSG(result >= 0, "grant: %s", strerror(saved));
			ATF_REQUIRE(keep >= 0);
			ATF_CHECK_EQ(i == 4 ? 2 : 1, ensure_calls);
			ATF_CHECK_EQ(1, property_calls);
			ATF_CHECK_EQ(1, mount_calls);
			close(result);
			close(keep);
		}
		/* Existing claims never need a new-object count. */
		ATF_CHECK_EQ(i == 5 ? 0 : 1, count_calls);
		for (int j = 0; j < issued_count; j++)
			ATF_CHECK_ERRNO(EBADF, fcntl(issued[j], F_GETFD) == -1);
	}
}

ATF_TC_WITHOUT_HEAD(refquota_failure_denies_delivery);
ATF_TC_BODY(refquota_failure_denies_delivery, tc)
{
	const int failures[] = { EPERM, ENOSPC, EIO };
	struct bsdfilesystem_state st;
	struct tzfs_conn conn;
	struct bsdfilesystem_request rq;
	char dataset[BSDFILESYSTEM_MAXPATH];
	int keep, result;

	for (unsigned mode = 0; mode < 2; mode++) {
		for (unsigned i = 0; i < nitems(failures); i++) {
			quota_setup(&st, &conn, &rq);
			rq.deliver = mode == 0 ? BSDFILESYSTEM_DELIVER_HANDLE :
			    BSDFILESYSTEM_DELIVER_MOUNTED;
			property_error = failures[i];
			result = grant(&st, &conn, &rq, dataset, sizeof(dataset), &keep);
			ATF_CHECK_EQ(-1, result);
			ATF_CHECK_EQ(failures[i], errno);
			ATF_CHECK_EQ(-1, keep);
			ATF_CHECK_EQ(1, property_calls);
			ATF_CHECK_EQ(st.cfg.default_refquota, property_value);
			ATF_CHECK_EQ(0, mount_calls);
			/* Only the provisioning open; no delivered handle reopen. */
			ATF_CHECK_EQ(1, open_calls);
			for (int j = 0; j < issued_count; j++)
				ATF_CHECK_ERRNO(EBADF, fcntl(issued[j], F_GETFD) == -1);
		}
	}
}

ATF_TC_WITHOUT_HEAD(refquota_success_and_readonly_recovery);
ATF_TC_BODY(refquota_success_and_readonly_recovery, tc)
{
	struct bsdfilesystem_state st;
	struct tzfs_conn conn;
	struct bsdfilesystem_request rq;
	char dataset[BSDFILESYSTEM_MAXPATH];
	int keep, result;

	for (unsigned mode = 0; mode < 3; mode++) {
		quota_setup(&st, &conn, &rq);
		if (mode == 1) {
			rq.deliver = BSDFILESYSTEM_DELIVER_MOUNTED_RO;
			property_error = ENOSPC;
		} else if (mode == 2) {
			st.cfg.default_refquota = 0;
		} else {
			rq.quota = 2 * BSDFILESYSTEM_MIN_REFQUOTA;
		}
		result = grant(&st, &conn, &rq, dataset, sizeof(dataset), &keep);
		ATF_REQUIRE_MSG(result >= 0, "grant: %s", strerror(errno));
		ATF_REQUIRE(keep >= 0);
		ATF_CHECK_EQ(mode == 0 ? 1 : 0, property_calls);
		if (mode == 0)
			ATF_CHECK_EQ(rq.quota, property_value);
		ATF_CHECK_EQ(1, mount_calls);
		close(result);
		close(keep);
		for (int j = 0; j < issued_count; j++)
			ATF_CHECK_ERRNO(EBADF, fcntl(issued[j], F_GETFD) == -1);
	}
}

ATF_TC_WITHOUT_HEAD(client_quota);
ATF_TC_BODY(client_quota, tc)
{
	struct fs_worker entries[FS_MAX_LABEL_WORKERS];
	struct fs_worker *head = NULL;

	memset(entries, 0, sizeof(entries));
	for (unsigned i = 0; i < nitems(entries); i++) {
		ATF_REQUIRE(fs_worker_admit(head, "org.test.busy"));
		strlcpy(entries[i].label, "org.test.busy", sizeof(entries[i].label));
		entries[i].next = head;
		head = &entries[i];
	}
	ATF_CHECK(!fs_worker_admit(head, "org.test.busy"));
	ATF_CHECK(fs_worker_admit(head, "org.test.peer"));
	/* Removing the exiting session returns its client's admission slot. */
	head = head->next;
	ATF_CHECK(fs_worker_admit(head, "org.test.busy"));
	ATF_CHECK(fs_worker_admit(head, "org.test.peer"));
}
ATF_TC_WITHOUT_HEAD(worker_shutdown);
ATF_TC_BODY(worker_shutdown, tc)
{
	struct fs_worker *head = NULL, *entry;
	int descriptors[2], status;
	pid_t children[2];

	for (unsigned i = 0; i < nitems(descriptors); i++) {
		entry = calloc(1, sizeof(*entry));
		ATF_REQUIRE(entry != NULL);
		children[i] = pdfork(&entry->pd, PD_CLOEXEC | PD_NOWAITPID);
		ATF_REQUIRE_MSG(children[i] >= 0,
		    "pdfork(PD_CLOEXEC | PD_NOWAITPID): %s (errno %d)",
		    strerror(errno), errno);
		if (children[i] == 0)
			for (;;)
				pause();
		descriptors[i] = entry->pd;
		entry->next = head;
		head = entry;
	}
	ATF_REQUIRE_EQ(0, fs_workers_stop(&head));
	ATF_CHECK(head == NULL);
	for (unsigned i = 0; i < nitems(descriptors); i++) {
		ATF_CHECK_ERRNO(EBADF, fcntl(descriptors[i], F_GETFD) == -1);
		ATF_CHECK_ERRNO(ECHILD, waitpid(children[i], &status, WNOHANG) == -1);
	}
	ATF_CHECK_EQ(0, fs_workers_stop(&head));
}
ATF_TC_WITHOUT_HEAD(sender_required);
ATF_TC_BODY(sender_required, tc)
{
	struct bsdfilesystem_state st = {0};
	struct tzfs_conn conn = {.st = &st, .uid = 123, .gid = 456};
	struct bsdfilesystem_request request = {.op = BSDFILESYSTEM_OP_PING};
	struct channel_sender sender = {.uid = 789, .gid = 987};
	struct tzfs_msg message;
	/* Missing attribution must fail before parsing any request variant.
	 * NULL payload makes accidental dispatch observable rather than letting
	 * a later request validator accidentally satisfy this test. */
	const size_t lengths[] = {sizeof(struct bsdfilesystem_request),
	    sizeof(struct bsdfilesystem_open_request),
	    sizeof(struct bsdfilesystem_list_request),
	    sizeof(struct bsdfilesystem_version_request)};

	for (unsigned i = 0; i < nitems(lengths); i++) {
		memset(&message, 0, sizeof(message));
		message.length = lengths[i];
		message.reply_fd = -1;
		tzfs_request(&conn, &message);
		ATF_CHECK(message.replied);
		ATF_CHECK_EQ(EACCES, message.reply.rp.status);
		ATF_CHECK_EQ(-1, message.reply_fd);
		ATF_CHECK_EQ(123, conn.uid);
		ATF_CHECK_EQ(456, conn.gid);
	}
	memset(&message, 0, sizeof(message));
	message.data = &request;
	message.length = sizeof(request);
	message.sender = &sender;
	message.reply_fd = -1;
	tzfs_request(&conn, &message);
	ATF_CHECK(message.replied);
	ATF_CHECK_EQ(0, message.reply.rp.status);
	ATF_CHECK_EQ(789, conn.uid);
	ATF_CHECK_EQ(987, conn.gid);
}

ATF_TC_WITHOUT_HEAD(sender_invocation_attribution);
ATF_TC_BODY(sender_invocation_attribution, tc)
{
	struct bsdfilesystem_state st = {0};
	struct tzfs_conn conn = {.st = &st, .uid = 123, .gid = 456};
	struct bsdfilesystem_request request = {.op = BSDFILESYSTEM_OP_PING};
	struct channel_sender sender = {.uid = 789, .gid = 987, .imageid = 101};
	struct channel_process_identity process = {.uniqueid = 202};
	struct cap_authority_stamp stamp = {.issuer = 303, .identity = 404,
	    .generation = 505, .kind = CAP_AUTH_MANAGED, .valid = 1};
	struct tzfs_msg message;
	/* Metadata is attribution, not a BIP prerequisite for a health request.
	 * Missing kernel sender credentials still reject before dispatch. */
	for (unsigned bad = 0; bad < 11; bad++) {
		struct channel_sender who = sender;
		struct channel_process_identity proc = process;
		struct cap_authority_stamp auth = stamp;
		conn.uid = 123; conn.gid = 456;
		message = (struct tzfs_msg){.data = &request, .length = sizeof(request),
		    .reply_fd = -1, .sender = &who, .process = &proc, .authority = &auth};
		switch (bad) {
		case 0: message.sender = NULL; break;
		case 1: message.process = NULL; break;
		case 2: message.authority = NULL; break;
		case 3: proc.uniqueid = 0; break;
		case 4: who.imageid = 0; break;
		case 5: auth.valid = 0; break;
		case 6: auth.issuer = 0; break;
		case 7: auth.identity = 0; break;
		case 8: auth.generation = 0; break;
		case 9: auth.kind = CAP_AUTH_RETIRED_USER; break;
		case 10: auth.reserved = 1; break;
		}
		conn.actor.valid = true;
		conn.actor.uniqueid = 999;
		tzfs_request(&conn, &message);
		ATF_CHECK(message.replied);
		ATF_CHECK_EQ(bad == 0 ? EACCES : 0, message.reply.rp.status);
		ATF_CHECK_EQ(-1, message.reply_fd);
		ATF_CHECK(!conn.actor.valid);
		ATF_CHECK_EQ(0, conn.actor.uniqueid);
		ATF_CHECK_EQ(bad == 0 ? 123 : sender.uid, conn.uid);
		ATF_CHECK_EQ(bad == 0 ? 456 : sender.gid, conn.gid);
	}
	/* Capture each actual invocation, not the first connection identity.
	 * Attribution uid intentionally differs from mutable sender uid. */
	for (unsigned i = 0; i < 2; i++) {
		message = (struct tzfs_msg){.data = &request, .length = sizeof(request),
		    .sender = &sender, .process = &process, .authority = &stamp, .reply_fd = -1};
		tzfs_request(&conn, &message);
		ATF_CHECK(message.replied); ATF_CHECK_EQ(0, message.reply.rp.status);
		ATF_CHECK(conn.actor.valid);
		ATF_CHECK_EQ(process.uniqueid, conn.actor.uniqueid);
		ATF_CHECK_EQ(sender.imageid, conn.actor.imageid);
		ATF_CHECK_EQ(stamp.identity, conn.actor.authority.identity);
		ATF_CHECK_EQ(stamp.generation, conn.actor.authority.generation);
		ATF_CHECK_EQ(sender.uid, conn.uid); ATF_CHECK_EQ(sender.gid, conn.gid);
		process.uniqueid++; sender.imageid++; stamp.identity++; stamp.generation++;
		ATF_CHECK(conn.actor.authority.identity != stamp.identity);
	}
	/* The FIDL adapter rejects malformed representation before dispatch. */
	ATF_CHECK_EQ(EINVAL, fs_run(&conn, NULL, NULL, 0, false, &message));
	ATF_CHECK(!conn.actor.valid);
	ATF_CHECK_EQ(0, conn.actor.uniqueid);
}


/* A durable (persistent or cache) claim request in the caller's container. */
static void
quota_durable(struct bsdfilesystem_state *st, struct tzfs_conn *conn,
    struct bsdfilesystem_request *rq, uint8_t lifetime)
{
	st->persistent_fd = 42; /* Never dereferenced either. */
	strlcpy(st->cfg.persistent, "selected/persistent",
	    sizeof(st->cfg.persistent));
	strlcpy(conn->container, "org.test.quota/client",
	    sizeof(conn->container));
	rq->lifetime = lifetime;
	rq->scope = BSDFILESYSTEM_SCOPE_UNIT;
}

/*
 * G0-U1 (mapped-state slice G0).  A mounted delivery makes one
 * ZFD_MOUNT_F_WAIT mount (tzfs_mount_wait()) and never retries: EBUSY, now
 * only a mount another route is unmounting, fails the claim at once, as
 * does an interrupted wait.  Before G0 the claim retried EBUSY 20 times at
 * 100 ms with usleep(3).
 */
ATF_TC_WITHOUT_HEAD(claim_mount_waits_once);
ATF_TC_BODY(claim_mount_waits_once, tc)
{
	const int errors[] = { EBUSY, EINTR, 0 };
	struct bsdfilesystem_state st;
	struct tzfs_conn conn;
	struct bsdfilesystem_request rq;
	char dataset[BSDFILESYSTEM_MAXPATH];
	int keep, result, saved;

	for (unsigned i = 0; i < nitems(errors); i++) {
		quota_setup(&st, &conn, &rq);
		mount_error = errors[i];
		result = grant(&st, &conn, &rq, dataset, sizeof(dataset), &keep);
		saved = errno;
		ATF_CHECK_EQ_MSG(1, mount_wait_calls, "error %d: %d waiting "
		    "mounts", errors[i], mount_wait_calls);
		ATF_CHECK_EQ_MSG(1, mount_calls, "error %d: %d mounts in all",
		    errors[i], mount_calls);
		if (errors[i] != 0) {
			ATF_CHECK_EQ(-1, result);
			ATF_CHECK_EQ(errors[i], saved);
			ATF_CHECK_EQ(-1, keep);
		} else {
			ATF_REQUIRE_MSG(result >= 0, "grant: %s",
			    strerror(saved));
			ATF_REQUIRE(keep >= 0);
			close(result);
			close(keep);
		}
		for (int j = 0; j < issued_count; j++)
			ATF_CHECK_ERRNO(EBADF, fcntl(issued[j], F_GETFD) == -1);
	}
}

/*
 * G0-U2.  A writable open of a durable claim, its creation included, sets
 * sync=standard, recordsize = the page size and primarycache=all on the
 * claim wherever the source is not local, before its refquota and before
 * anything is delivered: a new claim, an existing one whose values are
 * inherited (made before G0, or set back), and one a concurrent request
 * created first.  A local value is kept.  An ephemeral claim gets none.
 */
ATF_TC_WITHOUT_HEAD(durable_claim_local_properties);
ATF_TC_BODY(durable_claim_local_properties, tc)
{
#define	INHERITED	BSDFILESYSTEM_ZPROP_SRC_INHERITED
#define	LOCAL		BSDFILESYSTEM_ZPROP_SRC_LOCAL
	static const struct {
		uint8_t		lifetime;
		bool		missing, raced;
		uint32_t	source;	/* ZPROP_SRC_INHERITED, or _LOCAL */
		int		gets, sets;
	} cases[] = {
		{ BSDFILESYSTEM_PERSISTENT, true, false, INHERITED, 3, 3 },
		{ BSDFILESYSTEM_CACHE, true, false, INHERITED, 3, 3 },
		{ BSDFILESYSTEM_PERSISTENT, false, false, INHERITED, 3, 3 },
		{ BSDFILESYSTEM_CACHE, true, true, INHERITED, 3, 3 },
		{ BSDFILESYSTEM_PERSISTENT, false, false,
		    LOCAL, 3, 0 },
		{ BSDFILESYSTEM_BOOT, true, false, INHERITED, 0, 0 },
	};
#undef	INHERITED
#undef	LOCAL
	struct bsdfilesystem_state st;
	struct tzfs_conn conn;
	struct bsdfilesystem_request rq;
	char dataset[BSDFILESYSTEM_MAXPATH];
	int keep, result;

	for (unsigned i = 0; i < nitems(cases); i++) {
		quota_setup(&st, &conn, &rq);
		if (cases[i].lifetime != BSDFILESYSTEM_BOOT)
			quota_durable(&st, &conn, &rq, cases[i].lifetime);
		missing_leaf = cases[i].missing;
		leaf_raced = cases[i].raced;
		local_source = cases[i].source;
		result = grant(&st, &conn, &rq, dataset, sizeof(dataset), &keep);
		ATF_REQUIRE_MSG(result >= 0, "case %u: grant: %s", i,
		    strerror(errno));
		ATF_REQUIRE(keep >= 0);
		close(result);
		close(keep);
		ATF_CHECK_EQ(0, claim_destroy_calls);
		ATF_CHECK_EQ(1, property_calls);	/* refquota */
		ATF_CHECK_EQ_MSG(cases[i].gets, local_get_calls, "case %u: %d "
		    "local property reads", i, local_get_calls);
		ATF_REQUIRE_EQ_MSG(cases[i].sets, local_calls, "case %u: %d "
		    "local properties set", i, local_calls);
		for (int j = 0; j < issued_count; j++)
			ATF_CHECK_ERRNO(EBADF, fcntl(issued[j], F_GETFD) == -1);
		if (cases[i].sets == 0)
			continue;
		ATF_CHECK_STREQ("sync", local_names[0]);
		ATF_CHECK_EQ(BSDFILESYSTEM_ZFS_SYNC_STANDARD, local_values[0]);
		ATF_CHECK_STREQ("recordsize", local_names[1]);
		ATF_CHECK_EQ((uint64_t)getpagesize(), local_values[1]);
		ATF_CHECK_STREQ("primarycache", local_names[2]);
		ATF_CHECK_EQ(BSDFILESYSTEM_ZFS_CACHE_ALL, local_values[2]);
		ATF_CHECK_EQ_MSG(3, refquota_after_local, "case %u: refquota "
		    "set after %d local properties", i, refquota_after_local);
	}
}

/*
 * G0-U3.  When a local property cannot be read or set, the open fails with
 * that error and nothing is delivered.  A claim this request created is
 * destroyed again (also when that destroy fails, the property's error is
 * returned); an existing claim is left as it is.
 */
ATF_TC_WITHOUT_HEAD(durable_claim_property_failure_undone);
ATF_TC_BODY(durable_claim_property_failure_undone, tc)
{
	struct bsdfilesystem_state st;
	struct tzfs_conn conn;
	struct bsdfilesystem_request rq;
	char dataset[BSDFILESYSTEM_MAXPATH];
	int keep, result, saved;

	/* mode 0: a read fails; 1-3: the set of property 0-2 fails. */
	for (unsigned existing = 0; existing < 2; existing++) {
		for (int mode = 0; mode < 4; mode++) {
			quota_setup(&st, &conn, &rq);
			quota_durable(&st, &conn, &rq,
			    BSDFILESYSTEM_PERSISTENT);
			missing_leaf = existing == 0;
			if (mode == 0)
				local_get_error = EIO;
			else {
				local_error = EIO;
				local_fail_index = mode - 1;
			}
			claim_destroy_error = mode == 3 ? EPERM : 0;
			result = grant(&st, &conn, &rq, dataset,
			    sizeof(dataset), &keep);
			saved = errno;
			ATF_CHECK_EQ(-1, result);
			ATF_CHECK_EQ_MSG(EIO, saved, "mode %d, existing %u: %s",
			    mode, existing, strerror(saved));
			ATF_CHECK_EQ(-1, keep);
			ATF_CHECK_EQ(mode == 0 ? 0 : mode, local_calls);
			ATF_CHECK_EQ(existing == 0 ? 1 : 0, claim_destroy_calls);
			if (existing == 0)
				ATF_CHECK_STREQ("records", claim_destroyed);
			ATF_CHECK_EQ(0, property_calls);
			ATF_CHECK_EQ(0, mount_calls);
			for (int j = 0; j < issued_count; j++)
				ATF_CHECK_ERRNO(EBADF,
				    fcntl(issued[j], F_GETFD) == -1);
		}
	}
}

/*
 * A TXN_COMMIT of "records" whose staging clone and claim are anchored.  With
 * set_error, the set of local property fail_index fails with it (set after
 * quota_setup(), which clears the injection).
 */
static void
quota_commit(struct bsdfilesystem_state *st, struct tzfs_conn *conn,
    struct bsdfilesystem_request *rq, struct tzfs_msg *message, int set_error,
    int fail_index)
{
	static struct bsdfilesystem_version_request version;
	char ns[BSDFILESYSTEM_MAXPATH];

	quota_setup(st, conn, rq);
	conn_anchors_init(conn);
	quota_durable(st, conn, rq, BSDFILESYSTEM_PERSISTENT);
	local_error = set_error;
	local_fail_index = fail_index;
	memset(&version, 0, sizeof(version));
	version.op = BSDFILESYSTEM_OP_TXN_COMMIT;
	version.lifetime = BSDFILESYSTEM_PERSISTENT;
	version.scope = BSDFILESYSTEM_SCOPE_UNIT;
	strlcpy(version.dataset, "records", sizeof(version.dataset));
	gen_version_id(version.version, sizeof(version.version));
	ATF_REQUIRE(storage_namespace_scope(conn->container,
	    (const char (*)[64])conn->groups, version.scope, version.group,
	    version.lifetime, ns, sizeof(ns)));
	for (unsigned j = 0; j < 2; j++) {
		conn->anchors[j].fd = quota_fd();
		snprintf(conn->anchors[j].dataset,
		    sizeof(conn->anchors[j].dataset), "%s/%s/%s",
		    st->cfg.persistent, ns,
		    j == 0 ? version.dataset : version.version);
	}
	memset(message, 0, sizeof(*message));
	message->reply_fd = -1;
	bsdfilesystem_serve_version(st, conn, &version, message);
	ATF_REQUIRE(message->replied);
}

/*
 * G0-U4.  A TXN_COMMIT gives the staging clone, which becomes the claim, the
 * claim's local properties before the promote and the renames, and before
 * the admission marker is cleared: a failure fails the commit with the
 * transaction untouched (no marker change, no promote).
 */
ATF_TC_WITHOUT_HEAD(txn_commit_local_properties);
ATF_TC_BODY(txn_commit_local_properties, tc)
{
	struct bsdfilesystem_state st;
	struct tzfs_conn conn;
	struct bsdfilesystem_request rq;
	struct tzfs_msg message;

	/* The promote mock fails ENOTSUP: the commit stops right after it. */
	quota_commit(&st, &conn, &rq, &message, 0, 0);
	ATF_CHECK_EQ(ENOTSUP, message.reply.rp.status);
	ATF_CHECK_EQ(1, promote_calls);
	ATF_CHECK_EQ_MSG(3, local_before_promote, "%d local properties set "
	    "on the staging clone before its promote", local_before_promote);
	ATF_CHECK_STREQ("sync", local_names[0]);
	ATF_CHECK_STREQ("recordsize", local_names[1]);
	ATF_CHECK_STREQ("primarycache", local_names[2]);

	quota_commit(&st, &conn, &rq, &message, EIO, 1);
	ATF_CHECK_EQ_MSG(2, local_calls, "the failing set was not reached "
	    "(%d local properties set)", local_calls);
	ATF_CHECK_EQ(EIO, message.reply.rp.status);
	ATF_CHECK_EQ(0, marker_calls);
	ATF_CHECK_EQ(0, promote_calls);
	ATF_CHECK_EQ(0, rename_calls);
	for (unsigned j = 0; j < 2; j++)
		close(conn.anchors[j].fd);
}


/* A TXN_BEGIN on "records", with a staging clone the mocks let it make. */
static void
quota_begin(struct bsdfilesystem_state *st, struct tzfs_conn *conn,
    struct bsdfilesystem_request *rq, struct tzfs_msg *message, int set_error)
{
	static struct bsdfilesystem_version_request version;

	quota_setup(st, conn, rq);
	conn_anchors_init(conn);
	quota_durable(st, conn, rq, BSDFILESYSTEM_PERSISTENT);
	clone_ok = true;
	local_error = set_error;	/* the first local property's set */
	local_fail_index = 0;
	memset(&version, 0, sizeof(version));
	version.op = BSDFILESYSTEM_OP_TXN_BEGIN;
	version.lifetime = BSDFILESYSTEM_PERSISTENT;
	version.scope = BSDFILESYSTEM_SCOPE_UNIT;
	strlcpy(version.dataset, "records", sizeof(version.dataset));
	memset(message, 0, sizeof(*message));
	message->reply_fd = -1;
	bsdfilesystem_serve_version(st, conn, &version, message);
	ATF_REQUIRE(message->replied);
}

/*
 * G0-U5 (review 1 M1).  A TXN_BEGIN gives the staging clone the claim's local
 * properties after recording its base claim and before mounting it for the
 * consumer, so no write of the transaction lands with inherited values.  A
 * failure reaps the clone (tb_cleanup) and mounts nothing.
 */
ATF_TC_WITHOUT_HEAD(txn_begin_local_properties);
ATF_TC_BODY(txn_begin_local_properties, tc)
{
	struct bsdfilesystem_state st;
	struct tzfs_conn conn;
	struct bsdfilesystem_request rq;
	struct tzfs_msg message;

	quota_begin(&st, &conn, &rq, &message, 0);
	ATF_REQUIRE_EQ_MSG(0, message.reply.vrp.status, "TXN_BEGIN: %s",
	    strerror(message.reply.vrp.status));
	ATF_CHECK_EQ(1, base_calls);
	ATF_CHECK_EQ(1, mount_calls);
	ATF_CHECK_EQ_MSG(3, local_before_mount, "%d local properties set on "
	    "the staging clone before its mount", local_before_mount);
	ATF_CHECK_STREQ("sync", local_names[0]);
	ATF_CHECK_STREQ("recordsize", local_names[1]);
	ATF_CHECK_EQ((uint64_t)getpagesize(), local_values[1]);
	ATF_CHECK_STREQ("primarycache", local_names[2]);
	ATF_CHECK(message.reply_fd >= 0);
	if (message.reply_fd >= 0)
		close(message.reply_fd);

	quota_begin(&st, &conn, &rq, &message, EIO);
	ATF_CHECK_EQ(EIO, message.reply.vrp.status);
	ATF_CHECK_EQ(0, mount_calls);
	ATF_CHECK_EQ(-1, message.reply_fd);
	ATF_CHECK_EQ_MSG(1, destroy_calls, "the staging clone was not reaped "
	    "(%d destroys)", destroy_calls);
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, sender_required);
	ATF_TP_ADD_TC(tp, sender_invocation_attribution);
	ATF_TP_ADD_TC(tp, commit_marker_failure);
	ATF_TP_ADD_TC(tp, abort_origin_binding);
	ATF_TP_ADD_TC(tp, version_count_admission);
	ATF_TP_ADD_TC(tp, claim_count_admission);
	ATF_TP_ADD_TC(tp, refquota_failure_denies_delivery);
	ATF_TP_ADD_TC(tp, refquota_success_and_readonly_recovery);
	ATF_TP_ADD_TC(tp, client_quota);
	ATF_TP_ADD_TC(tp, worker_shutdown);
	ATF_TP_ADD_TC(tp, claim_mount_waits_once);
	ATF_TP_ADD_TC(tp, durable_claim_local_properties);
	ATF_TP_ADD_TC(tp, durable_claim_property_failure_undone);
	ATF_TP_ADD_TC(tp, txn_commit_local_properties);
	ATF_TP_ADD_TC(tp, txn_begin_local_properties);
	return (atf_no_error());
}
