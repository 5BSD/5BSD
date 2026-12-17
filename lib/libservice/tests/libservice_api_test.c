/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

#include <sys/types.h>
#include <sys/channel.h>
#include <sys/capsicum.h>
#include <sys/envfd.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>

#include <dev/mac_capability/mac_capability_channel_proto.h>
#include <dev/mac_capability/mac_capability_ioctl.h>

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <atf-c.h>
#include <channel.h>
#include <libservice.h>
#include <filesystemcmp.h>
#include <service_runtime.h>
#include <service_bootstrap.h>
#include <sys/cryptodesc.h>
#include <switchboard_svc_proto.h>
#include <service_private.h>

struct event_close_context {
	struct service_session	*client;
	int			 error;
};

struct session_provider_context {
	int	fd;
	int	ready_fd;
	int	event_fd;
	int	large_reply_fd;
	int	late_reply_fd;
	int	error;
	unsigned requests;
};

static int
test_session_call(struct service_session *session, const void *request,
    size_t request_length, void *reply, size_t reply_capacity,
    uint32_t timeout_ms, size_t *received)
{
	struct service_call_options options =
	    SERVICE_CALL_OPTIONS_INITIALIZER;
	struct service_message outgoing;
	struct service_reply incoming;

	memset(&outgoing, 0, sizeof(outgoing));
	outgoing.size = sizeof(outgoing);
	outgoing.data = request;
	outgoing.length = request_length;
	memset(&incoming, 0, sizeof(incoming));
	incoming.size = sizeof(incoming);
	incoming.data = reply;
	incoming.capacity = reply_capacity;
	options.timeout_ms = timeout_ms;
	if (service_session_call(session, &outgoing, &incoming, &options) == -1)
		return (-1);
	if (received != NULL)
		*received = incoming.length;
	return (0);
}



static void
capability_channel_pair(int *first, int *second)
{
	int pair[2], error;

	/* A session channel as switchboard mints one (chan_pair(2)). */
	error = chan_pair(pair, 0, -1);
	ATF_REQUIRE_MSG(error == 0, "channel pair: %s", strerror(errno));
	*first = pair[0];
	*second = pair[1];
}

static void *
call_close_thread(void *argument)
{
	struct event_close_context *context;
	char reply[8];

	context = argument;
	errno = 0;
	if (test_session_call(context->client, "x", 1, reply, sizeof(reply),
	    SERVICE_CLIENT_TIMEOUT_INFINITE, NULL) != -1)
		context->error = 0;
	else
		context->error = errno;
	return (NULL);
}

static void
receive_pending_call(int fd)
{
	struct chan_msg receive;
	char request;

	memset(&receive, 0, sizeof(receive));
	receive.cm_data = &request;
	receive.cm_len = sizeof(request);
	ATF_REQUIRE(chan_recv(fd, &receive, CHAN_WAIT, NULL) == 0);
	ATF_REQUIRE_EQ(sizeof(request), receive.cm_len);
	ATF_REQUIRE_EQ(0, receive.cm_nfds);
	ATF_REQUIRE((receive.cm_flags & CHAN_RF_REQUEST) != 0);
	ATF_REQUIRE(receive.cm_token != 0);
	ATF_REQUIRE_EQ('x', request);
}

static void
session_provider_request(struct channel *channel,
    struct channel_message *message, void *argument)
{
	static const char large_reply[] = "reply-larger-than-buffer";
	static const char late_reply[] = "late";
	static const char ok_reply[] = "ok";
	struct session_provider_context *context;
	struct channel_outgoing outgoing;
	struct timespec delay;
	const char *data;
	int *fdp;

	(void)channel;
	context = argument;
	if (channel_message_length(message) != 1 ||
	    channel_message_fd_count(message) != 0) {
		context->error = EPROTO;
		channel_message_free(message);
		return;
	}
	memset(&outgoing, 0, sizeof(outgoing));
	outgoing.size = sizeof(outgoing);
	fdp = NULL;
	switch (*(const char *)channel_message_data(message)) {
	case 'L':
		data = large_reply;
		outgoing.length = sizeof(large_reply);
		fdp = &context->large_reply_fd;
		break;
	case 'T':
		delay.tv_sec = 0;
		delay.tv_nsec = 100 * 1000 * 1000;
		(void)nanosleep(&delay, NULL);
		data = late_reply;
		outgoing.length = sizeof(late_reply);
		fdp = &context->late_reply_fd;
		break;
	case 'K':
		data = ok_reply;
		outgoing.length = sizeof(ok_reply);
		break;
	default:
		context->error = EPROTO;
		channel_message_free(message);
		return;
	}
	outgoing.data = data;
	if (fdp != NULL) {
		outgoing.fds = fdp;
		outgoing.nfds = 1;
	}
	if (channel_send_reply(message, &outgoing) == -1)
		context->error = errno;
	if (fdp != NULL && *fdp >= 0) {
		(void)close(*fdp);
		*fdp = -1;
	}
	context->requests++;
	channel_message_free(message);
}

static void *
session_provider_thread(void *argument)
{
	static const char event_data[] = "event-with-fd";
	struct channel_options options =
	    CHANNEL_OPTIONS_INITIALIZER(CHANNEL_ROLE_PROVIDER);
	struct session_provider_context *context;
	struct channel_outgoing outgoing;
	struct channel *channel;
	char ready;
	int result, wants_write;

	context = argument;
	if (channel_create(context->fd, &options, &channel) == -1) {
		context->error = errno;
		return (NULL);
	}
	if (channel_set_request_handler(channel, session_provider_request,
	    context) == -1) {
		context->error = errno;
		channel_destroy(channel);
		return (NULL);
	}
	memset(&outgoing, 0, sizeof(outgoing));
	outgoing.size = sizeof(outgoing);
	outgoing.data = event_data;
	outgoing.length = sizeof(event_data);
	outgoing.fds = &context->event_fd;
	outgoing.nfds = 1;
	if (channel_send_event(channel, &outgoing) == -1) {
		context->error = errno;
		channel_destroy(channel);
		return (NULL);
	}
	(void)close(context->event_fd);
	context->event_fd = -1;
	ready = 1;
	if (write(context->ready_fd, &ready, sizeof(ready)) != sizeof(ready)) {
		context->error = errno != 0 ? errno : EIO;
		channel_destroy(channel);
		return (NULL);
	}
	for (;;) {
		wants_write = channel_wants_write(channel);
		if (wants_write == -1)
			break;
		result = channel_wait(channel, wants_write, 1000);
		if (result == -1) {
			context->error = errno;
			break;
		}
		if (result == 0)
			continue;
		if ((result & CHANNEL_WAIT_WRITE) != 0 &&
		    channel_flush(channel) == -1)
			break;
		if ((result & CHANNEL_WAIT_READ) != 0 &&
		    channel_dispatch(channel) == -1)
			break;
	}
	if (context->error == 0 && errno != ECONNRESET &&
	    errno != ECANCELED && errno != EPIPE)
		context->error = errno;
	channel_destroy(channel);
	return (NULL);
}

static int
install_bootstrap(const struct service_bootstrap *bootstrap, size_t size,
    bool retain_write_authority)
{
	struct envfd_create_options options =
	    ENVFD_CREATE_OPTIONS_INITIALIZER(size);
	cap_rights_t rights;
	ssize_t written;
	int fd;

	options.eco_flags = ENVFD_WRITE_ONCE;
	fd = envfd_create(SERVICE_BOOTSTRAP_ENVFD_NAME, &options);
	if (fd == -1)
		return (-1);
	written = write(fd, bootstrap, size);
	if (written != (ssize_t)size)
		return (-1);
	if (fd != SERVICE_BOOTSTRAP_FD) {
		if (dup2(fd, SERVICE_BOOTSTRAP_FD) != SERVICE_BOOTSTRAP_FD)
			return (-1);
		close(fd);
	}
	/* Match switchboard's immutable bootstrap descriptor contract exactly. */
	cap_rights_init(&rights, CAP_READ, CAP_FSTAT, CAP_IOCTL);
	if (!retain_write_authority &&
	    (cap_rights_limit(SERVICE_BOOTSTRAP_FD, &rights) == -1 ||
	    cap_ioctls_limit(SERVICE_BOOTSTRAP_FD,
	    (const unsigned long[]){ ENVFD_GETINFO }, 1) == -1))
		return (-1);
	return (0);
}

static void
valid_empty_bootstrap(struct service_bootstrap *bootstrap)
{

	memset(bootstrap, 0, sizeof(*bootstrap));
	bootstrap->magic = SERVICE_BOOTSTRAP_MAGIC;
	bootstrap->header_size = offsetof(struct service_bootstrap, label);
	bootstrap->total_size = sizeof(*bootstrap);
	bootstrap->channel_fd = 3;
	bootstrap->capprotect_fd = -1;
	strlcpy(bootstrap->label, "org.test.bootstrap",
	    sizeof(bootstrap->label));
}

enum bootstrap_case {
	BOOTSTRAP_ABSENT,
	BOOTSTRAP_TRUNCATED,
	BOOTSTRAP_ZERO,
	BOOTSTRAP_HEADER_SIZE,
	BOOTSTRAP_RESERVED,
	BOOTSTRAP_FLAGS,
	BOOTSTRAP_COUNT,
	BOOTSTRAP_LABEL,
	BOOTSTRAP_UNUSED,
	BOOTSTRAP_CAPPROTECT,
	BOOTSTRAP_TOKEN_LAYOUT,
	BOOTSTRAP_CAPABILITY_NAME,
	BOOTSTRAP_CAPABILITY_TYPE,
	BOOTSTRAP_CAPABILITY_DUPLICATE,
	BOOTSTRAP_WRITABLE,
	BOOTSTRAP_BAD_CHANNEL,
	BOOTSTRAP_ENV_VALUE,
	BOOTSTRAP_WRONG_TYPE
};

static int
run_bootstrap_case(enum bootstrap_case test_case, int expected_errno)
{
	struct service_bootstrap bootstrap;
	struct service_context *context;
	cap_rights_t rights;
	pid_t pid;
	int fd, status;

	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		close(SERVICE_BOOTSTRAP_FD);
		unsetenv(SERVICE_BOOTSTRAP_ENV);
		if (test_case != BOOTSTRAP_ABSENT) {
			if (setenv(SERVICE_BOOTSTRAP_ENV,
			    test_case == BOOTSTRAP_ENV_VALUE ? "4" : "5",
			    1) == -1)
				_exit(6);
			memset(&bootstrap, 0, sizeof(bootstrap));
			if (test_case != BOOTSTRAP_TRUNCATED &&
			    test_case != BOOTSTRAP_ZERO)
				valid_empty_bootstrap(&bootstrap);
			if (test_case == BOOTSTRAP_HEADER_SIZE)
				bootstrap.header_size++;
			if (test_case == BOOTSTRAP_RESERVED)
				bootstrap.reserved[3] = 1;
			if (test_case == BOOTSTRAP_FLAGS)
				bootstrap.flags = UINT32_C(0x80000000);
			if (test_case == BOOTSTRAP_COUNT)
				bootstrap.ntokens =
				    SERVICE_BOOTSTRAP_TOKEN_MAX + 1;
			if (test_case == BOOTSTRAP_LABEL)
				memset(bootstrap.label, 'x',
				    sizeof(bootstrap.label));
			if (test_case == BOOTSTRAP_UNUSED)
				bootstrap.token_fds[1] = 42;
			if (test_case == BOOTSTRAP_CAPPROTECT)
				bootstrap.capprotect_fd = 4;
			if (test_case == BOOTSTRAP_TOKEN_LAYOUT) {
				bootstrap.ntokens = 1;
				bootstrap.token_fds[0] = 7;
			}
			if (test_case == BOOTSTRAP_CAPABILITY_NAME) {
				bootstrap.ncapabilities = 1;
				bootstrap.capabilities[0].fd = 6;
				strlcpy(bootstrap.capabilities[0].name, "Storage:data",
				    sizeof(bootstrap.capabilities[0].name));
				strlcpy(bootstrap.capabilities[0].type, "zfshandle",
				    sizeof(bootstrap.capabilities[0].type));
			}
			if (test_case == BOOTSTRAP_CAPABILITY_TYPE) {
				bootstrap.ncapabilities = 1;
				bootstrap.capabilities[0].fd = 6;
				strlcpy(bootstrap.capabilities[0].name, "storage:data",
				    sizeof(bootstrap.capabilities[0].name));
				strlcpy(bootstrap.capabilities[0].type, "ZFS!",
				    sizeof(bootstrap.capabilities[0].type));
			}
			if (test_case == BOOTSTRAP_CAPABILITY_DUPLICATE) {
				bootstrap.ncapabilities = 2;
				for (unsigned i = 0; i < 2; i++) {
					bootstrap.capabilities[i].fd = 6 + (int)i;
					strlcpy(bootstrap.capabilities[i].name,
					    "storage:data",
					    sizeof(bootstrap.capabilities[i].name));
					strlcpy(bootstrap.capabilities[i].type,
					    "zfshandle",
					    sizeof(bootstrap.capabilities[i].type));
				}
			}
			if (test_case == BOOTSTRAP_BAD_CHANNEL) {
				fd = open("/dev/null", O_RDONLY);
				if (fd == -1 || dup2(fd, 3) != 3)
					_exit(2);
				if (fd != 3)
					close(fd);
			}
			if (test_case == BOOTSTRAP_WRONG_TYPE) {
				fd = open("/dev/null", O_RDONLY);
				if (fd == -1 ||
				    dup2(fd, SERVICE_BOOTSTRAP_FD) !=
				    SERVICE_BOOTSTRAP_FD)
					_exit(3);
				if (fd != SERVICE_BOOTSTRAP_FD)
					close(fd);
			} else if (install_bootstrap(&bootstrap,
			    test_case == BOOTSTRAP_TRUNCATED ? 1 :
			    sizeof(bootstrap),
			    test_case == BOOTSTRAP_WRITABLE) == -1)
				_exit(3);
			if (test_case == BOOTSTRAP_BAD_CHANNEL) {
				cap_rights_init(&rights, CAP_READ, CAP_FSTAT,
				    CAP_IOCTL);
				if (cap_rights_limit(SERVICE_BOOTSTRAP_FD,
				    &rights) == -1 ||
				    cap_ioctls_limit(SERVICE_BOOTSTRAP_FD,
				    (const unsigned long[]){ ENVFD_GETINFO },
				    1) == -1)
					_exit(5);
			}
		}
		errno = 0;
		if (service_acquire(&context) != -1 || errno != expected_errno)
			_exit(4);
		errno = 0;
		if (service_acquire(&context) != -1 || errno != expected_errno)
			_exit(7);
		errno = 0;
		_exit(service_acquire(&context) == -1 &&
		    errno == expected_errno ? 0 : 8);
	}
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	return (WIFEXITED(status) ? WEXITSTATUS(status) : 255);
}

ATF_TC(crypto_control_bootstrap_type);
ATF_TC_HEAD(crypto_control_bootstrap_type, tc)
{
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods", "cryptodev mac_capability mac_capability_channel");
}
ATF_TC_BODY(crypto_control_bootstrap_type, tc)
{
	for (int kind = 0; kind < 5; kind++) {
		struct service_bootstrap bootstrap;
		struct service_context *context;
		struct cryptoctl_derive scope = { .scope = CRYPTOCTL_SCOPE_OWNER,
		    .rights = CRYPTOCTL_STAT };
		int channel[2], status;
		pid_t pid;

		capability_channel_pair(&channel[0], &channel[1]);
		pid = fork();
		ATF_REQUIRE(pid >= 0);
		if (pid == 0) {
			int raw, source, pair[2], delivered;

			if (kind == 1) {
				if (pipe(pair) == -1)
					_exit(1);
				raw = pair[0];
				close(pair[1]);
			} else {
				raw = open("/dev/crypto", O_RDWR);
				if (raw == -1)
					_exit(2);
				if (kind == 2) {
					strlcpy(scope.owner, "test.owner", sizeof(scope.owner));
					if (ioctl(raw, CIOCGCRYPTOCONTROL, &scope) == -1)
						_exit(3);
					close(raw);
					raw = scope.fd;
				}
			}
			source = fcntl(raw, F_DUPFD, 16);
			if (source == -1)
				_exit(4);
			close(raw);
			if (dup2(channel[0], 3) != 3)
				_exit(5);
			if (channel[0] != 3)
				close(channel[0]);
			if (channel[1] != 3)
				close(channel[1]);
			if (dup2(source, 6) != 6)
				_exit(6);
			close(source);
			cap_rights_t rights;
			const cap_ioctl_t commands[] = {
			    CIOCGCRYPTOCONTROLINFO, CIOCGCRYPTOCONTROL
			};
			cap_rights_init(&rights, CAP_IOCTL);
			if (kind == 4)
				cap_rights_set(&rights, CAP_READ);
			if (cap_rights_limit(6, &rights) == -1 ||
			    cap_ioctls_limit(6, commands, kind == 3 ? 1 : 2) == -1)
				_exit(11);
			close(SERVICE_BOOTSTRAP_FD);
			valid_empty_bootstrap(&bootstrap);
			bootstrap.ncapabilities = 1;
			bootstrap.capabilities[0].fd = 6;
			strlcpy(bootstrap.capabilities[0].name, "crypto-control",
			    sizeof(bootstrap.capabilities[0].name));
			strlcpy(bootstrap.capabilities[0].type, "cryptoctl",
			    sizeof(bootstrap.capabilities[0].type));
			if (setenv(SERVICE_BOOTSTRAP_ENV, "5", 1) == -1 ||
			    install_bootstrap(&bootstrap, sizeof(bootstrap), false) == -1)
				_exit(7);
			if (kind != 0)
				_exit(service_acquire(&context) == -1 && errno == EINVAL ? 0 : 8);
			if (service_acquire(&context) == -1)
				_exit(9);
			if (service_capability_open(context, "crypto-control", "cryptoctl", &delivered) == -1)
				_exit(10);
			close(delivered);
			service_release(context);
			_exit(0);
		}
		close(channel[0]);
		close(channel[1]);
		ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
		ATF_REQUIRE(WIFEXITED(status));
		ATF_REQUIRE_MSG(WEXITSTATUS(status) == 0, "kind %d: child status %d", kind, WEXITSTATUS(status));
	}
}

ATF_TC(shared_context);
ATF_TC_HEAD(shared_context, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "service contexts initialize once, support independent library borrows, and reject inherited authority after fork");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_channel");
}
ATF_TC_BODY(shared_context, tc)
{
	struct service_bootstrap bootstrap;
	struct service_context *first, *second;
	struct service_provider *provider;
	pid_t child, grandchild;
	int channel[2], status;

	(void)tc;
	capability_channel_pair(&channel[0], &channel[1]);
	child = fork();
	ATF_REQUIRE(child >= 0);
	if (child == 0) {
		if (dup2(channel[0], 3) != 3)
			_exit(1);
		if (channel[0] != 3)
			close(channel[0]);
		if (channel[1] != 3)
			close(channel[1]);
		close(SERVICE_BOOTSTRAP_FD);
		valid_empty_bootstrap(&bootstrap);
		if (setenv(SERVICE_BOOTSTRAP_ENV, "5", 1) == -1 ||
		    install_bootstrap(&bootstrap, sizeof(bootstrap), false) == -1)
			_exit(2);
		if (service_acquire(&first) == -1 ||
		    service_acquire(&second) == -1 || first != second)
			_exit(3);
		if (service_provider_create(&provider) == -1)
			_exit(9);
		errno = 0;
		if (service_provider_ready(provider) != -1 || errno != EPERM)
			_exit(10);
		service_provider_destroy(provider);
		service_release(first);
		if (service_acquire(&first) == -1)
			_exit(4);
		service_release(first);
		grandchild = fork();
		if (grandchild == -1)
			_exit(5);
		if (grandchild == 0) {
			errno = 0;
			_exit(service_acquire(&first) == -1 &&
			    errno == ECHILD ? 0 : 1);
		}
		if (waitpid(grandchild, &status, 0) != grandchild ||
		    !WIFEXITED(status) || WEXITSTATUS(status) != 0)
			_exit(6);
		service_release(second);
		_exit(0);
	}
	close(channel[0]);
	close(channel[1]);
	ATF_REQUIRE(waitpid(child, &status, 0) == child);
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "shared-context child status=%#x exit=%d", status,
	    WIFEXITED(status) ? WEXITSTATUS(status) : -1);
}

static int
run_named_directory_bootstrap(bool excessive_rights)
{
	static const char role[] =
	    "storage:state-with-a-long-logical-name-1234567890";
	struct service_bootstrap bootstrap;
	struct service_context *context;
	cap_rights_t rights;
	struct stat sb;
	pid_t child;
	int channel[2], dirfd, fd, status;

	capability_channel_pair(&channel[0], &channel[1]);
	dirfd = open(".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	ATF_REQUIRE(dirfd >= 0);
	/* Keep both sources outside the protocol's fixed descriptor slots. */
	fd = fcntl(channel[0], F_DUPFD_CLOEXEC, 10);
	ATF_REQUIRE(fd >= 0);
	close(channel[0]);
	channel[0] = fd;
	fd = fcntl(dirfd, F_DUPFD_CLOEXEC, 10);
	ATF_REQUIRE(fd >= 0);
	close(dirfd);
	dirfd = fd;
	child = fork();
	ATF_REQUIRE(child >= 0);
	if (child == 0) {
		if (dup2(channel[0], 3) != 3 || dup2(dirfd, 6) != 6)
			_exit(1);
		if (channel[0] != 3 && channel[0] != 6)
			close(channel[0]);
		if (channel[1] != 3 && channel[1] != 6)
			close(channel[1]);
		if (dirfd != 3 && dirfd != 6)
			close(dirfd);
		close(SERVICE_BOOTSTRAP_FD);
		cap_rights_init(&rights, CAP_READ, CAP_WRITE, CAP_PREAD, CAP_PWRITE,
		    CAP_SEEK, CAP_FCNTL, CAP_FLOCK, CAP_LOOKUP, CAP_FSTAT, CAP_FSTATAT,
		    CAP_FTRUNCATE, CAP_FSYNC, CAP_CREATE, CAP_MKDIRAT,
		    CAP_UNLINKAT, CAP_RENAMEAT_SOURCE, CAP_RENAMEAT_TARGET);
		if (!excessive_rights &&
		    (cap_rights_limit(6, &rights) == -1 ||
		    cap_fcntls_limit(6, CAP_FCNTL_GETFL | CAP_FCNTL_SETFL) == -1))
			_exit(2);
		valid_empty_bootstrap(&bootstrap);
		bootstrap.ncapabilities = 1;
		bootstrap.capabilities[0].fd = 6;
		strlcpy(bootstrap.capabilities[0].name, role,
		    sizeof(bootstrap.capabilities[0].name));
		strlcpy(bootstrap.capabilities[0].type, "directory",
		    sizeof(bootstrap.capabilities[0].type));
		if (setenv(SERVICE_BOOTSTRAP_ENV, "5", 1) == -1 ||
		    install_bootstrap(&bootstrap, sizeof(bootstrap), false) == -1)
			_exit(3);
		if (excessive_rights) {
			errno = 0;
			_exit(service_acquire(&context) == -1 && errno == EINVAL ?
			    0 : 4);
		}
		if (service_acquire(&context) == -1 ||
		    service_capability_open(context, role, "directory", &fd) == -1 ||
		    fstat(fd, &sb) == -1 || !S_ISDIR(sb.st_mode))
			_exit(5);
		close(fd);
		fd = -1;
		errno = 0;
		if (service_capability_open(context, role, "zfshandle", &fd) != -1 ||
		    errno != EFTYPE || fd != -1)
			_exit(6);
		service_release(context);
		_exit(0);
	}
	close(channel[0]);
	close(channel[1]);
	close(dirfd);
	ATF_REQUIRE(waitpid(child, &status, 0) == child);
	return (WIFEXITED(status) ? WEXITSTATUS(status) : 255);
}

ATF_TC(named_directory_bootstrap);
ATF_TC_HEAD(named_directory_bootstrap, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Long named storage directories are type checked and excess rights are rejected");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_channel");
}
ATF_TC_BODY(named_directory_bootstrap, tc)
{
	int result;

	(void)tc;
	result = run_named_directory_bootstrap(false);
	ATF_CHECK_MSG(result == 0,
	    "valid directory bootstrap child exited %d", result);
	result = run_named_directory_bootstrap(true);
	ATF_CHECK_MSG(result == 0,
	    "excess-rights rejection child exited %d", result);
}

ATF_TC(bootstrap_validation);
ATF_TC_HEAD(bootstrap_validation, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "service_acquire rejects absent, truncated, malformed, and wrongly typed bootstrap descriptors");
}
ATF_TC_BODY(bootstrap_validation, tc)
{
	(void)tc;
	ATF_CHECK_EQ(0, run_bootstrap_case(BOOTSTRAP_ABSENT, EBADF));
	ATF_CHECK_EQ(0, run_bootstrap_case(BOOTSTRAP_TRUNCATED, EPROTO));
	ATF_CHECK_EQ(0, run_bootstrap_case(BOOTSTRAP_ZERO, EPROTO));
	ATF_CHECK_EQ(0, run_bootstrap_case(BOOTSTRAP_HEADER_SIZE, EPROTO));
	ATF_CHECK_EQ(0, run_bootstrap_case(BOOTSTRAP_RESERVED, EPROTO));
	ATF_CHECK_EQ(0, run_bootstrap_case(BOOTSTRAP_FLAGS, EPROTO));
	ATF_CHECK_EQ(0, run_bootstrap_case(BOOTSTRAP_COUNT, EPROTO));
	ATF_CHECK_EQ(0, run_bootstrap_case(BOOTSTRAP_LABEL, EPROTO));
	ATF_CHECK_EQ(0, run_bootstrap_case(BOOTSTRAP_UNUSED, EPROTO));
	ATF_CHECK_EQ(0, run_bootstrap_case(BOOTSTRAP_CAPPROTECT, EPROTO));
	ATF_CHECK_EQ(0, run_bootstrap_case(BOOTSTRAP_TOKEN_LAYOUT, EPROTO));
	ATF_CHECK_EQ(0, run_bootstrap_case(BOOTSTRAP_CAPABILITY_NAME, EPROTO));
	ATF_CHECK_EQ(0, run_bootstrap_case(BOOTSTRAP_CAPABILITY_TYPE, EPROTO));
	ATF_CHECK_EQ(0,
	    run_bootstrap_case(BOOTSTRAP_CAPABILITY_DUPLICATE, EPROTO));
	ATF_CHECK_EQ(0, run_bootstrap_case(BOOTSTRAP_WRITABLE, EINVAL));
	ATF_CHECK_EQ(0, run_bootstrap_case(BOOTSTRAP_BAD_CHANNEL, EINVAL));
	ATF_CHECK_EQ(0, run_bootstrap_case(BOOTSTRAP_ENV_VALUE, EPROTO));
	ATF_CHECK_EQ(0, run_bootstrap_case(BOOTSTRAP_WRONG_TYPE, EINVAL));
}

ATF_TC(api_rejects_invalid_descriptors_and_arguments);
ATF_TC_HEAD(api_rejects_invalid_descriptors_and_arguments, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "libservice validates descriptor types, arguments, and payload sizes");
}

ATF_TC_BODY(api_rejects_invalid_descriptors_and_arguments, tc)
{
	struct service_listener *listener;
	struct service_session *session;
	char longname[512];
	int fd, sdir;

	(void)tc;
	fd = open("/dev/null", O_RDONLY);
	ATF_REQUIRE(fd >= 0);
	errno = 0;
	ATF_CHECK_ERRNO(EINVAL,
	    service_authorize_capabilities(NULL) == -1);
	errno = 0;
	ATF_CHECK_ERRNO(EINVAL, service_supervisor_fd(NULL) == -1);
	errno = 0;
	ATF_CHECK_ERRNO(EINVAL, service_supervisor_status(NULL) == -1);
	errno = 0;
	ATF_CHECK_ERRNO(EINVAL,
	    service_provider_expose(NULL, "org.test", &listener) == -1);
	errno = 0;
	ATF_CHECK_ERRNO(EINVAL,
	    service_provider_worker_channel(NULL, &fd, &fd) == -1);
	errno = 0;
	ATF_CHECK_ERRNO(EINVAL, service_idle_shutdown(NULL, 30) == -1);
	errno = 0;
	ATF_CHECK_ERRNO(EINVAL, service_idle_shutdown(NULL, 0) == -1);
	errno = 0;
	ATF_CHECK_ERRNO(EINVAL, service_provider_quiescing(NULL) == -1);
	errno = 0;
	ATF_CHECK_ERRNO(EINVAL,
	    service_provider_quiesce_complete(NULL, 0) == -1);
	errno = 0;
	ATF_CHECK_ERRNO(EINVAL, service_listener_close(NULL) == -1);
	errno = 0;
	ATF_CHECK_ERRNO(EINVAL, service_connect(NULL, NULL, &fd) == -1);
	errno = 0;
	ATF_CHECK(service_session_create(fd, &session) == -1);
	ATF_CHECK(fcntl(fd, F_GETFD) != -1);
	errno = 0;
	ATF_CHECK_ERRNO(EINVAL, service_session_fail(NULL, EPROTO) == -1);
	errno = 0;
	ATF_CHECK_ERRNO(EINVAL, service_storage_open_cache(NULL, "scratch", NULL) == -1);
	errno = 0;
	ATF_CHECK_ERRNO(EINVAL, service_storage_open_cache(NULL, NULL, &sdir) == -1);
	errno = 0;
	ATF_CHECK_ERRNO(EINVAL, service_storage_open_cache(NULL, "a/b", &sdir) == -1);
	errno = 0;
	ATF_CHECK_ERRNO(EINVAL, service_storage_destroy_cache(NULL, NULL) == -1);
	/* Scoped storage (shared / group) argument validation, no plane required. */
	errno = 0;
	ATF_CHECK_ERRNO(EINVAL, service_storage_open_shared(NULL, "state", NULL) == -1);
	errno = 0;
	ATF_CHECK_ERRNO(EINVAL, service_storage_open_shared(NULL, NULL, &sdir) == -1);
	/* read-only shared view and the env convention: same argument rules */
	ATF_CHECK_ERRNO(EINVAL, service_storage_open_shared_readonly(NULL, "env", NULL) == -1);
	ATF_CHECK_ERRNO(EINVAL, service_storage_open_shared_readonly(NULL, NULL, &sdir) == -1);
	ATF_CHECK_ERRNO(EINVAL, service_storage_open_shared_readonly(NULL, "a/b", &sdir) == -1);
	ATF_CHECK_ERRNO(EINVAL, service_storage_open_shared_readonly(NULL, "..", &sdir) == -1);
	ATF_CHECK_ERRNO(EINVAL, service_storage_open_env(NULL, NULL) == -1);
	ATF_CHECK_ERRNO(EINVAL, service_storage_open_env(NULL, &sdir) == -1);
	ATF_CHECK_STREQ("env", SERVICE_STORAGE_ENV);
	errno = 0;
	ATF_CHECK_ERRNO(EINVAL, service_storage_open_group(NULL, "team", "state", NULL) == -1);
	errno = 0;
	ATF_CHECK_ERRNO(EINVAL, service_storage_open_group(NULL, NULL, "state", &sdir) == -1);
	errno = 0;
	ATF_CHECK_ERRNO(EINVAL, service_storage_open_group(NULL, "", "state", &sdir) == -1);
	errno = 0;	/* a group name is a single safe component */
	ATF_CHECK_ERRNO(EINVAL, service_storage_open_group(NULL, "a/b", "state", &sdir) == -1);
	errno = 0;
	ATF_CHECK_ERRNO(EINVAL, service_storage_open_group(NULL, "..", "state", &sdir) == -1);
	errno = 0;
	ATF_CHECK_ERRNO(EINVAL, service_storage_destroy_shared(NULL, NULL) == -1);
	errno = 0;
	ATF_CHECK_ERRNO(EINVAL, service_storage_destroy_group(NULL, NULL, "state") == -1);
	errno = 0;
	ATF_CHECK_ERRNO(EINVAL, service_storage_destroy_group(NULL, "", "state") == -1);
	errno = 0;
	ATF_CHECK_ERRNO(EINVAL, service_storage_destroy_group(NULL, "a/b", "state") == -1);
	/* service_storage_open argument validation (no plane required). */
	errno = 0;
	ATF_CHECK_ERRNO(EINVAL, service_storage_open(NULL, "state", NULL) == -1);
	errno = 0;
	ATF_CHECK_ERRNO(EINVAL, service_storage_open(NULL, NULL, &sdir) == -1);
	errno = 0;	/* valid args, bogus context -> EINVAL from capability_open */
	ATF_CHECK_ERRNO(EINVAL, service_storage_open(NULL, "state", &sdir) == -1);
	memset(longname, 'a', sizeof(longname) - 1);
	longname[sizeof(longname) - 1] = '\0';
	errno = 0;
	ATF_CHECK_ERRNO(ENAMETOOLONG,
	    service_storage_open(NULL, longname, &sdir) == -1);
	close(fd);
}

ATF_TC(service_session_lifecycle);
ATF_TC_HEAD(service_session_lifecycle, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "multiplexed client owns its channel, rejects invalid calls, and fails closed after fork");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_channel");
}

ATF_TC_BODY(service_session_lifecycle, tc)
{
	struct event_close_context context;
	struct service_call_options options =
	    SERVICE_CALL_OPTIONS_INITIALIZER;
	struct service_message outgoing;
	struct service_reply incoming;
	struct service_session *client;
	pthread_t thread;
	char reply[8];
	pid_t child;
	int fd, peer, status;

	(void)tc;
	errno = 0;
	ATF_CHECK_ERRNO(EINVAL, service_session_create(-1, &client) == -1);
	service_session_close(NULL);
	capability_channel_pair(&fd, &peer);
	ATF_REQUIRE_EQ(0, service_session_create(fd, &client));
	memset(&outgoing, 0, sizeof(outgoing));
	outgoing.size = sizeof(outgoing);
	outgoing.length = 1;
	memset(&incoming, 0, sizeof(incoming));
	incoming.size = sizeof(incoming);
	incoming.data = reply;
	incoming.capacity = sizeof(reply);
	options.timeout_ms = 0;
	errno = 0;
	ATF_CHECK_ERRNO(EINVAL, service_session_call(client, &outgoing,
	    &incoming, &options) == -1);
	ATF_REQUIRE_EQ(0, service_session_fail(client, EPROTO));
	errno = 0;
	ATF_CHECK_ERRNO(EPROTO,
	    test_session_call(client, "x", 1, reply, sizeof(reply), 100,
	    NULL) == -1);
	/* A later invalidation cannot disguise the first protocol failure. */
	ATF_REQUIRE_EQ(0, service_session_fail(client, EIO));
	errno = 0;
	ATF_CHECK_ERRNO(EPROTO,
	    test_session_call(client, "x", 1, reply, sizeof(reply), 100,
	    NULL) == -1);
	service_session_close(client);
	close(peer);
	capability_channel_pair(&fd, &peer);
	ATF_REQUIRE_EQ(0, service_session_create(fd, &client));
	errno = 0;
	ATF_REQUIRE_ERRNO(EBADF, fcntl(fd, F_GETFD) == -1);
	memset(&context, 0, sizeof(context));
	context.client = client;
	ATF_REQUIRE_EQ(0, pthread_create(&thread, NULL, call_close_thread,
	    &context));
	receive_pending_call(peer);
	/*
	 * Fork while another thread is dispatching the same client.  The
	 * atfork registry must quiesce both mutex domains and abandon child
	 * authority without running the vanished thread's callbacks.
	 */
	child = fork();
	ATF_REQUIRE(child >= 0);
	if (child == 0) {
		errno = 0;
		if (test_session_call(client, "x", 1, reply, sizeof(reply), 100,
		    NULL) != -1 ||
		    errno != ECHILD)
			_exit(1);
		service_session_close(client);
		_exit(0);
	}
	ATF_REQUIRE(waitpid(child, &status, 0) == child);
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "fork-safety child status=%#x exit=%d", status,
	    WIFEXITED(status) ? WEXITSTATUS(status) : -1);
	service_session_close(client);
	ATF_REQUIRE_EQ(0, pthread_join(thread, NULL));
	ATF_CHECK_EQ(ECANCELED, context.error);
	close(peer);
}

ATF_TC(service_session_payload_and_attachment_lifecycle);
ATF_TC_HEAD(service_session_payload_and_attachment_lifecycle, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "managed sessions report reply sizes, retain retryable events, discard late replies, and close unclaimed descriptors");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_channel");
	atf_tc_set_md_var(tc, "timeout", "15");
}

ATF_TC_BODY(service_session_payload_and_attachment_lifecycle, tc)
{
	struct service_call_options options =
	    SERVICE_CALL_OPTIONS_INITIALIZER;
	struct service_message outgoing;
	struct service_reply incoming;
	struct session_provider_context provider;
	struct service_session *session;
	struct timespec timeout_after, timeout_before, cpu_before, cpu_after;
	struct rusage usage_before, usage_after;
	double elapsed_ms, cpu_ms;
	pthread_t thread;
	char byte, event[32], reply[64], small[4];
	int channel[2], event_pipe[2], large_pipe[2], late_pipe[2];
	int ready_pipe[2], received_fd, flags;
	size_t received;

	(void)tc;
	capability_channel_pair(&channel[0], &channel[1]);
	ATF_REQUIRE(pipe(event_pipe) == 0);
	ATF_REQUIRE(pipe(large_pipe) == 0);
	ATF_REQUIRE(pipe(late_pipe) == 0);
	ATF_REQUIRE(pipe(ready_pipe) == 0);
	flags = fcntl(event_pipe[0], F_GETFL);
	ATF_REQUIRE(flags != -1);
	ATF_REQUIRE(fcntl(event_pipe[0], F_SETFL, flags | O_NONBLOCK) == 0);
	flags = fcntl(large_pipe[0], F_GETFL);
	ATF_REQUIRE(flags != -1);
	ATF_REQUIRE(fcntl(large_pipe[0], F_SETFL, flags | O_NONBLOCK) == 0);
	flags = fcntl(late_pipe[0], F_GETFL);
	ATF_REQUIRE(flags != -1);
	ATF_REQUIRE(fcntl(late_pipe[0], F_SETFL, flags | O_NONBLOCK) == 0);

	memset(&provider, 0, sizeof(provider));
	provider.fd = channel[1];
	provider.ready_fd = ready_pipe[1];
	provider.event_fd = event_pipe[1];
	provider.large_reply_fd = large_pipe[1];
	provider.late_reply_fd = late_pipe[1];
	ATF_REQUIRE_EQ(0, pthread_create(&thread, NULL,
	    session_provider_thread, &provider));
	ATF_REQUIRE_EQ(0, service_session_create(channel[0], &session));
	ATF_REQUIRE(read(ready_pipe[0], &byte, sizeof(byte)) == sizeof(byte));

	/*
	 * The provider queued this event before publishing readiness.  A zero
	 * timeout must still perform one nonblocking channel dispatch.
	 */
	options.timeout_ms = 0;
	memset(&incoming, 0, sizeof(incoming));
	incoming.size = sizeof(incoming);
	incoming.data = small;
	incoming.capacity = sizeof(small);
	errno = 0;
	ATF_CHECK_ERRNO(EMSGSIZE,
	    service_session_receive_event(session, &incoming, &options) == -1);
	ATF_CHECK_EQ(sizeof("event-with-fd"), incoming.length);
	ATF_CHECK_EQ(1, incoming.nfds);
	errno = 0;
	ATF_CHECK_ERRNO(EAGAIN,
	    read(event_pipe[0], &byte, sizeof(byte)) == -1);

	options.timeout_ms = 2000;
	received_fd = -1;
	memset(&incoming, 0, sizeof(incoming));
	incoming.size = sizeof(incoming);
	incoming.data = event;
	incoming.capacity = sizeof(event);
	incoming.fds = &received_fd;
	incoming.fd_capacity = 1;
	ATF_REQUIRE_EQ(0,
	    service_session_receive_event(session, &incoming, &options));
	ATF_CHECK_EQ(sizeof("event-with-fd"), incoming.length);
	ATF_CHECK_EQ(1, incoming.nfds);
	ATF_CHECK_STREQ("event-with-fd", event);
	ATF_REQUIRE(received_fd >= 0);
	close(received_fd);
	ATF_CHECK_EQ(0, read(event_pipe[0], &byte, sizeof(byte)));

	memset(&outgoing, 0, sizeof(outgoing));
	outgoing.size = sizeof(outgoing);
	outgoing.data = "L";
	outgoing.length = 1;
	memset(&incoming, 0, sizeof(incoming));
	incoming.size = sizeof(incoming);
	incoming.data = small;
	incoming.capacity = sizeof(small);
	errno = 0;
	ATF_CHECK_ERRNO(EMSGSIZE,
	    service_session_call(session, &outgoing, &incoming, &options) ==
	    -1);
	ATF_CHECK_EQ(sizeof("reply-larger-than-buffer"), incoming.length);
	ATF_CHECK_EQ(1, incoming.nfds);
	/*
	 * Receiving L can race the provider's close of its original writer.
	 * A subsequent reply proves that callback and its send cleanup finished;
	 * EOF then tests the client's discarded attachment, not thread scheduling.
	 */
	ATF_REQUIRE_EQ(0,
	    test_session_call(session, "K", 1, reply, sizeof(reply), 2000,
	    &received));
	ATF_CHECK_EQ(sizeof("ok"), received);
	ATF_CHECK_STREQ("ok", reply);
	ATF_CHECK_EQ(0, read(large_pipe[0], &byte, sizeof(byte)));

	ATF_REQUIRE_EQ(0, getrusage(RUSAGE_THREAD, &usage_before));
	ATF_REQUIRE_EQ(0, clock_gettime(CLOCK_THREAD_CPUTIME_ID, &cpu_before));
	errno = 0;
	ATF_REQUIRE(clock_gettime(CLOCK_MONOTONIC, &timeout_before) == 0);
	ATF_CHECK_ERRNO(ETIMEDOUT,
	    test_session_call(session, "T", 1, reply, sizeof(reply), 10,
	    NULL) == -1);
	ATF_REQUIRE(clock_gettime(CLOCK_MONOTONIC, &timeout_after) == 0);
	ATF_REQUIRE_EQ(0, clock_gettime(CLOCK_THREAD_CPUTIME_ID, &cpu_after));
	ATF_REQUIRE_EQ(0, getrusage(RUSAGE_THREAD, &usage_after));
	elapsed_ms = (timeout_after.tv_sec - timeout_before.tv_sec) * 1000.0 +
	    (timeout_after.tv_nsec - timeout_before.tv_nsec) / 1000000.0;
	cpu_ms = (cpu_after.tv_sec - cpu_before.tv_sec) * 1000.0 +
	    (cpu_after.tv_nsec - cpu_before.tv_nsec) / 1000000.0;
	printf("SESSION_DEADLINE requested_ms=10 elapsed_ms=%.3f "
	    "thread_cpu_ms=%.3f voluntary_switches=%ld involuntary_switches=%ld\n",
	    elapsed_ms, cpu_ms, usage_after.ru_nvcsw - usage_before.ru_nvcsw,
	    usage_after.ru_nivcsw - usage_before.ru_nivcsw);
	ATF_CHECK_MSG(elapsed_ms < 75.0,
	    "10 ms call deadline exceeded 75 ms allowance: elapsed %.3f ms, "
	    "thread CPU %.3f ms, voluntary switches %ld, involuntary switches %ld",
	    elapsed_ms, cpu_ms, usage_after.ru_nvcsw - usage_before.ru_nvcsw,
	    usage_after.ru_nivcsw - usage_before.ru_nivcsw);
	ATF_REQUIRE_EQ(0,
	    test_session_call(session, "K", 1, reply, sizeof(reply), 2000,
	    &received));
	ATF_CHECK_EQ(sizeof("ok"), received);
	ATF_CHECK_STREQ("ok", reply);
	ATF_CHECK_EQ(0, read(late_pipe[0], &byte, sizeof(byte)));

	service_session_close(session);
	ATF_REQUIRE_EQ(0, pthread_join(thread, NULL));
	ATF_CHECK_EQ(0, provider.error);
	ATF_CHECK_EQ(4, provider.requests);
	close(event_pipe[0]);
	close(large_pipe[0]);
	close(late_pipe[0]);
	close(ready_pipe[0]);
	close(ready_pipe[1]);
}

ATF_TC(service_session_close_cancels_event);
ATF_TC_HEAD(service_session_close_cancels_event, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "closing a managed channel safely cancels and joins an active event waiter");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_channel");
}

ATF_TC_BODY(service_session_close_cancels_event, tc)
{
	struct event_close_context context;
	struct service_session *client;
	pthread_t thread;
	int channel[2];

	(void)tc;
	capability_channel_pair(&channel[0], &channel[1]);
	ATF_REQUIRE_EQ(0, service_session_create(channel[0], &client));
	memset(&context, 0, sizeof(context));
	context.client = client;
	ATF_REQUIRE_EQ(0, pthread_create(&thread, NULL, call_close_thread,
	    &context));
	receive_pending_call(channel[1]);
	service_session_close(client);
	ATF_REQUIRE_EQ(0, pthread_join(thread, NULL));
	ATF_CHECK_EQ(ECANCELED, context.error);
	close(channel[1]);
}

/*
 * service_idle_shutdown wire behavior: the call must place exactly one
 * SVC_OP_IDLE request carrying the requested timeout onto the switchboard
 * channel, and surface a sane error when the channel is unusable.
 */
struct idle_capture {
	uint32_t	op;
	uint32_t	seconds;
	bool		got;
	int		error;
};

static void
idle_capture_request(struct channel *channel, struct channel_message *message,
    void *argument)
{
	struct idle_capture *capture;
	struct svc_reply reply;

	(void)channel;
	capture = argument;
	if (channel_message_length(message) == sizeof(struct svc_idle_req) &&
	    channel_message_fd_count(message) == 0) {
		const struct svc_idle_req *req = channel_message_data(message);

		capture->op = req->op;
		capture->seconds = req->seconds;
		capture->got = true;
		memset(&reply, 0, sizeof(reply));
		reply.status = 0;
		if (channel_send_reply(message,
		    &(struct channel_outgoing){
			.size = sizeof(struct channel_outgoing),
			.data = &reply,
			.length = sizeof(reply)
		    }) == -1)
			capture->error = errno;
	} else
		capture->error = EPROTO;
	channel_message_free(message);
}

/*
 * Drive the switchboard side of the channel until the child's idle request has
 * been captured and its reply flushed.
 */
static void
idle_switchboard_peer(int fd, struct idle_capture *capture)
{
	struct channel_options options =
	    CHANNEL_OPTIONS_INITIALIZER(CHANNEL_ROLE_PROVIDER);
	struct channel *channel;
	int result, wants_write;

	ATF_REQUIRE_EQ(0, channel_create(fd, &options, &channel));
	ATF_REQUIRE_EQ(0, channel_set_request_handler(channel,
	    idle_capture_request, capture));
	for (;;) {
		wants_write = channel_wants_write(channel);
		ATF_REQUIRE(wants_write >= 0);
		if (capture->got && wants_write == 0)
			break;
		result = channel_wait(channel, wants_write, 5000);
		ATF_REQUIRE(result > 0);
		if ((result & CHANNEL_WAIT_WRITE) != 0)
			ATF_REQUIRE(channel_flush(channel) == 0);
		if ((result & CHANNEL_WAIT_READ) != 0 &&
		    channel_dispatch(channel) == -1)
			break;
	}
	channel_destroy(channel);
}

static pid_t
idle_shutdown_child(int child_fd, int peer_fd, unsigned seconds,
    bool expect_success, unsigned budget_ms)
{
	struct service_bootstrap bootstrap;
	struct service_context *context;
	pid_t child;
	int result;

	child = fork();
	ATF_REQUIRE(child >= 0);
	if (child != 0)
		return (child);
	close(peer_fd);
	if (dup2(child_fd, 3) != 3)
		_exit(1);
	if (child_fd != 3)
		close(child_fd);
	close(SERVICE_BOOTSTRAP_FD);
	valid_empty_bootstrap(&bootstrap);
	if (setenv(SERVICE_BOOTSTRAP_ENV, "5", 1) == -1 ||
	    install_bootstrap(&bootstrap, sizeof(bootstrap), false) == -1)
		_exit(2);
	if (service_acquire(&context) == -1)
		_exit(3);
	if (budget_ms != 0 && service_budget_begin(budget_ms) == -1)
		_exit(4);
	errno = 0;
	result = service_idle_shutdown(context, seconds);
	if (budget_ms != 0) {
		int saved = errno;
		service_budget_end();
		_exit(result == -1 && saved == ETIMEDOUT ? 0 : 12);
	}
	if (expect_success)
		_exit(result == 0 ? 0 : 10);
	/* Channel is unusable: a failure with a sane errno, no crash. */
	_exit(result == -1 && errno != 0 ? 0 : 11);
}

ATF_TC(service_idle_shutdown_wire);
ATF_TC_HEAD(service_idle_shutdown_wire, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "service_idle_shutdown emits one SVC_OP_IDLE request carrying the "
	    "requested timeout (arm and cancel forms) and fails cleanly on a "
	    "dead channel");
	atf_tc_set_md_var(tc, "require.user", "root");
	atf_tc_set_md_var(tc, "require.kmods",
	    "mac_capability mac_capability_channel");
	atf_tc_set_md_var(tc, "timeout", "30");
}
ATF_TC_BODY(service_idle_shutdown_wire, tc)
{
	struct idle_capture capture;
	pid_t child;
	int channel[2], status;

	(void)tc;

	/* Arm form: seconds == 30 travels on the wire verbatim. */
	capability_channel_pair(&channel[0], &channel[1]);
	child = idle_shutdown_child(channel[0], channel[1], 30, true, 0);
	close(channel[0]);
	memset(&capture, 0, sizeof(capture));
	idle_switchboard_peer(channel[1], &capture);
	ATF_REQUIRE(waitpid(child, &status, 0) == child);
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "arm child status=%#x", status);
	ATF_CHECK(capture.got);
	ATF_CHECK_EQ(SVC_OP_IDLE, capture.op);
	ATF_CHECK_EQ(30, capture.seconds);
	ATF_CHECK_EQ(0, capture.error);
	close(channel[1]);

	/* Cancel form: seconds == 0. */
	capability_channel_pair(&channel[0], &channel[1]);
	child = idle_shutdown_child(channel[0], channel[1], 0, true, 0);
	close(channel[0]);
	memset(&capture, 0, sizeof(capture));
	idle_switchboard_peer(channel[1], &capture);
	ATF_REQUIRE(waitpid(child, &status, 0) == child);
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "cancel child status=%#x", status);
	ATF_CHECK(capture.got);
	ATF_CHECK_EQ(SVC_OP_IDLE, capture.op);
	ATF_CHECK_EQ(0, capture.seconds);
	ATF_CHECK_EQ(0, capture.error);
	close(channel[1]);

	/* Dead channel: the switchboard end is closed before the request lands. */
	capability_channel_pair(&channel[0], &channel[1]);
	child = idle_shutdown_child(channel[0], channel[1], 30, false, 0);
	close(channel[0]);
	close(channel[1]);
	ATF_REQUIRE(waitpid(child, &status, 0) == child);
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "dead-channel child status=%#x", status);
}

ATF_TC(service_budget_wire);
ATF_TC_HEAD(service_budget_wire, tc)
{
 atf_tc_set_md_var(tc, "require.user", "root");
 atf_tc_set_md_var(tc, "timeout", "10");
}
ATF_TC_BODY(service_budget_wire, tc)
{
 struct service_session *client;
 char reply[8];
 int pair[2], status;
 pid_t child;
 uint64_t start;
 capability_channel_pair(&pair[0], &pair[1]);
 ATF_REQUIRE_EQ(0, service_session_create(pair[0], &client));
 ATF_REQUIRE_EQ(0, service_budget_begin(25));
 start = service_monotime_ms();
 ATF_CHECK_ERRNO(ETIMEDOUT, test_session_call(client, "x", 1,
     reply, sizeof(reply), 5000, NULL) == -1);
 ATF_CHECK(service_monotime_ms() - start < 1000);
 service_budget_end();
 service_session_close(client);
 close(pair[1]);
 /* Bootstrap discovery/lifecycle RPCs use a different dispatcher. */
 capability_channel_pair(&pair[0], &pair[1]);
 child = idle_shutdown_child(pair[0], pair[1], 30, false, 25);
 close(pair[0]);
 ATF_REQUIRE_EQ(child, waitpid(child, &status, 0));
 ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
     "bootstrap budget child status=%#x", status);
 close(pair[1]);
}

ATF_TC_WITHOUT_HEAD(capability_rights_algebra);
ATF_TC_BODY(capability_rights_algebra, tc)
{
	/*
	 * P0 capability primitive (docs/capability-authority-model.md): rights
	 * are a per-service bitmask; a held capability permits an operation iff
	 * it holds every needed bit, and attenuation is monotone (never gains a
	 * bit).  A revocation epoch is live only at its minting generation.
	 */
	enum { R_READ = 1u << 0, R_WRITE = 1u << 1, R_ADMIN = 1u << 2 };

	/* allow: needs every requested bit. */
	ATF_CHECK(service_rights_allow(SERVICE_RIGHTS_ALL, R_ADMIN));
	ATF_CHECK(service_rights_allow(R_READ | R_WRITE, R_READ));
	ATF_CHECK(service_rights_allow(R_READ | R_WRITE, R_READ | R_WRITE));
	ATF_CHECK(!service_rights_allow(R_READ, R_WRITE));
	ATF_CHECK(!service_rights_allow(R_READ | R_WRITE, R_ADMIN));
	ATF_CHECK(service_rights_allow(SERVICE_RIGHTS_NONE,
	    SERVICE_RIGHTS_NONE));		/* needing nothing always allows */

	/* attenuate: result is a subset of held, never a superset. */
	ATF_CHECK_EQ(R_READ, service_rights_attenuate(R_READ | R_WRITE, R_READ));
	ATF_CHECK_EQ(R_WRITE,
	    service_rights_attenuate(SERVICE_RIGHTS_ALL, R_WRITE));
	ATF_CHECK_EQ(SERVICE_RIGHTS_NONE,
	    service_rights_attenuate(R_READ, R_WRITE));	/* disjoint -> nothing */
	/* Monotonicity: attenuating can never add a bit that was not held. */
	ATF_CHECK_EQ(R_READ,
	    service_rights_attenuate(R_READ, R_READ | R_WRITE | R_ADMIN));

	/* revocation epoch. */
	ATF_CHECK(service_epoch_live(7, 7));
	ATF_CHECK(!service_epoch_live(7, 8));
}

ATF_TC_WITHOUT_HEAD(resource_directory_colon_path);
ATF_TC_BODY(resource_directory_colon_path, tc)
{
	int fd;

	(void)tc;
	ATF_REQUIRE(setenv(SERVICE_DIR_FDS_ENV,
	    "/tmp/kyua.test:resource=37:/var/data=41", 1) == 0);
	ATF_CHECK_EQ(0, service_resource_dir("/tmp/kyua.test:resource", &fd));
	ATF_CHECK_EQ(37, fd);
	ATF_CHECK_EQ(0, service_resource_dir("/var/data", &fd));
	ATF_CHECK_EQ(41, fd);
	errno = 0;
	ATF_CHECK_EQ(-1, service_resource_dir("/tmp/kyua.test", &fd));
	ATF_CHECK_EQ(ENOENT, errno);
}

ATF_TC_WITHOUT_HEAD(stale_bootstrap_preserves_descriptor);
ATF_TC_BODY(stale_bootstrap_preserves_descriptor, tc)
{
	struct service_context *context;
	pid_t child;
	int fd, status;

	(void)tc;
	child = fork();
	ATF_REQUIRE(child >= 0);
	if (child == 0) {
		fd = open("/dev/null", O_RDWR);
		if (fd < 0 || dup2(fd, SERVICE_BOOTSTRAP_FD) < 0 ||
		    setenv(SERVICE_BOOTSTRAP_ENV, "5", 1) < 0)
			_exit(1);
		if (service_acquire(&context) != -1 || errno != EINVAL)
			_exit(2);
		_exit(fcntl(SERVICE_BOOTSTRAP_FD, F_GETFD) >= 0 ? 0 : 3);
	}
	ATF_REQUIRE(waitpid(child, &status, 0) == child);
	ATF_CHECK_MSG(WIFEXITED(status) && WEXITSTATUS(status) == 0,
	    "stale bootstrap closed unrelated descriptor: status=%#x", status);
}

/* Diagnostic control for the session deadline acceptance limit. */
ATF_TC(deadline_timer_control);
ATF_TC_HEAD(deadline_timer_control, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "10ms plain sleeps meet the same 75ms scheduling allowance as sessions");
	atf_tc_set_md_var(tc, "timeout", "30");
}
ATF_TC_BODY(deadline_timer_control, tc)
{
	struct timespec before, after, delay = { .tv_nsec = 10000000 };
	double elapsed, maximum = 0;
	unsigned i, overruns = 0;

	(void)tc;
	for (i = 0; i < 128; i++) {
		ATF_REQUIRE_EQ(0, clock_gettime(CLOCK_MONOTONIC, &before));
		ATF_REQUIRE_EQ(0, nanosleep(&delay, NULL));
		ATF_REQUIRE_EQ(0, clock_gettime(CLOCK_MONOTONIC, &after));
		elapsed = (after.tv_sec - before.tv_sec) * 1000.0 +
		    (after.tv_nsec - before.tv_nsec) / 1000000.0;
		if (elapsed > maximum)
			maximum = elapsed;
		if (elapsed >= 75.0) {
			overruns++;
			printf("TIMER_CONTROL sample=%u elapsed_ms=%.3f\n", i, elapsed);
		}
	}
	printf("TIMER_CONTROL samples=128 requested_ms=10 max_ms=%.3f overruns=%u\n",
	    maximum, overruns);
	ATF_CHECK_MSG(overruns == 0,
	    "plain timer exceeded the session allowance: %u overruns, max %.3fms",
	    overruns, maximum);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, service_budget_wire);
	ATF_TP_ADD_TC(tp, deadline_timer_control);
	ATF_TP_ADD_TC(tp, capability_rights_algebra);
	ATF_TP_ADD_TC(tp, bootstrap_validation);
	ATF_TP_ADD_TC(tp, stale_bootstrap_preserves_descriptor);
	ATF_TP_ADD_TC(tp, crypto_control_bootstrap_type);
	ATF_TP_ADD_TC(tp, shared_context);
	ATF_TP_ADD_TC(tp, named_directory_bootstrap);
	ATF_TP_ADD_TC(tp, resource_directory_colon_path);
	ATF_TP_ADD_TC(tp, api_rejects_invalid_descriptors_and_arguments);
	ATF_TP_ADD_TC(tp, service_session_lifecycle);
	ATF_TP_ADD_TC(tp, service_session_payload_and_attachment_lifecycle);
	ATF_TP_ADD_TC(tp, service_session_close_cancels_event);
	ATF_TP_ADD_TC(tp, service_idle_shutdown_wire);
	return (atf_no_error());
}
