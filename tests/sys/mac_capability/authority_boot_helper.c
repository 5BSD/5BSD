/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
/* VM-only PID 1 fixture. No production issuer bypass is used by these tests. */
#include <sys/param.h>
#include <sys/jail.h>
#include <sys/types.h>
#include <sys/cap_authority.h>
#include <sys/cap_process.h>
#include "nss_exchange.h"
#include <sys/capsicum.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/reboot.h>
#include <sys/socket.h>
#include <sys/ptrace.h>
#include <sys/procdesc.h>
#include <sys/procctl.h>
#include <capability.h>
#include <dev/dq/dq.h>
#include <dev/mac_capability/mac_capability_capprotect_proto.h>
#include <dev/mac_capability/mac_capability_coalition_proto.h>
#include <sys/syscall.h>
#include <sys/sysctl.h>
#include <sys/wait.h>
#include <dev/mac_capability/mac_capability_ioctl.h>
#include <dev/mac_capability/mac_capability_isolation_proto.h>
#include <channel.h>
#include <dev/mac_capability/mac_capability_system_proto.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>

static unsigned checks;
static void
failure(int line, const char *expr)
{
	printf("AUTHORITY_FAIL line=%d check=%s errno=%d\n", line, expr, errno);
	fflush(stdout);
	if (getpid() == 1) {
		sync();
		reboot(RB_POWEROFF);
		for (;;) pause();
	}
	_exit(1);
}
#define CHECK(x) do { checks++; if (!(x)) failure(__LINE__, #x); } while (0)
static int
op(int cmd, int fd, void *data)
{
	return (syscall(SYS_cap_process, cmd, fd, 0, data));
}
static int
issue(int issuer, unsigned kind, uid_t uid)
{
	struct cap_authority_spec spec = { CAP_AUTH_VERSION, kind, uid, 0 };
	int fd = op(CAP_AUTH_ISSUE, issuer, &spec);
	CHECK(fd >= 0);
	return (fd);
}
static struct cap_authority_info
info(void)
{
	struct cap_authority_info result;
	CHECK(op(CAP_AUTH_INFO, -1, &result) == 0);
	return (result);
}
static struct cap_authority_info
token_info(int token)
{
	struct cap_authority_info result;
	CHECK(op(CAP_AUTH_TOKEN_INFO, token, &result) == 0);
	return (result);
}
static void
wait_ok(pid_t pid)
{
	int status;
	CHECK(waitpid(pid, &status, 0) == pid);
	CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}
/*
 * A pin that a later slice is predicted to change records its line and the
 * answer it got and goes on, so that one run of the unmodified pins on the
 * new kernel lists every changed answer instead of stopping at the first.
 * A process that recorded a miss exits PIN_EXIT; wait_pins() carries that
 * up to PID 1, which runs the rest of the fixture and fails at its end.
 */
#define PIN_EXIT 3
static unsigned pin_misses;
static void
pin_miss(int line, const char *expr, intmax_t got, intmax_t want)
{
	pin_misses++;
	printf("AUTHORITY_PIN_MISS line=%d check=%s got=%jd want=%jd\n", line,
	    expr, got, want);
	fflush(stdout);
}
#define PIN_EQ(got, want) do {						\
	intmax_t pin_got = (got), pin_want = (want);			\
	checks++;							\
	if (pin_got != pin_want)					\
		pin_miss(__LINE__, #got " == " #want, pin_got, pin_want); \
} while (0)
static void
pins_exit(void)
{
	_exit(pin_misses != 0 ? PIN_EXIT : 0);
}
static void
wait_pins(pid_t pid)
{
	int status;
	CHECK(waitpid(pid, &status, 0) == pid);
	CHECK(WIFEXITED(status));
	if (WEXITSTATUS(status) == PIN_EXIT)
		pin_misses++;
	else
		CHECK(WEXITSTATUS(status) == 0);
}
static int
send_one(int fd, const void *payload, size_t size)
{
	struct mac_capability_sendmsg_args args = { 0 };
	args.payload = payload;
	args.payload_len = size;
	return (ioctl(fd, MAC_CAPABILITY_SENDMSG, &args));
}
static void
bind_to(int issuer, int token, int fd)
{
	struct cap_authority_bind args = { token, fd, 0, 0 };
	CHECK(op(CAP_AUTH_BIND, issuer, &args) == 0);
	CHECK(op(CAP_AUTH_BIND, issuer, &args) == -1 && errno == EALREADY);
}
static void
revoke_grant(int issuer, int token)
{
	struct cap_authority_revoke args = { token, 0 };
	CHECK(op(CAP_AUTH_REVOKE, issuer, &args) == 0);
}
static int
coal_call(int fd, uint32_t command, int passed)
{
	struct coalition_req_hdr request = { .op = command };
	struct coalition_reply reply;
	size_t length = sizeof(reply), nfds = 0;

	CHECK(capability_kernel_call(fd, &request, sizeof(request),
	    passed >= 0 ? &passed : NULL, passed >= 0 ? 1 : 0,
	    &reply, &length, NULL, &nfds) == 0);
	CHECK(length == sizeof(reply) && nfds == 0);
	return (reply.status);
}
static unsigned
coal_members(int fd)
{
	struct coalition_req_hdr request = { .op = COALITION_OP_STAT };
	struct coalition_stat_reply reply;
	size_t length = sizeof(reply), nfds = 0;

	CHECK(capability_kernel_call(fd, &request, sizeof(request), NULL, 0,
	    &reply, &length, NULL, &nfds) == 0);
	CHECK(length == sizeof(reply) && nfds == 0 && reply.status == 0);
	return (reply.process_count);
}
static void
coalition_rehome_test(void)
{
	pid_t driver, child;
	int dev, a, b, dead, pd, gate[2], ready[2];
	char byte = 'R';

	driver = fork(); CHECK(driver >= 0);
	if (driver != 0) { wait_ok(driver); return; }
	dev = open("/dev/mac_capability", O_RDWR); CHECK(dev >= 0);
	a = capability_service_connect(dev, "coalition"); CHECK(a >= 0);
	b = capability_service_connect(dev, "coalition"); CHECK(b >= 0);
	dead = capability_service_connect(dev, "coalition"); CHECK(dead >= 0);
	close(dev);
	CHECK(coal_call(a, COALITION_OP_JOIN, -1) == 0);
	CHECK(coal_members(a) == 1);
	CHECK(coal_call(b, COALITION_OP_JOIN_REHOME, -1) == 0);
	CHECK(coal_members(a) == 0 && coal_members(b) == 1);
	CHECK(coal_call(b, COALITION_OP_JOIN_REHOME, -1) == 0);
	/* Reject attached descriptors without changing membership. */
	CHECK(coal_call(a, COALITION_OP_JOIN_REHOME, dead) == EINVAL);
	CHECK(coal_members(a) == 0 && coal_members(b) == 1);
	/* Opposite-direction moves share both locks; exercise their ordering. */
	{
		pid_t movers[16];

		for (unsigned i = 0; i < nitems(movers); i++) {
			movers[i] = fork(); CHECK(movers[i] >= 0);
			if (movers[i] == 0) {
				for (unsigned round = 0; round < 100; round++) {
					CHECK(coal_call(a, COALITION_OP_JOIN_REHOME, -1) == 0);
					CHECK(coal_call(b, COALITION_OP_JOIN_REHOME, -1) == 0);
				}
				_exit(0);
			}
		}
		for (unsigned i = 0; i < nitems(movers); i++)
			wait_ok(movers[i]);
		CHECK(coal_members(a) == 0 && coal_members(b) == 1);
	}
	CHECK(coal_call(dead, COALITION_OP_TERMINATE, -1) == 0);
	CHECK(coal_call(dead, COALITION_OP_JOIN_REHOME, -1) == ESHUTDOWN);
	CHECK(coal_members(b) == 1 && coal_members(dead) == 0);
	CHECK(pipe(gate) == 0 && pipe(ready) == 0);
	child = pdfork(&pd, PD_CLOEXEC); CHECK(child >= 0);
	if (child == 0) {
		close(gate[1]); close(ready[0]);
		CHECK(read(gate[0], &byte, 1) == 1);
		CHECK(coal_call(b, COALITION_OP_JOIN_REHOME, -1) == EBUSY);
		CHECK(write(ready[1], &byte, 1) == 1);
		CHECK(read(gate[0], &byte, 1) == 1);
		_exit(0);
	}
	close(gate[0]); close(ready[1]);
	CHECK(coal_call(a, COALITION_OP_ENLIST, pd) == 0);
	CHECK(write(gate[1], &byte, 1) == 1);
	CHECK(read(ready[0], &byte, 1) == 1);
	CHECK(coal_members(a) == 1 && coal_members(b) == 1);
	CHECK(write(gate[1], &byte, 1) == 1);
	wait_ok(child);
	close(pd); close(gate[1]); close(ready[0]);
	close(a); close(b); close(dead);
	_exit(0);
}

/* Run below PID 1 so PT_TRACE_ME exercises normal parent ownership. */
static void
debug_boundary_test(int issuer)
{
	pid_t driver, child;
	int token, own, ready[2], gate[2], status, round;
	char byte = 'R';

	driver = fork(); CHECK(driver >= 0);
	if (driver != 0) {
		wait_ok(driver);
		return;
	}
	for (round = 0; round < 4; round++) {
		CHECK(op(CAP_AUTH_CLEAR, -1, NULL) == 0);
		token = issue(issuer, CAP_AUTH_MANAGED, round == 3 ? 2101 : 0);
		if (round == 1)
			CHECK(op(CAP_AUTH_INSTALL, token, NULL) == 0);
		if (round == 2) {
			own = issue(issuer, CAP_AUTH_MANAGED, 0);
			CHECK(op(CAP_AUTH_INSTALL, own, NULL) == 0);
			close(own);
		}
		CHECK(pipe(ready) == 0 && pipe(gate) == 0);
		child = fork(); CHECK(child >= 0);
		if (child == 0) {
			close(ready[0]); close(gate[1]);
			if (round != 1)
				CHECK(op(CAP_AUTH_INSTALL, token, NULL) == 0);
			CHECK(write(ready[1], &byte, 1) == 1);
			CHECK(read(gate[0], &byte, 1) == 1);
			_exit(0);
		}
		close(ready[1]); close(gate[0]);
		CHECK(read(ready[0], &byte, 1) == 1);
		if (round == 1) {
			CHECK(ptrace(PT_ATTACH, child, NULL, 0) == 0);
			CHECK(waitpid(child, &status, WUNTRACED) == child);
			CHECK(WIFSTOPPED(status));
			CHECK(ptrace(PT_DETACH, child, (caddr_t)1, 0) == 0);
		} else
			CHECK(ptrace(PT_ATTACH, child, NULL, 0) == -1 && errno == EPERM);
		CHECK(write(gate[1], &byte, 1) == 1);
		wait_ok(child);
		close(ready[0]); close(gate[1]); close(token);
	}
	CHECK(op(CAP_AUTH_CLEAR, -1, NULL) == 0);
	token = issue(issuer, CAP_AUTH_MANAGED, 0);
	child = fork(); CHECK(child >= 0);
	if (child == 0) {
		CHECK(op(CAP_AUTH_INSTALL, token, NULL) == 0);
		CHECK(ptrace(PT_TRACE_ME, 0, NULL, 0) == -1 && errno == EPERM);
		_exit(0);
	}
	wait_ok(child); close(token);
	token = issue(issuer, CAP_AUTH_MANAGED, 0);
	child = fork(); CHECK(child >= 0);
	if (child == 0) {
		CHECK(ptrace(PT_TRACE_ME, 0, NULL, 0) == 0);
		CHECK(op(CAP_AUTH_INSTALL, token, NULL) == -1 && errno == EPERM);
		CHECK(token_info(token).consumed == 0);
		_exit(0);
	}
	wait_ok(child);
	CHECK(token_info(token).consumed == 0);
	CHECK(op(CAP_AUTH_INSTALL, token, NULL) == 0);
	close(token);
	_exit(0);
}

/* Release all contenders together: a genuine token still has only one use. */
static void
concurrent_install_test(int issuer)
{
	enum { CONTENDERS = 16 };
	pid_t children[CONTENDERS];
	char release[CONTENDERS], byte;
	int gate[2], token, status, winners = 0;
	unsigned i;

	token = issue(issuer, CAP_AUTH_MANAGED, 0);
	CHECK(pipe(gate) == 0);
	for (i = 0; i < CONTENDERS; i++) {
		children[i] = fork();
		CHECK(children[i] >= 0);
		if (children[i] == 0) {
			close(gate[1]);
			CHECK(read(gate[0], &byte, 1) == 1);
			close(gate[0]);
			if (op(CAP_AUTH_INSTALL, token, NULL) == 0) {
				CHECK(info().valid);
				_exit(0);
			}
			CHECK(errno == EALREADY);
			_exit(2);
		}
	}
	close(gate[0]);
	memset(release, 'R', sizeof(release));
	CHECK(write(gate[1], release, sizeof(release)) == sizeof(release));
	close(gate[1]);
	for (i = 0; i < CONTENDERS; i++) {
		CHECK(waitpid(children[i], &status, 0) == children[i]);
		CHECK(WIFEXITED(status));
		CHECK(WEXITSTATUS(status) == 0 || WEXITSTATUS(status) == 2);
		winners += WEXITSTATUS(status) == 0;
	}
	CHECK(winners == 1);
	CHECK(token_info(token).consumed == 1);
	CHECK(op(CAP_AUTH_INSTALL, token, NULL) == -1 && errno == EALREADY);
	close(token);
}

static void
provider_exec_tests(int issuer)
{
	struct cap_authority_constraint constraint = {
	    .nexec = 1 };
	int token, image, other, pair[2];
	pid_t child;
	char identity[32], endpoint[32];

	image = open("/sbin/authority-test", O_RDONLY);
	CHECK(image >= 0);
	constraint.executable_fds[0] = image;
	token = issue(issuer, CAP_AUTH_MANAGED, 0);
	constraint.token_fd = token;
	other = op(CAP_AUTH_ISSUER_CREATE, -1, NULL); CHECK(other >= 0);
	CHECK(op(CAP_AUTH_CONSTRAIN, other, &constraint) == -1 && errno == EPERM);
	close(other);
	constraint.nexec = 2; constraint.executable_fds[1] = -1;
	CHECK(op(CAP_AUTH_CONSTRAIN, issuer, &constraint) == -1 && errno == EBADF);
	constraint.nexec = 1;
	constraint.flags = CAP_AUTH_FLAG_RETIRED_FIXED_UID; /* Never accepted. */
	CHECK(op(CAP_AUTH_CONSTRAIN, issuer, &constraint) == -1 && errno == EINVAL);
	constraint.flags = 0;
	CHECK(op(CAP_AUTH_CONSTRAIN, issuer, &constraint) == 0);
	CHECK(op(CAP_AUTH_CONSTRAIN, issuer, &constraint) == -1 && errno == EALREADY);
	CHECK(mac_capability_channel_create(pair) == 0);
	bind_to(issuer, token, pair[0]);
	CHECK(fcntl(pair[0], F_SETFD, 0) == 0);
	snprintf(identity, sizeof(identity), "%ju", (uintmax_t)token_info(token).identity);
	snprintf(endpoint, sizeof(endpoint), "%d", pair[0]);
	child = fork(); CHECK(child >= 0);
	if (child == 0) {
		CHECK(op(CAP_AUTH_INSTALL, token, NULL) == 0);
		CHECK(!info().valid); /* No issuer/launcher authority before approved exec. */
		execl("/sbin/authority-test", "authority-test", "--provider", identity,
		    endpoint, (char *)NULL);
		CHECK(0);
	}
	wait_ok(child);
	CHECK(op(CAP_AUTH_CONSTRAIN, issuer, &constraint) == -1 && errno == EALREADY);
	close(pair[0]); close(pair[1]); close(image); close(token);
}
static void
provider_child(char **argv)
{
	struct cap_authority_info before = info();
	int fd = atoi(argv[3]);
	pid_t child;
	char byte = 'x';

	CHECK(before.valid && before.identity == strtoull(argv[2], NULL, 10));
	CHECK(issetugid() != 0);
	CHECK(getuid() == 0 && geteuid() == 0);
	CHECK(send_one(fd, &byte, 1) == 0);
	CHECK(seteuid(2101) == 0 && info().valid);
	CHECK(send_one(fd, &byte, 1) == 0);
	CHECK(seteuid(0) == 0 && info().valid);
	child = fork(); CHECK(child >= 0);
	if (child == 0) {
		CHECK(setuid(2101) == 0 && info().valid);
		execl("/sbin/authority-test", "authority-test", "--valid-provider",
		    argv[2], argv[3], (char *)NULL);
		CHECK(0);
	}
	wait_ok(child);
	child = fork(); CHECK(child >= 0);
	if (child == 0) {
		execl("/sbin/authority-other", "authority-other", "--invalid-provider",
		    argv[2], argv[3], (char *)NULL);
		CHECK(0);
	}
	wait_ok(child);
	child = fork(); CHECK(child >= 0);
	if (child == 0) {
		int enable = PROC_NO_NEW_PRIVS_ENABLE;
		CHECK(procctl(P_PID, 0, PROC_NO_NEW_PRIVS_CTL, &enable) == 0);
		execl("/sbin/authority-test", "authority-test", "--invalid-provider",
		    argv[2], argv[3], (char *)NULL);
		CHECK(0);
	}
	wait_ok(child);
	/* An ordinary shell may read user startup commands, but returning to the
	 * originally authorized image must not resurrect its managed authority.
	 * Retain the bound endpoint deliberately to exercise use-time denial. */
	child = fork(); CHECK(child >= 0);
	if (child == 0) {
		CHECK(setenv("ENV", "/shell-startup", 1) == 0);
		CHECK(unsetenv("BIP_SHELL_STARTUP") == 0);
		execl("/bin/sh", "sh", "-i", "-c",
		    "test \"$BIP_SHELL_STARTUP\" = loaded || exit 91; "
		    "exec /sbin/authority-test --invalid-provider \"$1\" \"$2\"",
		    "shell-boundary", argv[2], argv[3], (char *)NULL);
		CHECK(0);
	}
	wait_ok(child);
	CHECK(info().valid && info().identity == before.identity);
	CHECK(send_one(fd, &byte, 1) == 0);
}

static void
text_backend_test(int issuer)
{
	char fstype[] = "tmpfs", mountpoint[] = "/authority-tmpfs";
	char fstype_key[] = "fstype", fspath_key[] = "fspath";
	struct iovec iov[] = {
	    { fstype_key, sizeof(fstype_key) }, { fstype, sizeof(fstype) },
	    { fspath_key, sizeof(fspath_key) }, { mountpoint, sizeof(mountpoint) }
	};
	struct cap_authority_constraint constraint = { .nexec = 1 };
	const char *paths[] = { "/authority-pin", "/authority-tmpfs/image" };
	long page = sysconf(_SC_PAGESIZE);
	int fd, token;
	void *mapping;

	CHECK(page > 0);
	CHECK(mkdir(mountpoint, 0700) == 0);
	CHECK(nmount(iov, nitems(iov), 0) == 0);
	for (unsigned i = 0; i < nitems(paths); i++) {
		fd = open(paths[i], O_RDWR | O_CREAT | O_EXCL, 0700);
		CHECK(fd >= 0);
		CHECK(ftruncate(fd, page) == 0);
		/* Initially read-only still has writable maxprot from the fd. */
		mapping = mmap(NULL, page, PROT_READ, MAP_SHARED, fd, 0);
		CHECK(mapping != MAP_FAILED);
		CHECK(close(fd) == 0);
		fd = open(paths[i], O_RDONLY);
		CHECK(fd >= 0);
		token = issue(issuer, CAP_AUTH_MANAGED, 0);
		constraint.token_fd = token;
		constraint.executable_fds[0] = fd;
		CHECK(op(CAP_AUTH_CONSTRAIN, issuer, &constraint) == -1);
		CHECK(errno == (i == 0 ? ETXTBSY : EOPNOTSUPP));
		CHECK(mprotect(mapping, page, PROT_READ | PROT_WRITE) == 0);
		*(char *)mapping = 'x';
		CHECK(munmap(mapping, page) == 0);
		if (i == 0) {
			/* A rejected constraint does not consume the token. */
			CHECK(op(CAP_AUTH_CONSTRAIN, issuer, &constraint) == 0);
			CHECK(open(paths[i], O_WRONLY) == -1 && errno == ETXTBSY);
		} else {
			CHECK(op(CAP_AUTH_CONSTRAIN, issuer, &constraint) == -1 &&
			    errno == EOPNOTSUPP);
		}
		close(token);
		close(fd);
		CHECK(unlink(paths[i]) == 0);
	}
	CHECK(unmount(mountpoint, 0) == 0);
	CHECK(rmdir(mountpoint) == 0);
}

static void
application_loader_test(int issuer)
{
	struct cap_authority_constraint constraint = { .nexec = 1 };
	struct cap_authority_application app;
	int token, image, status;
	pid_t child;

	/* Establish that the DSO really executes in an ordinary dynamic image. */
	child = fork(); CHECK(child >= 0);
	if (child == 0) {
		CHECK(setenv("LD_PRELOAD", "/lib/authority-inject.so", 1) == 0);
		execl("/sbin/authority-loader", "authority-loader", (char *)NULL);
		CHECK(0);
	}
	CHECK(waitpid(child, &status, 0) == child);
	CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 91);
	image = open("/sbin/authority-loader", O_RDONLY); CHECK(image >= 0);
	token = issue(issuer, CAP_AUTH_MANAGED, 0);
	constraint.token_fd = token;
	constraint.executable_fds[0] = image;
	CHECK(op(CAP_AUTH_CONSTRAIN, issuer, &constraint) == 0);
	/* Not currently executing: the catalogue must still pin image contents. */
	CHECK(open("/sbin/authority-loader", O_WRONLY) == -1 && errno == ETXTBSY);
	app = (struct cap_authority_application){ token, 0 };
	CHECK(op(CAP_AUTH_REGISTER_APP, issuer, &app) == 0);
	for (unsigned i = 0; i < 2; i++) {
		child = fork(); CHECK(child >= 0);
		if (child == 0) {
			CHECK(op(CAP_AUTH_CLEAR, -1, NULL) == 0);
			CHECK(setuid(i == 0 ? 0 : 2101) == 0);
			CHECK(setenv("LD_PRELOAD", "/lib/authority-inject.so", 1) == 0);
			execl("/sbin/authority-loader", "authority-loader", (char *)NULL);
			CHECK(0);
		}
		wait_ok(child);
	}
	revoke_grant(issuer, token);
	close(token); close(image);
}

static void
sandboxed_loader_test(int issuer)
{
	struct cap_authority_constraint constraint = { .nexec = 1 };
	struct cap_authority_libdirs dirs = { .count = 1 };
	int image, directory, token;
	pid_t child;

	image = open("/sbin/authority-loader", O_RDONLY); CHECK(image >= 0);
	directory = open("/lib", O_RDONLY | O_DIRECTORY); CHECK(directory >= 0);
	token = issue(issuer, CAP_AUTH_MANAGED, 0);
	constraint.token_fd = token;
	constraint.executable_fds[0] = image;
	dirs.token_fd = token;
	dirs.directory_fds[0] = directory;
	CHECK(op(CAP_AUTH_CONSTRAIN, issuer, &constraint) == 0);
	CHECK(op(CAP_AUTH_SET_LIBDIRS, issuer, &dirs) == 0);
	close(directory);
	child = fork(); CHECK(child >= 0);
	if (child == 0) {
		char arg[] = "authority-loader";
		char preload[] = "LD_PRELOAD=/lib/authority-inject.so";
		char fds[] = "LD_LIBRARY_PATH_FDS=0";
		char path[] = "LD_LIBRARY_PATH=/tmp";
		char *args[] = { arg, NULL };
		char *env[] = { preload, fds, path, NULL };
		CHECK(op(CAP_AUTH_CLEAR, -1, NULL) == 0);
		CHECK(op(CAP_AUTH_INSTALL, token, NULL) == 0);
		CHECK(cap_enter() == 0);
		fexecve(image, args, env);
		CHECK(0);
	}
	wait_ok(child);
	revoke_grant(issuer, token);
	close(token); close(image);
}

static void
library_directory_child(void)
{
	cap_rights_t rights;
	int result;

	result = op(CAP_AUTH_GET_LIBDIR, 0, NULL); CHECK(result >= 0);
	CHECK((fcntl(result, F_GETFD) & FD_CLOEXEC) != 0);
	CHECK(cap_rights_get(result, &rights) == 0);
	CHECK(cap_rights_is_set(&rights, CAP_LOOKUP, CAP_READ, CAP_FSTAT));
	CHECK(!cap_rights_is_set(&rights, CAP_CREATE));
	close(result);
	CHECK(op(CAP_AUTH_GET_LIBDIR, 1, NULL) == -1 && errno == ENOENT);
	CHECK(op(CAP_AUTH_GET_LIBDIR, CAP_AUTH_LIBDIR_MAX, NULL) == -1 &&
	    errno == EINVAL);
	CHECK(op(CAP_AUTH_GET_LIBDIR, 0, &rights) == -1 && errno == EINVAL);
	CHECK(op(CAP_AUTH_CLEAR, -1, NULL) == 0);
	CHECK(op(CAP_AUTH_GET_LIBDIR, 0, NULL) == -1 && errno == ENOENT);
}

static void
library_directory_tests(int issuer)
{
	struct cap_authority_constraint constraint = { .nexec = 1 };
	struct cap_authority_libdirs dirs = { .count = 1 };
	cap_rights_t rights;
	int image, directory, token, other;
	pid_t child;

	image = open("/sbin/authority-test", O_RDONLY); CHECK(image >= 0);
	directory = open("/lib", O_RDONLY | O_DIRECTORY); CHECK(directory >= 0);
	CHECK(cap_rights_limit(directory, cap_rights_init(&rights,
	    CAP_LOOKUP, CAP_READ, CAP_FSTAT)) == 0);
	token = issue(issuer, CAP_AUTH_MANAGED, 0);
	constraint.token_fd = token;
	constraint.executable_fds[0] = image;
	dirs.token_fd = token;
	dirs.directory_fds[0] = directory;
	CHECK(op(CAP_AUTH_SET_LIBDIRS, issuer, &dirs) == -1 && errno == EINVAL);
	CHECK(op(CAP_AUTH_CONSTRAIN, issuer, &constraint) == 0);
	other = op(CAP_AUTH_ISSUER_CREATE, -1, NULL); CHECK(other >= 0);
	CHECK(op(CAP_AUTH_SET_LIBDIRS, other, &dirs) == -1 && errno == EPERM);
	close(other);
	dirs.directory_fds[0] = image;
	CHECK(op(CAP_AUTH_SET_LIBDIRS, issuer, &dirs) == -1 && errno == EINVAL);
	dirs.directory_fds[0] = directory;
	CHECK(op(CAP_AUTH_SET_LIBDIRS, issuer, &dirs) == 0);
	CHECK(op(CAP_AUTH_SET_LIBDIRS, issuer, &dirs) == -1 && errno == EINVAL);
	close(directory); /* The kernel reference must survive descriptor reuse. */
	child = fork(); CHECK(child >= 0);
	if (child == 0) {
		CHECK(op(CAP_AUTH_CLEAR, -1, NULL) == 0);
		CHECK(op(CAP_AUTH_GET_LIBDIR, 0, NULL) == -1 && errno == ENOENT);
		CHECK(op(CAP_AUTH_INSTALL, token, NULL) == 0);
		CHECK(cap_enter() == 0);
		char arg[] = "authority-test", mode[] = "--library-dirs";
		char *args[] = { arg, mode, NULL }, *env[] = { NULL };
		CHECK(op(CAP_AUTH_GET_LIBDIR, 0, NULL) == -1 && errno == ENOENT);
		fexecve(image, args, env);
		CHECK(0);
		_exit(0);
	}
	wait_ok(child);
	CHECK(op(CAP_AUTH_SET_LIBDIRS, issuer, &dirs) == -1 && errno == EALREADY);
	revoke_grant(issuer, token);
	close(token); close(image);
}

/* Software identity alone must not authorize another invocation's memory. */
static void
application_debug_family(void)
{
	int ready[2], gate[2], status;
	char byte, readyfd[32], gatefd[32];
	pid_t child;

	CHECK(info().valid);
	for (unsigned round = 0; round < 3; round++) {
		CHECK(pipe(ready) == 0 && pipe(gate) == 0);
		child = fork(); CHECK(child >= 0);
		if (child == 0) {
			close(ready[0]); close(gate[1]);
			if (round != 0) {
				if (round == 2)
					CHECK(setuid(2101) == 0);
				snprintf(readyfd, sizeof(readyfd), "%d", ready[1]);
				snprintf(gatefd, sizeof(gatefd), "%d", gate[0]);
				execl("/sbin/authority-test", "authority-test",
				    "--application-debug-target", readyfd, gatefd,
				    (char *)NULL);
				CHECK(0);
			}
			/* A failed exec must not split an otherwise unchanged family. */
			execl("/nonexistent", "missing", (char *)NULL);
			CHECK(errno == ENOENT);
			CHECK(write(ready[1], "r", 1) == 1);
			CHECK(read(gate[0], &byte, 1) == 1);
			_exit(0);
		}
		close(ready[1]); close(gate[0]);
		CHECK(read(ready[0], &byte, 1) == 1);
		if (round == 0) {
			CHECK(ptrace(PT_ATTACH, child, NULL, 0) == 0);
			CHECK(waitpid(child, &status, WUNTRACED) == child);
			CHECK(WIFSTOPPED(status));
			CHECK(ptrace(PT_DETACH, child, (caddr_t)1, 0) == 0);
		} else {
			CHECK(ptrace(PT_ATTACH, child, NULL, 0) == -1 && errno == EPERM);
		}
		CHECK(write(gate[1], "r", 1) == 1);
		wait_ok(child);
		close(ready[0]); close(gate[1]);
	}
}

/* Ordinary exec: no PAM, user grant, token installation, or launcher helper. */
static void
application_exec_tests(int issuer)
{
	struct cap_authority_constraint constraint = { .nexec = 1 };
	struct cap_authority_application app;
	int token, image, duplicate, other, pair[2], ready[2], resume[2];
	pid_t child;
	char identity[32], endpoint[32], uid[32], readyfd[32], resumefd[32], byte;

	image = open("/sbin/authority-test", O_RDONLY); CHECK(image >= 0);
	constraint.executable_fds[0] = image;
	token = issue(issuer, CAP_AUTH_MANAGED, 0);
	app = (struct cap_authority_application){ token, 0 };
	CHECK(op(CAP_AUTH_REGISTER_APP, issuer, &app) == -1 && errno == EINVAL);
	CHECK(!token_info(token).consumed);
	constraint.token_fd = token;
	CHECK(op(CAP_AUTH_CONSTRAIN, issuer, &constraint) == 0);
	other = op(CAP_AUTH_ISSUER_CREATE, -1, NULL); CHECK(other >= 0);
	CHECK(op(CAP_AUTH_REGISTER_APP, other, &app) == -1 && errno == EPERM);
	close(other);
	CHECK(op(CAP_AUTH_REGISTER_APP, issuer, &app) == 0);
	CHECK(op(CAP_AUTH_REGISTER_APP, issuer, &app) == -1 && errno == EALREADY);
	CHECK(op(CAP_AUTH_INSTALL, token, NULL) == -1 && errno == EALREADY);
	duplicate = issue(issuer, CAP_AUTH_MANAGED, 0);
	constraint.token_fd = duplicate;
	CHECK(op(CAP_AUTH_CONSTRAIN, issuer, &constraint) == 0);
	app.token_fd = duplicate;
	CHECK(op(CAP_AUTH_REGISTER_APP, issuer, &app) == -1 && errno == EEXIST);
	CHECK(!token_info(duplicate).consumed);
	close(duplicate);
	CHECK(mac_capability_channel_create(pair) == 0);
	bind_to(issuer, token, pair[0]);
	CHECK(fcntl(pair[0], F_SETFD, 0) == 0);
	snprintf(identity, sizeof(identity), "%ju", (uintmax_t)token_info(token).identity);
	snprintf(endpoint, sizeof(endpoint), "%d", pair[0]);
	for (unsigned i = 0; i < 4; i++) {
		child = fork(); CHECK(child >= 0);
		if (child == 0) {
			CHECK(op(CAP_AUTH_CLEAR, -1, NULL) == 0);
			CHECK(setuid(i == 0 ? 0 : 2101) == 0);
			CHECK(!info().valid);
			if (i == 2) {
				int enable = PROC_NO_NEW_PRIVS_ENABLE;
				CHECK(procctl(P_PID, 0, PROC_NO_NEW_PRIVS_CTL, &enable) == 0);
			}
			snprintf(uid, sizeof(uid), "%u", (unsigned)getuid());
			execl(i == 3 ? "/sbin/authority-other" : "/sbin/authority-test",
			    "authority-test", "--application", identity, endpoint, uid,
			    i >= 2 ? "denied" : "allowed", (char *)NULL);
			CHECK(0);
		}
		wait_ok(child);
	}
	child = fork(); CHECK(child >= 0);
	if (child == 0) {
		CHECK(op(CAP_AUTH_CLEAR, -1, NULL) == 0);
		execl("/sbin/authority-test", "authority-test",
		    "--application-debug-family", (char *)NULL);
		CHECK(0);
	}
	wait_ok(child);
	/* Revoke while an attributed client holds a cached endpoint. */
	CHECK(pipe(ready) == 0 && pipe(resume) == 0);
	snprintf(readyfd, sizeof(readyfd), "%d", ready[1]);
	snprintf(resumefd, sizeof(resumefd), "%d", resume[0]);
	child = fork(); CHECK(child >= 0);
	if (child == 0) {
		CHECK(op(CAP_AUTH_CLEAR, -1, NULL) == 0);
		execl("/sbin/authority-test", "authority-test", "--application",
		    identity, endpoint, "0", "wait", readyfd, resumefd, (char *)NULL);
		CHECK(0);
	}
	close(ready[1]); close(resume[0]);
	CHECK(read(ready[0], &byte, 1) == 1);
	revoke_grant(issuer, token);
	CHECK(write(resume[1], "r", 1) == 1);
	wait_ok(child);
	close(ready[0]); close(resume[1]);
	child = fork(); CHECK(child >= 0);
	if (child == 0) {
		CHECK(op(CAP_AUTH_CLEAR, -1, NULL) == 0);
		execl("/sbin/authority-test", "authority-test", "--application",
		    identity, endpoint, "0", "denied", (char *)NULL);
		CHECK(0);
	}
	wait_ok(child);
	close(pair[0]); close(pair[1]); close(token);
	/* Catalogue ownership outlives its token FD, but never its issuer FD. */
	other = op(CAP_AUTH_ISSUER_CREATE, -1, NULL); CHECK(other >= 0);
	token = issue(other, CAP_AUTH_MANAGED, 0);
	constraint.token_fd = token;
	CHECK(op(CAP_AUTH_CONSTRAIN, other, &constraint) == 0);
	app.token_fd = token;
	CHECK(op(CAP_AUTH_REGISTER_APP, other, &app) == 0);
	close(token); close(other);
	token = issue(issuer, CAP_AUTH_MANAGED, 0);
	constraint.token_fd = token;
	CHECK(op(CAP_AUTH_CONSTRAIN, issuer, &constraint) == 0);
	app.token_fd = token;
	CHECK(op(CAP_AUTH_REGISTER_APP, issuer, &app) == 0);
	revoke_grant(issuer, token);
	close(token); close(image);
}

static void
application_child(char **argv)
{
	char byte = 'a';
	int fd = atoi(argv[3]);
	pid_t child;

	CHECK(getuid() == strtoul(argv[4], NULL, 10));
	CHECK(geteuid() == getuid());
	if (strcmp(argv[5], "denied") == 0) {
		CHECK(!info().valid);
		CHECK(send_one(fd, &byte, 1) == -1 && errno == EPERM);
		return;
	}
	CHECK(info().valid && info().kind == CAP_AUTH_MANAGED);
	CHECK(info().identity == strtoull(argv[2], NULL, 10));
	CHECK(issetugid() != 0);
	CHECK(send_one(fd, &byte, 1) == 0);
	if (strcmp(argv[5], "wait") == 0) {
		CHECK(write(atoi(argv[6]), "r", 1) == 1);
		CHECK(read(atoi(argv[7]), &byte, 1) == 1);
		CHECK(!info().valid);
		CHECK(send_one(fd, &byte, 1) == -1 && errno == EPERM);
		return;
	}
	child = fork(); CHECK(child >= 0);
	if (child == 0) {
		CHECK(info().valid);
		CHECK(send_one(fd, &byte, 1) == 0);
		execl("/sbin/authority-other", "authority-other", "--application",
		    argv[2], argv[3], argv[4], "denied", (char *)NULL);
		CHECK(0);
	}
	wait_ok(child);
}

static void
pass(const char *name)
{
	printf("PASS authority-%s\n", name);
}
/* A prison transition must invalidate context and already-bound handles. */
static void
prison_transition_tests(int issuer)
{
	struct cap_authority_info before, after;
	char path[] = "/";
	char name[] = "authority-prison-test";
	struct jail prison = {
		.version = JAIL_API_VERSION,
		.path = path,
		.hostname = name,
		.jailname = name
	};
	int token, spare, pair[2];
	pid_t child;
	char byte = 'p';

	token = issue(issuer, CAP_AUTH_MANAGED, 0);
	spare = issue(issuer, CAP_AUTH_MANAGED, 0);
	CHECK(mac_capability_channel_create(pair) == 0);
	bind_to(issuer, token, pair[0]);
	child = fork();
	CHECK(child >= 0);
	if (child == 0) {
		CHECK(op(CAP_AUTH_INSTALL, token, NULL) == 0);
		before = info();
		CHECK(before.valid);
		CHECK(send_one(pair[0], &byte, 1) == 0);
		CHECK(jail(&prison) > 0);
		after = info();
		CHECK(!after.valid);
		CHECK(after.identity == before.identity);
		CHECK(after.generation > before.generation);
		CHECK(send_one(pair[0], &byte, 1) == -1 && errno == EPERM);
		CHECK(op(CAP_AUTH_INSTALL, spare, NULL) == -1 && errno == EPERM);
		CHECK(seteuid(65534) == 0);
		CHECK(seteuid(0) == 0);
		CHECK(!info().valid);
		CHECK(send_one(pair[0], &byte, 1) == -1 && errno == EPERM);
		_exit(0);
	}
	wait_ok(child);
	CHECK(!info().valid);
	close(pair[0]);
	close(pair[1]);
	close(token);
	close(spare);
}

/*
 * Supervisor-queue legitimacy pins (design slice lg-0): what a holder of a
 * valid managed authority can do with /dev/dq today.  No role exists yet,
 * so the authority neither admits nor refuses anything here.
 *
 * - The holder opens /dev/dq, as any unjailed root does.  lg-3 keys the
 *   open on the supervisor role and changes this to EPERM for a holder
 *   without it.
 * - Attaching a child that inherited the same authority succeeds.  Since
 *   lg-5a the attach strips the child's authority: identity kept, invalid,
 *   generation advanced by one (before lg-5a: valid, generation unchanged).
 * - A fork child of the holder can PT_ATTACH its parent (same authority)
 *   while the parent holds the queue, and the parent operates the queue
 *   after the detach.  lg-3 refuses to debug a supervisor and changes the
 *   attach to EPERM.
 *
 * The three are checked in sequence, so on the lg-3 kernel this function
 * stops at the open and the later two are not seen to change there.  lg-3
 * rewrites it around a role authority; the attach and ptrace answers are
 * then recorded against that holder, in lg-3 and lg-5a.
 */
static void
dq_legitimacy_pins(int issuer)
{
	struct dq_attach_args da;
	struct dq_stats st;
	struct cap_authority_info before, after;
	pid_t child, holder, parent;
	int gate[2], pd, q, ready[2], report[2], status, token;
	char byte = 'q';

	holder = fork(); CHECK(holder >= 0);
	if (holder != 0) {
		wait_pins(holder);
		return;
	}
	token = issue(issuer, CAP_AUTH_MANAGED, 0);
	CHECK(op(CAP_AUTH_INSTALL, token, NULL) == 0);
	close(token);
	before = info();
	CHECK(before.valid);

	q = open("/dev/dq", O_RDWR | O_CLOEXEC);
	CHECK(q >= 0);

	CHECK(pipe(ready) == 0 && pipe(gate) == 0 && pipe(report) == 0);
	child = pdfork(&pd, 0); CHECK(child >= 0);
	if (child == 0) {
		/* No child holds the queue (sc-q): this close is EBADF. */
		close(q);
		close(ready[0]); close(gate[1]); close(report[0]);
		CHECK(write(ready[1], &byte, 1) == 1);
		CHECK(read(gate[0], &byte, 1) == 1);
		after = info();
		CHECK(write(report[1], &after, sizeof(after)) ==
		    (ssize_t)sizeof(after));
		_exit(0);
	}
	close(ready[1]); close(gate[0]); close(report[1]);
	CHECK(read(ready[0], &byte, 1) == 1);
	memset(&da, 0, sizeof(da));
	da.da_version = DQ_API_VERSION;
	da.da_procfd = pd;
	da.da_rootfd = -1;
	da.da_cwdfd = -1;
	CHECK(ioctl(q, DQ_IOC_ATTACH, &da) == 0);
	CHECK(write(gate[1], &byte, 1) == 1);
	CHECK(read(report[0], &after, sizeof(after)) == (ssize_t)sizeof(after));
	/* The two rows lg-5a changed: recorded, not fatal (PIN_EQ). */
	PIN_EQ(after.valid, 0);
	CHECK(after.identity == before.identity);
	PIN_EQ(after.generation, before.generation + 1);
	CHECK(info().valid);
	close(pd);
	close(ready[0]); close(gate[1]); close(report[0]);

	/*
	 * The queue stays open across the debugger's visit: lg-3 changes
	 * the answer for a process that holds one, not for one that did.
	 */
	parent = getpid();
	child = fork(); CHECK(child >= 0);
	if (child == 0) {
		close(q);
		CHECK(ptrace(PT_ATTACH, parent, NULL, 0) == 0);
		CHECK(waitpid(parent, &status, WUNTRACED) == parent);
		CHECK(WIFSTOPPED(status));
		CHECK(ptrace(PT_DETACH, parent, (caddr_t)1, 0) == 0);
		_exit(0);
	}
	wait_ok(child);
	/* The holder still operates its queue after the detach. */
	memset(&st, 0, sizeof(st));
	CHECK(ioctl(q, DQ_IOC_GET_STATS, &st) == 0);
	CHECK(st.ds_queue_id != 0);
	close(q);
	pins_exit();
}

/*
 * Strip at attach (design slice lg-5a).  The pins were written and proven
 * before the change with the "before" column, then moved to the "lg-5a"
 * column with the change.
 *
 * DQ_IOC_ATTACH removes the target's use of its software
 * authority: the authority stays named (identity kept) but is marked
 * invalid, the generation is bumped and the invocation binding is dropped,
 * as a prison transition does.  The target keeps the authority's debug
 * protection until it execs, because until then its memory is a copy of
 * the holder's.  Every row uses PIN_EQ, so a run of the earlier pins on the
 * lg-5a kernel listed exactly the lines whose two columns differ.  Any
 * other miss, and any CHECK failure, is a finding.
 *
 * U is a target that inherited its holder's unconstrained managed
 * authority; C is one that installed an authority constrained to one image
 * and has not exec'd it (pending), attached by a holder that protects it
 * (CP_OP_PROTECT), since nobody else may debug, and so attach, a pending
 * target.  "outsider" is a root process with no authority, "sibling" a fork
 * of U's holder (same authority, same execution).
 *
 * function / row                               before       lg-5a
 * dq_legitimacy_pins: target valid             1            0
 * dq_legitimacy_pins: target generation        g            g + 1
 * strip_use: after a refused attach (EBUSY)    valid, g     same
 * strip_use: target valid                      1            0
 * strip_use: target generation                 g            g + 1
 * strip_use: target identity                   kept         same
 * strip_use: send on a bound endpoint          0            EPERM
 * strip_use: install in the target             EPERM        same
 * strip_use: fork child valid                  1            0
 * strip_use: fork child generation             target's     same
 * strip_use: holder valid, generation          1, g         same
 * strip_use: clear in the target               0, no name   same
 * strip_use: outsider debugs it after clear    0            same
 * strip_debug U: before attach, outsider       EPERM        same
 * strip_debug U: before attach, sibling/holder 0            same
 * strip_debug U: parked valid, generation      1, g         0, g + 1
 * strip_debug U: parked, outsider              EPERM        same
 * strip_debug U: parked, sibling and holder    0            same
 * strip_debug U: exec'd valid, generation      1, g         0, g + 1
 * strip_debug U: exec'd, outsider              EPERM        0
 * strip_debug U: exec'd, sibling and holder    EPERM        0
 * strip_debug C: before attach, outsider       EPERM        same
 * strip_debug C: before attach, holder         0            same
 * strip_debug C: parked valid, generation      0, g         0, g + 1
 * strip_debug C: parked, outsider              EPERM        same
 * strip_debug C: parked, holder                0            same
 * strip_debug C: exec'd valid, generation      0, g + 1     same
 * strip_debug C: exec'd, outsider              EACCES       same
 * strip_debug C: exec'd, holder                0            same
 * strip_debug C: attach, PT_ATTACH unshielded  EPERM        same
 * strip_debug: outsider reads the vmmap        as PT_ATTACH as PT_ATTACH
 * strip_debug: holder reads the vmmap          as PT_ATTACH as PT_ATTACH
 * strip_debug: non-root outsider              EPERM        same
 * strip_debug C: exec'd, non-root outsider     EACCES       same
 * strip_debug: jailed root, every phase        ESRCH        same
 * strip_actor: target debugs its own child     0            EPERM
 * strip_actor: its child's PT_TRACE_ME         0            EPERM
 * strip_actor: target debugs the holder        0            EPERM
 * strip_actor: target debugs another target    0            EPERM
 *
 * The vmmap rows go through kern.proc.vmmap, a consumer of the common debug
 * check other than ptrace.  PT_IO and the other ptrace requests need the
 * attach these rows show refused or allowed, and this tree has no native
 * procfs, so they add no row.
 *
 * U's exec'd rows are the one answer lg-5a gave away: an attached target
 * of an unconstrained authority kept it across exec and stayed protected;
 * stripped, the new image has neither.  In C the authority refuses the
 * outsider until the exec (EPERM) and the protector's shield after it
 * (EACCES); the exec of the pinned image never activated the authority of
 * an attached process (P2_NO_NEW_PRIVS).
 */

/* PT_ATTACH and release: 0, or the errno of the refusal. */
static int
debug_try(pid_t pid)
{
	int status;

	if (ptrace(PT_ATTACH, pid, NULL, 0) != 0)
		return (errno);
	CHECK(waitpid(pid, &status, WUNTRACED) == pid);
	CHECK(WIFSTOPPED(status));
	CHECK(ptrace(PT_DETACH, pid, (caddr_t)1, 0) == 0);
	return (0);
}

/*
 * A debug consumer that is not ptrace: the address-space map, which
 * kern.proc.vmmap gives only to a process that may debug the target.
 */
static int
debug_vmmap(pid_t pid)
{
	int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_VMMAP, pid };
	size_t len = 0;

	return (sysctl(mib, 4, NULL, &len, NULL, 0) == 0 ? 0 : errno);
}

/* A process that tries to debug the pids it is sent, as it is now. */
struct debugger {
	pid_t	pid;
	int	cmd;
	int	res;
};

struct debugger_cmd {
	pid_t	target;
	int	kind;
};

enum { DEBUG_PTRACE, DEBUG_VMMAP };
enum { DEBUGGER_ROOT, DEBUGGER_NONROOT, DEBUGGER_JAILED };

static void
debugger_start(struct debugger *d, int mode)
{
	struct debugger_cmd dc;
	char path[] = "/";
	char name[32];
	struct jail prison = {
		.version = JAIL_API_VERSION,
		.path = path,
		.hostname = name,
		.jailname = name
	};
	int cmd[2], error, res[2];

	CHECK(pipe(cmd) == 0 && pipe(res) == 0);
	d->pid = fork(); CHECK(d->pid >= 0);
	if (d->pid == 0) {
		close(cmd[1]); close(res[0]);
		if (mode == DEBUGGER_NONROOT)
			CHECK(setuid(2101) == 0);
		if (mode == DEBUGGER_JAILED) {
			snprintf(name, sizeof(name), "authority-strip-%d",
			    (int)getpid());
			CHECK(jail(&prison) > 0);
		}
		while (read(cmd[0], &dc, sizeof(dc)) == (ssize_t)sizeof(dc)) {
			error = dc.kind == DEBUG_VMMAP ?
			    debug_vmmap(dc.target) : debug_try(dc.target);
			CHECK(write(res[1], &error, sizeof(error)) ==
			    (ssize_t)sizeof(error));
		}
		_exit(0);
	}
	close(cmd[0]); close(res[1]);
	d->cmd = cmd[1];
	d->res = res[0];
}

static int
debugger_ask_kind(struct debugger *d, pid_t target, int kind)
{
	struct debugger_cmd dc = { .target = target, .kind = kind };
	int error;

	CHECK(write(d->cmd, &dc, sizeof(dc)) == (ssize_t)sizeof(dc));
	CHECK(read(d->res, &error, sizeof(error)) == (ssize_t)sizeof(error));
	return (error);
}

static int
debugger_ask(struct debugger *d, pid_t target)
{
	return (debugger_ask_kind(d, target, DEBUG_PTRACE));
}

static void
debugger_stop(struct debugger *d)
{
	close(d->cmd); close(d->res);
	wait_ok(d->pid);
}

/*
 * The least a queue's owner must do for an attached process to run: answer
 * each name it resolves with PASS (the real object), until fd is readable
 * or closed.  Any other event that wants a reply gets ENOSYS.
 */
static void
serve_until(int q, int fd)
{
	static union {
		struct dq_event	ev;
		char		buf[65536];
	} u;
	struct pollfd pfd[2];
	struct dq_resolve_reply rr;
	struct dq_reply reply;
	const struct dq_event *ev;
	ssize_t n;
	size_t off;

	for (;;) {
		pfd[0] = (struct pollfd){ .fd = q, .events = POLLIN };
		pfd[1] = (struct pollfd){ .fd = fd, .events = POLLIN };
		/* A debugger's stop and continue interrupt the poll. */
		do
			n = poll(pfd, 2, 120 * 1000);
		while (n == -1 && errno == EINTR);
		CHECK(n > 0);
		if ((pfd[0].revents & POLLIN) == 0) {
			CHECK(pfd[1].revents != 0);
			return;
		}
		n = read(q, u.buf, sizeof(u.buf));
		CHECK(n >= (ssize_t)sizeof(*ev));
		for (off = 0; off < (size_t)n; off += ev->de_size) {
			ev = (const struct dq_event *)(const void *)(u.buf + off);
			CHECK((size_t)n - off >= sizeof(*ev));
			CHECK(ev->de_size >= sizeof(*ev) &&
			    ev->de_size % 8 == 0 &&
			    ev->de_size <= (size_t)n - off);
			if (ev->de_id == 0)
				continue;
			memset(&reply, 0, sizeof(reply));
			reply.dr_version = DQ_API_VERSION;
			reply.dr_id = ev->de_id;
			if (ev->de_op == DQ_OP_RESOLVE) {
				memset(&rr, 0, sizeof(rr));
				rr.drr_kind = DQ_RESOLVE_PASS;
				reply.dr_len = sizeof(rr);
				reply.dr_data = &rr;
			} else
				reply.dr_errno = ENOSYS;
			CHECK(ioctl(q, DQ_IOC_REPLY, &reply) == 0);
		}
	}
}

static void
served_read(int q, int fd, void *buf, size_t len)
{
	serve_until(q, fd);
	CHECK(read(fd, buf, len) == (ssize_t)len);
}

static void
attach_target(int q, int pd, uint32_t flags, int want)
{
	struct dq_attach_args da;

	memset(&da, 0, sizeof(da));
	da.da_version = DQ_API_VERSION;
	da.da_procfd = pd;
	da.da_rootfd = -1;
	da.da_cwdfd = -1;
	da.da_flags = flags;
	if (want == 0)
		CHECK(ioctl(q, DQ_IOC_ATTACH, &da) == 0);
	else
		CHECK(ioctl(q, DQ_IOC_ATTACH, &da) == -1 && errno == want);
}

struct strip_report {
	struct cap_authority_info self, forked;
	int	send_error;
	int	install_error;
	int	clear_error;
	int	pad;
};

/* What the strip takes from the target, and what it leaves alone. */
static void
strip_use_pins(int issuer)
{
	struct cap_authority_info before, parked;
	struct strip_report rep;
	struct debugger outsider;
	pid_t child, holder, target;
	int dir, gate[2], inner[2], pair[2], pd, q, report[2], spare, token;
	char byte = 'u';

	holder = fork(); CHECK(holder >= 0);
	if (holder != 0) {
		wait_pins(holder);
		return;
	}
	CHECK(op(CAP_AUTH_CLEAR, -1, NULL) == 0);
	debugger_start(&outsider, DEBUGGER_ROOT);
	token = issue(issuer, CAP_AUTH_MANAGED, 0);
	spare = issue(issuer, CAP_AUTH_MANAGED, 0);
	CHECK(mac_capability_channel_create(pair) == 0);
	bind_to(issuer, token, pair[0]);
	CHECK(op(CAP_AUTH_INSTALL, token, NULL) == 0);
	close(token);
	before = info();
	CHECK(before.valid);
	q = open("/dev/dq", O_RDWR | O_CLOEXEC);
	CHECK(q >= 0);
	CHECK(pipe(gate) == 0 && pipe(report) == 0);
	target = pdfork(&pd, 0); CHECK(target >= 0);
	if (target == 0) {
		close(q); close(gate[1]); close(report[0]);
		CHECK(send_one(pair[0], &byte, 1) == 0);
		dir = open("/", O_RDONLY | O_DIRECTORY); CHECK(dir >= 0);
		parked = info();
		CHECK(write(report[1], &parked, sizeof(parked)) ==
		    (ssize_t)sizeof(parked));
		/* After the refused attach. */
		CHECK(read(gate[0], &byte, 1) == 1);
		parked = info();
		CHECK(write(report[1], &parked, sizeof(parked)) ==
		    (ssize_t)sizeof(parked));
		/* After the attach. */
		CHECK(read(gate[0], &byte, 1) == 1);
		memset(&rep, 0, sizeof(rep));
		rep.self = info();
		rep.send_error = send_one(pair[0], &byte, 1) == 0 ? 0 : errno;
		rep.install_error =
		    op(CAP_AUTH_INSTALL, spare, NULL) == 0 ? 0 : errno;
		CHECK(pipe(inner) == 0);
		child = fork(); CHECK(child >= 0);
		if (child == 0) {
			rep.forked = info();
			CHECK(write(inner[1], &rep.forked, sizeof(rep.forked)) ==
			    (ssize_t)sizeof(rep.forked));
			_exit(0);
		}
		wait_ok(child);
		CHECK(read(inner[0], &rep.forked, sizeof(rep.forked)) ==
		    (ssize_t)sizeof(rep.forked));
		CHECK(write(report[1], &rep, sizeof(rep)) == (ssize_t)sizeof(rep));
		/* The target gives the name up itself. */
		CHECK(read(gate[0], &byte, 1) == 1);
		memset(&rep, 0, sizeof(rep));
		rep.clear_error = op(CAP_AUTH_CLEAR, -1, NULL) == 0 ? 0 : errno;
		rep.self = info();
		CHECK(write(report[1], &rep, sizeof(rep)) == (ssize_t)sizeof(rep));
		CHECK(read(gate[0], &byte, 1) == 1);
		_exit(0);
	}
	close(gate[0]); close(report[1]);
	served_read(q, report[0], &parked, sizeof(parked));
	CHECK(parked.valid && parked.identity == before.identity &&
	    parked.generation == before.generation);

	/* A refused attach (an open directory under NODIRS) strips nothing. */
	attach_target(q, pd, DQ_ATTACH_F_NODIRS, EBUSY);
	CHECK(write(gate[1], &byte, 1) == 1);
	served_read(q, report[0], &parked, sizeof(parked));
	PIN_EQ(parked.valid, 1);
	PIN_EQ(parked.generation, before.generation);
	CHECK(parked.identity == before.identity);

	attach_target(q, pd, 0, 0);
	CHECK(write(gate[1], &byte, 1) == 1);
	served_read(q, report[0], &rep, sizeof(rep));
	PIN_EQ(rep.self.valid, 0);
	PIN_EQ(rep.self.generation, before.generation + 1);
	PIN_EQ(rep.self.identity, before.identity);
	PIN_EQ(rep.send_error, EPERM);
	PIN_EQ(rep.install_error, EPERM);
	PIN_EQ(rep.forked.valid, 0);
	PIN_EQ(rep.forked.generation, rep.self.generation);
	PIN_EQ(rep.forked.identity, before.identity);
	/* The attacher is not the target. */
	PIN_EQ(info().valid, 1);
	PIN_EQ(info().generation, before.generation);
	CHECK(send_one(pair[0], &byte, 1) == 0);
	CHECK(token_info(spare).consumed == 0);

	CHECK(write(gate[1], &byte, 1) == 1);
	served_read(q, report[0], &rep, sizeof(rep));
	PIN_EQ(rep.clear_error, 0);
	PIN_EQ(rep.self.valid, 0);
	PIN_EQ(rep.self.identity, 0);
	PIN_EQ(debugger_ask(&outsider, target), 0);

	CHECK(write(gate[1], &byte, 1) == 1);
	serve_until(q, pd);
	wait_ok(target);
	close(pd); close(gate[1]); close(report[0]);
	close(pair[0]); close(pair[1]); close(spare); close(q);
	debugger_stop(&outsider);
	pins_exit();
}

/* The holder shields the process behind pd and so may debug it. */
static int
protect_target(int pd)
{
	struct mac_capability_call_args ca;
	struct cp_request req;
	int dev, fd;

	dev = open("/dev/mac_capability", O_RDWR); CHECK(dev >= 0);
	fd = capability_service_connect(dev, "capprotect"); CHECK(fd >= 0);
	close(dev);
	memset(&req, 0, sizeof(req));
	req.op = CP_OP_PROTECT;
	req.flags = CP_SF_PTRACE;
	memset(&ca, 0, sizeof(ca));
	ca.req = &req;
	ca.req_len = sizeof(req);
	ca.req_fds = &pd;
	ca.req_nfds = 1;
	CHECK(ioctl(fd, MAC_CAPABILITY_CALL, &ca) == 0);
	return (fd);
}

/*
 * Who may debug an attach target: while it is parked (not yet exec'd, its
 * memory a copy of the holder's) and once it has exec'd.
 */
static void
strip_debug_pins(int issuer, bool constrained)
{
	struct cap_authority_constraint c;
	struct cap_authority_info i0, i1, i2;
	struct debugger jailed, nonroot, outsider, sibling;
	struct dq_attach_args da;
	const char *image;
	char gfd[16], rfd[16];
	pid_t holder, target;
	int gate[2], imagefd, pd, q, report[2], shield, token;
	char byte = 'd';

	holder = fork(); CHECK(holder >= 0);
	if (holder != 0) {
		wait_pins(holder);
		return;
	}
	image = constrained ? "/sbin/authority-other" : "/sbin/authority-test";
	shield = -1;
	CHECK(op(CAP_AUTH_CLEAR, -1, NULL) == 0);
	debugger_start(&outsider, DEBUGGER_ROOT);
	debugger_start(&nonroot, DEBUGGER_NONROOT);
	debugger_start(&jailed, DEBUGGER_JAILED);
	token = issue(issuer, CAP_AUTH_MANAGED, 0);
	if (constrained) {
		imagefd = open(image, O_RDONLY); CHECK(imagefd >= 0);
		memset(&c, 0, sizeof(c));
		c.token_fd = token; c.nexec = 1; c.executable_fds[0] = imagefd;
		CHECK(op(CAP_AUTH_CONSTRAIN, issuer, &c) == 0);
		close(imagefd);
	} else {
		CHECK(op(CAP_AUTH_INSTALL, token, NULL) == 0);
		debugger_start(&sibling, DEBUGGER_ROOT);
	}
	q = open("/dev/dq", O_RDWR | O_CLOEXEC);
	CHECK(q >= 0);
	CHECK(pipe(gate) == 0 && pipe(report) == 0);
	target = pdfork(&pd, 0); CHECK(target >= 0);
	if (target == 0) {
		close(q); close(gate[1]); close(report[0]);
		if (constrained)
			CHECK(op(CAP_AUTH_INSTALL, token, NULL) == 0);
		close(token);
		i0 = info();
		CHECK(write(report[1], &i0, sizeof(i0)) == (ssize_t)sizeof(i0));
		CHECK(read(gate[0], &byte, 1) == 1);
		i1 = info();
		CHECK(write(report[1], &i1, sizeof(i1)) == (ssize_t)sizeof(i1));
		CHECK(read(gate[0], &byte, 1) == 1);
		snprintf(rfd, sizeof(rfd), "%d", report[1]);
		snprintf(gfd, sizeof(gfd), "%d", gate[0]);
		execl(image, "authority-test", "--strip-exec", rfd, gfd, NULL);
		CHECK(false);
	}
	close(gate[0]); close(report[1]); close(token);
	served_read(q, report[0], &i0, sizeof(i0));
	CHECK(i0.valid == !constrained && i0.identity != 0);
	if (constrained) {
		/*
		 * Nobody without its authority may debug a pending target,
		 * its creator included, and so nobody may attach it; only
		 * a shield's protector passes.
		 */
		memset(&da, 0, sizeof(da));
		da.da_version = DQ_API_VERSION;
		da.da_procfd = pd;
		da.da_rootfd = -1;
		da.da_cwdfd = -1;
		PIN_EQ(ioctl(q, DQ_IOC_ATTACH, &da) == 0 ? 0 : errno, EPERM);
		PIN_EQ(debug_try(target), EPERM);
		shield = protect_target(pd);
	}

	/* Before the attach. */
	PIN_EQ(debugger_ask(&outsider, target), EPERM);
	PIN_EQ(debugger_ask_kind(&outsider, target, DEBUG_VMMAP), EPERM);
	PIN_EQ(debugger_ask(&nonroot, target), EPERM);
	PIN_EQ(debugger_ask(&jailed, target), ESRCH);
	if (!constrained)
		PIN_EQ(debugger_ask(&sibling, target), 0);
	PIN_EQ(debug_try(target), 0);
	PIN_EQ(debug_vmmap(target), 0);

	/* Attached and parked: the image is still the holder's. */
	attach_target(q, pd, 0, 0);
	CHECK(write(gate[1], &byte, 1) == 1);
	served_read(q, report[0], &i1, sizeof(i1));
	PIN_EQ(i1.valid, 0);
	PIN_EQ(i1.generation, i0.generation + 1);
	PIN_EQ(i1.identity, i0.identity);
	PIN_EQ(debugger_ask(&outsider, target), EPERM);
	PIN_EQ(debugger_ask_kind(&outsider, target, DEBUG_VMMAP), EPERM);
	PIN_EQ(debugger_ask(&nonroot, target), EPERM);
	PIN_EQ(debugger_ask(&jailed, target), ESRCH);
	if (!constrained)
		PIN_EQ(debugger_ask(&sibling, target), 0);
	PIN_EQ(debug_try(target), 0);
	PIN_EQ(debug_vmmap(target), 0);

	/* Attached and exec'd: a new image. */
	CHECK(write(gate[1], &byte, 1) == 1);
	served_read(q, report[0], &i2, sizeof(i2));
	PIN_EQ(i2.valid, 0);
	PIN_EQ(i2.generation, i0.generation + 1);
	PIN_EQ(i2.identity, i0.identity);
	PIN_EQ(debugger_ask(&outsider, target), constrained ? EACCES : 0);
	PIN_EQ(debugger_ask_kind(&outsider, target, DEBUG_VMMAP),
	    constrained ? EACCES : 0);
	/* A shield answers before the credential check does. */
	PIN_EQ(debugger_ask(&nonroot, target), constrained ? EACCES : EPERM);
	PIN_EQ(debugger_ask(&jailed, target), ESRCH);
	if (!constrained)
		PIN_EQ(debugger_ask(&sibling, target), 0);
	PIN_EQ(debug_try(target), 0);
	PIN_EQ(debug_vmmap(target), 0);

	CHECK(write(gate[1], &byte, 1) == 1);
	serve_until(q, pd);
	wait_ok(target);
	close(pd); close(gate[1]); close(report[0]); close(q);
	if (shield >= 0)
		close(shield);
	if (!constrained)
		debugger_stop(&sibling);
	debugger_stop(&jailed);
	debugger_stop(&nonroot);
	debugger_stop(&outsider);
	pins_exit();
}

/*
 * The stripped process as the debugger.  Its authority is invalid, so it
 * no longer passes the authority's debug check for any process the
 * authority still protects: not for the holder, not for another target of
 * the same holder, and not for a child it forks itself, whose PT_TRACE_ME
 * is refused the same way.  Before lg-5a an attached target kept a valid
 * authority and all four were allowed (0).
 */
static void
strip_actor_pins(int issuer)
{
	pid_t child, holder, other, target;
	int gate[2], hold[2], ogate[2], opd, pd, q, report[2], res[4], token;
	int error;
	char byte = 'a';

	holder = fork(); CHECK(holder >= 0);
	if (holder != 0) {
		wait_pins(holder);
		return;
	}
	CHECK(op(CAP_AUTH_CLEAR, -1, NULL) == 0);
	token = issue(issuer, CAP_AUTH_MANAGED, 0);
	CHECK(op(CAP_AUTH_INSTALL, token, NULL) == 0);
	close(token);
	q = open("/dev/dq", O_RDWR | O_CLOEXEC);
	CHECK(q >= 0);
	CHECK(pipe(gate) == 0 && pipe(report) == 0 && pipe(ogate) == 0);
	other = pdfork(&opd, 0); CHECK(other >= 0);
	if (other == 0) {
		close(q); close(ogate[1]);
		close(gate[0]); close(gate[1]); close(report[0]);
		/* Ready: the queue's descriptor is closed. */
		CHECK(write(report[1], &byte, 1) == 1);
		close(report[1]);
		(void)read(ogate[0], &byte, 1);
		_exit(0);
	}
	target = pdfork(&pd, 0); CHECK(target >= 0);
	if (target == 0) {
		close(q); close(opd); close(gate[1]); close(report[0]);
		close(ogate[0]); close(ogate[1]);
		CHECK(write(report[1], &byte, 1) == 1);
		CHECK(read(gate[0], &byte, 1) == 1);

		/* A child forked after the strip, debugged by its parent. */
		CHECK(pipe(hold) == 0);
		child = fork(); CHECK(child >= 0);
		if (child == 0) {
			close(hold[1]);
			(void)read(hold[0], &byte, 1);
			_exit(0);
		}
		close(hold[0]);
		res[0] = debug_try(child);
		close(hold[1]);
		wait_ok(child);

		/* Such a child asking to be traced by its parent. */
		CHECK(pipe(hold) == 0);
		child = fork(); CHECK(child >= 0);
		if (child == 0) {
			error = ptrace(PT_TRACE_ME, 0, NULL, 0) == 0 ? 0 : errno;
			CHECK(write(hold[1], &error, sizeof(error)) ==
			    (ssize_t)sizeof(error));
			_exit(0);
		}
		CHECK(read(hold[0], &res[1], sizeof(res[1])) ==
		    (ssize_t)sizeof(res[1]));
		wait_ok(child);
		close(hold[0]); close(hold[1]);

		res[2] = debug_try(getppid());
		res[3] = debug_try(other);
		CHECK(write(report[1], res, sizeof(res)) == (ssize_t)sizeof(res));
		CHECK(read(gate[0], &byte, 1) == 1);
		_exit(0);
	}
	close(gate[0]); close(report[1]); close(ogate[0]);
	CHECK(read(report[0], &byte, 1) == 1);
	CHECK(read(report[0], &byte, 1) == 1);
	attach_target(q, opd, 0, 0);
	attach_target(q, pd, 0, 0);
	CHECK(write(gate[1], &byte, 1) == 1);
	served_read(q, report[0], res, sizeof(res));
	PIN_EQ(res[0], EPERM);	/* its own child */
	PIN_EQ(res[1], EPERM);	/* its own child's PT_TRACE_ME */
	PIN_EQ(res[2], EPERM);	/* the holder */
	PIN_EQ(res[3], EPERM);	/* another stripped target of the holder */
	CHECK(info().valid);

	CHECK(write(gate[1], &byte, 1) == 1);
	serve_until(q, pd);
	wait_ok(target);
	close(ogate[1]);
	serve_until(q, opd);
	wait_ok(other);
	close(pd); close(opd); close(gate[1]); close(report[0]); close(q);
	pins_exit();
}

static void
dq_strip_pins(int issuer)
{
	unsigned before = pin_misses;

	strip_use_pins(issuer);
	strip_debug_pins(issuer, false);
	strip_debug_pins(issuer, true);
	strip_actor_pins(issuer);
	if (pin_misses == before)
		pass("dq-strip-at-attach-pins");
}

/*
 * The constraint's flags word (lg-1 pins).
 *
 * lg-1, the base-exclusion work and the exec guard (BX-1a) made five bits
 * roles: CAP_AUTH_ROLE_DQ_SUPERVISOR, CAP_AUTH_ROLE_DQ_EXECATTACH,
 * CAP_AUTH_ROLE_CORE, CAP_AUTH_ROLE_EXECGUARD and CAP_AUTH_ROLE_SYSTEM.
 * A request with one of them alone and one image is now treated as one with flags zero,
 * so in the loop below it gets the answers of the controls; with two
 * images it is EINVAL.  supervisor_role_tests() covers what it grants.
 *
 * Every other bit of flags, the retired 0x1 and any combination among
 * them, like every bit of reserved, is refused EINVAL, and
 * that refusal comes before everything else the operation can answer: the
 * issuer and token lookups (EBADF), ownership and revocation (EPERM), the write-once rule
 * (EALREADY) and the image descriptors (EBADF).  A refused request leaves
 * the token untouched.  With flags zero the same requests give those other
 * answers, two images are accepted, and an authority constrained to two
 * images cannot be registered as an application (EINVAL, not consumed) but
 * installs.  dq_legitimacy_test:constrain_reserved_words pins the refusal
 * only with no issuer; only PID 1 has one.
 *
 * No operation derives or narrows a constrained authority: the constraint
 * is written once, and installed or not, a second one is EALREADY.
 */
/* The exec guard's roles (<sys/cap_authority.h> from BX-1a). */
#ifndef CAP_AUTH_ROLE_DQ_EXECATTACH
#define	CAP_AUTH_ROLE_DQ_EXECATTACH	0x00000020
#endif
#ifndef CAP_AUTH_ROLE_EXECGUARD
#define	CAP_AUTH_ROLE_EXECGUARD		0x00000100
#endif

static void
constraint_flags_pins(int issuer)
{
	static const uint32_t several[] = { 0x3, 0xf, 0x80000001, 0xffffffff };
	struct cap_authority_constraint c;
	struct cap_authority_application app;
	struct cap_authority_info before, after;
	int image, image2, other, revoked, token, used;
	uint32_t flags;
	unsigned i;
	bool role;
	pid_t child;

	image = open("/sbin/authority-test", O_RDONLY); CHECK(image >= 0);
	image2 = open("/sbin/authority-other", O_RDONLY); CHECK(image2 >= 0);
	other = op(CAP_AUTH_ISSUER_CREATE, -1, NULL); CHECK(other >= 0);
	token = issue(issuer, CAP_AUTH_MANAGED, 0);
	used = issue(issuer, CAP_AUTH_MANAGED, 0);
	memset(&c, 0, sizeof(c));
	c.token_fd = used; c.nexec = 1; c.executable_fds[0] = image;
	CHECK(op(CAP_AUTH_CONSTRAIN, issuer, &c) == 0);
	revoked = issue(issuer, CAP_AUTH_MANAGED, 0);
	revoke_grant(issuer, revoked);
	CHECK(token_info(revoked).revoked);
	before = token_info(token);
	CHECK(!before.consumed && !before.revoked);

	for (i = 0; i < 32 + nitems(several); i++) {
		flags = i < 32 ? (uint32_t)1 << i : several[i - 32];
		role = flags == CAP_AUTH_ROLE_DQ_SUPERVISOR ||
		    flags == CAP_AUTH_ROLE_DQ_EXECATTACH ||
		    flags == CAP_AUTH_ROLE_CORE ||
		    flags == CAP_AUTH_ROLE_EXECGUARD ||
		    flags == CAP_AUTH_ROLE_SYSTEM;
		memset(&c, 0, sizeof(c));
		c.token_fd = token; c.nexec = 1; c.executable_fds[0] = image;
		c.flags = flags;
		/* Otherwise acceptable (the role would be: not asked here). */
		if (!role)
			CHECK(op(CAP_AUTH_CONSTRAIN, issuer, &c) == -1 &&
			    errno == EINVAL);
		/* Before the issuer lookup and before ownership. */
		CHECK(op(CAP_AUTH_CONSTRAIN, -1, &c) == -1 &&
		    errno == (role ? EBADF : EINVAL));
		CHECK(op(CAP_AUTH_CONSTRAIN, other, &c) == -1 &&
		    errno == (role ? EPERM : EINVAL));
		/* Before the token lookup and before the write-once rule. */
		c.token_fd = -1;
		CHECK(op(CAP_AUTH_CONSTRAIN, issuer, &c) == -1 &&
		    errno == (role ? EBADF : EINVAL));
		c.token_fd = used;
		CHECK(op(CAP_AUTH_CONSTRAIN, issuer, &c) == -1 &&
		    errno == (role ? EALREADY : EINVAL));
		/* Before revocation is seen. */
		c.token_fd = revoked;
		CHECK(op(CAP_AUTH_CONSTRAIN, issuer, &c) == -1 &&
		    errno == (role ? EPERM : EINVAL));
		/* Before the images, one or two; a role never has two. */
		c.token_fd = token; c.executable_fds[0] = -1;
		CHECK(op(CAP_AUTH_CONSTRAIN, issuer, &c) == -1 &&
		    errno == (role ? EBADF : EINVAL));
		c.nexec = 2; c.executable_fds[0] = image; c.executable_fds[1] = image2;
		CHECK(op(CAP_AUTH_CONSTRAIN, issuer, &c) == -1 && errno == EINVAL);
		/* The second word likewise. */
		c.nexec = 1; c.executable_fds[1] = 0;
		c.flags = 0; c.reserved = flags;
		CHECK(op(CAP_AUTH_CONSTRAIN, issuer, &c) == -1 && errno == EINVAL);
	}
	after = token_info(token);
	CHECK(memcmp(&before, &after, sizeof(before)) == 0);

	/* Controls: the same requests with flags zero. */
	memset(&c, 0, sizeof(c));
	c.token_fd = token; c.nexec = 1; c.executable_fds[0] = image;
	CHECK(op(CAP_AUTH_CONSTRAIN, -1, &c) == -1 && errno == EBADF);
	CHECK(op(CAP_AUTH_CONSTRAIN, other, &c) == -1 && errno == EPERM);
	c.token_fd = -1;
	CHECK(op(CAP_AUTH_CONSTRAIN, issuer, &c) == -1 && errno == EBADF);
	c.token_fd = used;
	CHECK(op(CAP_AUTH_CONSTRAIN, issuer, &c) == -1 && errno == EALREADY);
	c.token_fd = revoked;
	CHECK(op(CAP_AUTH_CONSTRAIN, issuer, &c) == -1 && errno == EPERM);
	c.token_fd = token; c.executable_fds[0] = -1;
	CHECK(op(CAP_AUTH_CONSTRAIN, issuer, &c) == -1 && errno == EBADF);
	after = token_info(token);
	CHECK(memcmp(&before, &after, sizeof(before)) == 0);

	/* Two images, flags zero: accepted, and nothing of it shows in the info. */
	c.nexec = 2; c.executable_fds[0] = image; c.executable_fds[1] = image2;
	CHECK(op(CAP_AUTH_CONSTRAIN, issuer, &c) == 0);
	after = token_info(token);
	CHECK(memcmp(&before, &after, sizeof(before)) == 0);
	CHECK(op(CAP_AUTH_CONSTRAIN, issuer, &c) == -1 && errno == EALREADY);
	app = (struct cap_authority_application){ token, 0 };
	CHECK(op(CAP_AUTH_REGISTER_APP, issuer, &app) == -1 && errno == EINVAL);
	CHECK(!token_info(token).consumed);

	/* It installs; a refused bit is still EINVAL, a second constraint EALREADY. */
	child = fork(); CHECK(child >= 0);
	if (child == 0) {
		CHECK(op(CAP_AUTH_INSTALL, token, NULL) == 0);
		CHECK(!info().valid);
		_exit(0);
	}
	wait_ok(child);
	CHECK(token_info(token).consumed == 1);
	c.flags = CAP_AUTH_FLAG_RETIRED_FIXED_UID;
	CHECK(op(CAP_AUTH_CONSTRAIN, issuer, &c) == -1 && errno == EINVAL);
	c.flags = 0;
	CHECK(op(CAP_AUTH_CONSTRAIN, issuer, &c) == -1 && errno == EALREADY);
	CHECK(op(CAP_AUTH_REGISTER_APP, issuer, &app) == -1 && errno == EALREADY);
	close(other); close(revoked); close(used); close(token); close(image2); close(image);
}

/*
 * The supervisor role bit (lg-1).  It is a carrier: this slice makes no
 * dq check, so all that can be seen of a stored role is that the authority
 * cannot be registered as an application.  The kernel lets the holder of
 * the issuer descriptor, in the issuer's prison, set it; nothing here shows
 * more than that.
 *
 * - The role needs exactly one image and no other bit.
 * - A role request that fails after validation stores nothing: the token
 *   then takes a plain constraint and registers as an application.
 * - A role authority is written once, shows nothing in its info, refuses
 *   registration without being consumed, takes library directories as a
 *   plain one does, installs, and the pinned image runs with the identity.
 * - Fork shares the authority; there is nothing to derive or widen.
 */
static void
supervisor_role_tests(int issuer)
{
	static const uint32_t refused[] = {
		CAP_AUTH_FLAG_RETIRED_FIXED_UID | CAP_AUTH_ROLE_DQ_SUPERVISOR,
		CAP_AUTH_ROLE_DQ_SUPERVISOR | 0x4,
		CAP_AUTH_ROLE_DQ_SUPERVISOR | 0x8,
		CAP_AUTH_ROLE_DQ_SUPERVISOR | 0x10,
		CAP_AUTH_ROLE_DQ_SUPERVISOR | 0x80000000,
		0x4, 0x8, 0x10,
	};
	struct cap_authority_constraint c;
	struct cap_authority_application app;
	struct cap_authority_libdirs dirs = { .count = 1 };
	struct cap_authority_info before, after;
	cap_rights_t rights;
	int directory, image, image2, plain, token;
	unsigned i;
	pid_t child;
	char identity[32];

	image = open("/sbin/authority-test", O_RDONLY); CHECK(image >= 0);
	image2 = open("/sbin/authority-other", O_RDONLY); CHECK(image2 >= 0);
	directory = open("/lib", O_RDONLY | O_DIRECTORY); CHECK(directory >= 0);
	CHECK(cap_rights_limit(directory, cap_rights_init(&rights,
	    CAP_LOOKUP, CAP_READ, CAP_FSTAT)) == 0);

	/* Shapes that are refused, on a token that could take the role. */
	token = issue(issuer, CAP_AUTH_MANAGED, 0);
	before = token_info(token);
	memset(&c, 0, sizeof(c));
	c.token_fd = token; c.nexec = 1; c.executable_fds[0] = image;
	for (i = 0; i < nitems(refused); i++) {
		c.flags = refused[i];
		CHECK(op(CAP_AUTH_CONSTRAIN, issuer, &c) == -1 && errno == EINVAL);
	}
	c.flags = CAP_AUTH_ROLE_DQ_SUPERVISOR;
	c.reserved = 1;
	CHECK(op(CAP_AUTH_CONSTRAIN, issuer, &c) == -1 && errno == EINVAL);
	c.reserved = 0;
	c.nexec = 2; c.executable_fds[1] = image2;
	CHECK(op(CAP_AUTH_CONSTRAIN, issuer, &c) == -1 && errno == EINVAL);
	c.nexec = 0;
	CHECK(op(CAP_AUTH_CONSTRAIN, issuer, &c) == -1 && errno == EINVAL);
	after = token_info(token);
	CHECK(memcmp(&before, &after, sizeof(before)) == 0);

	/* A role request that fails at its image leaves no role behind. */
	plain = issue(issuer, CAP_AUTH_MANAGED, 0);
	memset(&c, 0, sizeof(c));
	c.token_fd = plain; c.nexec = 1; c.executable_fds[0] = -1;
	c.flags = CAP_AUTH_ROLE_DQ_SUPERVISOR;
	CHECK(op(CAP_AUTH_CONSTRAIN, issuer, &c) == -1 && errno == EBADF);
	c.flags = 0; c.executable_fds[0] = image2;
	CHECK(op(CAP_AUTH_CONSTRAIN, issuer, &c) == 0);
	app = (struct cap_authority_application){ plain, 0 };
	CHECK(op(CAP_AUTH_REGISTER_APP, issuer, &app) == 0);
	revoke_grant(issuer, plain); /* Withdraws the registration. */
	close(plain);

	/* The role, set once. */
	memset(&c, 0, sizeof(c));
	c.token_fd = token; c.nexec = 1; c.executable_fds[0] = image;
	c.flags = CAP_AUTH_ROLE_DQ_SUPERVISOR;
	CHECK(op(CAP_AUTH_CONSTRAIN, issuer, &c) == 0);
	CHECK(op(CAP_AUTH_CONSTRAIN, issuer, &c) == -1 && errno == EALREADY);
	c.flags = 0;
	CHECK(op(CAP_AUTH_CONSTRAIN, issuer, &c) == -1 && errno == EALREADY);
	after = token_info(token);
	CHECK(memcmp(&before, &after, sizeof(before)) == 0);

	/* Not an application; the refusal consumes nothing and is repeatable. */
	app = (struct cap_authority_application){ token, 0 };
	CHECK(op(CAP_AUTH_REGISTER_APP, issuer, &app) == -1 && errno == EINVAL);
	CHECK(op(CAP_AUTH_REGISTER_APP, issuer, &app) == -1 && errno == EINVAL);
	CHECK(!token_info(token).consumed);

	/* Library directories as for a plain authority (library_directory_tests). */
	plain = issue(issuer, CAP_AUTH_MANAGED, 0);
	dirs.token_fd = plain;
	dirs.directory_fds[0] = directory;
	c.token_fd = plain; c.flags = CAP_AUTH_ROLE_DQ_SUPERVISOR;
	CHECK(op(CAP_AUTH_SET_LIBDIRS, issuer, &dirs) == -1 && errno == EINVAL);
	CHECK(op(CAP_AUTH_CONSTRAIN, issuer, &c) == 0);
	CHECK(op(CAP_AUTH_SET_LIBDIRS, issuer, &dirs) == 0);
	CHECK(op(CAP_AUTH_SET_LIBDIRS, issuer, &dirs) == -1 && errno == EINVAL);
	revoke_grant(issuer, plain);
	close(plain);
	c.token_fd = token;

	/* It installs, and the pinned image runs with the token's identity. */
	snprintf(identity, sizeof(identity), "%ju",
	    (uintmax_t)token_info(token).identity);
	child = fork(); CHECK(child >= 0);
	if (child == 0) {
		CHECK(op(CAP_AUTH_INSTALL, token, NULL) == 0);
		CHECK(!info().valid);
		execl("/sbin/authority-test", "authority-test", "--nss-attributed",
		    identity, (char *)NULL);
		CHECK(0);
	}
	wait_ok(child);
	CHECK(token_info(token).consumed == 1);
	c.flags = CAP_AUTH_ROLE_DQ_SUPERVISOR;
	CHECK(op(CAP_AUTH_CONSTRAIN, issuer, &c) == -1 && errno == EALREADY);
	CHECK(op(CAP_AUTH_REGISTER_APP, issuer, &app) == -1 && errno == EALREADY);
	revoke_grant(issuer, token);
	close(token); close(directory); close(image2); close(image);
}

/*
 * The role under the two existing rules lg-3 will lean on.  Neither is new:
 * both are the plain authority's behaviour, seen here with the role set.
 *
 * - Prison: a process that carries the issuer descriptor into a jail cannot
 *   set a role there (EPERM, as for a plain constraint); a refused bit is
 *   still EINVAL first.  The token is untouched and takes the role outside.
 * - Image: the role authority belongs to its one pinned image.  Another
 *   image run under it has no valid authority.
 */
static void
supervisor_role_boundary_tests(int issuer)
{
	char path[] = "/";
	char name[] = "authority-role-test";
	struct jail prison = {
		.version = JAIL_API_VERSION,
		.path = path,
		.hostname = name,
		.jailname = name
	};
	struct cap_authority_constraint c;
	struct cap_authority_info before, after;
	int image, token;
	pid_t child;
	char identity[32];

	image = open("/sbin/authority-test", O_RDONLY); CHECK(image >= 0);
	token = issue(issuer, CAP_AUTH_MANAGED, 0);
	before = token_info(token);
	memset(&c, 0, sizeof(c));
	c.token_fd = token; c.nexec = 1; c.executable_fds[0] = image;
	child = fork(); CHECK(child >= 0);
	if (child == 0) {
		CHECK(jail(&prison) > 0);
		c.flags = CAP_AUTH_ROLE_DQ_SUPERVISOR;
		CHECK(op(CAP_AUTH_CONSTRAIN, issuer, &c) == -1 && errno == EPERM);
		c.flags = 0;
		CHECK(op(CAP_AUTH_CONSTRAIN, issuer, &c) == -1 && errno == EPERM);
		c.flags = CAP_AUTH_ROLE_DQ_SUPERVISOR | 0x4;
		CHECK(op(CAP_AUTH_CONSTRAIN, issuer, &c) == -1 && errno == EINVAL);
		_exit(0);
	}
	wait_ok(child);
	after = token_info(token);
	CHECK(memcmp(&before, &after, sizeof(before)) == 0);
	c.flags = CAP_AUTH_ROLE_DQ_SUPERVISOR;
	CHECK(op(CAP_AUTH_CONSTRAIN, issuer, &c) == 0);

	snprintf(identity, sizeof(identity), "%ju",
	    (uintmax_t)token_info(token).identity);
	child = fork(); CHECK(child >= 0);
	if (child == 0) {
		CHECK(op(CAP_AUTH_INSTALL, token, NULL) == 0);
		execl("/sbin/authority-other", "authority-other",
		    "--role-other-image", identity, (char *)NULL);
		CHECK(0);
	}
	wait_ok(child);
	revoke_grant(issuer, token);
	close(token); close(image);
}

/* Failed publication must release the acquired binding; its owned authority
 * reference must not keep the issuer descriptor or endpoint alive. */
static void
binding_lifetime_test(void)
{
	struct cap_authority_bind binding;
	int issuer, other, token, pair[2];

	issuer = op(CAP_AUTH_ISSUER_CREATE, -1, NULL); CHECK(issuer >= 0);
	other = op(CAP_AUTH_ISSUER_CREATE, -1, NULL); CHECK(other >= 0);
	token = issue(issuer, CAP_AUTH_MANAGED, 0);
	CHECK(mac_capability_channel_create(pair) == 0);
	CHECK(token_info(token).references == 1);
	binding = (struct cap_authority_bind){ token, -1, 0, 0 };
	for (unsigned i = 0; i < 32; i++) {
		binding.capability_fd = -1;
		CHECK(op(CAP_AUTH_BIND, issuer, &binding) == -1 && errno == EBADF);
		binding.capability_fd = issuer;
		CHECK(op(CAP_AUTH_BIND, issuer, &binding) == -1 && errno == EINVAL);
		binding.capability_fd = pair[0];
		CHECK(op(CAP_AUTH_BIND, other, &binding) == -1 && errno == EPERM);
	}
	CHECK(token_info(token).references == 1);
	CHECK(op(CAP_AUTH_BIND, issuer, &binding) == 0);
	CHECK(token_info(token).references == 2);
	for (unsigned i = 0; i < 128; i++)
		CHECK(op(CAP_AUTH_BIND, issuer, &binding) == -1 && errno == EALREADY);
	CHECK(token_info(token).references == 2);
	CHECK(close(issuer) == 0);
	CHECK(token_info(token).revoked);
	CHECK(close(pair[0]) == 0 && close(pair[1]) == 0);
	CHECK(token_info(token).references == 1);
	CHECK(close(token) == 0 && close(other) == 0);
	pass("binding-ownership-and-failed-publication");
}

/* Send or receive one descriptor over a UNIX-domain socket. */
static void
pass_fd(int sock, int fd)
{
	char cbuf[CMSG_SPACE(sizeof(int))], byte = 'f';
	struct iovec iov = { &byte, 1 };
	struct msghdr msg = { .msg_iov = &iov, .msg_iovlen = 1,
	    .msg_control = cbuf, .msg_controllen = sizeof(cbuf) };
	struct cmsghdr *cmsg;

	memset(cbuf, 0, sizeof(cbuf));
	cmsg = CMSG_FIRSTHDR(&msg);
	cmsg->cmsg_level = SOL_SOCKET;
	cmsg->cmsg_type = SCM_RIGHTS;
	cmsg->cmsg_len = CMSG_LEN(sizeof(int));
	memcpy(CMSG_DATA(cmsg), &fd, sizeof(int));
	CHECK(sendmsg(sock, &msg, 0) == 1);
}
static int
receive_fd(int sock)
{
	char cbuf[CMSG_SPACE(sizeof(int))], byte;
	struct iovec iov = { &byte, 1 };
	struct msghdr msg = { .msg_iov = &iov, .msg_iovlen = 1,
	    .msg_control = cbuf, .msg_controllen = sizeof(cbuf) };
	struct cmsghdr *cmsg;
	int fd;

	CHECK(recvmsg(sock, &msg, 0) == 1);
	cmsg = CMSG_FIRSTHDR(&msg);
	CHECK(cmsg != NULL && cmsg->cmsg_type == SCM_RIGHTS);
	memcpy(&fd, CMSG_DATA(cmsg), sizeof(int));
	return (fd);
}
static bool
jail_present(int jid)
{
	char key[] = "jid";
	struct iovec iov[] = { { key, sizeof(key) }, { &jid, sizeof(jid) } };

	return (jail_get(iov, nitems(iov), JAIL_DYING) == jid);
}

/*
 * A credential records its process's authority without keeping the
 * authority alive.  An authority pins its executables (text), its library
 * directories (open files, here on a tmpfs and opened in a jail) and its
 * issuer; credentials are copied into every file and socket a process
 * makes.  A service installs an authority, hands a socket it created to
 * PID 1 and exits, so the socket's credential is the only thing left of
 * it.  Once the token is closed too, the authority must be gone: its
 * executable opens for writing, the tmpfs unmounts and the jail finishes
 * dying, while the socket is still open.  The same after CAP_AUTH_CLEAR
 * by a service that stays alive.
 */
static void
credential_lifetime_test(int issuer, bool clear)
{
	char fstype[] = "tmpfs", mountpoint[] = "/authority-cred-tmpfs";
	char fstype_key[] = "fstype", fspath_key[] = "fspath";
	struct iovec iov[] = {
	    { fstype_key, sizeof(fstype_key) }, { fstype, sizeof(fstype) },
	    { fspath_key, sizeof(fspath_key) }, { mountpoint, sizeof(mountpoint) }
	};
	char root[] = "/", name[] = "authority-cred-jail";
	struct jail prison = { .version = JAIL_API_VERSION, .path = root,
	    .hostname = name, .jailname = name };
	struct cap_authority_constraint constraint = { .nexec = 1 };
	struct cap_authority_libdirs dirs = { .count = 1 };
	const char *image_path = "/authority-cred-image";
	char buf[8192], byte;
	cap_rights_t rights;
	int sp[2], gate[2], in, image, directory, token, sock, jid, fd, i;
	unsigned refs;
	ssize_t n;
	pid_t child;

	CHECK(mkdir(mountpoint, 0755) == 0);
	CHECK(nmount(iov, nitems(iov), 0) == 0);
	in = open("/sbin/authority-test", O_RDONLY); CHECK(in >= 0);
	image = open(image_path, O_RDWR | O_CREAT | O_EXCL, 0755);
	CHECK(image >= 0);
	while ((n = read(in, buf, sizeof(buf))) > 0)
		CHECK(write(image, buf, n) == n);
	CHECK(n == 0);
	close(in);
	close(image);
	CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0);

	/* The library directory is opened in a jail that then empties. */
	child = fork(); CHECK(child >= 0);
	if (child == 0) {
		jid = jail(&prison);
		CHECK(jid > 0);
		CHECK(write(sp[1], &jid, sizeof(jid)) == sizeof(jid));
		directory = open(mountpoint, O_RDONLY | O_DIRECTORY);
		CHECK(directory >= 0);
		pass_fd(sp[1], directory);
		_exit(0);
	}
	CHECK(read(sp[0], &jid, sizeof(jid)) == sizeof(jid));
	directory = receive_fd(sp[0]);
	wait_ok(child);
	CHECK(jail_present(jid));
	CHECK(cap_rights_limit(directory, cap_rights_init(&rights,
	    CAP_LOOKUP, CAP_READ, CAP_FSTAT)) == 0);

	image = open(image_path, O_RDONLY); CHECK(image >= 0);
	token = issue(issuer, CAP_AUTH_MANAGED, 0);
	constraint.token_fd = token;
	constraint.executable_fds[0] = image;
	CHECK(op(CAP_AUTH_CONSTRAIN, issuer, &constraint) == 0);
	dirs.token_fd = token;
	dirs.directory_fds[0] = directory;
	CHECK(op(CAP_AUTH_SET_LIBDIRS, issuer, &dirs) == 0);
	close(directory);
	close(image);
	CHECK(open(image_path, O_WRONLY) == -1 && errno == ETXTBSY);
	CHECK(unmount(mountpoint, 0) == -1 && errno == EBUSY);

	CHECK(pipe(gate) == 0);
	child = fork(); CHECK(child >= 0);
	if (child == 0) {
		close(gate[1]);
		CHECK(op(CAP_AUTH_INSTALL, token, NULL) == 0);
		CHECK(info().identity == token_info(token).identity);
		/* The inherited token would keep the authority by itself. */
		close(token);
		/* Made with the credential that records the authority. */
		fd = socket(AF_UNIX, SOCK_DGRAM, 0);
		CHECK(fd >= 0);
		pass_fd(sp[1], fd);
		close(fd);
		if (clear) {
			CHECK(op(CAP_AUTH_CLEAR, -1, NULL) == 0);
			CHECK(write(sp[1], "c", 1) == 1);
			/* Stay alive until PID 1 has checked, then see EOF. */
			CHECK(read(gate[0], &byte, 1) == 0);
		}
		_exit(0);
	}
	close(gate[0]);
	sock = receive_fd(sp[0]);
	if (clear)
		CHECK(read(sp[0], &byte, 1) == 1);
	else
		wait_ok(child);
	/* The token's own reference is the last: no credential holds one. */
	refs = token_info(token).references;
	printf("authority-credential-lifetime clear=%d references=%u\n",
	    clear, refs);
	close(token);
	/* The authority's release finishes on a taskqueue. */
	for (i = 0; i < 500; i++) {
		fd = open(image_path, O_WRONLY);
		if (fd >= 0 || errno != ETXTBSY)
			break;
		usleep(10000);
	}
	CHECK(fd >= 0);
	close(fd);
	CHECK(unmount(mountpoint, 0) == 0);
	for (i = 0; i < 500 && jail_present(jid); i++)
		usleep(10000);
	CHECK(!jail_present(jid));
	if (clear) {
		close(gate[1]);
		wait_ok(child);
	} else
		close(gate[1]);
	CHECK(refs == 1);
	/* The socket made under the authority is still open. */
	CHECK(fcntl(sock, F_GETFD) >= 0);
	close(sock);
	close(sp[0]);
	close(sp[1]);
	CHECK(unlink(image_path) == 0);
	CHECK(rmdir(mountpoint) == 0);
}

/* Real parent authority and kernel-held discovery state; no mock clear calls.
 * This fixture is PID 1 in the disposable VM and already owns a real issuer. */
static void
nss_isolation_test(void)
{
	struct sb_nss_request request = { .version = SB_NSS_VERSION,
	    .operation = SB_NSS_USER_UID, .id = 1000 };
	struct sb_nss_reply reply;
	struct cap_authority_info before, after;
	struct mac_cap_process_info context, retained;
	struct cap_authority_constraint constraint = { .nexec = 1 };
	struct cap_authority_application application;
	int pair[2], diagnostic, marker, issuer, token, executable;
	pid_t child;
	char identity[32];

	before = info();
	CHECK(before.identity != 0 && before.valid && !before.revoked);
	CHECK(syscall(SYS_cap_process, MAC_CAP_PROCESS_INFO, -1, 0, &context) == 0);
	CHECK(context.present == 0);
	CHECK(mac_capability_channel_create(pair) == 0);
	CHECK(syscall(SYS_cap_process, MAC_CAP_PROCESS_SET, pair[0], 0, NULL) == 0);
	CHECK(syscall(SYS_cap_process, MAC_CAP_PROCESS_INFO, -1, 0, &context) == 0);
	CHECK(context.present == 1);
	diagnostic = open("/dev/null", O_WRONLY); CHECK(diagnostic >= 0);
	marker = fcntl(diagnostic, F_DUPFD, 128); CHECK(marker == 128);
	CHECK(setenv("NSS_ISOLATION_PARENT_MARKER", "must-not-survive", 1) == 0);
	CHECK(sb_nss_exchange("/sbin/nss-isolation-probe", diagnostic, &request,
	    1000, 5000, &reply) == 0);
	CHECK(strcmp(reply.name, "isolation-probe") == 0);
	/* Prove the exact target gains authority on an ordinary exec first. */
	issuer = op(CAP_AUTH_ISSUER_CREATE, -1, NULL); CHECK(issuer >= 0);
	token = issue(issuer, CAP_AUTH_MANAGED, 0);
	executable = open("/sbin/authority-other", O_RDONLY); CHECK(executable >= 0);
	constraint.token_fd = token;
	constraint.executable_fds[0] = executable;
	CHECK(op(CAP_AUTH_CONSTRAIN, issuer, &constraint) == 0);
	application = (struct cap_authority_application){ .token_fd = token };
	CHECK(op(CAP_AUTH_REGISTER_APP, issuer, &application) == 0);
	snprintf(identity, sizeof(identity), "%ju", (uintmax_t)token_info(token).identity);
	child = fork(); CHECK(child >= 0);
	if (child == 0) {
		CHECK(op(CAP_AUTH_CLEAR, -1, NULL) == 0);
		closefrom(3);
		execl("/sbin/authority-other", "authority-other", "--nss-attributed",
		    identity, (char *)NULL);
		CHECK(0);
	}
	wait_ok(child);
	request.operation = SB_NSS_USER_NAME;
	request.id = 0;
	strlcpy(request.name, "/sbin/authority-other", sizeof(request.name));
	CHECK(sb_nss_exchange("/sbin/nss-isolation-probe", diagnostic, &request,
	    0, 5000, &reply) == 0);
	CHECK(strcmp(reply.name, "isolation-reexec") == 0);
	close(executable); close(token); close(issuer);
	pass("nss-helper-cannot-reacquire-registered-authority");

	after = info();
	CHECK(after.identity == before.identity && after.generation == before.generation &&
	    after.valid && !after.revoked);
	CHECK(syscall(SYS_cap_process, MAC_CAP_PROCESS_INFO, -1, 0, &retained) == 0);
	CHECK(retained.present && retained.generation == context.generation);
	CHECK(fcntl(marker, F_GETFD) >= 0);
	CHECK(unsetenv("NSS_ISOLATION_PARENT_MARKER") == 0);
	CHECK(syscall(SYS_cap_process, MAC_CAP_PROCESS_CLEAR, -1, 0, NULL) == 0);
	close(marker); close(diagnostic); close(pair[0]); close(pair[1]);
	pass("nss-helper-clears-inherited-authority-and-discovery");
}

static void
run_tests(void)
{
	int issuer, other, token, copy, pair[2], pipefd[2], ready[2], status;
	unsigned misses;
	pid_t child;
	struct cap_authority_info before, after;
	cap_rights_t rights;
	char byte = 'x';

	CHECK(getpid() == 1);
	CHECK(!info().valid);
	issuer = op(CAP_AUTH_ISSUER_CREATE, -1, NULL);
	CHECK(issuer >= 0);
	child = fork(); CHECK(child >= 0);
	if (child == 0) {
		CHECK(getuid() == 0);
		CHECK(op(CAP_AUTH_ISSUER_CREATE, -1, NULL) == -1 && errno == EPERM);
		_exit(0);
	}
	wait_ok(child);
	pass("root-is-not-an-issuer");

	binding_lifetime_test();
	credential_lifetime_test(issuer, false);
	credential_lifetime_test(issuer, true);
	pass("credential-does-not-pin-authority");

	prison_transition_tests(issuer);
	pass("prison-transition-invalidates-authority");
	misses = pin_misses;
	dq_legitimacy_pins(issuer);
	if (pin_misses == misses)
		pass("dq-legitimacy-pins");
	dq_strip_pins(issuer);
	constraint_flags_pins(issuer);
	pass("constraint-flags-refused-outside-the-role");
	supervisor_role_tests(issuer);
	pass("supervisor-role-carrier");
	supervisor_role_boundary_tests(issuer);
	pass("supervisor-role-prison-and-image-rules");

	token = issue(issuer, CAP_AUTH_MANAGED, 0);
	before = token_info(token);
	CHECK(!before.consumed && !before.revoked && before.references == 1);
	copy = dup(token); CHECK(copy >= 0);
	CHECK(op(CAP_AUTH_INSTALL, token, NULL) == 0);
	after = info();
	CHECK(after.valid && after.kind == CAP_AUTH_MANAGED && after.uid == 0);
	CHECK(after.issuer == before.issuer && after.identity == before.identity);
	CHECK(op(CAP_AUTH_INSTALL, copy, NULL) == -1 && errno == EALREADY);
	CHECK(op(CAP_AUTH_INSTALL, issuer, NULL) == -1 && errno == EINVAL);
	close(copy);
	CHECK(token_info(token).references == 2);
	pass("one-use-object-not-wire-identity");
	nss_isolation_test();

	child = fork(); CHECK(child >= 0);
	if (child == 0) {
		char id[32];
		CHECK(info().identity == before.identity && info().valid);
		snprintf(id, sizeof(id), "%ju", (uintmax_t)before.identity);
		closefrom(3);
		execl("/sbin/authority-test", "authority-test", "--exec", id, NULL);
		failure(__LINE__, "exec");
	}
	wait_ok(child);
	pass("fork-exec-closefrom");

	child = fork(); CHECK(child >= 0);
	if (child == 0) {
		CHECK(seteuid(2101) == 0);
		CHECK(info().valid && info().identity == before.identity);
		CHECK(seteuid(0) == 0);
		CHECK(setreuid(2101, 0) == 0);
		CHECK(info().valid && info().identity == before.identity);
		CHECK(setreuid(0, 0) == 0);
		CHECK(info().valid && info().identity == before.identity);
		_exit(0);
	}
	wait_ok(child);
	pass("unix-uid-changes-preserve-software-identity");

	CHECK(mac_capability_channel_create(pair) == 0);
	bind_to(issuer, token, pair[0]);
	CHECK(send_one(pair[0], &before, sizeof(before)) == 0);
	struct mac_capability_recvmsg_v3_args recv = { 0 };
	struct cap_authority_info payload;
	recv.message.payload = &payload;
	recv.message.payload_len = sizeof(payload);
	for (status = 0; status < 1000; status++) {
		if (ioctl(pair[1], MAC_CAPABILITY_RECVMSG_V3, &recv) == 0)
			break;
		CHECK(errno == EAGAIN); usleep(1000);
	}
	CHECK(status < 1000);
	CHECK(recv.authority.valid && recv.authority.issuer == before.issuer);
	CHECK(recv.authority.identity == before.identity);
	CHECK(recv.authority.generation == info().generation);
	CHECK(recv.process.pid == 1);
	pass("kernel-stamped-sender");

	/* Copyin failures must release the message's retained authority. */
	before = token_info(token);
	for (status = 0; status < 128; status++)
		CHECK(send_one(pair[0], (void *)1, 8) == -1 && errno == EFAULT);
	CHECK(token_info(token).references == before.references);
	pass("bad-payload-no-reference-leak");

	child = fork(); CHECK(child >= 0);
	if (child == 0) {
		CHECK(op(CAP_AUTH_CLEAR, -1, NULL) == 0);
		CHECK(send_one(pair[0], &byte, 1) == -1 && errno == EPERM);
		CHECK(setuid(0) == 0 && !info().valid);
		CHECK(send_one(pair[0], &byte, 1) == -1 && errno == EPERM);
		_exit(0);
	}
	wait_ok(child);
	revoke_grant(issuer, token);
	CHECK(!info().valid);
	CHECK(send_one(pair[0], &byte, 1) == -1 && errno == EPERM);
	CHECK(token_info(token).revoked);
	close(pair[0]); close(pair[1]);
	CHECK(op(CAP_AUTH_CLEAR, -1, NULL) == 0);
	CHECK(token_info(token).references == 1);
	close(token);
	pass("cached-handle-and-explicit-revocation");

	struct cap_authority_spec retired = {
	    CAP_AUTH_VERSION, CAP_AUTH_RETIRED_USER, 2101, 0 };
	CHECK(op(CAP_AUTH_ISSUE, issuer, &retired) == -1 && errno == EINVAL);
	pass("retired-user-authority-rejected");

	token = issue(issuer, CAP_AUTH_MANAGED, 0);
	child = fork(); CHECK(child >= 0);
	if (child == 0) {
		CHECK(op(CAP_AUTH_INSTALL, token, NULL) == 0);
		before = info(); CHECK(before.valid);
		CHECK(setuid(2101) == 0);
		CHECK(info().valid && info().identity == before.identity);
		CHECK(info().kind == CAP_AUTH_MANAGED);
		_exit(0);
	}
	wait_ok(child); close(token);
	pass("managed-manifest-survives-uid-drop");
	coalition_rehome_test();
	pass("coalition-session-rehome-atomicity-and-pinned-membership");
	debug_boundary_test(issuer);
	pass("debugger-isolation-and-traced-install-rejection");
	concurrent_install_test(issuer);
	pass("concurrent-token-install-single-winner");
	provider_exec_tests(issuer);
	pass("ordinary-shell-startup-cannot-restore-managed-authority");
	pass("software-exec-constraints-and-uid-independence");
	library_directory_tests(issuer);
	pass("issuer-library-directories-and-rights-preservation");
	application_exec_tests(issuer);
	pass("separate-executions-cannot-debug-by-software-identity");
	pass("ordinary-exec-software-authority-and-uid-independence");
	sandboxed_loader_test(issuer);
	pass("sandboxed-secure-loader-with-hostile-environment");
	text_backend_test(issuer);
	pass("text-pin-backends-and-existing-writable-mappings");
	application_loader_test(issuer);
	pass("application-loader-injection-denial-and-pinned-contents");

	for (status = 0; status < 4; status++) {
		token = issue(issuer, CAP_AUTH_MANAGED, 0);
		if (status == 0) CHECK(cap_rights_limit(token,
		    cap_rights_init(&rights, CAP_FSTAT)) == 0);
		if (status == 1) CHECK(syscall(SYS_cap_clofork_limit, token,
		    CAP_CLOFORK_LOCKED) == 0);
		if (status == 2) CHECK(syscall(SYS_cap_cloexec_limit, token,
		    CAP_CLOEXEC_LOCKED) == 0);
		if (status == 3) CHECK(syscall(SYS_cap_clofork_limit, token,
		    CAP_CLOFORK_ONCE) == 0);
		CHECK(op(CAP_AUTH_INSTALL, token, NULL) == -1 && errno == ENOTCAPABLE);
		CHECK(!token_info(token).consumed);
		close(token);
	}
	pass("attenuated-tokens-cannot-be-laundered");

	other = op(CAP_AUTH_ISSUER_CREATE, -1, NULL); CHECK(other >= 0);
	token = issue(issuer, CAP_AUTH_MANAGED, 0);
	struct cap_authority_revoke bad = { token, 0 };
	CHECK(op(CAP_AUTH_REVOKE, other, &bad) == -1 && errno == EPERM);
	close(other); close(token);
	pass("issuers-cannot-revoke-each-other");

	/* The recipient keeps a context, but never a copy of the issuer key. */
	token = issue(issuer, CAP_AUTH_MANAGED, 0);
	CHECK(pipe(pipefd) == 0);
	CHECK(pipe(ready) == 0);
	child = fork(); CHECK(child >= 0);
	if (child == 0) {
		close(pipefd[1]); close(ready[0]); close(issuer);
		CHECK(op(CAP_AUTH_INSTALL, token, NULL) == 0);
		CHECK(info().valid);
		CHECK(write(ready[1], &byte, 1) == 1);
		close(ready[1]);
		CHECK(read(pipefd[0], &byte, 1) == 1);
		CHECK(!info().valid);
		_exit(0);
	}
	close(pipefd[0]); close(ready[1]);
	CHECK(read(ready[0], &byte, 1) == 1);
	close(ready[0]);
	close(issuer);
	CHECK(write(pipefd[1], &byte, 1) == 1);
	close(pipefd[1]); wait_ok(child); close(token);
	pass("issuer-death-revokes-context");
}
static void
isolation_mapping_race(int service, int file, size_t length)
{
	struct fi_request request;
	struct fi_reply reply;
	struct mac_capability_call_args call = { 0 };
	int command[2], result[2], mapped, claimed, error;
	unsigned claim_wins = 0, mapping_wins = 0;
	char byte = 'x';
	pid_t child;

	call.req = &request; call.req_len = sizeof(request);
	call.req_fds = &file; call.req_nfds = 1;
	call.reply = &reply; call.reply_len = sizeof(reply);
	for (unsigned round = 0; round < 64; round++) {
		CHECK(pipe(command) == 0 && pipe(result) == 0);
		child = fork(); CHECK(child >= 0);
		if (child == 0) {
			void *mapping;
			close(command[1]); close(result[0]);
			CHECK(read(command[0], &byte, 1) == 1);
			mapping = mmap(NULL, length,
			    PROT_READ | ((round & 1) ? PROT_WRITE : 0),
			    MAP_SHARED, file, 0);
			mapped = mapping != MAP_FAILED;
			CHECK(mapped || errno == EACCES);
			CHECK(write(result[1], &mapped, sizeof(mapped)) == sizeof(mapped));
			/* Keep a successful mapping alive until the claim result is checked. */
			CHECK(read(command[0], &byte, 1) == 1);
			if (mapped)
				CHECK(munmap(mapping, length) == 0);
			_exit(0);
		}
		close(command[0]); close(result[1]);
		/* First two rounds force each winner; remaining rounds race freely. */
		if (round != 0)
			CHECK(write(command[1], &byte, 1) == 1);
		if (round == 1)
			CHECK(read(result[0], &mapped, sizeof(mapped)) == sizeof(mapped));
		request = (struct fi_request){ .op = FI_OP_CLAIM };
		claimed = ioctl(service, MAC_CAPABILITY_CALL, &call);
		error = errno;
		if (round == 0)
			CHECK(write(command[1], &byte, 1) == 1);
		if (round != 1)
			CHECK(read(result[0], &mapped, sizeof(mapped)) == sizeof(mapped));
		if (claimed == 0) {
			CHECK(!mapped);
			claim_wins++;
			request.op = FI_OP_RELEASE;
			CHECK(ioctl(service, MAC_CAPABILITY_CALL, &call) == 0);
		} else {
			CHECK(error == EBUSY && mapped);
			mapping_wins++;
		}
		CHECK(write(command[1], &byte, 1) == 1);
		close(command[1]); close(result[0]);
		wait_ok(child);
	}
	CHECK(claim_wins > 0 && mapping_wins > 0);
	pass("isolation-claim-mmap-race");
}

static void
isolation_write_test(void)
{
	struct mac_capability_connect_args connect = { 0 };
	struct mac_capability_call_args call = { 0 };
	struct fi_request request = { .op = FI_OP_CLAIM };
	struct fi_reply reply;
	char mount_values[8][32] = {
		"fstype", "ufs", "fspath", "/", "from", "/dev/vtbd0p2", "noro", ""
	};
	struct iovec mount_options[8];
	char descriptor[32], expected[8];
	int ctl, file, phase, readonly;
	void *mapping;
	size_t page_size = (size_t)getpagesize();
	pid_t child;

	/* The disposable PID 1 fixture owns this UFS image; no host mount occurs. */
	for (unsigned i = 0; i < 8; i++) {
		mount_options[i].iov_base = mount_values[i];
		mount_options[i].iov_len = strlen(mount_values[i]) + 1;
	}
	CHECK(nmount(mount_options, 8, MNT_UPDATE) == 0);
	ctl = open("/dev/mac_capability", O_RDWR);
	CHECK(ctl >= 0);
	strlcpy(connect.name, "isolation", sizeof(connect.name));
	CHECK(ioctl(ctl, MAC_CAPABILITY_CONNECT, &connect) == 0);
	close(ctl);
	file = open("/isolation-write-test", O_RDWR | O_CREAT, 0600);
	CHECK(file >= 0);
	call.req = &request; call.req_len = sizeof(request);
	call.req_fds = &file; call.req_nfds = 1;
	call.reply = &reply; call.reply_len = sizeof(reply);
	CHECK(ftruncate(file, (off_t)page_size) == 0);
	/* Even a currently read-only shared mapping may have writable maxprot. */
	mapping = mmap(NULL, page_size, PROT_READ, MAP_SHARED, file, 0);
	CHECK(mapping != MAP_FAILED);
	CHECK(ioctl(connect.fd, MAC_CAPABILITY_CALL, &call) == -1 && errno == EBUSY);
	CHECK(munmap(mapping, page_size) == 0);
	CHECK(ioctl(connect.fd, MAC_CAPABILITY_CALL, &call) == 0);
	CHECK(pwrite(file, "o", 1, 0) == 1);
	CHECK(mmap(NULL, page_size, PROT_READ | PROT_WRITE, MAP_SHARED, file, 0) ==
	    MAP_FAILED && errno == EACCES);
	CHECK(mmap(NULL, page_size, PROT_READ, MAP_SHARED, file, 0) ==
	    MAP_FAILED && errno == EACCES);
	mapping = mmap(NULL, page_size, PROT_READ | PROT_WRITE, MAP_PRIVATE, file, 0);
	CHECK(mapping != MAP_FAILED);
	*(char *)mapping = 'c';
	CHECK(munmap(mapping, page_size) == 0);
	readonly = open("/isolation-write-test", O_RDONLY);
	CHECK(readonly >= 0);
	mapping = mmap(NULL, page_size, PROT_READ, MAP_SHARED, readonly, 0);
	CHECK(mapping != MAP_FAILED);
	CHECK(*(char *)mapping == 'o');
	CHECK(mprotect(mapping, page_size, PROT_READ | PROT_WRITE) == -1 &&
	    errno == EACCES);
	CHECK(munmap(mapping, page_size) == 0);
	close(readonly);
	snprintf(descriptor, sizeof(descriptor), "%d", file);
	for (phase = 1; phase >= 0; phase--) {
		if (phase == 0) {
			request.op = FI_OP_RELEASE;
			CHECK(ioctl(connect.fd, MAC_CAPABILITY_CALL, &call) == 0);
		}
		snprintf(expected, sizeof(expected), "%d", phase);
		child = fork(); CHECK(child >= 0);
		if (child == 0) {
			execl("/sbin/authority-test", "authority-test", "--isolation-write",
			    descriptor, expected, NULL);
			_exit(127);
		}
		wait_ok(child);
	}
	isolation_mapping_race(connect.fd, file, page_size);
	close(file); close(connect.fd);
	CHECK(unlink("/isolation-write-test") == 0);
	pass("isolation-inherited-write");
}

static void
system_partial_release_test(void)
{
	struct mac_capability_connect_args connect = { 0 };
	struct sys_request request = { .op = SYS_OP_CLAIM,
	    .gates = SYS_GATE_KLDLOAD | SYS_GATE_KLDUNLOAD };
	struct mac_capability_call_args call = {
	    .req = &request, .req_len = sizeof(request) };
	int ctl, token;

	ctl = open("/dev/mac_capability", O_RDWR);
	CHECK(ctl >= 0);
	strlcpy(connect.name, "system", sizeof(connect.name));
	CHECK(ioctl(ctl, MAC_CAPABILITY_CONNECT, &connect) == 0);
	close(ctl);
	CHECK(ioctl(connect.fd, MAC_CAPABILITY_CALL, &call) == 0);
	/* Releasing SYSCTL while another gate remains must discard the old OIDs.
	 * Synthetic MIBs exercise scope storage without changing real sysctls. */
	struct {
		struct sys_request request;
		uint32_t count;
		struct sys_sysctl_oid oids[SYS_SYSCTL_MAXOIDS];
	} scoped = { .request = { .op = SYS_OP_CLAIM,
	    .gates = SYS_GATE_SYSCTL }, .count = SYS_SYSCTL_MAXOIDS };
	struct mac_capability_call_args scope_call = {
	    .req = &scoped, .req_len = sizeof(scoped) };
	for (unsigned round = 0; round < 2; round++) {
		for (unsigned i = 0; i < SYS_SYSCTL_MAXOIDS; i++) {
			scoped.oids[i].depth = 2;
			scoped.oids[i].mib[0] = 100000;
			scoped.oids[i].mib[1] = round * SYS_SYSCTL_MAXOIDS + i;
		}
		CHECK(ioctl(connect.fd, MAC_CAPABILITY_CALL, &scope_call) == 0);
		request.op = SYS_OP_RELEASE;
		request.gates = SYS_GATE_SYSCTL;
		CHECK(ioctl(connect.fd, MAC_CAPABILITY_CALL, &call) == 0);
	}
	request.op = SYS_OP_RELEASE;
	request.gates = SYS_GATE_KLDLOAD | SYS_GATE_REBOOT;
	CHECK(ioctl(connect.fd, MAC_CAPABILITY_CALL, &call) == -1 && errno == EINVAL);
	request.gates = SYS_GATE_KLDLOAD;
	CHECK(ioctl(connect.fd, MAC_CAPABILITY_CALL, &call) == 0);
	request.op = SYS_OP_MINT;
	request.gates = SYS_GATE_KLDUNLOAD;
	call.reply_fds = &token;
	call.reply_nfds = 1;
	CHECK(ioctl(connect.fd, MAC_CAPABILITY_CALL, &call) == 0);
	close(token);
	request.gates = SYS_GATE_KLDLOAD;
	call.reply_nfds = 1;
	CHECK(ioctl(connect.fd, MAC_CAPABILITY_CALL, &call) == -1 && errno == EINVAL);
	request.op = SYS_OP_CLAIM;
	call.reply_fds = NULL;
	call.reply_nfds = 0;
	CHECK(ioctl(connect.fd, MAC_CAPABILITY_CALL, &call) == 0);
	request.op = SYS_OP_RELEASE;
	request.gates = SYS_GATE_KLDUNLOAD;
	CHECK(ioctl(connect.fd, MAC_CAPABILITY_CALL, &call) == 0);
	request.gates = 0; /* Legacy release-all still works. */
	CHECK(ioctl(connect.fd, MAC_CAPABILITY_CALL, &call) == 0);
	close(connect.fd);
	pass("system-partial-release-preserves-other-gates");
}

static int
mixed_connect_system(void)
{
	struct mac_capability_connect_args a = {0};
	int fd = open("/dev/mac_capability", O_RDWR);
	CHECK(fd >= 0);
	strlcpy(a.name, "system", sizeof(a.name));
	CHECK(ioctl(fd, MAC_CAPABILITY_CONNECT, &a) == 0);
	close(fd);
	return a.fd;
}
static void
mixed_request(int fd, uint32_t op)
{
	struct sys_request r = {.op = op, .gates = SYS_GATE_SYSCTL};
	struct mac_capability_call_args c = {.req = &r, .req_len = sizeof(r)};
	CHECK(ioctl(fd, MAC_CAPABILITY_CALL, &c) == 0);
}
static void
mixed_scoped_claim(int fd, const char *name)
{
	struct {
		struct sys_request r;
		uint32_t count;
		struct sys_sysctl_oid oid;
	} r = {.r = {.op = SYS_OP_CLAIM, .gates = SYS_GATE_SYSCTL}, .count = 1};
	size_t depth = CTL_MAXNAME;
	CHECK(sysctlnametomib(name, r.oid.mib, &depth) == 0);
	r.oid.depth = depth;
	struct mac_capability_call_args c = {.req = &r, .req_len = sizeof(r)};
	CHECK(ioctl(fd, MAC_CAPABILITY_CALL, &c) == 0);
}
static void
mixed_drop(int fd, int closing)
{
	if (!closing)
		mixed_request(fd, SYS_OP_RELEASE);
	close(fd);
}
static void
mixed_probe(const char *phase, const char *name, int denied, int a, int b)
{
	int status;
	pid_t p = fork();
	CHECK(p >= 0);
	if (p == 0) {
		if (a >= 0)
			close(a);
		if (b >= 0)
			close(b);
		execl("/sbin/authority-other", "authority-test",
		      "--mixed-sysctl", phase, denied ? "deny" : "allow", name,
		      NULL);
		_exit(127);
	}
	CHECK(waitpid(p, &status, 0) == p);
	CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

static void
mixed_sysctl_child(char **argv)
{
	char value[256];
	size_t len = sizeof(value);
	CHECK(sysctlbyname(argv[4], value, &len, NULL, 0) == 0);
	errno = 0;
	int rc = sysctlbyname(argv[4], NULL, NULL, value, strlen(value));
	int error = errno;
	if (strcmp(argv[3], "deny") == 0)
		CHECK(rc == -1 && error == EPERM);
	else
		CHECK(rc == 0);
}

static void
system_mixed_sysctl_test(void)
{
	const char *host = "kern.hostname", *domain = "kern.domainname";
	mixed_probe("baseline", host, 0, -1, -1);
	for (int order = 0; order < 2; order++)
		for (int remove_scope = 0; remove_scope < 2; remove_scope++)
			for (int closing = 0; closing < 2; closing++) {
				printf("MIXED_CASE order=%d remove_scope=%d "
				       "close=%d\n",
				       order, remove_scope, closing);
				fflush(stdout);
				int coarse = mixed_connect_system(),
				    scoped = mixed_connect_system();
				if (order == 0)
					mixed_request(coarse, SYS_OP_CLAIM);
				else
					mixed_scoped_claim(scoped, domain);
				mixed_probe("first-claim", host, order == 0,
					    coarse, scoped);
				if (order == 0)
					mixed_scoped_claim(scoped, domain);
				else
					mixed_request(coarse, SYS_OP_CLAIM);
				mixed_request(coarse, SYS_OP_CLAIM);
				mixed_scoped_claim(
				    scoped, domain); /* idempotent reclaims */
				mixed_probe("both-host", host, 1, coarse,
					    scoped);
				mixed_probe("both-domain", domain, 1, coarse,
					    scoped);
				if (remove_scope) {
					mixed_drop(scoped, closing);
					scoped = -1;
				} else {
					mixed_drop(coarse, closing);
					coarse = -1;
				}
				mixed_probe("one-left-host", host, remove_scope,
					    coarse, scoped);
				mixed_probe("one-left-domain", domain, 1,
					    coarse, scoped);
				mixed_drop(remove_scope ? coarse : scoped,
					   closing);
				mixed_probe("released-host", host, 0, -1, -1);
				mixed_probe("released-domain", domain, 0, -1,
					    -1);
			}
	/* Narrowing this connection does not leave an extra coarse reference.
	 */
	int one = mixed_connect_system();
	mixed_request(one, SYS_OP_CLAIM);
	mixed_scoped_claim(one, domain);
	mixed_probe("same-connection-host", host, 0, one, -1);
	mixed_probe("same-connection-domain", domain, 1, one, -1);
	mixed_request(
	    one, SYS_OP_CLAIM); /* no-payload re-claim remains idempotent */
	mixed_probe("same-connection-reclaim", host, 0, one, -1);
	mixed_drop(one, 0);
	/* Last scoped release must discard its OIDs even while coarse remains.
	 */
	int coarse = mixed_connect_system(), scoped = mixed_connect_system();
	mixed_request(coarse, SYS_OP_CLAIM);
	mixed_scoped_claim(scoped, domain);
	mixed_request(scoped, SYS_OP_RELEASE);
	mixed_scoped_claim(scoped, host);
	mixed_drop(coarse, 0);
	coarse = -1;
	mixed_probe("new-scope-host", host, 1, scoped, -1);
	mixed_probe("old-scope-cleared", domain, 0, scoped, -1);
	mixed_drop(scoped, 0);
	mixed_probe("final-host", host, 0, -1, -1);
	mixed_probe("final-domain", domain, 0, -1, -1);
	pass("system-mixed-sysctl-claims");
}

/* An activated isolation token must not outlive its bound software grant. */
static int
isolation_token_call(int service, uint32_t operation, int file, int *token)
{
	struct fi_request request = { .op = operation, .actions = FI_FS_READ };
	struct fi_reply reply;
	struct mac_capability_call_args call = { 0 };

	call.req = &request; call.req_len = sizeof(request);
	call.reply = &reply; call.reply_len = sizeof(reply);
	if (file >= 0) { call.req_fds = &file; call.req_nfds = 1; }
	if (token != NULL) { call.reply_fds = token; call.reply_nfds = 1; }
	return (ioctl(service, MAC_CAPABILITY_CALL, &call));
}

static void
isolation_authority_child(char **argv)
{
	int token = atoi(argv[2]), file = atoi(argv[3]);
	int ready = atoi(argv[4]), gate = atoi(argv[5]), authority = atoi(argv[6]);
	char byte;

	CHECK(op(CAP_AUTH_INSTALL, authority, NULL) == 0);
	CHECK(isolation_token_call(token, FI_OP_AUTHORIZE, -1, NULL) == 0);
	CHECK(pread(file, &byte, 1, 0) == 1 && byte == 's');
	{
		pid_t child = fork();
		CHECK(child >= 0);
		if (child == 0) {
			ssize_t result;
			int saved;
			/* This token is software-bound, not invocation-bound. Its
			 * fork heir initially has the same software authority. */
			CHECK(pread(file, &byte, 1, 0) == 1 && byte == 's');
			CHECK(op(CAP_AUTH_CLEAR, -1, NULL) == 0);
			CHECK(isolation_token_call(token, FI_OP_AUTHORIZE, -1, NULL) == -1 && errno == EPERM);
			errno = 0;
			result = pread(file, &byte, 1, 0); saved = errno;
			printf("ISOLATION_AFTER_AUTHORITY_CLEAR result=%zd errno=%d\n", result, saved);
			CHECK(result == -1 && (saved == EACCES || saved == EPERM));
			_exit(0);
		}
		wait_ok(child);
		CHECK(pread(file, &byte, 1, 0) == 1 && byte == 's');
	}
	CHECK(write(ready, "r", 1) == 1);
	CHECK(read(gate, &byte, 1) == 1);
	CHECK(isolation_token_call(token, FI_OP_AUTHORIZE, -1, NULL) == -1 && errno == EPERM);
	/* The previously activated entry must also stop authorizing direct I/O. */
	{
		ssize_t result;
		int saved;
		errno = 0;
		result = pread(file, &byte, 1, 0);
		saved = errno;
		printf("ISOLATION_AFTER_AUTHORITY_REVOKE result=%zd errno=%d\n",
		    result, saved);
		CHECK(result == -1 && (saved == EACCES || saved == EPERM));
	}
}

static void
isolation_authority_revocation_test(void)
{
	struct mac_capability_connect_args connect = { 0 };
	char args[5][32], byte;
	int issuer, authority, ctl, file, token = -1, ready[2], gate[2];
	pid_t child;

	issuer = op(CAP_AUTH_ISSUER_CREATE, -1, NULL); CHECK(issuer >= 0);
	authority = issue(issuer, CAP_AUTH_MANAGED, 0);
	ctl = open("/dev/mac_capability", O_RDWR); CHECK(ctl >= 0);
	strlcpy(connect.name, "isolation", sizeof(connect.name));
	CHECK(ioctl(ctl, MAC_CAPABILITY_CONNECT, &connect) == 0); close(ctl);
	file = open("/isolation-authority-test", O_CREAT | O_EXCL | O_RDWR, 0600);
	CHECK(file >= 0); CHECK(write(file, "s", 1) == 1);
	CHECK(isolation_token_call(connect.fd, FI_OP_CLAIM, file, NULL) == 0);
	CHECK(isolation_token_call(connect.fd, FI_OP_MINT, file, &token) == 0);
	CHECK(token >= 0); bind_to(issuer, authority, token);
	CHECK(fcntl(token, F_SETFD, 0) == 0);
	CHECK(fcntl(authority, F_SETFD, 0) == 0);
	CHECK(pipe(ready) == 0 && pipe(gate) == 0);
	snprintf(args[0], sizeof(args[0]), "%d", token);
	snprintf(args[1], sizeof(args[1]), "%d", file);
	snprintf(args[2], sizeof(args[2]), "%d", ready[1]);
	snprintf(args[3], sizeof(args[3]), "%d", gate[0]);
	snprintf(args[4], sizeof(args[4]), "%d", authority);
	child = fork(); CHECK(child >= 0);
	if (child == 0) {
		close(issuer); close(connect.fd); close(ready[0]); close(gate[1]);
		execl("/sbin/authority-test", "authority-test", "--isolation-authority",
		    args[0], args[1], args[2], args[3], args[4], NULL);
		_exit(127);
	}
	close(ready[1]); close(gate[0]);
	CHECK(read(ready[0], &byte, 1) == 1);
	revoke_grant(issuer, authority);
	CHECK(write(gate[1], "x", 1) == 1);
	wait_ok(child);
	close(ready[0]); close(gate[1]); close(token); close(authority);
	CHECK(pread(file, &byte, 1, 0) == 1 && byte == 's');
	CHECK(isolation_token_call(connect.fd, FI_OP_RELEASE, file, NULL) == 0);
	close(file); close(connect.fd); close(issuer);
	CHECK(unlink("/isolation-authority-test") == 0);
	pass("isolation-bound-authority-revocation");
}

/* Keep the software grant valid throughout: these denials must come from
 * invocation membership, not revocation or lost descriptors. */
static void
isolation_invocation_denied(int token, int file, const char *phase)
{
	char byte;
	ssize_t result;
	int saved;

	CHECK(info().valid);
	CHECK(fcntl(token, F_GETFD) >= 0 && fcntl(file, F_GETFD) >= 0);
	CHECK(isolation_token_call(token, FI_OP_AUTHORIZE, -1, NULL) == -1 &&
	    errno == EPERM);
	errno = 0;
	result = pread(file, &byte, 1, 0);
	saved = errno;
	printf("ISOLATION_INVOCATION_%s result=%zd errno=%d\n",
	    phase, result, saved);
	fflush(stdout);
	CHECK(result == -1 && (saved == EACCES || saved == EPERM));
}

static void
isolation_invocation_child(char **argv)
{
	int token = atoi(argv[2]), file = atoi(argv[3]);
	int channel = atoi(argv[4]), gate = atoi(argv[5]);
	int authority = atoi(argv[6]);
	char byte;
	pid_t child;

	CHECK(op(CAP_AUTH_INSTALL, authority, NULL) == 0);
	/* The issuer uses receive metadata, not this payload, for admission. */
	CHECK(send_one(channel, "r", 1) == 0);
	CHECK(read(gate, &byte, 1) == 1);
	close(channel); close(gate); close(authority);
	CHECK(isolation_token_call(token, FI_OP_AUTHORIZE, -1, NULL) == 0);
	CHECK(pread(file, &byte, 1, 0) == 1 && byte == 's');
	child = fork(); CHECK(child >= 0);
	if (child == 0) {
		isolation_invocation_denied(token, file, "FORK");
		_exit(0);
	}
	wait_ok(child);
	/* The child's denied activation must not revoke the admitted parent. */
	CHECK(isolation_token_call(token, FI_OP_AUTHORIZE, -1, NULL) == 0);
	CHECK(pread(file, &byte, 1, 0) == 1 && byte == 's');
	/* Exec this process, rather than another fork child, to isolate the
	 * execution transition. Managed software authority survives this exec. */
	execl("/sbin/authority-test", "authority-test",
	    "--isolation-invocation-exec", argv[2], argv[3], NULL);
	failure(__LINE__, "invocation exec");
}

static void
isolation_invocation_test(void)
{
	struct mac_capability_connect_args connect = { 0 };
	struct mac_capability_recvmsg_v3_args received = { 0 };
	struct cap_authority_bind_invocation binding = { 0 };
	struct cap_authority_info software;
	char args[5][32], byte;
	int issuer, authority, ctl, file, token = -1, channel[2], gate[2], tries;
	pid_t child;

	issuer = op(CAP_AUTH_ISSUER_CREATE, -1, NULL); CHECK(issuer >= 0);
	authority = issue(issuer, CAP_AUTH_MANAGED, 0);
	software = token_info(authority);
	ctl = open("/dev/mac_capability", O_RDWR); CHECK(ctl >= 0);
	strlcpy(connect.name, "isolation", sizeof(connect.name));
	CHECK(ioctl(ctl, MAC_CAPABILITY_CONNECT, &connect) == 0); close(ctl);
	file = open("/isolation-invocation-test", O_CREAT | O_EXCL | O_RDWR, 0600);
	CHECK(file >= 0); CHECK(write(file, "s", 1) == 1);
	CHECK(isolation_token_call(connect.fd, FI_OP_CLAIM, file, NULL) == 0);
	CHECK(isolation_token_call(connect.fd, FI_OP_MINT, file, &token) == 0);
	CHECK(token >= 0);
	CHECK(mac_capability_channel_create(channel) == 0);
	CHECK(pipe(gate) == 0);
	CHECK(fcntl(token, F_SETFD, 0) == 0);
	CHECK(fcntl(authority, F_SETFD, 0) == 0);
	CHECK(fcntl(channel[0], F_SETFD, 0) == 0);
	snprintf(args[0], sizeof(args[0]), "%d", token);
	snprintf(args[1], sizeof(args[1]), "%d", file);
	snprintf(args[2], sizeof(args[2]), "%d", channel[0]);
	snprintf(args[3], sizeof(args[3]), "%d", gate[0]);
	snprintf(args[4], sizeof(args[4]), "%d", authority);
	child = fork(); CHECK(child >= 0);
	if (child == 0) {
		close(issuer); close(connect.fd); close(channel[1]); close(gate[1]);
		execl("/sbin/authority-test", "authority-test",
		    "--isolation-invocation", args[0], args[1], args[2],
		    args[3], args[4], NULL);
		_exit(127);
	}
	close(channel[0]); close(gate[0]);
	received.message.payload = &byte;
	received.message.payload_len = sizeof(byte);
	for (tries = 0; tries < 1000; tries++) {
		if (ioctl(channel[1], MAC_CAPABILITY_RECVMSG_V3, &received) == 0)
			break;
		CHECK(errno == EAGAIN); usleep(1000);
	}
	CHECK(tries < 1000 && byte == 'r');
	CHECK(received.authority.valid &&
	    received.authority.issuer == software.issuer &&
	    received.authority.identity == software.identity);
	CHECK(received.process.pid == child && received.process.identity != 0 &&
	    received.message.trailer.nonce != 0);
	binding.token_fd = authority;
	binding.capability_fd = token;
	binding.process_identity = received.process.identity;
	binding.execution_nonce = received.message.trailer.nonce;
	CHECK(op(CAP_AUTH_BIND_INVOCATION, issuer, &binding) == 0);
	CHECK(write(gate[1], "x", 1) == 1);
	wait_ok(child);
	CHECK(pread(file, &byte, 1, 0) == 1 && byte == 's');
	CHECK(isolation_token_call(connect.fd, FI_OP_RELEASE, file, NULL) == 0);
	close(channel[1]); close(gate[1]); close(token); close(authority);
	close(file); close(connect.fd); close(issuer);
	CHECK(unlink("/isolation-invocation-test") == 0);
	pass("isolation-invocation-fork-exec");
}

int
main(int argc, char **argv)
{
	if (argc == 7 && strcmp(argv[1], "--isolation-invocation") == 0) {
		isolation_invocation_child(argv);
		return (0);
	}
	if (argc == 4 && strcmp(argv[1], "--isolation-invocation-exec") == 0) {
		isolation_invocation_denied(atoi(argv[2]), atoi(argv[3]), "EXEC");
		return (0);
	}
	if (argc == 7 && strcmp(argv[1], "--isolation-authority") == 0) {
		isolation_authority_child(argv);
		return (0);
	}
	if (argc == 2 && strcmp(argv[1], "--application-debug-family") == 0) {
		application_debug_family();
		return (0);
	}
	if (argc == 4 && strcmp(argv[1], "--application-debug-target") == 0) {
		char byte;
		CHECK(info().valid);
		CHECK(ptrace(PT_TRACE_ME, 0, NULL, 0) == -1 && errno == EPERM);
		CHECK(write(atoi(argv[2]), "r", 1) == 1);
		CHECK(read(atoi(argv[3]), &byte, 1) == 1);
		return (0);
	}
	if (argc == 5 && strcmp(argv[1], "--mixed-sysctl") == 0) {
		mixed_sysctl_child(argv);
		return (0);
	}
	if (argc == 2 && strcmp(argv[1], "--library-dirs") == 0) {
		library_directory_child();
		return (0);
	}
	if ((argc == 6 || argc == 8) && strcmp(argv[1], "--application") == 0) {
		application_child(argv);
		return (0);
	}
	if (argc == 4 && strcmp(argv[1], "--isolation-write") == 0) {
		ssize_t result = pwrite(atoi(argv[2]), "x", 1, 0);
		if (atoi(argv[3]) != 0)
			CHECK(result == -1 && (errno == EPERM || errno == EACCES));
		else
			CHECK(result == 1);
		return (0);
	}
	if (argc == 3 && strcmp(argv[1], "--role-other-image") == 0) {
		CHECK(!info().valid);
		CHECK(info().identity == strtoull(argv[2], NULL, 10));
		return (0);
	}
	if (argc == 3 && strcmp(argv[1], "--nss-attributed") == 0) {
		CHECK(info().valid && info().identity == strtoull(argv[2], NULL, 10));
		return (0);
	}
	if (argc == 2 && strcmp(argv[1], "--nss-unprivileged") == 0) {
		struct mac_cap_process_info context;
		struct sb_nss_reply reply = { .version = SB_NSS_VERSION,
		    .name = "isolation-reexec" };
		int state;
		CHECK(!info().valid && info().identity == 0);
		CHECK(syscall(SYS_cap_process, MAC_CAP_PROCESS_INFO, -1, 0, &context) == 0);
		CHECK(!context.present);
		CHECK(procctl(P_PID, getpid(), PROC_NO_NEW_PRIVS_STATUS, &state) == 0);
		CHECK(state == PROC_NO_NEW_PRIVS_ENABLE);
		CHECK(write(STDOUT_FILENO, &reply, sizeof(reply)) == sizeof(reply));
		return (0);
	}
	if (argc == 4 && strcmp(argv[1], "--strip-exec") == 0) {
		struct cap_authority_info image = info();
		char byte;
		CHECK(write(atoi(argv[2]), &image, sizeof(image)) ==
		    (ssize_t)sizeof(image));
		CHECK(read(atoi(argv[3]), &byte, 1) == 1);
		return (0);
	}
	if (argc == 3 && strcmp(argv[1], "--exec") == 0) {
		CHECK(info().valid && info().identity == strtoull(argv[2], NULL, 10));
		return (0);
	}
	if (argc == 4 && strcmp(argv[1], "--provider") == 0) {
		provider_child(argv);
		return (0);
	}
	if (argc == 4 && strcmp(argv[1], "--valid-provider") == 0) {
		char byte = 'x';
		CHECK(info().valid);
		CHECK(info().identity == strtoull(argv[2], NULL, 10));
		CHECK(send_one(atoi(argv[3]), &byte, 1) == 0);
		return (0);
	}
	if (argc == 4 && strcmp(argv[1], "--invalid-provider") == 0) {
		char byte = 'x';
		CHECK(!info().valid);
		CHECK(info().identity == strtoull(argv[2], NULL, 10));
		CHECK(send_one(atoi(argv[3]), &byte, 1) == -1 && errno == EPERM);
		return (0);
	}
	int console = open("/dev/console", O_RDWR);
	if (console >= 0) {
		dup2(console, 0); dup2(console, 1); dup2(console, 2);
		if (console > 2) close(console);
	}
	setvbuf(stdout, NULL, _IONBF, 0);
	isolation_write_test();
	isolation_invocation_test();
	isolation_authority_revocation_test();
	system_partial_release_test();
	system_mixed_sysctl_test();
	run_tests();
	/* A recorded pin miss fails the run here, after everything ran. */
	CHECK(pin_misses == 0);
	printf("AUTHORITY_KERNEL_VM_PASS checks=%u\n", checks);
	/*
	 * Let the console finish the marker before shutdown starts printing,
	 * or the host harness can see it interleaved with kernel messages.
	 */
	fflush(stdout);
	(void)tcdrain(STDOUT_FILENO);
	sync();
	reboot(RB_POWEROFF);
	for (;;) pause();
}
