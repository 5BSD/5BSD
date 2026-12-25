/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
/* Real-kernel fixture: the issuer is PID 1, with no production test bypass. */
#include <sys/types.h>
#include <sys/cap_authority.h>
#include <sys/capsicum.h>
#include <sys/channel.h>
#include <sys/event.h>
#include <sys/procdesc.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <bsm/libbsm.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include "invocation_test.h"

#define CHECK(test) do { \
	if (!(test)) { \
		printf("INVOCATION_FAIL line=%d errno=%d test=%s\n", __LINE__, errno, #test); \
		return (1); \
	} \
	printf("INVOCATION_CHECK %s\n", #test); \
} while (0)

static int
op(int command, int fd, void *data)
{
	return (syscall(SYS_cap_process, command, fd, 0, data));
}

static int
send_byte(int fd, char value)
{
	struct chan_msg msg = { .cm_data = &value, .cm_len = 1 };

	return (chan_send(fd, &msg, 0, NULL));
}

static int
get_info(int fd)
{
	struct chan_info info;

	return (chan_ctl(fd, CHAN_CTL_INFO, &info));
}

/*
 * Receive without waiting: a deadline already passed makes chan_recv(2)
 * answer ETIMEDOUT rather than wait, after the end's binding check.
 */
static int
receive_now(int fd)
{
	static const struct timespec passed = { 0, 0 };
	struct chan_msg msg;
	char value;

	memset(&msg, 0, sizeof(msg));
	msg.cm_data = &value;
	msg.cm_len = 1;
	return (chan_recv(fd, &msg, CHAN_WAIT, &passed));
}

/* The 5 s bound is the one this fixture always had for the peer's byte. */
static int
receive_byte(int fd, char expected, struct chan_stamp *stamp)
{
	struct timespec deadline;
	struct chan_msg msg;
	char value = 0;

	if (clock_gettime(CLOCK_MONOTONIC, &deadline) == -1)
		return (-1);
	deadline.tv_sec += 5;
	memset(&msg, 0, sizeof(msg));
	msg.cm_data = &value;
	msg.cm_len = 1;
	msg.cm_stamp = stamp;
	if (chan_recv(fd, &msg, CHAN_WAIT, &deadline) == -1)
		return (-1);
	return (msg.cm_len == 1 && msg.cm_nfds == 0 &&
	    value == expected ? 0 : (errno = EPROTO, -1));
}

int
invocation_child(int argc, char **argv)
{
	struct launch_grant_info authority;
	int route, bound, broad, gate, status, duplicate;
	char byte;
	pid_t child;

	setvbuf(stdout, NULL, _IONBF, 0);
	CHECK(auth_self(&authority) == 0 && authority.valid);
	if (argc == 6 && strcmp(argv[1], "--invocation-reexec") == 0) {
		bound = atoi(argv[2]); broad = atoi(argv[3]);
		CHECK(get_info(bound) == -1 && errno == EPERM);
		CHECK(send_byte(bound, 'x') == -1 && errno == EPERM);
		CHECK(get_info(broad) == 0); /* Same software, new execution. */
		CHECK(send_byte(atoi(argv[4]), 'E') == 0);
		CHECK(read(atoi(argv[5]), &byte, 1) == 1 && byte == 'X');
		return (0);
	}
	CHECK(argc == 7 && strcmp(argv[1], "--invocation-owner") == 0);
	route = atoi(argv[2]); bound = atoi(argv[3]); broad = atoi(argv[4]); gate = atoi(argv[5]);
	CHECK(send_byte(route, 'H') == 0);
	CHECK(read(gate, &byte, 1) == 1 && byte == 'B');
	CHECK(get_info(bound) == 0 && get_info(broad) == 0);
	CHECK(send_byte(bound, 'A') == 0);
	if (strcmp(argv[6], "revoke") == 0) {
		CHECK(read(gate, &byte, 1) == 1 && byte == 'R');
		CHECK(get_info(bound) == -1 && errno == EPERM);
		CHECK(get_info(broad) == -1 && errno == EPERM);
		return (0);
	}
	duplicate = dup(bound);
	CHECK(duplicate >= 0 && get_info(duplicate) == 0);
	close(duplicate);
	/* UID changes preserve this invocation; they do not create a principal. */
	CHECK(seteuid(65534) == 0);
	CHECK(get_info(bound) == 0);
	CHECK(seteuid(0) == 0);
	execl("/no-such-image", "missing", (char *)NULL);
	CHECK(errno == ENOENT && get_info(bound) == 0);
	child = fork(); CHECK(child >= 0);
	if (child == 0) {
		CHECK(get_info(broad) == 0);
		CHECK(get_info(bound) == -1 && errno == EPERM);
		CHECK(send_byte(bound, 'x') == -1 && errno == EPERM);
		CHECK(receive_now(bound) == -1 && errno == EPERM);
		CHECK(seteuid(65534) == 0 && seteuid(0) == 0);
		CHECK(get_info(bound) == -1 && errno == EPERM);
		return (0);
	}
	CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
	CHECK(get_info(bound) == 0);
	CHECK(fcntl(bound, F_SETFD, 0) == 0 && fcntl(broad, F_SETFD, 0) == 0);
	execl("/sbin/secureboot-init", "secureboot-init", "--invocation-reexec",
	    argv[3], argv[4], argv[2], argv[5], (char *)NULL);
	CHECK(0);
}

int
invocation_test(int issuer, int grant)
{
	struct launch_grant_info info;
	struct chan_stamp received;
	struct cap_authority_bind software = { .token_fd = grant };
	struct cap_authority_bind_invocation binding;
	int pd, bound[2], broad[2], route[2], gate[2], status, other_issuer;
	char fds[4][24];
	pid_t child;

	/*
	 * The issuer-side current-invocation check (CAP_AUTH_CHECK_INVOCATION)
	 * had no kernel caller and was deleted with slice LA1
	 * (launch-authority-reshape.md 6.5); its rows went with it.  What a
	 * consumer checks today is the audit token (audit_token_check(2)).
	 */
	CHECK(auth_grant_info(grant, &info) == 0);
	other_issuer = auth_issuer(0);
	CHECK(other_issuer >= 0);
	for (unsigned phase = 0; phase < 2; phase++) {
		CHECK(chan_pair(bound, 0, -1) == 0);
		CHECK(chan_pair(broad, 0, -1) == 0);
		CHECK(chan_pair(route, 0, -1) == 0);
		CHECK(pipe(gate) == 0);
		software.capability_fd = broad[0];
		CHECK(op(CAP_AUTH_BIND, issuer, &software) == 0);
		child = pdfork(&pd, PD_DAEMON | PD_CLOEXEC); CHECK(child >= 0);
		if (child == 0) {
			int retained[] = {route[0], bound[0], broad[0], gate[0]};
			close(issuer); close(grant); close(other_issuer);
			close(route[1]); close(bound[1]); close(broad[1]); close(gate[1]);
			for (unsigned i = 0; i < 4; i++) {
				CHECK(fcntl(retained[i], F_SETFD, 0) == 0);
				snprintf(fds[i], sizeof(fds[i]), "%d", retained[i]);
			}
			execl("/sbin/secureboot-init", "secureboot-init", "--invocation-owner",
			    fds[0], fds[1], fds[2], fds[3], phase == 0 ? "exercise" : "revoke", (char *)NULL);
			CHECK(0);
		}
		close(route[0]); close(gate[0]);
		CHECK(receive_byte(route[1], 'H', &received) == 0);
		CHECK(received.cs_authority.valid && received.cs_authority.issuer == info.issuer &&
		    received.cs_authority.identity == info.identity);
		memset(&binding, 0, sizeof(binding));
		binding.token_fd = grant;
		binding.capability_fd = bound[0];
		binding.process_uniqueid = audit_token_to_uniqueid(received.cs_token);
		binding.process_imageid = audit_token_to_imageid(received.cs_token);
		CHECK(binding.process_uniqueid != 0 && binding.process_imageid != 0);
		CHECK(op(CAP_AUTH_BIND_INVOCATION, other_issuer, &binding) == -1 && errno == EPERM);
		binding.flags = 1;
		CHECK(op(CAP_AUTH_BIND_INVOCATION, issuer, &binding) == -1 && errno == EINVAL);
		binding.flags = 0; binding.reserved = 1;
		CHECK(op(CAP_AUTH_BIND_INVOCATION, issuer, &binding) == -1 && errno == EINVAL);
		binding.reserved = 0; binding.process_uniqueid = 0;
		CHECK(op(CAP_AUTH_BIND_INVOCATION, issuer, &binding) == -1 && errno == EINVAL);
		binding.process_uniqueid = audit_token_to_uniqueid(received.cs_token);
		binding.process_imageid = 0;
		CHECK(op(CAP_AUTH_BIND_INVOCATION, issuer, &binding) == -1 && errno == EINVAL);
		binding.process_imageid = audit_token_to_imageid(received.cs_token);
		CHECK(op(CAP_AUTH_BIND_INVOCATION, issuer, &binding) == 0);
		CHECK(op(CAP_AUTH_BIND_INVOCATION, issuer, &binding) == -1 && errno == EALREADY);
		software.capability_fd = bound[0];
		CHECK(op(CAP_AUTH_BIND, issuer, &software) == -1 && errno == EALREADY);
		CHECK(get_info(bound[0]) == -1 && errno == EPERM);
		CHECK(write(gate[1], "B", 1) == 1);
		CHECK(receive_byte(bound[1], 'A', &received) == 0);
		if (phase == 1) {
			CHECK(auth_revoke(issuer, grant) == 0);
			CHECK(write(gate[1], "R", 1) == 1);
		} else {
			CHECK(receive_byte(route[1], 'E', &received) == 0);
			CHECK(write(gate[1], "X", 1) == 1);
		}
		CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
		close(pd);
		close(route[1]); close(gate[1]);
		close(bound[0]); close(bound[1]); close(broad[0]); close(broad[1]);
	}
	close(other_issuer);
	puts("INVOCATION_PASS owner use, fork/exec replay denial, credential independence and revocation");
	return (0);
}
