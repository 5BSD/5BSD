/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#include <sys/types.h>
#include <sys/cap_process.h>
#include <sys/ioctl.h>
#include <sys/procdesc.h>
#include <sys/syscall.h>
#include <sys/wait.h>

#include <bsm/audit.h>

#include <dev/mac_capability/mac_capability_ioctl.h>

#include <channel.h>
#include <err.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#define CHECK(x)                                                              \
	do {                                                                  \
		if (!(x))                                                     \
			errx(1, "line %d: %s errno=%d", __LINE__, #x, errno); \
	} while (0)
static int
op(int x, int fd, void *p)
{
	return syscall(SYS_cap_process, x, fd, 0, p);
}
int
main(void)
{
	int f[2], gate[2], pd, st;
	pid_t child;
	char go;
	audit_token_t tok;
	struct mac_cap_process_info parent, sender, payload;
	struct mac_capability_sendmsg_args send = { 0 };
	struct mac_capability_recvmsg_v2_args recv = { 0 };
	CHECK(mac_capability_channel_create(f) == 0);
	CHECK(op(MAC_CAP_PROCESS_INFO, -1, &parent) == 0);
	/*
	 * The child is attributed to this process (responsibility_set(2))
	 * before it runs on past the gate; its message's process stamp then
	 * names this process as its responsible one, after the child exited.
	 */
	CHECK(audit_token_get(-1, 0, 0, &tok) == 0);
	CHECK(pipe(gate) == 0);
	child = pdfork(&pd, 0);
	CHECK(child >= 0);
	if (!child) {
		close(gate[1]);
		CHECK(read(gate[0], &go, 1) == 1);
		CHECK(op(MAC_CAP_PROCESS_INFO, -1, &sender) == 0);
		send.payload = &sender;
		send.payload_len = sizeof(sender);
		send.reply_token = 17;
		CHECK(ioctl(f[0], MAC_CAPABILITY_SENDMSG, &send) == 0);
		_exit(0);
	}
	close(gate[0]);
	CHECK(responsibility_set(pd, &tok, 0) == 0);
	CHECK(write(gate[1], "g", 1) == 1);
	close(gate[1]);
	CHECK(waitpid(child, &st, 0) == child);
	CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
	close(pd);
	recv.message.payload = &payload;
	recv.message.payload_len = sizeof(payload);
	CHECK(ioctl(f[1], MAC_CAPABILITY_RECVMSG_V2, &recv) == 0);
	CHECK(recv.message.reply_token == 17);
	CHECK(recv.message.nfds == 0);
	CHECK(recv.process.pid == child);
	CHECK(recv.process.uniqueid == payload.uniqueid);
	CHECK(recv.process.uniqueid != parent.uniqueid);
	CHECK(recv.process.responsible_uniqueid == parent.uniqueid);
	CHECK(recv.process.responsible_pid == getpid());
	CHECK(payload.responsible_uniqueid == parent.uniqueid);
	puts("PASS kernel-sender-attribution-survives-exit");
	send.payload = &parent;
	send.payload_len = sizeof(parent);
	send.reply_token = 18;
	CHECK(ioctl(f[0], MAC_CAPABILITY_SENDMSG, &send) == 0);
	struct mac_capability_recvmsg_args old = { 0 };
	old.payload = &payload;
	old.payload_len = sizeof(payload);
	CHECK(ioctl(f[1], MAC_CAPABILITY_RECVMSG, &old) == 0);
	CHECK(old.reply_token == 18);
	CHECK(old.trailer.uid == getuid());
	puts("PASS original-receive-ABI");
	close(f[0]);
	close(f[1]);
	puts("PROCESS_CONTEXT_IPC_PASS");
	return 0;
}
