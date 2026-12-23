/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
/*
 * The sender stamp of a channel(4) message names the sending process and
 * its responsible process (responsibility_set(2)) as they were when it
 * sent, also once the sender has exited.
 */
#include <sys/types.h>
#include <sys/cap_process.h>
#include <sys/channel.h>
#include <sys/procdesc.h>
#include <sys/syscall.h>
#include <sys/wait.h>

#include <bsm/libbsm.h>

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
	struct chan_stamp stamp;
	struct chan_msg send, recv;
	/* Non-blocking: a missing message is EAGAIN, never a hang. */
	CHECK(chan_pair(f, CHAN_CLOEXEC | CHAN_NONBLOCK, -1) == 0);
	CHECK(op(MAC_CAP_PROCESS_INFO, -1, &parent) == 0);
	/*
	 * The child is attributed to this process (responsibility_set(2))
	 * before it runs on past the gate; its message's stamp then names
	 * this process as its responsible one, after the child exited.
	 */
	CHECK(audit_token_get(-1, 0, 0, &tok) == 0);
	CHECK(pipe(gate) == 0);
	child = pdfork(&pd, 0);
	CHECK(child >= 0);
	if (!child) {
		close(gate[1]);
		CHECK(read(gate[0], &go, 1) == 1);
		CHECK(op(MAC_CAP_PROCESS_INFO, -1, &sender) == 0);
		memset(&send, 0, sizeof(send));
		send.cm_data = &sender;
		send.cm_len = sizeof(sender);
		CHECK(chan_send(f[0], &send, 0, NULL) == 0);
		_exit(0);
	}
	close(gate[0]);
	CHECK(responsibility_set(pd, &tok, 0) == 0);
	CHECK(write(gate[1], "g", 1) == 1);
	close(gate[1]);
	CHECK(waitpid(child, &st, 0) == child);
	CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
	close(pd);
	memset(&recv, 0, sizeof(recv));
	recv.cm_data = &payload;
	recv.cm_len = sizeof(payload);
	recv.cm_stamp = &stamp;
	CHECK(chan_recv(f[1], &recv, 0, NULL) == 0);
	CHECK(recv.cm_len == sizeof(payload));
	CHECK(recv.cm_nfds == 0);
	CHECK(audit_token_to_pid(stamp.cs_token) == child);
	CHECK(audit_token_to_uniqueid(stamp.cs_token) == payload.uniqueid);
	CHECK(audit_token_to_uniqueid(stamp.cs_token) != parent.uniqueid);
	CHECK(audit_token_to_uniqueid(stamp.cs_responsible) ==
	    parent.uniqueid);
	CHECK(audit_token_to_pid(stamp.cs_responsible) == getpid());
	CHECK(payload.responsible_uniqueid == parent.uniqueid);
	puts("PASS kernel-sender-attribution-survives-exit");
	close(f[0]);
	close(f[1]);
	puts("PROCESS_CONTEXT_IPC_PASS");
	return 0;
}
