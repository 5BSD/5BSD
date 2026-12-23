#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
"""Exercise real guest-driver functions with deterministic teardown schedules.

The scheduler and virtqueues are doubles; this does not qualify real interrupts,
DMA or bhyve reset.  It detects work published after the session drain boundary.
"""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]
SOURCE = ROOT / 'sys/dev/virtio/fs/virtio_fs.c'


def function(source, name, result="void"):
    start = source.index('\n' + name + '(')
    end = source.index('\n}', start) + 2
    return 'static ' + result + source[start:end]


PRELUDE = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <errno.h>
#include <sys/queue.h>
typedef long long sbintime_t;
#define SBT_1S 1000LL
#define VTFS_DRAIN_TIMEOUT_SEC 10
#define C_ABSOLUTE 1
struct fuse_data { int ms_mtx; };
struct vtfs_request { STAILQ_ENTRY(vtfs_request) vr_link; uint32_t vr_len; };
STAILQ_HEAD(requests, vtfs_request);
struct virtqueue { struct vtfs_request *ready; struct vtfs_notification *posted; };
struct vtfs_notification { int unused; };
struct vtfs_softc;
struct vtfs_vq { struct vtfs_softc *vq_sc; struct virtqueue *vq_vq; };
struct vtfs_softc {
 int vtfs_mtx, vtfs_done_task, vtfs_nvqs;
 unsigned vtfs_inflight;
 bool vtfs_stopping, vtfs_need_reinit, vtfs_resetting, vtfs_submit_waiting;
 struct fuse_data *vtfs_data;
 void *vtfs_dev, *vtfs_done_tq, *vtfs_notify_tq;
 struct virtqueue *vtfs_notify_vq;
 int vtfs_notify_task;
 struct vtfs_vq *vtfs_vqs;
 struct requests vtfs_done_list;
};
static struct vtfs_softc *current;
static int locked, pending, late, scenario, clock_calls, completed, rearmed, resets, notes_freed, note_drains, sleeps, session_wakeups;
static struct vtfs_request request;
static struct vtfs_notification notification;
static void vtfs_vq_intr(void *);
static void vtfs_notify_free(struct vtfs_notification *n) {
 assert(n==&notification && resets==1);notes_freed++;
}
static void unlock(void) {
 assert(locked); locked = 0;
 /* A stop thread can acquire the lock immediately after this unlock. */
 if (scenario == 1 && current->vtfs_inflight == 0 &&
     !STAILQ_EMPTY(&current->vtfs_done_list) && !pending)
  late = 1;
}
#define VTFS_LOCK(sc) do { (void)(sc); assert(!locked); locked=1; } while (0)
#define VTFS_UNLOCK(sc) do { (void)(sc); unlock(); } while (0)
static struct vtfs_request *virtqueue_dequeue(struct virtqueue *q, uint32_t *len) {
 struct vtfs_request *r=q->ready; q->ready=NULL; *len=16; return r;
}
static int virtqueue_enable_intr(struct virtqueue *q) { (void)q; rearmed++; return 0; }
static void virtqueue_disable_intr(struct virtqueue *q) { (void)q; }
/* Softc lock, then session mutex: the order vtfs_submit() uses. */
static void mtx_lock(int *m) { assert(locked && *m==0);*m=1; }
static void mtx_unlock(int *m) { assert(*m==1);*m=0; }
static void wakeup(void *v) {
 if (v==current->vtfs_data) {
  assert(locked && current->vtfs_data->ms_mtx==1);session_wakeups++;
 }
}
static int taskqueue_enqueue(void *q, int *t) { (void)q; (void)t; pending=1; return 0; }
static void taskqueue_drain(void *q, int *t) {
 (void)q; assert(!locked);
 if(t==&current->vtfs_notify_task) note_drains++;
 if (pending) {
  while (!STAILQ_EMPTY(&current->vtfs_done_list)) {
   STAILQ_REMOVE_HEAD(&current->vtfs_done_list, vr_link); completed++;
  }
  pending=0;
 }
}
static sbintime_t sbinuptime(void) { return clock_calls++ == 0 ? 0 : 20000; }
/* One sleep to an absolute deadline; nothing completes, so it expires. */
static int msleep_sbt(void *a, int *b, int c, const char *d,
 sbintime_t e, sbintime_t f, int g) {
 (void)a;(void)b;(void)c;(void)d;(void)f;
 assert(locked && g==C_ABSOLUTE && e==VTFS_DRAIN_TIMEOUT_SEC*SBT_1S);
 sleeps++;assert(sleeps==1);return EWOULDBLOCK;
}
#define device_printf(...) ((void)0)
static void virtio_stop(void *dev) {
 (void)dev;resets++;
 /* Completion races with reset after the first taskqueue drain. */
 if (scenario == 2) {
  current->vtfs_vqs[0].vq_vq->ready=&request;
  vtfs_vq_intr(&current->vtfs_vqs[0]);
 }
}
static void *virtqueue_drain(struct virtqueue *q, int *last) {
 (void)last;
 struct vtfs_notification *note=q->posted;q->posted=NULL;return note;
}
static void vtfs_abort_request(struct vtfs_softc *sc,
 struct vtfs_request *r, bool dead) { (void)sc;(void)r;(void)dead; }
'''
MAIN = r'''
int main(int argc, char **argv) {
 struct virtqueue queue = {0};
 struct vtfs_softc sc = {0};
 struct vtfs_vq vq = {&sc, &queue};
 assert(argc == 2); scenario=argv[1][0]-'0'; current=&sc;
 sc.vtfs_vqs=&vq; sc.vtfs_nvqs=1; sc.vtfs_inflight=1;
 struct fuse_data session = {0};
 STAILQ_INIT(&sc.vtfs_done_list);
 sc.vtfs_data=&session;
 if (scenario == 4 || scenario == 5) {
  /* The worker waits in vtfs_submit() for descriptors. */
  sc.vtfs_submit_waiting=true;
  if (scenario == 4) queue.ready=&request;
  vtfs_vq_intr(&vq);
  if (session_wakeups != (scenario == 4)) {
   puts("descriptor wait not woken by exactly its completion"); return 1;
  }
  assert(!locked && session.ms_mtx==0);
  if (scenario == 4) taskqueue_drain(NULL, NULL);
  return 0;
 }
 if (scenario == 3) {
  sc.vtfs_inflight=0;sc.vtfs_notify_vq=&queue;queue.posted=&notification;
  sc.vtfs_notify_tq=&sc.vtfs_notify_task;
  vtfs_device_stop(&sc);
  assert(resets==1 && notes_freed==1 && note_drains==1 && sc.vtfs_need_reinit);
  assert(sc.vtfs_inflight==0 && !locked && queue.posted==NULL);
  return 0;
 }
 if (scenario == 1) {
  queue.ready=&request; vtfs_vq_intr(&vq);
  if (late) { puts("completion published after drain boundary"); return 1; }
  taskqueue_drain(NULL, NULL);
 } else {
  vtfs_device_stop(&sc);
  if (rearmed) { puts("interrupt rearmed during reset"); return 1; }
  if (sleeps != 1) { puts("drain did not sleep once to its deadline"); return 1; }
  if (pending || !STAILQ_EMPTY(&sc.vtfs_done_list)) {
   puts("reset returned with completion work pending"); return 1;
  }
 }
 assert(!locked && sc.vtfs_inflight == 0 && completed == 1);
 return 0;
}
'''


class Lifecycle(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        source = SOURCE.read_text()
        cfile = Path(cls.tmp.name) / 'lifecycle.c'
        cls.exe = Path(cls.tmp.name) / 'lifecycle'
        cfile.write_text(PRELUDE + '\n' + function(source, 'vtfs_vq_intr') +
                         '\n' + function(source, 'vtfs_device_stop') + MAIN)
        subprocess.run([os.environ.get('CC', 'cc'), '-std=c11', '-Wall',
                        '-Wextra', '-Werror', str(cfile), '-o', str(cls.exe)],
                       check=True, capture_output=True, text=True)

    def run_schedule(self, schedule):
        result = subprocess.run([str(self.exe), str(schedule)],
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_completion_published_before_idle(self):
        self.run_schedule(1)

    def test_reset_drains_racing_completion(self):
        self.run_schedule(2)

    def test_completion_wakes_descriptor_wait(self):
        self.run_schedule(4)

    def test_no_completion_no_descriptor_wakeup(self):
        self.run_schedule(5)

    def test_posted_notifications_with_no_requests(self):
        self.run_schedule(3)



SUBMIT_PRELUDE = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <errno.h>
#define M_VTFS 0
#define M_WAITOK 0
#define M_ZERO 0
#define hz 100
#define malloc(n, t, f) calloc(1, (n))
#define KASSERT(v, msg) assert(v)
#define device_printf(...) ((void)0)
struct fuse_data { int ms_mtx; bool dead; };
struct fuse_ticket;
struct fuse_ticket {
 struct fuse_data *tk_data;
 struct { void *base; size_t len; } tk_ms_fiov;
};
struct vtfs_request {
 struct fuse_ticket *vr_tick;
 bool vr_expects_reply;
 size_t vr_reply_cap;
 void *vr_reply;
};
struct virtqueue { struct vtfs_request *request; };
struct sglist { int sg_nseg; };
struct vtfs_softc {
 int vtfs_mtx;
 bool vtfs_stopping, vtfs_worker_stop, vtfs_submit_waiting;
 unsigned vtfs_inflight;
 struct sglist *vtfs_sg;
};
static struct virtqueue queue;
static struct fuse_data data;
static struct vtfs_softc *current;
static int locked, scenario, waits, aborted, notified;
#define VTFS_LOCK(sc) do { (void)(sc); assert(!locked); locked=1; } while(0)
#define VTFS_UNLOCK(sc) do { (void)(sc); assert(locked); locked=0; } while(0)
static void __attribute__((unused)) mtx_lock(int *m) { assert(*m == 0); *m=1; }
static void __attribute__((unused)) mtx_unlock(int *m) { assert(*m == 1); *m=0; }
static bool __attribute__((unused)) fdata_get_dead(struct fuse_data *d) { assert(d->ms_mtx == 1); return d->dead; }
static int fticket_opcode(struct fuse_ticket *t) { (void)t; return 1; }
static bool vtfs_op_expects_reply(int op) { (void)op; return true; }
static size_t vtfs_reply_cap(struct vtfs_softc *s, struct fuse_ticket *t) {
 (void)s;(void)t;return 64;
}
static struct virtqueue *vtfs_select_vq(struct vtfs_softc *s, struct fuse_ticket *t) {
 (void)s;(void)t;return &queue;
}
static void vtfs_abort_request(struct vtfs_softc *s, struct vtfs_request *r, bool dead) {
 (void)s;assert(!locked && dead);aborted++;free(r->vr_reply);free(r);
}
static void sglist_reset(struct sglist *sg) { sg->sg_nseg=0; }
static int sglist_append(struct sglist *sg, void *p, size_t len) {
 (void)p;(void)len;sg->sg_nseg++;return 0;
}
#define sglist_append_boundary sglist_append
static int virtqueue_enqueue(struct virtqueue *q, struct vtfs_request *r,
 struct sglist *sg, int rd, int wr) {
 (void)sg;assert(locked && rd == 1 && wr == 1);
 if (scenario == 6) {
  /* The session dies between the full ring and the sleep. */
  data.dead=true;return ENOSPC;
 }
 if (scenario == 1 || scenario == 3 || scenario == 4 ||
     (scenario == 2 && waits == 0) || (scenario == 5 && waits < 2))
  return ENOSPC;
 q->request=r;return 0;
}
static void virtqueue_notify(struct virtqueue *q) { assert(q->request);notified++; }
/*
 * The descriptor wait: on the session channel, with the session mutex and
 * not the softc lock, untimed.  Death and a completion are what end it.
 */
static int msleep(void *chan, int *mtx, int pri, const char *wmesg, int timo) {
 (void)pri;(void)wmesg;
 assert(chan == &data && mtx == &data.ms_mtx && *mtx == 1);
 assert(!locked && timo == 0 && current->vtfs_submit_waiting);
 waits++;assert(waits <= 3);
 if (scenario == 1) data.dead=true;
 if (scenario == 4) current->vtfs_worker_stop=true;
 return 0;
}
"""
SUBMIT_MAIN = r"""
int main(int argc, char **argv) {
 struct sglist sg = {0}; struct vtfs_softc sc = {0};
 struct fuse_ticket tick = {0};
 assert(argc == 2);scenario=argv[1][0]-'0';current=&sc;
 sc.vtfs_sg=&sg;tick.tk_data=&data;
 if (scenario == 3) data.dead=true;
 vtfs_submit(&sc, &tick);
 assert(!locked && data.ms_mtx == 0 && !sc.vtfs_submit_waiting);
 if (scenario == 2 || scenario == 5) {
  assert(aborted == 0 && sc.vtfs_inflight == 1 && notified == 1);
  assert(waits == (scenario == 2 ? 1 : 2));
  free(queue.request->vr_reply);free(queue.request);
 } else {
  assert(aborted == 1 && sc.vtfs_inflight == 0 && notified == 0);
  assert(waits == (scenario == 3 || scenario == 6 ? 0 : 1));
 }
 return 0;
}
"""


class Submission(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cfile = Path(cls.tmp.name) / 'submit.c'
        cls.exe = Path(cls.tmp.name) / 'submit'
        cfile.write_text(SUBMIT_PRELUDE + function(SOURCE.read_text(),
                                                 'vtfs_submit') + SUBMIT_MAIN)
        subprocess.run([os.environ.get('CC', 'cc'), '-std=c11', '-Wall',
                        '-Wextra', '-Werror', str(cfile), '-o', str(cls.exe)],
                       check=True, capture_output=True, text=True)

    def run_schedule(self, schedule):
        result = subprocess.run([str(self.exe), str(schedule)],
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_dead_while_full(self):
        self.run_schedule(1)

    def test_live_completion_retries(self):
        self.run_schedule(2)

    def test_already_dead(self):
        self.run_schedule(3)

    def test_worker_stop_while_full(self):
        self.run_schedule(4)

    def test_live_wakeups_until_room(self):
        self.run_schedule(5)

    def test_dead_before_sleep(self):
        self.run_schedule(6)


REPLY_PRELUDE = r"""
#include <sys/param.h>
#include <sys/queue.h>
#include <sys/uio.h>
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <compat/linux/linux_errno.h>
#include <compat/linux/linux_errno.inc>
struct uio { struct iovec *uio_iov; int uio_iovcnt, uio_offset, uio_resid, uio_segflg, uio_rw; void *uio_td; };
struct fuse_out_header { uint32_t len; int32_t error; uint64_t unique; };
struct fuse_ticket;
TAILQ_HEAD(answers, fuse_ticket);
struct fuse_data { int aw_mtx; struct answers aw_head; };
struct fuse_ticket {
 struct fuse_data *tk_data;
 uint64_t tk_unique, irq_unique;
 TAILQ_ENTRY(fuse_ticket) tk_aw_link;
 struct fuse_out_header tk_aw_ohead;
 int (*tk_aw_handler)(struct fuse_ticket *, struct uio *);
};
struct vtfs_request {
 struct fuse_ticket *vr_tick;
 uint32_t vr_len;
 size_t vr_reply_cap;
 void *vr_reply;
 bool vr_expects_reply;
};
struct vtfs_softc { void *vtfs_dev; };
static int drops, calls;
#define curthread NULL
#define device_printf(dev, ...) ((void)(dev))
#define fuse_lck_mtx_lock(x) ((void)(x))
#define fuse_lck_mtx_unlock(x) ((void)(x))
#define free(p, type) free(p)
static void fdata_set_dead(struct fuse_data *d) { (void)d; abort(); }
static void fuse_aw_remove(struct fuse_ticket *t) {
 TAILQ_REMOVE(&t->tk_data->aw_head, t, tk_aw_link);
}
static void fuse_ticket_drop(struct fuse_ticket *t) { (void)t; drops++; }
static int reply(struct fuse_ticket *t, struct uio *u) {
 (void)t; assert(u->uio_resid == 0); calls++; return 0;
}
"""
REPLY_MAIN = r"""
int main(int argc, char **argv) {
 assert(argc == 3);
 struct fuse_data data = {0};
 struct vtfs_softc sc = {0};
 struct fuse_ticket tick = {.tk_data=&data, .tk_unique=42, .tk_aw_handler=reply};
 struct vtfs_request *req = calloc(1, sizeof(*req));
 struct fuse_out_header *head = calloc(1, sizeof(*head));
 head->len=sizeof(*head); head->unique=42; head->error=strtol(argv[1], NULL, 10);
 req->vr_tick=&tick; req->vr_len=sizeof(*head); req->vr_reply_cap=sizeof(*head);
 req->vr_reply=head; req->vr_expects_reply=true;
 TAILQ_INIT(&data.aw_head); TAILQ_INSERT_TAIL(&data.aw_head, &tick, tk_aw_link);
 vtfs_deliver(&sc, req);
 assert(tick.tk_aw_ohead.error == strtol(argv[2], NULL, 10));
 assert(calls == 1 && drops == 2 && TAILQ_EMPTY(&data.aw_head));
 return 0;
}
"""


class ReplyErrors(unittest.TestCase):
    """Execute the actual reply-delivery function with Linux wire errnos."""
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cfile = Path(cls.tmp.name) / 'reply.c'
        cls.exe = Path(cls.tmp.name) / 'reply'
        cfile.write_text(REPLY_PRELUDE + function(SOURCE.read_text(),
                                                 'vtfs_deliver') + REPLY_MAIN)
        result = subprocess.run([os.environ.get('CC', 'cc'), '-std=c11',
                                 '-Wall', '-Wextra', '-Werror',
                                 '-Wno-unused-const-variable',
                                 '-fsanitize=undefined', '-fno-sanitize-recover=all',
                                 '-I', str(ROOT / 'sys'), str(cfile),
                                 '-o', str(cls.exe)], capture_output=True, text=True)
        if result.returncode:
            raise RuntimeError(result.stdout + result.stderr)

    def test_linux_errors(self):
        # Expected FreeBSD errno values, deliberately different from Linux.
        for wire, native in [(0, 0), (-2, 2), (-11, 35), (-38, 78), (-39, 66),
                             (-95, 45), (-36, 63), (-133, 22),
                             (1, 5), (-134, 5), (-2147483648, 5)]:
            with self.subTest(wire=wire):
                result = subprocess.run([str(self.exe), str(wire), str(native)],
                                        capture_output=True, text=True, timeout=10,
                                        cwd=self.tmp.name)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == '__main__':
    unittest.main()
