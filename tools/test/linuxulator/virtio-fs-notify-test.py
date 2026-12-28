#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
"""Run real notification transport functions with bounded queue/VFS doubles.

This verifies message framing and buffer ownership, not a real DMA backend.
"""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]
SOURCE = ROOT / 'sys/dev/virtio/fs/virtio_fs.c'


def function(source, name, result='void'):
    start = source.index('\n' + name + '(')
    end = source.index('\n}', start) + 2
    return 'static ' + result + source[start:end]


PRELUDE = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <sys/queue.h>
#include <sys/uio.h>
#include "fuse_kernel.h"
#define M_VTFS 0
#define M_WAITOK 0
#define M_ZERO 0
#define PAGE_SIZE 4096U
#define VTFS_NOTIFY_BUFFERS 8U
#define howmany(x,y) (((x)+(y)-1)/(y))
#define MIN(a,b) ((a)<(b)?(a):(b))
#define KASSERT(v,msg) assert(v)
#define device_printf(...) ((void)0)
#define UIO_SYSSPACE 1
#define UIO_WRITE 1
#define curthread NULL
struct uio {
 struct iovec *uio_iov;
 int uio_iovcnt, uio_segflg, uio_rw;
 size_t uio_resid;
 void *uio_td;
};
struct sglist { int sg_nseg; };
struct vtfs_notification {
 STAILQ_ENTRY(vtfs_notification) vn_link;
 void *vn_buffer;
 struct sglist *vn_sg;
 uint32_t vn_len;
};
STAILQ_HEAD(notes, vtfs_notification);
struct fuse_data { bool dead; };
struct virtqueue {
 struct vtfs_notification *posted[8], *ready; unsigned count;
};
struct vtfs_request { int unused; };
struct vtfs_softc;
struct vtfs_vq { struct vtfs_softc *vq_sc; struct virtqueue *vq_vq; };
#ifndef __FreeBSD__
typedef long long sbintime_t;
#endif
#define SBT_1S 1000LL
#define VTFS_DRAIN_TIMEOUT_SEC 10
#define C_ABSOLUTE 1
struct vtfs_softc {
 struct virtqueue *vtfs_notify_vq;
 struct notes vtfs_notify_done;
 struct fuse_data *vtfs_data;
 uint32_t vtfs_notify_size;
 bool vtfs_stopping, vtfs_resetting, vtfs_need_reinit;
 unsigned vtfs_inflight;
 int vtfs_mtx, vtfs_nvqs, vtfs_done_task, vtfs_notify_task;
 void *vtfs_dev, *vtfs_done_tq, *vtfs_notify_tq;
 struct vtfs_vq *vtfs_vqs;
};
static struct vtfs_softc *current;
static int locked, scenario, live_allocations, frees, dispatched_calls, kicks, attempts, kills;
static void *alloc(size_t n) { void *p=calloc(1,n);assert(p);live_allocations++;return p; }
static void release(void *p) { assert(p);live_allocations--;free(p); }
#define malloc(n,t,f) alloc(n)
#define free(p,t) release(p)
#define VTFS_LOCK(sc) do { (void)(sc);assert(!locked);locked=1; } while(0)
#define VTFS_UNLOCK(sc) do { (void)(sc);assert(locked);locked=0; } while(0)
static struct sglist *sglist_alloc(unsigned n, int flags) {
 (void)n;(void)flags;return alloc(sizeof(struct sglist));
}
static void sglist_free(struct sglist *sg) { frees++;release(sg); }
static int sglist_append(struct sglist *sg, void *p, size_t n) {
 (void)p;sg->sg_nseg=howmany(n,PAGE_SIZE)+1;return 0;
}
static unsigned virtqueue_size(struct virtqueue *q) { (void)q;return scenario==18 ? 1 : 256; }
static int virtqueue_enqueue(struct virtqueue *q, struct vtfs_notification *n,
 struct sglist *sg, int rd, int wr) {
 assert(locked && rd==0 && wr==sg->sg_nseg);attempts++;
 if (scenario==10 || (scenario==17 && attempts==3)) return ENOSPC;
 assert(q->count<8);q->posted[q->count++]=n;return 0;
}
static void virtqueue_notify(struct virtqueue *q) { (void)q;assert(locked);kicks++; }
static void fdata_set_dead(struct fuse_data *data) { assert(!locked);data->dead=true;kills++; }
static bool fdata_get_dead(struct fuse_data *data) { return data->dead; }
static int fdata_notify(struct fuse_data *data, int code, struct uio *u) {
 assert(!locked && data==current->vtfs_data);
 assert(code==(scenario==13?FUSE_NOTIFY_INVAL_ENTRY:
  scenario==14?FUSE_NOTIFY_STORE:FUSE_NOTIFY_INVAL_INODE));
 assert(u->uio_iovcnt==1);
 assert(u->uio_resid==(scenario==13?sizeof(struct fuse_notify_inval_entry_out)+3:
  scenario==14?sizeof(struct fuse_notify_store_out)+4:sizeof(struct fuse_notify_inval_inode_out)));
 assert(u->uio_segflg==UIO_SYSSPACE && u->uio_rw==UIO_WRITE);
 dispatched_calls++;
 if (scenario==9 || scenario==23) current->vtfs_stopping=true;
 if (scenario==3 || scenario==4) return ENOENT;
 /* 24: the session is ending (already dead); 25: not mounted yet. */
 if (scenario==24 || scenario==25) return ENODEV;
 if (scenario==11) return EINVAL;
 return 0;
}
static unsigned resets, rearmed, queued_tasks, drained_tasks;
static bool note_task_pending;
static void vtfs_notify_intr(void *);
static void vtfs_notify_task(void *, int);
static void *virtqueue_dequeue(struct virtqueue *q, uint32_t *len) {
 struct vtfs_notification *n=q->ready;
 assert(locked); q->ready=NULL;
 if(n) *len=n->vn_len;
 return n;
}
static int virtqueue_enable_intr(struct virtqueue *q) {
 (void)q;assert(locked);rearmed++;return 0;
}
static void virtqueue_disable_intr(struct virtqueue *q) { (void)q; }
static int taskqueue_enqueue(void *q, int *task) {
 assert(locked && q==current->vtfs_notify_tq && task==&current->vtfs_notify_task);
 queued_tasks++;note_task_pending=true;return 0;
}
static void taskqueue_drain(void *q, int *task) {
 (void)q;assert(!locked);
 if(task!=&current->vtfs_notify_task) return;
 assert(current->vtfs_data!=NULL);drained_tasks++;
 if(note_task_pending) { note_task_pending=false;vtfs_notify_task(current,0); }
}
static sbintime_t sbinuptime(void) { return 0; }
static int msleep_sbt(void *a, int *b, int c, const char *d,
 sbintime_t e, sbintime_t f, int g) {
 (void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g;abort();
}
static void virtio_stop(void *dev) {
 (void)dev;assert(!locked && current->vtfs_resetting);resets++;
 if(scenario==21) {
  struct virtqueue *q=current->vtfs_notify_vq;
  assert(q->count==1);q->ready=q->posted[--q->count];
  vtfs_notify_intr(&current->vtfs_vqs[0]);
 }
}
static void *virtqueue_drain(struct virtqueue *q, int *last) {
 (void)last;assert(locked && resets>0);
 return q->count ? q->posted[--q->count] : NULL;
}
static void vtfs_abort_request(struct vtfs_softc *sc,
 struct vtfs_request *req, bool dead) { (void)sc;(void)req;(void)dead;abort(); }

'''
MAIN = r'''
int main(int argc, char **argv) {
 struct virtqueue queue={0};struct fuse_data data={0};struct vtfs_softc sc={0};
 struct vtfs_vq vq={&sc,&queue};
 struct vtfs_notification *note;struct fuse_out_header *header;
 unsigned i;int error;
 assert(argc==2);scenario=atoi(argv[1]);current=&sc;
 sc.vtfs_notify_vq=&queue;sc.vtfs_data=&data;sc.vtfs_notify_size=65536;
 STAILQ_INIT(&sc.vtfs_notify_done);
 if (scenario>=16 && scenario<20) {
  if (scenario==19) sc.vtfs_notify_vq=NULL;
  error=vtfs_notify_start(&sc);
  assert(error==((scenario==17)?ENOSPC:(scenario==18)?EMSGSIZE:0));
  assert(queue.count==((scenario==16)?8:(scenario==17)?2:0));
  assert(kicks==(int)queue.count && !locked);
  for(i=0;i<queue.count;i++) vtfs_notify_free(queue.posted[i]);
  assert(live_allocations==0);return 0;
 }
 note=alloc(sizeof(*note));note->vn_buffer=alloc(sc.vtfs_notify_size);
 note->vn_sg=sglist_alloc(2,0);note->vn_sg->sg_nseg=2;
 note->vn_len=sizeof(*header)+sizeof(struct fuse_notify_inval_inode_out);
 header=note->vn_buffer;header->error=FUSE_NOTIFY_INVAL_INODE;
 if(scenario==13) {
  header->error=FUSE_NOTIFY_INVAL_ENTRY;
  note->vn_len=sizeof(*header)+sizeof(struct fuse_notify_inval_entry_out)+3;
 }
 if(scenario==14) {
  header->error=FUSE_NOTIFY_STORE;
  note->vn_len=sizeof(*header)+sizeof(struct fuse_notify_store_out)+4;
 }
 header->len=note->vn_len;
 if(scenario==2) note->vn_len=sizeof(*header)-1;
 if(scenario==5) note->vn_len=sc.vtfs_notify_size+1;
 if(scenario==6) header->unique=99;
 if(scenario==7) header->error=FUSE_NOTIFY_POLL;
 if(scenario==8) sc.vtfs_stopping=true;
 if(scenario==12) header->len--;
 if(scenario>=20 && scenario<24) {
  sc.vtfs_vqs=&vq;sc.vtfs_nvqs=1;sc.vtfs_notify_tq=&sc.vtfs_notify_task;
  if(scenario==21) queue.posted[queue.count++]=note;
  else { queue.ready=note;vtfs_notify_intr(&vq); }
  if(scenario==22 || scenario==23)
   taskqueue_drain(sc.vtfs_notify_tq,&sc.vtfs_notify_task);
  vtfs_device_stop(&sc);
  assert(!locked && resets==1 && sc.vtfs_need_reinit && !data.dead);
  assert(!note_task_pending && STAILQ_EMPTY(&sc.vtfs_notify_done));
  assert(queue.count==0 && queue.ready==NULL && live_allocations==0 && frees==1);
  assert(queued_tasks==1 && drained_tasks==((scenario==22 || scenario==23)?2U:1U));
  assert(dispatched_calls==((scenario==22 || scenario==23)?1:0));
  assert(kicks==(scenario==22?1:0));
  assert(rearmed==(scenario==21?0U:1U));
  /* A fresh queue/session must allocate its own pool after reinitialization. */
  memset(&sc,0,sizeof(sc));sc.vtfs_notify_vq=&queue;sc.vtfs_data=&data;
  sc.vtfs_notify_size=65536;STAILQ_INIT(&sc.vtfs_notify_done);
  assert(vtfs_notify_start(&sc)==0 && queue.count==8);
  for(i=0;i<queue.count;i++) vtfs_notify_free(queue.posted[i]);
  assert(live_allocations==0 && frees==9);return 0;
 }
 if(scenario==24) data.dead=true;
 STAILQ_INSERT_TAIL(&sc.vtfs_notify_done,note,vn_link);
 vtfs_notify_task(&sc,0);
 assert(!locked && STAILQ_EMPTY(&sc.vtfs_notify_done));
 /* ENOENT (a missing target, or an unmount in progress: 3, 4) is harmless. */
 assert(data.dead==(scenario!=1 && scenario!=3 && scenario!=4 && scenario!=8 && scenario!=9 && scenario!=13 && scenario!=14));
 /* ENODEV from a session already dead is dropped without a second kill. */
 assert(kills==(scenario==24?0:data.dead?1:0));
 assert(queue.count==((scenario==1 || scenario==3 || scenario==4 || scenario==13 || scenario==14)?1:0));
 assert(dispatched_calls==((scenario==1 || scenario==3 || scenario==4 || scenario==24 || scenario==25 ||
  scenario==9 || scenario==10 || scenario==11 || scenario==13 || scenario==14)?1:0));
 for(i=0;i<queue.count;i++) vtfs_notify_free(queue.posted[i]);
 assert(live_allocations==0 && frees==1);return 0;
}
'''


class Notifications(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        source = SOURCE.read_text()
        cfile = Path(cls.tmp.name) / 'notify.c'
        cls.exe = Path(cls.tmp.name) / 'notify'
        cfile.write_text(PRELUDE + function(source, 'vtfs_notify_free') +
                         function(source, 'vtfs_notify_start', 'int') +
                         function(source, 'vtfs_notify_header', 'int') +
                         function(source, 'vtfs_notify_task') +
                         function(source, 'vtfs_notify_intr') +
                         function(source, 'vtfs_device_stop') + MAIN)
        result = subprocess.run([os.environ.get('CC', 'cc'), '-std=c11', '-Wall',
                                 '-Wextra', '-Werror', '-I', str(ROOT/'sys/fs/fuse'),
                                 str(cfile), '-o', str(cls.exe)],
                                capture_output=True, text=True)
        if result.returncode:
            raise RuntimeError(result.stderr)

    def run_case(self, case):
        result = subprocess.run([str(self.exe), str(case)], timeout=10,
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


CASES = {
    'valid_recycled': 1, 'short_header': 2, 'missing_cache_target': 3,
    'unmount_refusal': 4, 'oversized_used_length': 5, 'nonzero_unique': 6,
    'unsupported_opcode': 7, 'stopped_session': 8, 'stop_during_dispatch': 9,
    'recycle_failure': 10, 'body_validation_failure': 11, 'length_mismatch': 12,
    'entry_delivery': 13, 'store_delivery': 14,
    'bounded_pool': 16, 'partial_pool_failure': 17, 'too_small_ring': 18,
    'feature_off': 19,
    'interrupt_before_stop': 20, 'interrupt_during_reset': 21,
    'recycled_buffer_stop': 22, 'dispatch_races_stop': 23,
    'enodev_while_ending': 24, 'enodev_before_mount': 25,
}
for name, case in CASES.items():
    setattr(Notifications, 'test_' + name, lambda self, c=case: self.run_case(c))



LAYOUT_PRELUDE = r"""
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include "fuse_kernel.h"
#include "dev/virtio/fs/virtio_fs.h"
#define VTFS_MAX_REQUEST_QUEUES 64U
#define VTFS_NOTIFY_MAX_SIZE (64U*1024U)
#define PAGE_SIZE 4096U
#define howmany(x,y) (((x)+(y)-1)/(y))
#define M_VTFS 0
#define M_NOWAIT 0
#define M_ZERO 0
#define malloc(n,t,f) calloc(1,(n))
#define free(p,t) free(p)
#define device_printf(...) ((void)0)
typedef int device_t;
struct virtqueue { int id; };
struct vtfs_softc;
struct vtfs_vq { struct vtfs_softc *vq_sc; int vq_id; struct virtqueue *vq_vq; };
struct vtfs_softc {
 device_t vtfs_dev;
 char vtfs_tag[VIRTIO_FS_TAG_SIZE+1];uint16_t vtfs_tag_len;
 uint32_t vtfs_num_request_queues, vtfs_notify_size;
 uint64_t vtfs_features;
 int vtfs_request_base, vtfs_nvqs, vtfs_max_segs;
 struct vtfs_vq *vtfs_vqs;
 struct virtqueue *vtfs_hiprio_vq, *vtfs_notify_vq, **vtfs_req_vq;
};
struct vq_alloc_info {
 int segments; void (*callback)(void *);void *arg;struct virtqueue **store;
};
static struct virtio_fs_config config;
static struct virtqueue queues[66];
static int notify_reads, scenario;
static void vtfs_vq_intr(void *arg) { (void)arg; }
static void vtfs_notify_intr(void *arg) { (void)arg; }
#define VQ_ALLOC_INFO_INIT(info,n,cb,context,out,...) do { \
 (info)->segments=(n);(info)->callback=(cb);(info)->arg=(context);(info)->store=(out); \
} while(0)
static void virtio_read_device_config_array(device_t d, size_t off,
 void *buffer, int unit, size_t count) {
 (void)d;assert(off==0 && unit==1 && count==VIRTIO_FS_TAG_SIZE);
 memcpy(buffer,config.tag,count);
}
static uint32_t virtio_read_dev_config_4(device_t d, size_t off) {
 (void)d;
 if(off==offsetof(struct virtio_fs_config,num_request_queues)) return config.num_request_queues;
 assert(off==offsetof(struct virtio_fs_config,notify_buf_size));notify_reads++;
 return config.notify_buf_size;
}
static int virtio_alloc_virtqueues(device_t d, int n, struct vq_alloc_info *info) {
 (void)d;
 if(scenario==10) return ENOMEM;
 for(int i=0;i<n;i++) {
  struct vtfs_vq *context=info[i].arg;
  assert(context->vq_id==i && info[i].store);
  assert(info[i].callback==((scenario!=1 && i==1)?vtfs_notify_intr:vtfs_vq_intr));
  assert(info[i].segments==((scenario!=1 && i==1)?17:32));
  queues[i].id=i;*info[i].store=&queues[i];
 }
 return 0;
}
"""
LAYOUT_MAIN = r"""
int main(int argc, char **argv) {
 struct vtfs_softc sc={0};struct vtfs_vq vqs[66]={0};
 struct virtqueue *requests[64]={0};int error;
 assert(argc==2);scenario=atoi(argv[1]);
 memcpy(config.tag,"share",5);config.num_request_queues=2;config.notify_buf_size=65536;
 sc.vtfs_features=scenario==1?0:VIRTIO_FS_F_NOTIFICATION;
 if(scenario==3) config.num_request_queues=0;
 if(scenario==4) config.num_request_queues=100;
 if(scenario==5) config.notify_buf_size=0;
 if(scenario==6) config.notify_buf_size=sizeof(struct fuse_out_header)-1;
 if(scenario==7) config.notify_buf_size=65537;
 if(scenario==8) config.tag[0]=0;
 if(scenario==9) config.tag[10]='x';
 error=vtfs_read_config(&sc);
 if(scenario==3 || (scenario>=5 && scenario<=9)) { assert(error==EINVAL);return 0; }
 assert(error==0 && sc.vtfs_tag_len==5 && strcmp(sc.vtfs_tag,"share")==0);
 assert(sc.vtfs_request_base==(scenario==1?1:2));
 assert(notify_reads==(scenario==1?0:1));
 assert(sc.vtfs_num_request_queues==(scenario==4?64:2));
 sc.vtfs_nvqs=sc.vtfs_request_base+sc.vtfs_num_request_queues;
 sc.vtfs_vqs=vqs;sc.vtfs_req_vq=requests;sc.vtfs_max_segs=32;
 error=vtfs_alloc_virtqueues(&sc);
 if(scenario==10) { assert(error==ENOMEM);return 0; }
 assert(error==0 && sc.vtfs_hiprio_vq==&queues[0]);
 assert(sc.vtfs_notify_vq==(scenario==1?NULL:&queues[1]));
 for(unsigned i=0;i<sc.vtfs_num_request_queues;i++)
  assert(requests[i]==&queues[sc.vtfs_request_base+i]);
 for(int i=0;i<sc.vtfs_nvqs;i++) assert(vqs[i].vq_vq==&queues[i]);
 return 0;
}
"""


class QueueLayout(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        source = SOURCE.read_text()
        cfile = Path(cls.tmp.name)/'layout.c'
        cls.exe = Path(cls.tmp.name)/'layout'
        cfile.write_text(LAYOUT_PRELUDE + function(source, 'vtfs_read_config', 'int') +
                         function(source, 'vtfs_alloc_virtqueues', 'int') + LAYOUT_MAIN)
        result = subprocess.run([os.environ.get('CC', 'cc'), '-std=c11', '-Wall',
                                 '-Wextra', '-Werror', '-I', str(ROOT/'sys/fs/fuse'),
                                 '-I', str(ROOT/'sys'), str(cfile), '-o', str(cls.exe)],
                                capture_output=True, text=True)
        if result.returncode:
            raise RuntimeError(result.stderr)

    def run_case(self, case):
        result = subprocess.run([str(self.exe), str(case)], timeout=10,
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


for name, case in {
    'notifications_off':1, 'notifications_on':2, 'no_request_queues':3,
    'bounded_request_queues':4, 'zero_buffer':5, 'short_buffer':6,
    'oversized_buffer':7, 'empty_tag':8, 'embedded_nul_tag':9,
    'allocation_failure':10,
}.items():
    setattr(QueueLayout, 'test_'+name, lambda self, c=case:self.run_case(c))



# Exercise the actual open/worker/destructor sequence. Completion draining is
# a deterministic double: a notification has captured data before teardown,
# and releases it only inside device_stop. Separate tests above execute the
# actual stop/task functions; this fixture is not a DMA or scheduler test.
WORKER_PRELUDE = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdlib.h>
#include <errno.h>
#ifndef __unused
#define __unused __attribute__((unused))
#endif
#define FSESS_LINUX_ABI 1
static int printed;
#define device_printf(...) ((void)printed++)
struct vtfs_softc;
struct cdev { struct vtfs_softc *si_drv1; };
struct thread { void *td_ucred; };
struct fuse_data { int ref, dataflags, ms_mtx; bool dead; void *mp; struct cdev *fdev; };
struct fuse_ticket { int unused; };
struct vtfs_softc {
 struct fuse_data *vtfs_data;
 bool vtfs_busy, vtfs_detaching, vtfs_stopping, vtfs_worker_exited;
 void *vtfs_worker_td, *vtfs_dev;
};
static struct fuse_data session;
static struct vtfs_softc *current;
static bool sc_locked, fuse_locked, captured, stop_done, tickets_done;
static int scenario, releases, destroyed, resumed, buffers, tickets;
#define VTFS_LOCK(sc) do { (void)(sc); assert(!sc_locked); sc_locked=true; } while(0)
#define VTFS_UNLOCK(sc) do { (void)(sc); assert(sc_locked); sc_locked=false; } while(0)
#define FUSE_LOCK() do { assert(!fuse_locked); fuse_locked=true; } while(0)
#define FUSE_UNLOCK() do { assert(fuse_locked); fuse_locked=false; } while(0)
static void vtfs_worker(void *);
static void vtfs_dev_dtor(void *);
static int vtfs_device_start(struct vtfs_softc *sc) { assert(sc->vtfs_busy);return 0; }
static struct fuse_data *fdata_alloc(struct cdev *dev,void *cred) {
 (void)cred;session.ref=1;session.fdev=dev;return &session;
}
static int devfs_set_cdevpriv(void *data,void (*dtor)(void *)) {
 assert(data==&session && session.ref==2 && dtor==vtfs_dev_dtor);return 0;
}
static int device_get_unit(void *dev) { (void)dev;return 0; }
static int kthread_add(void (*worker)(void *),void *arg,void *proc,
 void **thread,int flags,int pages,const char *name,int unit) {
 (void)proc;(void)thread;(void)flags;(void)pages;(void)name;(void)unit;
 assert(worker==vtfs_worker && arg==current);
 assert(current->vtfs_data==&session && session.ref==2);return 0;
}
static void fdata_set_dead(struct fuse_data *data) { assert(!destroyed);data->dead=true; }
static bool fdata_get_dead(struct fuse_data *data) { assert(!destroyed);return data->dead; }
static void fdata_trydestroy(struct fuse_data *data) {
 assert(fuse_locked && data==&session && !destroyed && data->ref>0);
 releases++;
 if (--data->ref==0) {
  assert(stop_done && tickets_done && !captured && buffers==0 && tickets==0);
  assert(current->vtfs_data==NULL && !current->vtfs_busy && current->vtfs_worker_exited);
  destroyed++;
 }
}
static void mtx_lock(int *m) { (void)m; }
static void mtx_unlock(int *m) { (void)m; }
static void fuse_lck_mtx_lock(int m) { (void)m; }
static void fuse_lck_mtx_unlock(int m) { (void)m; }
static void wakeup(void *p) { (void)p; }
static void msleep(void *p,int *m,int pri,const char *name,int timeout) {
 (void)p;(void)m;(void)pri;(void)name;(void)timeout;abort();
}
static struct fuse_ticket *fuse_ms_pop(struct fuse_data *data) { (void)data;abort(); }
static void vtfs_submit(struct vtfs_softc *sc,struct fuse_ticket *tick) {
 (void)sc;(void)tick;abort();
}
static int vtfs_notify_start(struct vtfs_softc *sc) {
 assert(sc->vtfs_data==&session && !destroyed);
 return scenario==2 ? EIO:0;
}
static void vtfs_device_stop(struct vtfs_softc *sc) {
 assert(!sc_locked && sc->vtfs_busy && sc->vtfs_data==&session && !destroyed);
 assert(session.ref==(scenario==2?2:1));
 sc->vtfs_stopping=true;
 if (captured) {
  /* Resume the notification with the session pointer captured earlier. */
  assert(session.dead && !destroyed && session.ref==1);
  resumed++;captured=false;
 }
 buffers=0;stop_done=true;
}
static void vtfs_session_drain(struct fuse_data *data) {
 assert(data==&session && !destroyed && stop_done && !captured);
 assert(current->vtfs_busy && current->vtfs_data==data);
 tickets=0;tickets_done=true;
}
static void kthread_exit(void) { assert(current->vtfs_worker_exited); }
'''
WORKER_MAIN = r'''
int main(int argc,char **argv) {
 assert(argc==2);scenario=atoi(argv[1]);assert(scenario>=1 && scenario<=3);
 struct vtfs_softc sc={0};struct cdev dev={&sc};struct thread td={0};current=&sc;
 assert(vtfs_dev_open(&dev,0,0,&td)==0);
 assert(session.ref==2 && session.dataflags==FSESS_LINUX_ABI && sc.vtfs_busy);
 buffers=8;tickets=2;
 if(scenario==1) {
  session.mp=&dev;session.ref++; /* mount reference */
  captured=true; /* notification captured data before unmount */
  vtfs_dev_dtor(&session);assert(session.ref==2 && !session.dead);
  FUSE_LOCK();fdata_trydestroy(&session);FUSE_UNLOCK(); /* unmount reference */
  fdata_set_dead(&session);
 } else if(scenario==3) {
  vtfs_dev_dtor(&session); /* descriptor closes before any mount */
  assert(session.ref==1 && session.dead);
 }
 int before=releases;
 vtfs_worker(&sc);
 assert(releases==before+1 && stop_done && tickets_done && sc.vtfs_worker_exited);
 assert(!sc.vtfs_busy && sc.vtfs_data==NULL && resumed==(scenario==1));
 if(scenario==2) {
  assert(session.ref==1 && !destroyed && session.dead);
  vtfs_dev_dtor(&session);
 }
 assert(session.ref==0 && destroyed==1 && !captured && buffers==0 && tickets==0);
 /* A failed vtfs_notify_start() is reported once. */
 assert(printed==(scenario==2));
 return 0;
}
'''


class WorkerReferences(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        source = SOURCE.read_text()
        cfile = Path(cls.tmp.name) / 'worker.c'
        cls.exe = Path(cls.tmp.name) / 'worker'
        cfile.write_text(WORKER_PRELUDE + function(source, 'vtfs_worker') +
                         function(source, 'vtfs_dev_open', 'int') +
                         function(source, 'vtfs_dev_dtor') + WORKER_MAIN)
        result = subprocess.run([os.environ.get('CC', 'cc'), '-std=c11', '-Wall',
                                 '-Wextra', '-Werror', str(cfile), '-o', str(cls.exe)],
                                capture_output=True, text=True)
        if result.returncode:
            raise RuntimeError(result.stderr)

    run_case = Notifications.run_case

for name, case in {'notification_reference_during_teardown':1,
                   'notification_start_failure':2,
                   'close_before_mount':3}.items():
    setattr(WorkerReferences, 'test_'+name, lambda self, c=case:self.run_case(c))

if __name__ == '__main__':
    unittest.main()
