#!/usr/local/bin/python3.12
"""Emit actual-source core fixture; does not compile or execute anything."""
from pathlib import Path
import hashlib,json,re,sys
r=Path(__file__).resolve().parent
srctop=r.parents[2]
src=srctop/'sys/kern'
h=(src/'sched_ule_group.h').read_text()
u=(src/'sched_ule.c').read_text()
def function(name):
    m=re.search(r'^static [^\n]+\n'+re.escape(name)+r'\(',h,re.M)
    assert m,name
    start=h.index('{',m.end()); depth=1; end=start+1
    while depth:
        depth += (h[end]=='{')-(h[end]=='}');end+=1
    return h[m.start():end]+'\n'
names=['ug_ordinary','ug_membership_cpu','ug_divide','ug_weight','ug_demand','ug_borrow_remove','ug_borrow_insert','ug_borrow_refresh','ug_borrow_first','ug_enqueue','ug_dequeue','ug_first',
'ug_place','ug_reweight','ug_normalize','ug_choose_group','ug_choose_thread','ug_dispatch_charge','ug_dispatch_finish',
'ug_dispatch_reset','ug_dispatch_start','ug_init_views','ug_movable','ug_init_ancestors','ug_contains','ug_estimated_weight',
'ug_balance_snapshot','ug_opportunity','ug_balance_candidate']
structs=h[h.index('#define UG_MAX_GROUPS'):h.index('static struct mtx ug_lock;')]
ts=u[u.index('struct td_sched {'):u.index('/* flags kept in ts_flags */')]
pre='''/* Generated from actual draft core; simulated kernel boundaries. */
#include <sys/types.h>
#include <sys/queue.h>
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define SCHED_JAIL_WEIGHTS 1
#define RQ_NQS 256
#define MAXCPU 2
#define PRI_TIMESHARE 3
#define PRI_MIN_IDLE 224
#define SRQ_BORROWING 1
#define SRQ_HOLDTD 2
#define TDA_SCHED 1
#define IPI_AST 1
#define SMP 1
#define KTR_POINT3(...) ((void)0)
#define SDT_PROBE3(...) ((void)0)
#define SDT_PROBE4(...) ((void)0)
#define TD_ON_RUNQ(t) ((t)->queued)
#define TDQ_CPU(c) (&fixture_tdq[c])
#define RQ_RT_POL_MIN 0
#define RQ_RT_POL_MAX 114
#define RQ_TS_POL_MIN 115
#define RQ_TS_POL_MAX 223
struct tdq { int tdq_id; unsigned tdq_ts_deq_off; u_char tdq_lowpri; };
#define PRI_BASE(x) (x)
#define TD_IS_RUNNING(t) ((t)->running)
#define TD_IS_IDLETHREAD(t) ((t)->idle)
#define td_get_sched(t) ((t)->sched)
#define KASSERT(c,m) assert(c)
#define MAX(a,b) ((a)>(b)?(a):(b))
#define nitems(a) (sizeof(a)/sizeof((a)[0]))
#define TDF_BORROWING 1
#define MA_OWNED 1
#define THREAD_LOCK_ASSERT(t,f) ((void)(t))
#define UG_LOCK() ((void)0)
#define UG_UNLOCK() ((void)0)
#define UG_ASSERT() assert(held)
#define THREAD_CAN_MIGRATE(t) (!(t)->pinned)
#define THREAD_CAN_SCHED(t,c) (((t)->mask & (1u<<(c)))!=0)
static int held=1;
static u_int mp_maxid=1;
struct prison;
struct ug_group;
struct thread;
'''
pre+=ts+'''
struct thread { struct td_sched *sched; unsigned td_rqindex,td_pri_class,td_priority,td_flags;
 uint64_t td_runtime; bool idle,pinned,running,queued; int td_oncpu; unsigned mask; };
'''+structs+'''
static struct ug_group *ug_root;
static struct ug_group *ug_slots[UG_MAX_GROUPS];
static struct ug_dispatch ug_dispatches[MAXCPU];
static struct ug_borrow_cpu ug_borrowed[MAXCPU];
static uint64_t ug_balance_sums[2][UG_MAX_GROUPS];
static void ug_place(struct ug_group *, int, bool);
'''
pre+='_Static_assert(sizeof(struct td_sched)<=20*sizeof(uint64_t), "thread0 scheduler storage");\n'

def ufunction(name):
 m=re.search(r'^static [^\n]+\n'+name+r'\(',u,re.M);a=u.index('{',m.end());i=a+1;d=1
 while d:d+=(u[i]=='{')-(u[i]=='}');i+=1
 return u[m.start():i]+'\n'
stubs=r'''
static struct tdq fixture_tdq[2];
static struct thread *curthread;
static int curcpu,ast_count,ipi_count,rem_count,add_count;
static void ast_sched_locked(struct thread*t,int a){(void)t;(void)a;ast_count++;}
static void ipi_cpu(int c,int a){(void)c;(void)a;ipi_count++;}
static void tdq_setlowpri(struct tdq*q,struct thread*t){q->tdq_lowpri=t->td_priority;}
static void sched_rem(struct thread*t){
 struct td_sched*ts=t->sched;int c=ug_membership_cpu(t);rem_count++;
 if(ts->ts_group_queued)ug_dequeue(ts,t,c);
 if(ts->ts_group_counted){ug_demand(ts->ts_group,c,false);ts->ts_group_counted=false;}
 t->queued=false;
}
static void sched_add(struct thread*t,int flags){
 struct td_sched*ts=t->sched;int c=ts->ts_cpu;(void)flags;add_count++;
 t->td_rqindex=t->td_priority;t->queued=true;
 if(ug_ordinary(t)){ug_enqueue(ts,t,c,false);ug_demand(ts->ts_group,c,true);ts->ts_group_counted=true;ts->ts_group_cpu=c;}
}
'''
gate=re.search(r'if \((.*?)\) \{\n\t\tUG_LOCK\(\);\n\t\tug_enqueue',u).group(1)
stubs=stubs.replace('ug_ordinary(t)',gate.replace('td->','t->').replace('(td)','(t)'))
body=pre+'\n'.join(function(n) for n in names)+stubs+ufunction('sched_thread_priority')+(r/'core-body.c').read_text()

vectors=[]
for n in [0,1,2**63-1,2**64-1,2**64,2**77+123,2**116-1,2**128-1]:
 for d in [1,2,3,1024,262144,2**38-1,2**63+1,2**64-1]:
  vectors.append((n,d,n//d))
# Every trailing-zero count, including denominator boundaries and discarded
# numerator low bits, evaluated with independent Python integer division.
import random
rng=random.Random(451502)
for shift in range(64):
 maxodd=((2**64-1)>>shift)|1
 odds={1,maxodd}
 if shift<63:odds.add(3)
 for odd in sorted(odds):
  d=odd<<shift
  if d>=2**64:continue
  ns={0,1,2**64-1,2**64,2**128-1,d-1,d,d+1}
  ns.update(rng.getrandbits(128) for _ in range(8))
  ns.add(min(2**128-1, (2**64-1)*d+(d-1)))
  for n in sorted(ns):vectors.append((n,d,n//d))
def wide(x):return f'(((__uint128_t)UINT64_C({x>>64})<<64)|UINT64_C({x&((1<<64)-1)}))'
body+='\nstatic void arithmetic(void) {\nstruct vector { __uint128_t n; uint64_t d; __uint128_t q; };\nstatic const struct vector vectors[] = {\n'+''.join(f' {{{wide(n)},UINT64_C({d}),{wide(q)}}},\n' for n,d,q in vectors)+'};\nfor (unsigned i=0;i<nitems(vectors);i++) { volatile __uint128_t n=vectors[i].n; volatile uint64_t d=vectors[i].d; assert(ug_divide(n,d)==vectors[i].q); }\n}\n'
body+='int main(void) { (void)curcpu; runtime_reset(); boot_selector(); arithmetic(); ancestor_masks(); migration_ownership(); borrowed_owner(); ordinary_low_weight_progress(); single_cpu(); hierarchy(); warmup(); partial(); reweight(); balance(); puts("actual-source core fixture PASS; not kernel qualification"); }\n'
out=Path(sys.argv[1]);out.write_text(body)
out.with_suffix('.inputs.json').write_text(json.dumps({'scope':'NOT_COMPILED; actual functions with simulated kernel boundaries','functions':names,'arithmetic_vectors':len(vectors),'input_sha256':{'sched_ule.c':hashlib.sha256(u.encode()).hexdigest(),'sched_ule_group.h':hashlib.sha256(h.encode()).hexdigest()},'output_sha256':hashlib.sha256(body.encode()).hexdigest()},indent=2)+'\n')
print(out)
