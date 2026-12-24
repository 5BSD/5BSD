/* SPDX-License-Identifier: BSD-2-Clause */
/* Exercise the production callchain walker with an injected slot reuse. */
#ifdef NDEBUG
#undef NDEBUG
#endif
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <assert.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#define M_PMC 0
#define M_NOWAIT 0
static bool fail_scratch;
static int sampled;
#define malloc(n,t,f) (fail_scratch ? NULL : malloc(n))
#define free(p,t) free(p)
#define counter_u64_fetch(p) (*(p))
#define PMC_UR 2
#define PMC_USER_CALLCHAIN_PENDING 65535
#define PMC_SAMPLE_FREE 0
#define PMC_STATE_RUNNING 1
#define PMC_F_CALLCHAIN 1
#define TDP_CALLCHAIN 1
#define __diagused __attribute__((unused))
#define KASSERT(c,m) assert(c)
#define PCPU_GET(x) 0
#define PMC_CONS_SAMPLE_OFF(b,i) (&(b)->ps_samples[(i)&1])
#define atomic_readandclear_32(p) __sync_lock_test_and_set((p),0)
#define counter_u64_add(p,v) (*(p)+=(v))
#define DPCPU_SET(a,b) (sampled = (b))
#define spinlock_enter() ((void)0)
#define spinlock_exit() ((void)0)
struct trapframe {int unused;};
struct pmc {int pm_state,pm_flags; long *pm_runcount;};
struct thread {int td_pflags; unsigned td_pmcpend;};
struct pmc_sample {unsigned short ps_nsamples,ps_nsamples_actual,ps_cpu; struct thread *ps_td; struct pmc *ps_pmc; uintptr_t *ps_pc;};
struct pmc_samplebuffer {uint64_t ps_considx,ps_prodidx; struct pmc_sample ps_samples[2];};
struct pcpu {struct pmc_samplebuffer *pc_sb[3];};
static struct pmc_samplebuffer sb; static struct pcpu pc={.pc_sb={&sb,&sb,&sb}}; static struct pcpu *pmc_pcpu[]={&pc};
static struct thread thread={.td_pflags=1}; static struct thread *curthread=&thread;
static struct {long *pm_merges;} pmc_stats; static long merges;
static int ticks,pmc_nsamples=2,pmc_callchaindepth=4;
static uintptr_t pcs[2][4]; static long oldrefs=1,newrefs=1; static struct pmc oldpm={1,1,&oldrefs},newpm={1,1,&newrefs};
static bool inject=true;
static int pmc_save_user_callchain(uintptr_t *dest,int n,struct trapframe *tf) {
 (void)n;(void)tf; dest[0]=111; if (!inject) { dest[1]=112; return 2; }
 /* Timer drops old; a producer fills slot 1 then wraps into slot 0. */
 sb.ps_samples[0].ps_nsamples=0; --oldrefs; sb.ps_considx=1;
 sb.ps_samples[1].ps_nsamples=1; sb.ps_prodidx=2;
 sb.ps_samples[1].ps_nsamples=0; sb.ps_considx=2;
 sb.ps_samples[0].ps_pmc=&newpm; sb.ps_samples[0].ps_td=&thread;
 sb.ps_samples[0].ps_nsamples=PMC_USER_CALLCHAIN_PENDING;
 sb.ps_samples[0].ps_pc[0]=222; sb.ps_prodidx=3;
 dest[1]=333; return 2;
}
#include <dev/hwpmc/hwpmc_callchain_runtime.h>

int main(void) {
 struct trapframe tf={0}; pmc_stats.pm_merges=&merges;
 sb.ps_prodidx=1; sb.ps_samples[0]=(struct pmc_sample){.ps_nsamples=PMC_USER_CALLCHAIN_PENDING,.ps_td=&thread,.ps_pmc=&oldpm,.ps_pc=pcs[0]};
 sb.ps_samples[1].ps_pc=pcs[1]; pmc_capture_user_callchain(0,0,&tf);
 assert(oldrefs==0 && sb.ps_samples[0].ps_pmc==&newpm);
 assert(sb.ps_samples[0].ps_pc[0]==222 && sb.ps_samples[0].ps_pc[1]==0);
 assert(sb.ps_samples[0].ps_nsamples==PMC_USER_CALLCHAIN_PENDING);
 puts("PASS: patched actual source walker rejects stale slot");
 inject=false; sb.ps_considx=3; sb.ps_prodidx=5;
 sb.ps_samples[1].ps_nsamples=0; sb.ps_samples[0].ps_nsamples=PMC_USER_CALLCHAIN_PENDING;
 sb.ps_samples[0].ps_nsamples_actual=1; sb.ps_samples[0].ps_pc[0]=444;
 pmc_capture_user_callchain(0,0,&tf);
 assert(sb.ps_samples[0].ps_nsamples==3 && sb.ps_samples[0].ps_pc[0]==444);
 assert(sb.ps_samples[0].ps_pc[1]==111 && sb.ps_samples[0].ps_pc[2]==112);
 puts("PASS: unchanged non-head multipart entry commits correctly");
 sb.ps_samples[0].ps_nsamples=PMC_USER_CALLCHAIN_PENDING;
 fail_scratch=true; sampled=0;
 pmc_capture_user_callchain(0,0,&tf);
 assert(sampled==1 && sb.ps_samples[0].ps_nsamples==PMC_USER_CALLCHAIN_PENDING);
 assert(newrefs==1);
 puts("PASS: allocation failure requests sample drain"); return 0;
}
