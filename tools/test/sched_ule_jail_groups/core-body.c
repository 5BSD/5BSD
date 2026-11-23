/* Fixture setup allocates; extracted dispatch/queue functions do not. */
static unsigned nextslot;
static struct ug_group *group(struct ug_group *parent, unsigned weight) {
 struct ug_group *g=calloc(1,sizeof(*g));assert(g);
 g->cpu=calloc(MAXCPU,sizeof(*g->cpu));assert(g->cpu);
 g->weight=weight;g->parent=parent;g->slot=nextslot++;ug_init_ancestors(g);
 g->depth=parent?parent->depth+1:0;ug_init_views(g);ug_slots[g->slot]=g;
 if(parent) LIST_INSERT_HEAD(&parent->children,g,sibling);
 return g;
}
static void reset(void) {
 /* Each case is bounded and independent; no production lifetime claim here. */
 memset(ug_slots,0,sizeof(ug_slots));memset(ug_dispatches,0,sizeof(ug_dispatches));
 memset(ug_borrowed,0,sizeof(ug_borrowed));
 for(int c=0;c<MAXCPU;c++)for(int q=0;q<RQ_NQS;q++)TAILQ_INIT(&ug_borrowed[c].queues[q]);
 nextslot=0;ug_root=group(NULL,1024);
}
static struct thread *task(struct ug_group *g,int cpu) {
 struct thread *t=calloc(1,sizeof(*t));assert(t);t->sched=calloc(1,sizeof(*t->sched));assert(t->sched);
 t->td_pri_class=PRI_TIMESHARE;t->td_rqindex=128;t->mask=3;
 t->sched->ts_group=g;t->sched->ts_cpu=cpu;
 ug_enqueue(t->sched,t,cpu,false);ug_demand(g,cpu,true);return t;
}
static struct ug_group *step(int cpu,uint64_t ticks) {
 struct ug_group *g=ug_choose_group(ug_root,cpu);assert(g);
 struct thread *t=ug_first(&g->cpu[cpu],0,255);assert(t);
 ug_dequeue(t->sched,t,cpu);ug_dispatch_start(t,cpu);
 t->td_runtime+=ticks;ug_dispatch_finish(t,cpu,t->td_runtime);
 ug_enqueue(t->sched,t,cpu,false);return g;
}
static void single_cpu(void) {
 reset();struct ug_group *a=group(ug_root,1024),*b=group(ug_root,1024);
 task(a,0);for(int i=0;i<32;i++)task(b,0);
 unsigned ac=0;for(int i=0;i<1000;i++)ac+=step(0,100)==a;
 assert(ac>=499&&ac<=501);
 reset();a=group(ug_root,2048);b=group(ug_root,1024);task(a,0);task(b,0);
 ac=0;for(int i=0;i<600;i++)ac+=step(0,100)==a;
 assert(ac>=399&&ac<=401);
}
static void hierarchy(void) {
 reset();struct ug_group *p=group(ug_root,1024),*b=group(ug_root,1024);
 struct ug_group *a=group(p,1024),*c=group(p,1024);
 task(a,0);task(c,0);for(int i=0;i<32;i++)task(b,0);
 unsigned ac=0,bc=0,cc=0;
 for(int i=0;i<1200;i++){struct ug_group *g=step(0,100);ac+=g==a;bc+=g==b;cc+=g==c;}
 assert(ac>=299&&ac<=301&&cc>=299&&cc<=301&&bc>=599&&bc<=601);
}
static void warmup(void) {
 reset();struct ug_group *a=group(ug_root,100),*b=group(ug_root,2);
 task(a,0);task(b,1);
 for(int i=0;i<10000;i++){assert(step(0,100)==a);assert(step(1,100)==b);}
 struct ug_group *d=group(ug_root,2);task(d,1);
 unsigned bc=0;for(int i=0;i<20;i++)bc+=step(1,100)==b;
 assert(bc>=9&&bc<=11);
}
static void partial(void) {
 reset();struct ug_group *a=group(ug_root,UG_WEIGHT_MAX);struct thread *t=task(a,0);
 ug_dequeue(t->sched,t,0);ug_dispatch_start(t,0);
 ug_dispatch_finish(t,0,1);assert(a->cpu[0].service!=0);
 assert(ug_dispatches[0].thread==NULL);
 ug_demand(a,0,false);assert(a->runnable==0&&ug_root->runnable==0);
 assert(a->cpu[0].queued==0&&ug_root->cpu[0].queued==0);
}
static void reweight(void) {
 reset();struct ug_group *a=group(ug_root,1024);task(a,0);step(0,100);
 __uint128_t before=a->cpu[0].service*a->cpu[0].effective;
 a->weight=2048;ug_reweight(a,0,false);
 __uint128_t after=a->cpu[0].service*a->cpu[0].effective;
 assert(after<=before&&before-after<a->cpu[0].effective);
}
static void balance(void) {
 reset();struct ug_group *a=group(ug_root,1024),*b=group(ug_root,1024);task(a,0);
 for(int i=0;i<16;i++){task(b,0);task(b,1);}
 ug_balance_snapshot(0,ug_balance_sums[0]);ug_balance_snapshot(1,ug_balance_sums[1]);
 uint64_t gain;struct thread *t=ug_balance_candidate(0,1,ug_balance_sums[0],ug_balance_sums[1],&gain);
 assert(t&&t->sched->ts_group==b&&gain>0);
 /* Retained cursor must pass a pinned head without scanning all threads. */
 for(int i=0;i<12;i++){struct thread *x=task(a,0);x->pinned=true;}
 struct thread *movable=task(a,0);unsigned found=0;
 for(int i=0;i<6;i++)found+=ug_movable(&a->cpu[0],1)==movable;
 assert(found!=0);
}

static void migration_ownership(void) {
 reset(); struct ug_group *a=group(ug_root,1024);
 struct thread *t=task(a,0); struct td_sched *ts=t->sched;
 ts->ts_group_counted=true; ts->ts_group_cpu=0;
 /* Migration target published before actual removal from old CPU. */
 ts->ts_cpu=1; t->running=true; t->td_oncpu=0;
 assert(ug_membership_cpu(t)==0);
 ug_dequeue(ts,t,ug_membership_cpu(t));
 ug_demand(a,ug_membership_cpu(t),false);
 assert(a->cpu[0].runnable==0 && a->cpu[1].runnable==0);
 assert(a->runnable==0 && ug_root->runnable==0);
 ts->ts_group_counted=false;
 assert(ug_membership_cpu(t)==0);
 t->running=false; assert(ug_membership_cpu(t)==1);
 ug_enqueue(ts,t,1,false); ug_demand(a,1,true);
 ts->ts_group_counted=true; ts->ts_group_cpu=1;
 assert(ug_membership_cpu(t)==1);
 assert(a->cpu[0].queued==0 && a->cpu[1].queued==1);
}

static void borrowed_owner(void) {
 reset(); struct ug_group *a=group(ug_root,2),*b=group(ug_root,262144);
 struct thread *owner=task(a,0),*peer=task(b,0);
 owner->td_priority=peer->td_priority=150;
 assert(ug_borrow_first(0)==NULL);
 owner->td_flags|=TDF_BORROWING; ug_borrow_refresh(owner);
 assert(ug_borrow_first(0)==owner);
 owner->td_priority=160; ug_borrow_refresh(owner);
 assert(ug_borrow_first(0)==owner);
 owner->td_flags&=~TDF_BORROWING; ug_borrow_refresh(owner);
 assert(ug_borrow_first(0)==NULL);
 owner->td_flags|=TDF_BORROWING; ug_borrow_refresh(owner);
 ug_dequeue(owner->sched,owner,0); assert(ug_borrow_first(0)==NULL);
 ug_dispatch_start(owner,0);ug_dispatch_finish(owner,0,10);
 assert(a->cpu[0].service!=0);
 ug_enqueue(owner->sched,owner,1,false);
 assert(ug_borrow_first(0)==NULL && ug_borrow_first(1)==owner);
 /* A queued class/attach transfer removes old links before changing owner. */
 ug_dequeue(owner->sched,owner,1);
 owner->sched->ts_group=b;
 ug_enqueue(owner->sched,owner,0,false);
 assert(ug_borrow_first(1)==NULL && ug_borrow_first(0)==owner);
 ug_dequeue(owner->sched,owner,0);
 owner->running=true; owner->td_flags=0; ug_borrow_refresh(owner);
 assert(ug_borrow_first(0)==NULL);
 owner->td_flags=TDF_BORROWING; ug_borrow_refresh(owner);
 assert(ug_borrow_first(0)==NULL); /* Running owner is not queued. */
 owner->running=false; ug_enqueue(owner->sched,owner,0,false);
 peer->td_priority=149; peer->td_flags=TDF_BORROWING;
 ug_borrow_refresh(peer); assert(ug_borrow_first(0)==peer);
 ug_dequeue(peer->sched,peer,0); assert(ug_borrow_first(0)==owner);
 ug_dequeue(owner->sched,owner,0); assert(ug_borrow_first(0)==NULL);
}

static void ordinary_low_weight_progress(void) {
 reset();struct ug_group *a=group(ug_root,2),*b=group(ug_root,262144);
 task(a,0);task(b,0);
 unsigned ac=0;for(unsigned i=0;i<262146;i++)ac+=step(0,1)==a;
 assert(ac>=1 && ac<=3);
}

static void ancestor_masks(void) {
 reset();struct ug_group *g[256];g[0]=ug_root;
 for(unsigned i=1;i<256;i++)g[i]=group(g[(i-1)/8],1024);
 for(unsigned i=0;i<256;i++)for(unsigned j=0;j<256;j++) {
  bool expected=false;for(struct ug_group *p=g[j];p;p=p->parent)if(p==g[i])expected=true;
  assert(ug_contains(g[i],g[j])==expected);
 }
 assert(!ug_contains(ug_root,NULL));
 /* Detached child cannot run; its old mask must never become a new allocation's mask. */
 struct ug_group replacement={0};replacement.parent=ug_root;replacement.slot=255;
 memset(replacement.ancestors,0xff,sizeof(replacement.ancestors));ug_init_ancestors(&replacement);
 assert(ug_contains(ug_root,&replacement));assert(ug_contains(&replacement,&replacement));
 assert(!ug_contains(g[31],&replacement));
}

static void boot_selector(void) {
 reset();struct tdq q={.tdq_id=1,.tdq_ts_deq_off=0};
 struct thread *t=calloc(1,sizeof(*t));t->sched=calloc(1,sizeof(*t->sched));
 t->td_pri_class=PRI_TIMESHARE;t->td_priority=PRI_MIN_IDLE;t->sched->ts_group=ug_root;t->sched->ts_cpu=1;
 /* Actual vmlazyinit class/priority at the scheduler add boundary. */
 sched_add(t,0);assert(ug_choose_thread(&q)==NULL);
 assert(!t->sched->ts_group_queued&&!t->sched->ts_group_counted&&ug_root->runnable==0);
 rem_count=add_count=ast_count=ipi_count=0;
 /* Actual priority function elevates queued idle thread into ordinary group. */
 sched_thread_priority(t,100);assert(rem_count==1&&add_count==1);
 assert(t->sched->ts_group_queued&&t->sched->ts_group_counted&&ug_choose_thread(&q)==t);
 /* Lowering across idle boundary must also physically requeue, not strand it. */
 sched_thread_priority(t,PRI_MIN_IDLE);assert(rem_count==2&&add_count==2);
 assert(!t->sched->ts_group_queued&&!t->sched->ts_group_counted&&ug_choose_thread(&q)==NULL);
 /* A running transition uses actual source membership CPU, not pending ts_cpu. */
 sched_thread_priority(t,100);ug_dequeue(t->sched,t,1);t->queued=false;t->running=true;t->td_oncpu=1;t->sched->ts_cpu=0;
 ug_dispatch_start(t,1);sched_thread_priority(t,PRI_MIN_IDLE);
 assert(!t->sched->ts_group_counted&&ug_root->runnable==0&&ast_count==1&&ipi_count==1);
 assert(ug_dispatches[1].thread==t);t->td_runtime+=10;ug_dispatch_finish(t,1,t->td_runtime);
 ug_dispatch_start(t,1);assert(ug_dispatches[1].thread==NULL);
 sched_thread_priority(t,100);assert(t->sched->ts_group_counted&&t->sched->ts_group_cpu==1&&ug_root->cpu[1].direct==1);
 assert(ast_count==2&&ipi_count==2);
}

static void runtime_reset(void) {
 reset();
 struct thread *t=calloc(1,sizeof(*t));t->sched=calloc(1,sizeof(*t->sched));
 t->td_pri_class=PRI_TIMESHARE;t->td_priority=100;t->sched->ts_group=ug_root;
 ug_demand(ug_root,0,true);t->td_runtime=1000;ug_dispatch_start(t,0);
 t->td_runtime=1030;
 __uint128_t before=ug_root->cpu[0].direct_service;
 uint64_t weight=ug_dispatches[0].path[0].weight;
 ug_dispatch_reset(t,0);t->td_runtime=0;
 assert(ug_dispatches[0].thread==t&&ug_dispatches[0].runtime==0);
 assert(ug_dispatches[0].path[0].weight==weight);
 __uint128_t unit=((__uint128_t)UG_WEIGHT_SCALE)<<UG_SERVICE_SHIFT;
 assert(ug_root->cpu[0].direct_service-before==ug_divide(unit*30,weight));
 t->td_runtime=7;ug_dispatch_finish(t,0,t->td_runtime);
 assert(ug_root->cpu[0].direct_service-before==ug_divide(unit*30,weight)+ug_divide(unit*7,weight));
 /* Zero old service, inactive and foreign owners are unaffected. */
 t->td_runtime=0;ug_dispatch_start(t,0);ug_dispatch_reset(t,0);
 assert(ug_dispatches[0].thread==t&&ug_dispatches[0].runtime==0);
 struct thread foreign={0};ug_dispatch_reset(&foreign,0);
 assert(ug_dispatches[0].thread==t);ug_dispatch_finish(t,0,0);
 ug_dispatch_reset(t,0);assert(ug_dispatches[0].thread==NULL);
 /* Near uint64 boundary is charged without wrapping a reset difference. */
 t->td_runtime=UINT64_MAX-9;ug_dispatch_start(t,0);t->td_runtime=UINT64_MAX;
 before=ug_root->cpu[0].direct_service;weight=ug_dispatches[0].path[0].weight;
 ug_dispatch_reset(t,0);t->td_runtime=0;ug_dispatch_finish(t,0,4);
 assert(ug_root->cpu[0].direct_service-before==ug_divide(unit*9,weight)+ug_divide(unit*4,weight));
}
