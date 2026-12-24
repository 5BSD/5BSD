/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#include <sys/types.h>
#include <sys/event.h>
#include <atf-c.h>
#include <fcntl.h>
#include <string.h>
#include <bsm/audit_token_internal.h>
static int mock_kevent(int, const struct kevent *, int, struct kevent *, int,
    const struct timespec *);
#define kevent(...) mock_kevent(__VA_ARGS__)
#include "../fabric_supervisor.c"
#undef kevent

struct channel { int fd; bool writing, destroyed; };
struct channel_message { audit_token_t token; uint64_t generation, watermark; };
struct fabric_handoffs { int unused; };
struct network_session_budget { int unused; };
static struct channel channels[4];
static struct fabric_handoffs registry;
static struct network_session_budget budget;
static struct networkcmp_config config;
static struct channel_options options = CHANNEL_OPTIONS_INITIALIZER(CHANNEL_ROLE_PROVIDER);
static unsigned nchannel, launches, started, messages, exited, released, destroyed, kills, stops;
static int receive_error, stop_error, watch_error;
static uint64_t last_launch, last_exit;
static unsigned read_disables, write_enables;
static bool live;

static void stamp(audit_token_t *t, uint64_t uid, uint64_t execgen, int prison)
{
	memset(t,0,sizeof(*t)); t->__at_w[AUDIT_TOKEN_W_UNIQUEID]=uid;
	t->__at_w[AUDIT_TOKEN_W_EXECGEN]=execgen;
	t->__at_w[AUDIT_TOKEN_W_PID_JID]=AUDIT_TOKEN_PAIR(77,prison);
}
static void reset(void)
{
	memset(channels,0,sizeof(channels)); memset(&config,0,sizeof(config));
	config.fabric_enabled=true;
	nchannel=launches=started=messages=exited=released=destroyed=kills=stops=0;
	receive_error=stop_error=watch_error=0; last_launch=last_exit=0;
	read_disables=write_enables=0; live=true;
}
static void child_entry(struct channel *c __unused,
    const struct fabric_control_peer *p __unused, void *a __unused)
{
	atf_tc_fail("child entry invoked in pure supervisor fixture");
}
static int on_started(void *arg __unused, struct fabric_supervisor *s,
    struct channel *c, const struct fabric_control_peer *p)
{
	started++; ATF_CHECK(c==s->worker_control); ATF_CHECK_EQ(s->generation,p->generation);
	ATF_CHECK(fabric_supervisor_handoffs(s)==NULL); return(0);
}
static int on_message(void *arg __unused, struct fabric_supervisor *s __unused,
    struct channel_message *m __unused) { messages++; return(0); }
static int on_exited(void *arg __unused, uint64_t gen, int status)
{
	exited++; last_exit=gen; ATF_CHECK_EQ(5,status); return(0);
}
static const struct fabric_supervisor_callbacks callbacks={
	.started=on_started, .message=on_message, .exited=on_exited
};
int audit_token_get(int pd, pid_t pid, int flags, audit_token_t *t)
{
	ATF_CHECK_EQ(-1,pd); ATF_CHECK_EQ(0,pid); ATF_CHECK_EQ(0,flags);
	stamp(t,10,11,2); return(0);
}
int service_harden_fd(int fd, unsigned flags)
{
	ATF_CHECK(fcntl(fd,F_GETFD)>=0); ATF_CHECK_EQ(0,flags); return(0);
}
int fabric_spawn_start(const struct fabric_control_peer *main,
    const struct channel_options *opts, fabric_spawn_entry *entry __unused,
    void *ctx __unused, struct fabric_spawned *out)
{
	int pair[2]; ATF_REQUIRE_EQ(0,pipe(pair));
	ATF_CHECK_EQ(CHANNEL_ROLE_PROVIDER,opts->role);
	ATF_CHECK_EQ(10,main->uniqueid);
	*out=(struct fabric_spawned){pair[0],pair[1],{main->generation,20,21,2}};
	return(0);
}
_Noreturn void fabric_spawner_run(struct channel *c __unused,
    const struct fabric_control_peer *p __unused, const struct channel_options *o __unused,
    fabric_spawn_entry *e __unused, void *arg __unused)
{
	atf_tc_fail("spawner entry invoked in pure supervisor fixture");
}
struct channel_options fabric_spawner_channel_options(enum channel_role role)
{
	struct channel_options o=CHANNEL_OPTIONS_INITIALIZER(role); return(o);
}
int fabric_spawner_send_start(struct channel *c, uint64_t generation, uint64_t worker)
{
	ATF_CHECK(c==&channels[0]); ATF_CHECK_EQ(1,generation);
	launches++; last_launch=worker; return(0);
}
int fabric_spawner_receive_started(const struct fabric_control_peer *p,
    uint64_t generation, struct channel_message *m __unused,
    int *refused, struct fabric_spawned *out)
{
	int pair[2]; ATF_REQUIRE_EQ(0,pipe(pair));
	ATF_CHECK_EQ(20,p->uniqueid);
	*out=(struct fabric_spawned){pair[0],pair[1],{generation,30,31,2}};
	*refused=0; return(receive_error);
}
int channel_create(int fd, const struct channel_options *opts, struct channel **out)
{
	ATF_CHECK_EQ(CHANNEL_ROLE_CLIENT,opts->role);
	ATF_REQUIRE(nchannel<4); channels[nchannel].fd=fd;
	*out=&channels[nchannel++]; return(0);
}
void channel_destroy(struct channel *c)
{
	ATF_REQUIRE(!c->destroyed); c->destroyed=true; ATF_REQUIRE_EQ(0,close(c->fd));
}
int channel_fd(const struct channel *c) { return(c->fd); }
int channel_wants_write(const struct channel *c) { return(c->writing); }
int channel_set_event_handler(struct channel *c __unused, channel_event_handler h __unused,
    void *arg __unused) { return(0); }
int channel_set_request_handler(struct channel *c __unused, channel_request_handler h __unused,
    void *arg __unused) { return(0); }
int channel_dispatch(struct channel *c __unused) { return(0); }
int channel_flush(struct channel *c __unused) { return(0); }
void channel_message_free(struct channel_message *m __unused) {}
int channel_message_audit_token(const struct channel_message *m, audit_token_t *out)
{
	*out=m->token; return(0);
}
int fabric_control_receive_ready(const struct fabric_control_peer *peer,
    const struct channel_message *message, uint64_t *watermark)
{
	if(audit_token_to_uniqueid(message->token)!=peer->uniqueid ||
	    audit_token_to_execgen(message->token)!=peer->execgen ||
	    audit_token_to_jid(message->token)!=peer->prison) return(EPERM);
	if(message->generation==0) return(ENOMSG);
	if(message->generation!=peer->generation||message->watermark==0) return(EPROTO);
	*watermark=message->watermark; return(0);
}
int fabric_handoffs_create(struct network_session_budget *b,
    const struct networkcmp_config *cfg, struct channel *c,
    const struct fabric_control_peer *p, struct fabric_handoffs **out)
{
	ATF_CHECK(b==&budget); ATF_CHECK(cfg==&config); ATF_CHECK(c==&channels[1]);
	ATF_CHECK_EQ(30,p->uniqueid); *out=&registry; return(0);
}
int fabric_handoffs_worker_exited(struct fabric_handoffs *h)
{
	ATF_CHECK(h==&registry); ATF_REQUIRE(channels[1].destroyed); released++; return(0);
}
int fabric_handoffs_destroy(struct fabric_handoffs *h)
{
	ATF_CHECK(h==&registry); ATF_REQUIRE(released>destroyed); destroyed++; return(0);
}
int pdkill(int pd, int signal)
{
	ATF_CHECK(fcntl(pd,F_GETFD)>=0); ATF_CHECK_EQ(SIGKILL,signal); kills++; return(0);
}
int pdwait(int pd, int *status, int flags, struct __wrusage *u, struct __siginfo *si)
{
	ATF_CHECK(fcntl(pd,F_GETFD)>=0); ATF_CHECK_EQ(WEXITED|WNOHANG,flags);
	ATF_CHECK(u==NULL&&si==NULL);
	if(live) { errno=EWOULDBLOCK; return(-1); }
	*status=5; return(0);
}
int fabric_spawn_stop(struct fabric_spawned *child)
{
	stops++;
	if(stop_error!=0) return(stop_error);
	if(child->pd>=0) ATF_REQUIRE_EQ(0,close(child->pd));
	if(child->control_fd>=0) ATF_REQUIRE_EQ(0,close(child->control_fd));
	child->pd=child->control_fd=-1; return(0);
}
static int mock_kevent(int kq __unused, const struct kevent *c, int n,
    struct kevent *events, int nevents, const struct timespec *timeout)
{
	ATF_CHECK(n==1||n==2); ATF_CHECK(events==NULL&&timeout==NULL); ATF_CHECK_EQ(0,nevents);
	if(watch_error!=0) { errno=watch_error; return(-1); }
	for(int i=0;i<n;i++) {
		if(c[i].filter==EVFILT_READ&&c[i].flags==EV_DISABLE) read_disables++;
		if(c[i].filter==EVFILT_WRITE&&c[i].flags==EV_ENABLE) write_enables++;
	}
	return(0);
}
static struct fabric_supervisor *create(void)
{
	struct fabric_supervisor *s=NULL;
	ATF_REQUIRE_EQ(0,fabric_supervisor_create(99,&config,&budget,&options,
	    child_entry,NULL,&callbacks,NULL,&s));
	ATF_REQUIRE(s!=NULL); ATF_CHECK_EQ(1,launches); ATF_CHECK_EQ(1,last_launch); return(s);
}
static void receive_worker(struct fabric_supervisor *s)
{
	struct channel_message m={0}; spawner_message(s->spawner_control,&m,s);
	ATF_REQUIRE_EQ(0,s->error);
}
static void announce_ready(struct fabric_supervisor *s, uint64_t generation, uint64_t watermark)
{
	struct channel_message message={0};
	stamp(&message.token,30,31,2); message.generation=generation; message.watermark=watermark;
	worker_message(s->worker_control,&message,s);
}
static void ready(struct fabric_supervisor *s)
{
	receive_worker(s); announce_ready(s,1,101); ATF_REQUIRE_EQ(0,s->error);
}
static struct kevent event(struct fabric_supervisor *s, enum supervisor_watch tag)
{
	struct kevent ev;
	EV_SET(&ev,tag==WORKER_PD?s->worker.pd:tag==SPAWNER_PD?s->spawner.pd:
	    tag==WORKER_CHANNEL?channel_fd(s->worker_control):channel_fd(s->spawner_control),
	    tag==WORKER_PD||tag==SPAWNER_PD?EVFILT_PROCDESC:EVFILT_READ,
	    0,tag==WORKER_PD||tag==SPAWNER_PD?NOTE_EXIT:0,0,&s->tags[tag]); return(ev);
}
ATF_TC_WITHOUT_HEAD(bootstrap_and_readiness);
ATF_TC_BODY(bootstrap_and_readiness,tc)
{
	struct fabric_supervisor *s; struct channel_message m={0};
	(void)tc; reset(); s=create(); ATF_CHECK(fabric_supervisor_handoffs(s)==NULL);
	ATF_CHECK_EQ(0,fabric_supervisor_ready_watermark(s));
	receive_worker(s); ATF_CHECK_EQ(1,started);
	ATF_CHECK_EQ(0,fabric_supervisor_ready_watermark(s));
	announce_ready(s,1,101); ATF_REQUIRE_EQ(0,s->error);
	ATF_CHECK(fabric_supervisor_handoffs(s)==&registry);
	ATF_CHECK_EQ(101,fabric_supervisor_ready_watermark(s));
	stamp(&m.token,30,31,2); worker_message(s->worker_control,&m,s);
	ATF_CHECK_EQ(1,messages); ATF_CHECK_EQ(0,s->error);
	stamp(&m.token,30,32,2); worker_message(s->worker_control,&m,s);
	ATF_CHECK_EQ(1,messages); ATF_CHECK_EQ(EPERM,s->error);
	ATF_CHECK(fabric_supervisor_handoffs(s)==NULL);
	ATF_REQUIRE_EQ(0,fabric_supervisor_destroy(s)); ATF_CHECK_EQ(1,released);
}
ATF_TC_WITHOUT_HEAD(exit_replacement_order);
ATF_TC_BODY(exit_replacement_order,tc)
{
	struct fabric_supervisor *s; struct kevent ev; bool handled=false;
	(void)tc; reset(); s=create(); ready(s); live=false; ev=event(s,WORKER_PD);
	ATF_REQUIRE_EQ(0,fabric_supervisor_event(s,&ev,&handled)); ATF_CHECK(handled);
	ATF_CHECK_EQ(1,released); ATF_CHECK_EQ(1,destroyed); ATF_CHECK_EQ(1,exited);
	ATF_CHECK_EQ(1,last_exit); ATF_CHECK_EQ(2,last_launch); ATF_CHECK_EQ(LAUNCHING,s->phase);
	ATF_CHECK(fabric_supervisor_handoffs(s)==NULL);
	ATF_REQUIRE_EQ(0,fabric_supervisor_destroy(s));
}
ATF_TC_WITHOUT_HEAD(channel_failure_waits_for_exit);
ATF_TC_BODY(channel_failure_waits_for_exit,tc)
{
	struct fabric_supervisor *s; struct kevent ev; bool handled;
	(void)tc; reset(); s=create(); ready(s); ev=event(s,WORKER_CHANNEL); ev.flags=EV_EOF;
	ATF_REQUIRE_EQ(0,fabric_supervisor_event(s,&ev,&handled));
	ATF_CHECK_EQ(STOPPING,s->phase); ATF_CHECK_EQ(1,kills); ATF_CHECK_EQ(0,released);
	ATF_CHECK_EQ(1,read_disables);
	ATF_CHECK(!channels[1].destroyed); ATF_CHECK(fabric_supervisor_handoffs(s)==NULL);
	live=false; ev=event(s,WORKER_PD);
	ATF_REQUIRE_EQ(0,fabric_supervisor_event(s,&ev,&handled)); ATF_CHECK_EQ(1,released);
	ATF_REQUIRE_EQ(0,fabric_supervisor_destroy(s));
}
ATF_TC_WITHOUT_HEAD(early_launch_exit);
ATF_TC_BODY(early_launch_exit,tc)
{
	struct fabric_supervisor *s; struct kevent ev; bool handled;
	(void)tc; reset(); s=create(); receive_error=ESRCH; receive_worker(s);
	ATF_CHECK_EQ(STOPPING,s->phase); ATF_CHECK_EQ(0,started); ATF_CHECK_EQ(1,nchannel);
	live=false; ev=event(s,WORKER_PD);
	ATF_REQUIRE_EQ(0,fabric_supervisor_event(s,&ev,&handled)); ATF_CHECK_EQ(2,last_launch);
	ATF_CHECK_EQ(0,released); ATF_REQUIRE_EQ(0,fabric_supervisor_destroy(s));
}
ATF_TC_WITHOUT_HEAD(fatal_spawner_and_retained_cleanup);
ATF_TC_BODY(fatal_spawner_and_retained_cleanup,tc)
{
	struct fabric_supervisor *s; struct kevent ev; bool handled;
	(void)tc; reset(); s=create(); ready(s); ev=event(s,SPAWNER_PD);
	ATF_CHECK_EQ(EPIPE,fabric_supervisor_event(s,&ev,&handled)); ATF_CHECK_EQ(1,launches);
	stop_error=EACCES; ATF_CHECK_EQ(EACCES,fabric_supervisor_destroy(s));
	ATF_CHECK_EQ(0,released); ATF_CHECK(fcntl(s->worker.pd,F_GETFD)>=0);
	stop_error=0; ATF_REQUIRE_EQ(0,fabric_supervisor_destroy(s)); ATF_CHECK_EQ(1,released);
}
ATF_TC_WITHOUT_HEAD(unconfirmed_exit_and_watch_failure);
ATF_TC_BODY(unconfirmed_exit_and_watch_failure,tc)
{
	struct fabric_supervisor *s; struct kevent ev; bool handled;
	(void)tc; reset(); s=create(); ready(s); ev=event(s,WORKER_PD);
	ATF_CHECK_EQ(EWOULDBLOCK,fabric_supervisor_event(s,&ev,&handled));
	ATF_CHECK_EQ(0,released); ATF_CHECK_EQ(1,launches);
	ATF_REQUIRE_EQ(0,fabric_supervisor_destroy(s));
	reset(); watch_error=ENOSPC; s=NULL;
	ATF_CHECK_EQ(ENOSPC,fabric_supervisor_create(99,&config,&budget,&options,
	    child_entry,NULL,&callbacks,NULL,&s));
	ATF_REQUIRE(s!=NULL); ATF_CHECK(fcntl(s->spawner.pd,F_GETFD)>=0);
	ATF_REQUIRE_EQ(0,fabric_supervisor_destroy(s));
}
ATF_TC_WITHOUT_HEAD(write_watches_and_unrelated_events);
ATF_TC_BODY(write_watches_and_unrelated_events,tc)
{
	struct fabric_supervisor *s; struct kevent ev={0}; bool handled=true;
	(void)tc; reset(); s=create(); ready(s);
	ATF_REQUIRE_EQ(0,fabric_supervisor_event(s,&ev,&handled)); ATF_CHECK(!handled);
	channels[0].writing=channels[1].writing=true;
	ATF_REQUIRE_EQ(0,fabric_supervisor_sync(s)); ATF_CHECK_EQ(2,write_enables);
	ATF_REQUIRE_EQ(0,fabric_supervisor_sync(s)); ATF_CHECK_EQ(2,write_enables);
	ev=event(s,WORKER_CHANNEL); ev.flags=EV_EOF;
	ATF_REQUIRE_EQ(0,fabric_supervisor_event(s,&ev,&handled));
	ATF_REQUIRE_EQ(0,fabric_supervisor_sync(s)); ATF_CHECK_EQ(2,write_enables);
	channels[0].writing=false; watch_error=ENOSPC;
	ATF_CHECK_EQ(ENOSPC,fabric_supervisor_sync(s));
	ATF_CHECK(fabric_supervisor_handoffs(s)==NULL);
	ATF_REQUIRE_EQ(0,fabric_supervisor_destroy(s));
}
ATF_TC_WITHOUT_HEAD(readiness_replay_and_stale_generation);
ATF_TC_BODY(readiness_replay_and_stale_generation,tc)
{
	struct fabric_supervisor *s;
	(void)tc;
	for(unsigned scenario=0;scenario<3;scenario++) {
		reset(); s=create(); receive_worker(s);
		if(scenario==0) announce_ready(s,1,101);
		announce_ready(s,scenario==1?2:1,scenario==2?0:101);
		ATF_CHECK_EQ(EPROTO,s->error); ATF_CHECK(fabric_supervisor_handoffs(s)==NULL);
		ATF_CHECK_EQ(0,fabric_supervisor_ready_watermark(s));
		ATF_CHECK_EQ(0,messages); ATF_REQUIRE_EQ(0,fabric_supervisor_destroy(s));
	}
}
static int progress_error;
static unsigned progress_calls;
static int
on_progress(void *arg __unused, struct fabric_supervisor *s)
{
	ATF_REQUIRE(s->worker_control != NULL);
	ATF_REQUIRE(s->phase == BOOTSTRAP || s->phase == READY);
	progress_calls++;
	return (progress_error);
}
ATF_TC_WITHOUT_HEAD(recovery_progress_retry);
ATF_TC_BODY(recovery_progress_retry, tc)
{
	struct fabric_supervisor *s;
	(void)tc; reset(); progress_calls=0; progress_error=0; s=create();
	s->callbacks.progress=on_progress;
	ATF_REQUIRE_EQ(0,fabric_supervisor_sync(s)); ATF_CHECK_EQ(0,progress_calls);
	receive_worker(s);
	progress_error=EAGAIN; s->worker_control->writing=true;
	ATF_REQUIRE_EQ(0,fabric_supervisor_sync(s)); ATF_CHECK_EQ(1,progress_calls);
	ATF_CHECK(s->worker_writing);
	progress_error=0; s->worker_control->writing=false;
	ATF_REQUIRE_EQ(0,fabric_supervisor_sync(s)); ATF_CHECK(!s->worker_writing);
	s->phase=STOPPING;
	ATF_REQUIRE_EQ(0,fabric_supervisor_sync(s)); ATF_CHECK_EQ(2,progress_calls);
	s->phase=BOOTSTRAP; progress_error=ENOBUFS;
	ATF_CHECK_EQ(ENOBUFS,fabric_supervisor_sync(s));
	ATF_CHECK_EQ(ENOBUFS,s->error);
	ATF_REQUIRE_EQ(0,fabric_supervisor_destroy(s));
	reset(); s=create(); receive_worker(s); s->callbacks.progress=on_progress;
	progress_error=EIO;
	ATF_CHECK_EQ(EIO,fabric_supervisor_sync(s));
	ATF_REQUIRE_EQ(0,fabric_supervisor_destroy(s));
}
ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp,bootstrap_and_readiness);
	ATF_TP_ADD_TC(tp,exit_replacement_order);
	ATF_TP_ADD_TC(tp,channel_failure_waits_for_exit);
	ATF_TP_ADD_TC(tp,early_launch_exit);
	ATF_TP_ADD_TC(tp,fatal_spawner_and_retained_cleanup);
	ATF_TP_ADD_TC(tp,unconfirmed_exit_and_watch_failure);
	ATF_TP_ADD_TC(tp,write_watches_and_unrelated_events);
	ATF_TP_ADD_TC(tp,readiness_replay_and_stale_generation);
	ATF_TP_ADD_TC(tp,recovery_progress_retry);
	return(atf_no_error());
}
