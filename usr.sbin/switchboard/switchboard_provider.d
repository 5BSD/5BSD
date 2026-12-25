/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * DTrace USDT provider for switchboard.
 */

provider switchboard {
	/* Service lifecycle */
	probe svc__start(const char *label, pid_t pid);
	probe svc__exec(const char *label, pid_t pid);
	probe svc__capmode(const char *label, pid_t pid, int protocol_ready);
	probe svc__exit(const char *label, pid_t pid, int status);
	probe svc__restart(const char *label, unsigned int count);
	probe svc__stop(const char *label, pid_t pid);
	probe svc__load(const char *label);
	probe svc__disabled(const char *label, unsigned int count);

	/* Install-root watch (container model): a root changed (fflags), and a
	 * settled change triggered a reload. */
	probe registry__change(const char *root, unsigned int fflags);
	probe registry__reload(void);
	/* Running-bundle markers republished: number of live bundles. */
	probe live__publish(unsigned int nlive);

	/* Manifest reload */
	probe reload(unsigned int nnew, unsigned int nchanged, unsigned int nremoved);
	probe svc__removed(const char *label);
	probe svc__changed(const char *label);

	/* Naming registry */
	probe naming__register(const char *name, const char *owner);
	probe naming__unregister(const char *name);
	probe naming__lookup(const char *name, const char *requester);
	probe naming__deny(const char *name, int error_code);

	/* Control socket */
	probe sctl__cmd(uint32_t op, uid_t uid);
	probe sctl__cmd__done(uint32_t op, uid_t uid, int status, uint64_t duration_ns);
	probe sctl__deny(uint32_t op, uid_t uid);

	/*
	 * Retired session-mint boundary (SVC_OP_MINT_DOMAIN is refused).
	 * Declared for compatibility with existing scripts; never fired.
	 */
	probe mint__domain(const char *label, const char *kind, uid_t uid,
	    int result);
	probe mint__deny(const char *label, uint32_t domain, int error);

	/* A lookup on a line (domain.c) */
	probe domain__lookup(const char *name, const char *kind, uid_t uid);
	probe domain__lookup__deny(const char *name, const char *kind,
	    int error);

	/* Lines and route listeners (domain.c) */
	probe system__bind(int error);
	probe line__accept(uint64_t end, int system);
	probe line__close(unsigned int lines);
	probe accept__pause(unsigned int lines);

	/* IPC anointment refusal (anoint.c): endpoint, requester, missing names */
	probe anoint__deny(const char *name, const char *requester,
	    const char *missing);
	/* Gated match succeeded (naming.c): endpoint, requester, names required */
	probe anoint__allow(const char *name, const char *requester,
	    unsigned int nrequires);
	/* A unit's set was initialized at exec (execute.c). */
	probe anoint__set(const char *label, unsigned int count, int all,
	    int admin_rights);
	/* Retired SVC_OP_MINT_DOMAIN set detail; compatibility only, never fired */
	probe mint__anoint(uid_t uid, unsigned int count, int all,
	    int admin_rights, int status);
	/* USER-kind channel saw a gated, non-user-visible name (domain.c) */
	probe anoint__visibility(const char *name, uid_t uid);

	/* Per-service capability acquisition */
	probe cap__mint(const char *label, const char *type, int result);
	probe cap__service(const char *label, const char *name, int result);
	probe cap__channel(const char *label, int result);
	probe worker__channel(const char *label, int result);
	probe cap__coalition(const char *label, int result);
	probe identity__validate(const char *user, const char *group, int result);

	/* Service exec setup duration (channel + tokens + fork) */
	probe svc__exec__done(const char *label, uint64_t duration_ns, unsigned int ntokens);

	/* Resource counts */
	probe svc__count(unsigned int nservices);
	probe naming__count(unsigned int nnames);
	probe fd__reserve(uint64_t soft_limit, uint64_t hard_limit,
		    size_t reserve_count);
	probe fd__pressure(const char *purpose, size_t required,
		    uint64_t denied_total);

	/* Service IPC — channel messages */
	probe ipc__recv(const char *label, uint32_t op);
	probe ipc__reply(const char *label, uint32_t op, int status);
	/*
	 * A unit-channel request admitted (result 0) or refused (an errno)
	 * by the launch token: a supervised unit acting without software
	 * authority (dq-supervision-follows-responsibility.md G-1).
	 */
	probe unit__token(const char *label, uint32_t op, int result);

	/* Timeout tracking */
	probe timeout__arm(const char *label, const char *type, unsigned int seconds);
	probe timeout__fire(const char *label, const char *type);

	/* Liveness watchdog — each accepted SVC_OP_HEARTBEAT (timer reset) */
	probe watchdog__heartbeat(const char *label);

	/* Shutdown drain */
	probe shutdown__start(unsigned int nservices);
	probe shutdown__done(uint64_t duration_ns);
	probe quiesce__request(const char *label, uint32_t reason,
		    uint32_t deadline_ms);
	probe quiesce__complete(const char *label, int status);

	/* Connection tracking */
	probe conn__accept(uid_t uid, unsigned int nconns);
	probe conn__close(unsigned int nconns);

	/* Startup orchestration */
	probe startup__begin(unsigned int nservices, unsigned int ntiers);
	probe startup__tier(unsigned int tier, unsigned int launched);
	probe startup__done(uint64_t duration_ms);

	/* On-demand launch */
	probe on__demand__launch(const char *name, const char *requester);
	probe on__demand__coalesce(const char *name);
	/* Launch-constraint refusal: endpoint, unit, the refused party */
	probe on__demand__deny(const char *name, const char *label,
	    const char *responsible);
	probe on__demand__ready(const char *name, unsigned int nwaiters);
	/* Waiters kept for the restart of the provider that exited */
	probe on__demand__park(const char *label, unsigned int nwaiters);
	probe on__demand__fail(const char *name, int error_code,
		    unsigned int nwaiters);
	probe on__demand__cancel(const char *requester, pid_t pid,
		    uint64_t launch_id, unsigned int nwaiters);
	probe on__demand__timeout(const char *name);
	probe endpoint__claim(const char *label, const char *name,
		    int error_code);
	probe endpoint__activate(const char *label, const char *name);
	probe endpoint__withdraw(const char *label, const char *name,
		    int error_code);

	/* Bundle registry */
	probe bundle__load(const char *name, unsigned int nservices, int system);
	probe bundle__scan(const char *dir, unsigned int nbundles);
	probe manifest__reject(const char *path, const char *reason, int system);

	/* Resource-ownership identity: action, label, exact ID (or "-"), state, errno. */
	probe identity(const char *action, const char *label,
	    const char *generation, int state, int error);

	/* Errors */
	probe error(const char *subsys, const char *msg);
	probe svc__exec__fail(const char *label, int error);
	probe capsule__disconnected(void);
	probe capsule__rpc__start(uint32_t a0, uint32_t a1, int a2);
	probe capsule__rpc__done(int a0, int a1);
	probe capsule__stale__reply(int a0);
	probe capsule__malformed__reply(uint32_t a0, uint32_t a1);
};
