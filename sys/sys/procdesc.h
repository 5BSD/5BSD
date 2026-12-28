/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2009 Robert N. M. Watson
 * All rights reserved.
 *
 * This software was developed at the University of Cambridge Computer
 * Laboratory with support from a grant from Google, Inc.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

#ifndef _SYS_PROCDESC_H_
#define	_SYS_PROCDESC_H_

#include <sys/ioccom.h>
#include <sys/types.h>

#ifdef _KERNEL

#include <sys/selinfo.h>	/* struct selinfo */
#include <sys/_lock.h>
#include <sys/_mutex.h>

/*-
 * A process has at most one shared procdesc object.  Separate process
 * descriptor files can reference that object; duplicated descriptors can
 * share one such file.  The object also has a process-side reference and
 * remains allocated until the process and all file references are gone.
 *
 * Locking key:
 * (c) - Constant after initial setup.
 * (p) - Protected by the process descriptor mutex.
 * (r) - Atomic reference count.
 * (s) - Protected by selinfo.
 * (t) - Protected by the proctree_lock
 * (p|t) - Both procree_lock and process descriptor must be locked
 *	 for pd_fpcount
 */
struct proc;
struct sigio;
struct procdesc {
	/*
	 * Basic process descriptor state: the process, a cache of its pid to
	 * satisfy queries after the process exits, and process descriptor
	 * refcount.
	 */
	struct proc	*pd_proc;		/* (t) Process. */
	pid_t		 pd_pid;		/* (c) Cached pid. */
	pid_t		 pd_last_child;		/* (p) Pid of the last child. */
	u_int		 pd_refcount;		/* (r) Reference count. */
	u_int		 pd_fpcount;		/* (p|t) files referencing me */

	/*
	 * In-flight data and notification of events.
	 */
	int		 pd_flags;		/* (t) PD_ flags. */
	struct selinfo	 pd_selinfo;		/* (p) Event notification. */
	struct mtx	 pd_lock;		/* Protect data + events. */

	/* Exit status. */
	u_int		 pd_xexit;
	u_int		 pd_xsig;
	uint32_t	 pd_reaper_exit;	/* (p) Immutable exit census flags. */
	struct __wrusage pd_wrusage;
	siginfo_t	 pd_siginfo;
};

/*
 * Locking macros for the procdesc itself.
 */
#define	PROCDESC_LOCK_DESTROY(pd)	mtx_destroy(&(pd)->pd_lock)
#define	PROCDESC_LOCK_INIT(pd)	mtx_init(&(pd)->pd_lock, "procdesc", NULL, \
				    MTX_DEF)
#define	PROCDESC_LOCK(pd)	mtx_lock(&(pd)->pd_lock)
#define	PROCDESC_UNLOCK(pd)	mtx_unlock(&(pd)->pd_lock)

/*
 * Flags for the pd_flags field.
 */
#define	PDF_EXIT_INFO	0x00000001	/* Exit info calculated. */
#define	PDF_EXITED	0x00000004	/* Process exited. */
#define	PDF_SELF	0x00000010	/* Created by pdself(); self-close detaches. */

/*
 * Flags for file f_pdflags.
 */
#define	F_PD_NOKILL	0x00000001	/* Opened with PD_DAEMON. Don't send
					   SIGKILL when file closes. */
#define	F_PD_NOFINSTALL	0x00000002	/* Procdesc file is closing because
					   finstall() failed */

/*
 * In-kernel interfaces to process descriptors.
 */
bool	 procdesc_exit(struct proc *);
void	 procdesc_fork(struct proc *p, pid_t child_pid);
void	 procdesc_jobstate(struct proc *p);
int	 kern_pdgetpid(struct thread *, int fd, const cap_rights_t *,
	    pid_t *pidp);
void	 procdesc_new(struct proc *, int);
void	 procdesc_finit(struct procdesc *, struct file *);
pid_t	 procdesc_pid(struct file *);
void	 procdesc_reap(struct proc *);
void	 procdesc_knote(struct proc *, int);
void	 procdesc_fill_winfo(struct procdesc *pd, bool proc_locked);

int	 procdesc_falloc(struct thread *, struct file **, int *, int,
	    struct filecaps *);
int	 fget_procdesc(struct thread *td, int pfd,
	    const cap_rights_t *cap_rights, int wrong_type_error,
	    struct file **pfp, struct procdesc **pdp, struct proc **pp);
/* Shared identity. The object, each file and in-flight users hold refs. */
struct job_watch {
	LIST_ENTRY(job_watch) link;
	void (*notify)(void *);
	void *arg;
	bool armed;
};

struct job_identity {
	struct mtx lock;
	struct selinfo events;
	bool ended;
	bool owner_closed;
	LIST_HEAD(, job_watch) watches;
	u_int refs;
	pid_t id;
	short type;
};

int	jobdesc_get(struct thread *, int, short, uint64_t, struct job_identity **);
int	jobdesc_install(struct thread *, struct job_identity *, uint64_t);
struct job_identity *jobdesc_hold(struct job_identity **, short, pid_t);
void	jobdesc_drop(struct job_identity *);
void	jobdesc_end(struct job_identity *);
bool	jobdesc_watch(struct job_identity *, struct job_watch *);
bool	jobdesc_unwatch(struct job_identity *, struct job_watch *);
bool	jobdesc_has_live(struct job_identity *);
int	jobdesc_signal(struct job_identity *, struct ucred *, int, struct proc *);
#define	F_JOB_OWNER	0x00000001	/* f_pdflags on a job file */

int	jobdesc_setpgid(struct thread *, struct procdesc *,
	    const struct job_identity *, struct job_identity *);
int	jobdesc_setsid(struct thread *, struct job_identity *);

#else /* !_KERNEL */

#include <sys/cdefs.h>
#include <sys/_types.h>

#ifndef _PID_T_DECLARED
typedef	__pid_t		pid_t;
#define	_PID_T_DECLARED
#endif

struct rusage;

/*
 * Process descriptor system calls.
 */
__BEGIN_DECLS
struct __wrusage;
struct __siginfo;
struct audit_token;

pid_t	 pdfork(int *, int);
pid_t	 pdrfork(int *, int, int);
int	 pdkill(int, int);
int	 pdgetpgrp(int pd);
int	 pdgetsid(int pd);
int	 pgdgetid(int fd);
int	 sdgetid(int fd);
int	 pgdcreate(int pd, int flags);
int	 pdsetpgid(int pd, int pgd);
int	 sdcreate(int flags);
int	 pgdkill(int pgd, int sig);
int	 pgdwait(int fd, int *status, int options, struct __wrusage *wrusage,
	    struct __siginfo *info);
int	 sdwait(int fd, int *status, int options, struct __wrusage *wrusage,
	    struct __siginfo *info);
int	 pdgetpid(int, pid_t *);
int	 pdincapmode(int);
int	 pdopenpid(pid_t, int);
int	 pdopentoken(const struct audit_token *, int);
int	 pdwait(int, int *, int, struct __wrusage *, struct __siginfo *);
int	 pddupfd(int, int, int);
pid_t	 pdrfork_thread(int *, int, int, void *, int (*)(void *), void *);
int	 pdself(int *, int);
int	 pdcmp(int, int, int *);
int	 pdptrace(int, int, int, void *, int);
__END_DECLS

#endif /* _KERNEL */

/* Raw monotonic process start time, unchanged by wall-clock adjustments.
 * Querying through a process descriptor pins the process while its birth
 * identity is compared against a durable child record. */
struct pd_birth_identity {
	pid_t pid;
	uint32_t reserved;
	uint64_t start_sec;
	uint64_t start_usec;
};
#define PDIOC_GET_BIRTH_IDENTITY _IOR('P', 80, struct pd_birth_identity)

/* Snapshot at exit, before reaper abandonment. This is not a live census or
 * proof that descendants of a non-reaper have exited. Reserved fields are zero.
 * A retained descriptor preserves the snapshot after the process is reaped. */
struct pd_reaper_exit {
	uint32_t flags;
	uint32_t reserved;
};
#define PD_REAPER_EXITED		0x01
#define PD_REAPER_OWNED		0x02
#define PD_REAPER_EMPTY		0x04
#define PDIOC_GET_REAPER_EXIT _IOR('P', 81, struct pd_reaper_exit)


/* Flags for pgdcreate(2) and sdcreate(2). */
#define	JOBDESC_OWN	0x00000001	/* Terminate members on last close. */

/* Flags for pdfork(2). */
#define	PD_DAEMON	0x00000001	/* Don't exit when procdesc closes. */
#define	PD_CLOEXEC	0x00000002	/* Close file descriptor on exec. */
#define	PD_NOWAITPID	0x00000004	/* Reap without waitpid(). */
#define	PD_PTRACE_CAP	0x00000008	/* Allow PT_PROCDESC in cap mode. */
#define	PD_PROTECTED	0x00000010	/* No ambient process control from birth. */

#define	PD_ALLOWED_AT_FORK	\
    (PD_DAEMON | PD_CLOEXEC | PD_NOWAITPID | PD_PTRACE_CAP | PD_PROTECTED)
#define	PD_ALLOWED_AT_OPENPID	(PD_DAEMON | PD_CLOEXEC | PD_PTRACE_CAP)

#endif /* !_SYS_PROCDESC_H_ */
