/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * The failure log of the interface-descriptor tests (ID1, ID2): steps run
 * in children and record each failed check on a shared page, which the
 * parent turns into ATF failures (log_report).  Include after
 * ifdesc_test.h.
 */

#ifndef _IFDESC_LOG_H_
#define	_IFDESC_LOG_H_

#include <stdarg.h>


#define	LOG_N	64

struct ifd_log {
	int	nfail;
	char	msg[LOG_N][200];
	char	name[4][IFNAMSIZ];
	int	val;		/* a value a sub-child reports */
};

static struct ifd_log *L;

static void
log_init(void)
{

	L = mmap(NULL, sizeof(*L), PROT_READ | PROT_WRITE,
	    MAP_SHARED | MAP_ANON, -1, 0);
	ATF_REQUIRE(L != MAP_FAILED);
	memset(L, 0, sizeof(*L));
}

static void __printflike(2, 3)
t_fail(int line, const char *fmt, ...)
{
	va_list ap;
	int i;

	i = __atomic_fetch_add(&L->nfail, 1, __ATOMIC_SEQ_CST);
	if (i >= LOG_N)
		return;
	snprintf(L->msg[i], sizeof(L->msg[i]), "line %d: ", line);
	va_start(ap, fmt);
	vsnprintf(L->msg[i] + strlen(L->msg[i]),
	    sizeof(L->msg[i]) - strlen(L->msg[i]), fmt, ap);
	va_end(ap);
}

#define	T(cond, ...) do {						\
	if (!(cond))							\
		t_fail(__LINE__, __VA_ARGS__);				\
} while (0)

/* Check an errno (0: success) against the expected one. */
#define	T_CHECK_ERRNO(got, expect, call) do {				\
	int _g = (got), _x = (expect);					\
	char _gs[64], _xs[64];						\
									\
	if (_g != _x) {							\
		strerror_r(_g, _gs, sizeof(_gs));			\
		strerror_r(_x, _xs, sizeof(_xs));			\
		t_fail(__LINE__, "%s: %d (%s), expected %d (%s)",	\
		    call, _g, _gs, _x, _xs);				\
	}								\
} while (0)

/* A system call: -1 and errno on failure.  expect: an errno, 0 success. */
#define	T_ERR(expect, call)	T_CHECK_ERRNO(IFD_ERR(call), expect, #call)

/* A helper that returns the errno itself (0: success). */
#define	T_RET(expect, call)	T_CHECK_ERRNO((call), expect, #call)

/* Parent: report the children's failures. */
static void
log_report(void)
{
	int i, n;

	n = MIN(L->nfail, LOG_N);
	for (i = 0; i < n; i++)
		ATF_CHECK_MSG(false, "%s", L->msg[i]);
	ATF_CHECK_EQ_MSG(0, L->nfail, "%d failed checks", L->nfail);
}

/* Run fn in a child of the calling process and wait for it. */
static void
t_sub(int jid, int (*fn)(void *), void *arg)
{
	int status;
	pid_t pid;

	(void)fflush(NULL);
	pid = fork();
	if (pid == -1) {
		t_fail(__LINE__, "fork: %s", strerror(errno));
		return;
	}
	if (pid == 0) {
		if (jid != 0 && jail_attach(jid) != 0)
			_exit(120);
		_exit(fn(arg));
	}
	if (waitpid(pid, &status, 0) != pid)
		t_fail(__LINE__, "waitpid: %s", strerror(errno));
	else if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
		t_fail(__LINE__, "sub-child status %#x", status);
}

#endif /* !_IFDESC_LOG_H_ */
