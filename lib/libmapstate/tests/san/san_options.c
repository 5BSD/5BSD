/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * The sanitized tier's runtime options (mapped-state design 13.5): a
 * report aborts the process, so a fuzz case sees a signal (its fault),
 * never an exit status it could take for a refusal.  Leak checking is
 * off: it needs to stop the process's threads, which a program in
 * capability mode cannot, and the fuzzers' property is the absence of
 * faults.  Reports are not symbolized: that runs llvm-symbolizer, which a
 * program in capability mode cannot start; the frames carry the module
 * and offset.
 */

#include <sys/types.h>
#include <sys/capsicum.h>

#include <dlfcn.h>
#include <errno.h>

const char	*__asan_default_options(void);
const char	*__ubsan_default_options(void);

const char *
__asan_default_options(void)
{

	return ("abort_on_error=1:detect_leaks=0:symbolize=0");
}

const char *
__ubsan_default_options(void)
{

	return ("abort_on_error=1:halt_on_error=1:print_stacktrace=1:"
	    "symbolize=0");
}

/*
 * The sanitizer runtime's interceptor of cap_ioctls_get(2) returns int, not
 * ssize_t, and marks maxcmds entries written whenever the call returns 0.
 * CAP_IOCTLS_ALL (INT64_MAX) comes back as 0xffffffff, so
 * caph_limit_stdio(3) took a descriptor with every ioctl allowed for one
 * with four billion, allocated their array and asked again, and the
 * interceptor then marked 32 GB written: the sanitized mapstatectl hung
 * (5bsd-issues 2026-12-08-compiler-rt-cap-ioctls-get-interceptor-int.md).
 * The interceptor cannot be replaced (the runtime defines the symbol), so
 * usr.sbin/mapstatectl/tests/san compiles the tool with
 * -Dcap_ioctls_get=san_cap_ioctls_get, which this file then defines as
 * libc's cap_ioctls_get, the next definition after the runtime's, whose
 * count is the full ssize_t.  (__syscall(2) is not a way around it: its
 * result came back as 0xffffffff as well, guest SD2-ON.)
 */
#ifdef cap_ioctls_get
#undef cap_ioctls_get
ssize_t	san_cap_ioctls_get(int, cap_ioctl_t *, size_t);

ssize_t
san_cap_ioctls_get(int fd, cap_ioctl_t *cmds, size_t maxcmds)
{
	static ssize_t (*real)(int, cap_ioctl_t *, size_t);

	if (real == NULL &&
	    (real = (ssize_t (*)(int, cap_ioctl_t *, size_t))dlsym(RTLD_NEXT,
	    "cap_ioctls_get")) == NULL) {
		errno = ENOSYS;
		return (-1);
	}
	return (real(fd, cmds, maxcmds));
}
#endif
