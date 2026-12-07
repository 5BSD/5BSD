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
