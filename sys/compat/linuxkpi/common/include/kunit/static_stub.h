/*
 * Copyright (c) 2025 The FreeBSD Foundation
 *
 * This software was developed by Björn Zeeb under sponsorship from
 * the FreeBSD Foundation.
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#ifndef	_LINUXKPI_KUNIT_STATIC_STUB_H
#define	_LINUXKPI_KUNIT_STATIC_STUB_H

#define	KUNIT_STATIC_STUB_REDIRECT(_fn, ...)	do { } while(0)

struct kunit;

/* No KUnit here: there is never a current test. */
static inline struct kunit *
kunit_get_current_test(void)
{

	return (NULL);
}

#endif /* _LINUXKPI_KUNIT_STATIC_STUB_H */
