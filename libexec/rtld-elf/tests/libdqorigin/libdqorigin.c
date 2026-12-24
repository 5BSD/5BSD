/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * origin_helper's library, found only through the helper's $ORIGIN/../lib
 * run path: it names the file the run-time linker loaded it from.
 */

#include <dlfcn.h>
#include <stddef.h>
#include <stdint.h>

const char *dqorigin_file(void);

static void
dqorigin_anchor(void)
{
}

/* The path rtld loaded this object from (dladdr(3)), or NULL. */
const char *
dqorigin_file(void)
{
	Dl_info di;

	if (dladdr((void *)(uintptr_t)dqorigin_anchor, &di) == 0)
		return (NULL);
	return (di.dli_fname);
}
