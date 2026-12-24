/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * origin_dlopen's program (unix-illusion rev 8 4): its DT_NEEDED
 * libdqorigin.so.0 is found only through the run path $ORIGIN/../lib,
 * which rtld takes from AT_EXECPATH made canonical.  Starting at all is
 * the first check; it then prints, made canonical with realpath(3), the
 * file rtld loaded the library from ("libreal="), its own image's file
 * from dladdr(3) ("mainreal=") and AT_EXECPATH ("execreal=").
 */

#include <sys/param.h>
#include <sys/auxv.h>

#include <dlfcn.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

const char *dqorigin_file(void);

static void
canon(const char *key, const char *path)
{
	char rp[PATH_MAX];

	if (path == NULL)
		printf("%s=no path\n", key);
	else if (realpath(path, rp) == NULL)
		printf("%s=%s\n", key, strerror(errno));
	else
		printf("%s=%s\n", key, rp);
}

int
main(void)
{
	char ep[PATH_MAX];
	Dl_info di;
	int error;

	canon("libreal", dqorigin_file());
	canon("mainreal", dladdr((void *)(uintptr_t)main, &di) != 0 ?
	    di.dli_fname : NULL);
	error = elf_aux_info(AT_EXECPATH, ep, sizeof(ep));
	canon("execreal", error == 0 ? ep : NULL);
	return (0);
}
