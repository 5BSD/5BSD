/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * kldcap: an empty module for tests/sys/kern/kld_capmode_test.  It
 * registers one module and does nothing else, so the test can load it,
 * check that capability mode cannot unload or reload it, and unload it
 * again without touching any subsystem.
 */

#include <sys/param.h>
#include <sys/kernel.h>
#include <sys/module.h>

static int
kldcap_modevent(module_t mod __unused, int type, void *arg __unused)
{

	switch (type) {
	case MOD_LOAD:
	case MOD_UNLOAD:
		return (0);
	default:
		return (EOPNOTSUPP);
	}
}

static moduledata_t kldcap_mod = {
	"kldcap",
	kldcap_modevent,
	NULL,
};

DECLARE_MODULE(kldcap, kldcap_mod, SI_SUB_DRIVERS, SI_ORDER_ANY);
MODULE_VERSION(kldcap, 1);
