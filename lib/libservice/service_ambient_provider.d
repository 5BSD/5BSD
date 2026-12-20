/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * USDT provider for the libservice ambient discovery path.  A process's
 * lookups go over its own line to the service manager, which the kernel
 * connects at its first cap_process(2) GET (channel-ipc-promotion.md 5.6.1).
 * Trace with:  dtrace -n 'service_ambient*:::'
 */
provider service_ambient {
	/* GET for the process's own line returned: error 0, or its errno. */
	probe line(int error);
};

/* Shared runtime policy; compiled with the ambient provider in one DOF object. */
/* SPDX-License-Identifier: BSD-2-Clause */
provider service_runtime {
	probe retry__scheduled(uintptr_t a0, uint32_t a1, uint64_t a2);
	probe retry__recovered(uintptr_t a0, uint32_t a1);
	probe health__change(uintptr_t a0, int a1, uint64_t a2);
	probe budget__rejected(int a0, uint32_t a1);
	probe budget__expired(uint64_t a0);
	probe lease__limit(uint64_t a0, uint64_t a1, int a2);
};
