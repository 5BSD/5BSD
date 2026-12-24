/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard
 */
#ifndef _NET_IF_DATA_H_
#define _NET_IF_DATA_H_

#include <sys/types.h>

#ifdef _KERNEL
struct ifnet;
struct knote;
struct thread;
struct uio;

/*
 * Optional driver provider for IFNET_DERIVE_DATA. The core holds a provider
 * reference from before open until after close returns, including a handle
 * whose interface has been destroyed. The handle's per-call admission holds
 * driver state only for an operation, not for the file's lifetime.
 * open runs with ifnet_detach_sxlock shared. It must reject unsupported
 * interfaces with EOPNOTSUPP, publish a handle only on success, and unwind
 * its own failure. close runs without that interlock and may sleep.
 * ioctl enforces the data-only request allowlist. The provider must drain
 * all installed knotes before releasing their driver state.
 */
struct ifnet_data_ops {
	int (*open)(struct ifnet *, struct thread *, void **);
	void (*close)(void *);
	int (*read)(void *, struct uio *, int);
	int (*write)(void *, struct uio *, int);
	int (*ioctl)(void *, u_long, void *, int, struct thread *);
	int (*poll)(void *, int, struct thread *);
	int (*kqfilter)(void *, struct knote *);
};

int ifnet_data_register(const struct ifnet_data_ops *);
int ifnet_data_unregister(const struct ifnet_data_ops *);
const struct ifnet_data_ops *ifnet_data_acquire(void);
void ifnet_data_release(const struct ifnet_data_ops *);
#endif
#endif
