/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
/* Process-held discovery and attribution; authentication remains provider-owned. */
#ifndef _LIBSERVICE_SESSION_H_
#define _LIBSERVICE_SESSION_H_

#include <sys/cdefs.h>
#include <sys/types.h>
#include <sys/cap_process.h>
#include <sys/cap_authority.h>

__BEGIN_DECLS
/* Return an owned close-on-exec descriptor from process state. */
int service_ambient_lookup_fd(void);
/* Install a held reference; the caller still owns fd. */
int service_install_ambient_lookup(int fd);
int service_clear_ambient_lookup(void);
/* A new descriptor for this process's discovery route (its kernel slot). */
int service_get_ambient_lookup(void);
/* auth_install(2) of a single-use launch grant, independently of discovery. */
int service_authority_install(int token_fd);
int service_authority_clear(void);
/* auth_self(2): ENOENT when this process holds no grant. */
int service_authority_info(struct launch_grant_info *);
int service_process_info(struct mac_cap_process_info *info);
int service_origin_export(void);
int service_origin_set(int token_fd);
/* The caller retains the descriptor; rehomes only inherited membership. */
int service_session_join_fd(int coalition_fd);
__END_DECLS

#endif
