/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard
 */
#ifndef _PF_JAIL_H_
#define _PF_JAIL_H_

struct mtx;
struct prison;
extern struct mtx pf_units_mtx;
extern u_int pf_bound_units_max;
int pf_jail_unit_acquire(struct prison *);
void pf_jail_unit_release(struct prison *);

#endif
