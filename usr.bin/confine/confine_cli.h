/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * confine(1)'s pieces shared between its files: the connection to
 * BSDConfine(8) (confine.c) and the review verbs (review.c; slice CF2c).
 */
#ifndef _CONFINE_CLI_H_
#define	_CONFINE_CLI_H_

#include <stdbool.h>
#include <stdint.h>

#include "confine_proto.h"

struct fidl_bsd_connection;
extern struct fidl_bsd_connection *cf_conn;

/* Connect to org.5bsd.Confine; exits 125 on failure. */
void	cf_connect(void);
/* Run the connection until *done; 0 or the transport errno. */
int	cf_wait_flag(const bool *done);

/* confine review and confine shell (review.c). */
int	cf_review_main(int argc, char **argv);
int	cf_shell_main(int argc, char **argv);

/* confine run's core, shared by confine shell (confine.c). */
int	cf_run(int argc, char **argv, uint32_t flags, bool quiet,
	    char **expose, size_t nexpose, const char *base);

#endif /* !_CONFINE_CLI_H_ */
