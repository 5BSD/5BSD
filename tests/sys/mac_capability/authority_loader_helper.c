/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
/* Dynamic-loader boundary fixture, launched only in the isolated test VM. */
#include <sys/types.h>
#include <sys/cap_authority.h>
#include <stdlib.h>
#include <unistd.h>

int
main(void)
{
	struct launch_grant_info info;

	if (auth_self(&info) == -1 ||
	    !info.valid || info.mode == 0 || !issetugid())
		return (1);
	return (0);
}
