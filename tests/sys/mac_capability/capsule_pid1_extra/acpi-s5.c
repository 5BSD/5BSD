/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * Ask ACPI for S5 through the deprecated ACPIIO_SETSLPSTATE, which
 * acpi_EnterSleepState() turns into shutdown_nice(RB_POWEROFF): the same
 * SIGUSR2 with SI_KERNEL that the ACPI power button sends to init.
 * (acpiconf -s accepts only S1-S4, and ACPIIO_REQSLPSTATE refuses S5.)
 */
#include <sys/types.h>
#include <sys/ioctl.h>

#include <dev/acpica/acpiio.h>

#include <err.h>
#include <fcntl.h>

int
main(void)
{
	int fd, state = 5;

	if ((fd = open("/dev/acpi", O_RDWR)) == -1)
		err(1, "/dev/acpi");
	if (ioctl(fd, ACPIIO_SETSLPSTATE, &state) == -1)
		err(1, "ACPIIO_SETSLPSTATE S5");
	return (0);
}
