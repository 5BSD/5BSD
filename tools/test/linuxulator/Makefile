# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
#
# Host-only checks: they compile guest-driver functions with doubles and run
# them as ordinary host programs (no mounts, no module operations).  Guest
# kernel tests run in disposable VMs.
PYTHON?=	python3.12

.PHONY: virtio-fs-lifecycle-test
virtio-fs-lifecycle-test:
	${PYTHON} -B ${.CURDIR}/virtio-fs-lifecycle-test.py

.PHONY: virtio-fs-notify-test
virtio-fs-notify-test:
	${PYTHON} -B ${.CURDIR}/virtio-fs-notify-test.py
