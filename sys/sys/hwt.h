/*-
 * Copyright (c) 2023-2025 Ruslan Bukin <br@bsdpad.com>
 *
 * This work was supported by Innovate UK project 105694, "Digital Security
 * by Design (DSbD) Technology Platform Prototype".
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

/* User-visible header. */

#include <sys/param.h>
#include <sys/cpuset.h>
#include <sys/types.h>
#include <sys/hwt_record.h>

#ifndef _SYS_HWT_H_
#define _SYS_HWT_H_

#define	HWT_MAGIC		0x42
#define	HWT_IOC_ALLOC		_IOW(HWT_MAGIC, 0x00, struct hwt_alloc)
#define	HWT_IOC_START		_IOW(HWT_MAGIC, 0x01, struct hwt_start)
#define	HWT_IOC_STOP		_IOW(HWT_MAGIC, 0x02, struct hwt_stop)
#define	HWT_IOC_RECORD_GET	_IOW(HWT_MAGIC, 0x03, struct hwt_record_get)
#define	HWT_IOC_BUFPTR_GET	_IOW(HWT_MAGIC, 0x04, struct hwt_bufptr_get)
#define	HWT_IOC_SET_CONFIG	_IOW(HWT_MAGIC, 0x05, struct hwt_set_config)
#define	HWT_IOC_WAKEUP		_IOW(HWT_MAGIC, 0x06, struct hwt_wakeup)
#define	HWT_IOC_SVC_BUF		_IOW(HWT_MAGIC, 0x07, struct hwt_svc_buf)
#define	HWT_IOC_STATUS		_IOR(HWT_MAGIC, 0x08, struct hwt_status)
#define	HWT_IOC_RECORD_GET_V2	_IOW(HWT_MAGIC, 0x09, struct hwt_record_get_v2)
#define	HWT_IOC_PAUSE_PRECISE	_IOWR(HWT_MAGIC, 0x0a, struct hwt_pause_mode)
#define	HWT_IOC_PAUSE_ACK	_IOW(HWT_MAGIC, 0x0b, struct hwt_pause_ack)
#define	HWT_PAUSE_MODE_VERSION	1
#define	HWT_PAUSE_MODE_READY	0x48575041U

#define	HWT_STATUS_VERSION	1

#define	HWT_BACKEND_MAXNAMELEN	256

#define	HWT_MODE_THREAD		1
#define	HWT_MODE_CPU		2

struct hwt_alloc {
	size_t		bufsize;
	int		mode;
	pid_t		pid;		/* thread mode */
	cpuset_t	*cpu_map;	/* cpu mode only */
	size_t		cpusetsize;
	const char	*backend_name;
	int		*ident;
	int		kqueue_fd;
} __aligned(16);

struct hwt_start {
	int		reserved;
} __aligned(16);

struct hwt_stop {
	int		reserved;
} __aligned(16);

struct hwt_wakeup {
	int		reserved;
} __aligned(16);

struct hwt_record_user_entry {
	enum hwt_record_type	record_type;
	union {
		/*
		 * Used for MMAP, EXECUTABLE, INTERP,
		 * and KERNEL records.  For MMAP records, pgoff/len
		 * carry the mapping's file offset and length (0 when
		 * unknown) so nonstandard mappings can be biased
		 * correctly.
		 */
		struct {
			char fullpath[MAXPATHLEN];
			uintptr_t addr;
			uintptr_t baseaddr;
			off_t pgoff;
			size_t len;
		};
		/* Used for BUFFER records. */
		struct {
			int buf_id;
			int curpage;
			vm_offset_t offset;
		};
		/* Used for THREAD_* records. */
		int thread_id;
	};
} __aligned(16);

struct hwt_record_get {
	struct hwt_record_user_entry	*records;
	int				*nentries;
	int             wait;
} __aligned(16);

/* Versioned record array; the original record ABI remains unchanged. */
struct hwt_record_user_entry_v2 {
	struct hwt_record_user_entry record;
	uint64_t	pause_token; /* zero if no acknowledgement is needed */
	int32_t		pause_thread_id;
	uint32_t	reserved;
} __aligned(16);

struct hwt_pause_mode {
	uint32_t	version;
	uint32_t	reserved;
};

struct hwt_pause_ack {
	uint64_t	token;
	int32_t		thread_id;
	uint32_t	reserved;
};

struct hwt_record_get_v2 {
	struct hwt_record_user_entry_v2 *records;
	int				*nentries;
	int				wait;
} __aligned(16);

struct hwt_bufptr_get {
	int		*ident;
	vm_offset_t	*offset;
	uint64_t	*data;
} __aligned(16);

struct hwt_set_config {
	/* Configuration of ctx. */
	int			pause_on_mmap;

	/* The following passed to backend as is. */
	void			*config;
	size_t			config_size;
	int			config_version;
} __aligned(16);

/* Sticky first asynchronous error for the lifetime of a context. */
struct hwt_status {
	uint32_t	version;
	int32_t		error;
	int32_t		thread_id; /* HWT thread ID, or -1 if unavailable. */
	uint32_t	reserved;
};

struct hwt_svc_buf {
	/* The following passed to backend as is. */
	void			*data;
	size_t			data_size;
	int			data_version;
} __aligned(16);

#endif /* !_SYS_HWT_H_ */
