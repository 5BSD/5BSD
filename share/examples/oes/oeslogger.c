/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 * All rights reserved.
 *
 * oeslogger - Log OES events as JSON (similar to macOS eslogger)
 *
 * Usage: oeslogger [-dnp] [-m path] [-o file] [event_type ...]
 *   -d       Observe only this process and its descendant subtree
 *   -n       Disable automatic self and /dev/ noise mutes
 *   -m path  Add a prefix path mute (repeatable)
 *   -o file  Write output to file (append mode; default: stdout)
 *   -p       Pretty-print JSON output
 *   -l       List available event names
 *
 * Examples:
 *   oeslogger                            # All events to stdout
 *   oeslogger -o /var/log/oes.ndjson     # Log to file
 *   oeslogger exec open create unlink    # Specific events only
 *   oeslogger -p exec fork exit          # Pretty-printed
 *   oeslogger exec open | jq .           # Pipe NDJSON to jq
 *
 * Output is one JSON object per line (NDJSON) unless -p is used.
 * Each event includes an "auth_capable" field indicating whether
 * the event type has an AUTH variant that could block operations.
 * Requires root or appropriate MAC privileges.
 */

#include <sys/types.h>
#include <sys/param.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <sys/user.h>

#include <arpa/inet.h>
#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sysexits.h>
#include <time.h>
#include <unistd.h>

#include "liboes.h"
#ifdef FIVEBSD_TRACE
#include "oeslogger_diagnostics.h"
#else
#define OESLOGGER_TRACE_EVENT_HANDLED(a, b) do { } while (0)
#define OESLOGGER_TRACE_WAIT_DONE(a, b) do { } while (0)
#define OESLOGGER_TRACE_DISPATCH_ERROR(a, b) do { } while (0)
#endif

static volatile sig_atomic_t running = 1;
static bool pretty = false;
static FILE *outfp;

static void
sighandler(int sig __unused)
{
	running = 0;
}

/*
 * JSON output helpers.
 *
 * All helpers take a FILE *fp for output redirection (-o flag).
 * Strings are escaped for JSON safety.
 */

static void
json_escape_byte(unsigned char c, FILE *fp)
{

	switch (c) {
	case '"':  fputs("\\\"", fp); break;
	case '\\': fputs("\\\\", fp); break;
	case '\b': fputs("\\b", fp); break;
	case '\f': fputs("\\f", fp); break;
	case '\n': fputs("\\n", fp); break;
	case '\r': fputs("\\r", fp); break;
	case '\t': fputs("\\t", fp); break;
	default:
		if (c < 0x20 || c >= 0x80)
			fprintf(fp, "\\u%04x", c);
		else
			fputc(c, fp);
		break;
	}
}

static size_t
utf8_sequence_len(const unsigned char *s, size_t remaining)
{
	unsigned char c0;

	if (s == NULL || remaining == 0)
		return (0);

	c0 = s[0];
	if (c0 <= 0x7f)
		return (1);

	if (remaining >= 2 && c0 >= 0xc2 && c0 <= 0xdf &&
	    s[1] >= 0x80 && s[1] <= 0xbf)
		return (2);

	if (remaining >= 3) {
		if (c0 == 0xe0 &&
		    s[1] >= 0xa0 && s[1] <= 0xbf &&
		    s[2] >= 0x80 && s[2] <= 0xbf)
			return (3);
		if ((c0 >= 0xe1 && c0 <= 0xec) || (c0 >= 0xee && c0 <= 0xef)) {
			if (s[1] >= 0x80 && s[1] <= 0xbf &&
			    s[2] >= 0x80 && s[2] <= 0xbf)
				return (3);
		}
		if (c0 == 0xed &&
		    s[1] >= 0x80 && s[1] <= 0x9f &&
		    s[2] >= 0x80 && s[2] <= 0xbf)
			return (3);
	}

	if (remaining >= 4) {
		if (c0 == 0xf0 &&
		    s[1] >= 0x90 && s[1] <= 0xbf &&
		    s[2] >= 0x80 && s[2] <= 0xbf &&
		    s[3] >= 0x80 && s[3] <= 0xbf)
			return (4);
		if (c0 >= 0xf1 && c0 <= 0xf3 &&
		    s[1] >= 0x80 && s[1] <= 0xbf &&
		    s[2] >= 0x80 && s[2] <= 0xbf &&
		    s[3] >= 0x80 && s[3] <= 0xbf)
			return (4);
		if (c0 == 0xf4 &&
		    s[1] >= 0x80 && s[1] <= 0x8f &&
		    s[2] >= 0x80 && s[2] <= 0xbf &&
		    s[3] >= 0x80 && s[3] <= 0xbf)
			return (4);
	}

	return (0);
}

static void
json_escape_bytes(const unsigned char *s, size_t maxlen, bool stop_at_nul,
    FILE *fp)
{
	size_t i;

	if (s == NULL || maxlen == 0 || s[0] == '\0') {
		fputs("\"\"", fp);
		return;
	}

	fputc('"', fp);
	for (i = 0; i < maxlen; i++) {
		size_t utf8_len;

		if (stop_at_nul && s[i] == '\0')
			break;

		utf8_len = utf8_sequence_len(&s[i], maxlen - i);
		if (utf8_len > 1) {
			size_t j;

			for (j = 0; j < utf8_len; j++)
				fputc(s[i + j], fp);
			i += utf8_len - 1;
			continue;
		}

		json_escape_byte(s[i], fp);
	}
	fputc('"', fp);
}

static void
json_escape(const char *s, FILE *fp)
{

	if (s == NULL || s[0] == '\0') {
		fputs("\"\"", fp);
		return;
	}

	json_escape_bytes((const unsigned char *)s, strlen(s), false, fp);
}

/*
 * Bounded JSON string escape -- for buffers that may not be NUL-terminated.
 * Writes at most `maxlen` bytes from `s`.
 */
static void
json_escape_n(const char *s, size_t maxlen, FILE *fp)
{

	json_escape_bytes((const unsigned char *)s, maxlen, true, fp);
}

static bool
message_range_valid(const oes_message_t *msg, uint32_t off, uint32_t len)
{

	return (off >= msg->em_struct_size && off <= msg->em_size &&
	    len <= msg->em_size - off);
}

/* Indent helper for pretty-printing */
static void
indent(FILE *fp, int depth)
{
	int i;

	if (!pretty)
		return;
	for (i = 0; i < depth; i++)
		fputs("  ", fp);
}

static void
nl(FILE *fp)
{
	if (pretty)
		fputc('\n', fp);
}

static void
sep(FILE *fp)
{
	if (pretty)
		fputs(": ", fp);
	else
		fputc(':', fp);
}

/* Key-value primitives */
static void
json_kv_str(FILE *fp, int depth, const char *key, const char *val, bool comma)
{
	indent(fp, depth);
	json_escape(key, fp);
	sep(fp);
	json_escape(val, fp);
	if (comma) fputc(',', fp);
	nl(fp);
}

static void
json_kv_int(FILE *fp, int depth, const char *key, int64_t val, bool comma)
{
	indent(fp, depth);
	json_escape(key, fp);
	sep(fp);
	fprintf(fp, "%jd", (intmax_t)val);
	if (comma) fputc(',', fp);
	nl(fp);
}

static void
json_kv_uint(FILE *fp, int depth, const char *key, uint64_t val, bool comma)
{
	indent(fp, depth);
	json_escape(key, fp);
	sep(fp);
	fprintf(fp, "%ju", (uintmax_t)val);
	if (comma) fputc(',', fp);
	nl(fp);
}

static void
json_kv_bool(FILE *fp, int depth, const char *key, bool val, bool comma)
{
	indent(fp, depth);
	json_escape(key, fp);
	sep(fp);
	fputs(val ? "true" : "false", fp);
	if (comma) fputc(',', fp);
	nl(fp);
}

static void
obj_open(FILE *fp, int depth, const char *key, bool is_array)
{
	indent(fp, depth);
	if (key != NULL) {
		json_escape(key, fp);
		sep(fp);
	}
	fputc(is_array ? '[' : '{', fp);
	nl(fp);
}

static void
obj_close(FILE *fp, int depth, bool is_array, bool comma)
{
	indent(fp, depth);
	fputc(is_array ? ']' : '}', fp);
	if (comma) fputc(',', fp);
	nl(fp);
}

static const char *
abi_name(uint8_t abi)
{
	switch (abi) {
	case EP_ABI_FREEBSD: return "freebsd";
	case EP_ABI_LINUX:   return "linux";
	default:             return "unknown";
	}
}

/*
 * Emit process info as JSON object.
 * msg is needed to resolve string table offsets.
 */
static void
emit_process(FILE *fp, int depth, const char *key, const oes_message_t *msg,
    const oes_process_t *proc, bool comma)
{

	obj_open(fp, depth, key, false);

	/* Token (for muting correlation and pid-reuse detection) */
	json_kv_uint(fp, depth + 1, "token_id", proc->ep_token.ept_id, true);
	json_kv_uint(fp, depth + 1, "token_uniqueid", proc->ep_token.ept_uniqueid, true);
	json_kv_uint(fp, depth + 1, "imageid", proc->ep_imageid, true);

	/* IDs */
	json_kv_int(fp, depth + 1, "pid", proc->ep_pid, true);
	json_kv_int(fp, depth + 1, "ppid", proc->ep_ppid, true);
	json_kv_int(fp, depth + 1, "original_ppid",
	    proc->ep_original_ppid, true);
	json_kv_int(fp, depth + 1, "reaper_pid", proc->ep_reaper_pid, true);
	/* Capability-plane coalition identity (0 when in no coalition) */
	json_kv_uint(fp, depth + 1, "coalition", proc->ep_coalition, true);
	json_kv_uint(fp, depth + 1, "responsible_coalition",
	    proc->ep_responsible_coalition, true);
	json_kv_int(fp, depth + 1, "responsible_pid",
	    proc->ep_responsible_pid, true);
	/* Base exclusion and managed authority (cap_process(2)) */
	json_kv_bool(fp, depth + 1, "cap_excluded",
	    (proc->ep_flags & EP_FLAG_CAP_EXCLUDED) != 0, true);
	json_kv_bool(fp, depth + 1, "cap_managed",
	    (proc->ep_flags & EP_FLAG_CAP_MANAGED) != 0, true);
	json_kv_uint(fp, depth + 1, "cap_roles", proc->ep_cap_roles, true);
	json_kv_str(fp, depth + 1, "pcomm", proc->ep_pcomm, true);
	json_kv_int(fp, depth + 1, "pgid", proc->ep_pgid, true);
	json_kv_int(fp, depth + 1, "sid", proc->ep_sid, true);
	json_kv_uint(fp, depth + 1, "state", proc->ep_state, true);
	json_kv_uint(fp, depth + 1, "num_threads", proc->ep_num_threads, true);
	json_kv_int(fp, depth + 1, "nice", proc->ep_nice, true);
	json_kv_uint(fp, depth + 1, "osrel", proc->ep_osrel, true);
	json_kv_uint(fp, depth + 1, "fibnum", proc->ep_fibnum, true);

	/* Credentials */
	json_kv_int(fp, depth + 1, "uid", proc->ep_uid, true);
	json_kv_int(fp, depth + 1, "ruid", proc->ep_ruid, true);
	json_kv_int(fp, depth + 1, "suid", proc->ep_suid, true);
	json_kv_int(fp, depth + 1, "gid", proc->ep_gid, true);
	json_kv_int(fp, depth + 1, "rgid", proc->ep_rgid, true);
	json_kv_int(fp, depth + 1, "sgid", proc->ep_sgid, true);
	json_kv_uint(fp, depth + 1, "credential_flags",
	    proc->ep_cred_flags, true);

	/* ABI */
	json_kv_int(fp, depth + 1, "abi", proc->ep_abi, true);
	json_kv_str(fp, depth + 1, "abi_name", abi_name(proc->ep_abi), true);

	/* Timing */
	json_kv_int(fp, depth + 1, "start_sec", proc->ep_start_sec, true);
	json_kv_int(fp, depth + 1, "start_usec", proc->ep_start_usec, true);

	/* Supplementary groups (array holds up to 16, ngroups may be higher) */
	json_kv_int(fp, depth + 1, "ngroups", proc->ep_ngroups, true);
	if (proc->ep_ngroups > 0) {
		int gi;
		int n = proc->ep_ngroups < 16 ? proc->ep_ngroups : 16;

		obj_open(fp, depth + 1, "groups", true);
		for (gi = 0; gi < n; gi++) {
			indent(fp, depth + 2);
			fprintf(fp, "%d", proc->ep_groups[gi]);
			if (gi + 1 < n)
				fputc(',', fp);
			nl(fp);
		}
		obj_close(fp, depth + 1, true, true);
	}

	/* Audit info */
	json_kv_int(fp, depth + 1, "auid", proc->ep_auid, true);
	json_kv_uint(fp, depth + 1, "asid", proc->ep_asid, true);
	json_kv_uint(fp, depth + 1, "audit_mask_success",
	    proc->ep_audit_mask_success, true);
	json_kv_uint(fp, depth + 1, "audit_mask_failure",
	    proc->ep_audit_mask_failure, true);
	json_kv_uint(fp, depth + 1, "audit_terminal_port",
	    proc->ep_audit_term_port, true);
	json_kv_uint(fp, depth + 1, "audit_terminal_type",
	    proc->ep_audit_term_type, true);
	json_kv_uint(fp, depth + 1, "audit_terminal_addr0",
	    proc->ep_audit_term_addr[0], true);
	json_kv_uint(fp, depth + 1, "audit_terminal_addr1",
	    proc->ep_audit_term_addr[1], true);
	json_kv_uint(fp, depth + 1, "audit_terminal_addr2",
	    proc->ep_audit_term_addr[2], true);
	json_kv_uint(fp, depth + 1, "audit_terminal_addr3",
	    proc->ep_audit_term_addr[3], true);
	json_kv_uint(fp, depth + 1, "audit_flags",
	    proc->ep_audit_flags, true);

	/* Jail */
	json_kv_int(fp, depth + 1, "jid", proc->ep_jid, true);
	if (proc->ep_jid > 0) {
		json_kv_str(fp, depth + 1, "jailname",
		    oes_msg_string(msg, proc->ep_jailname_off), true);
		/* The jail's place among nested jails, e.g. "web.db". */
		json_kv_str(fp, depth + 1, "jail_fullname",
		    oes_msg_string(msg, proc->ep_jail_fullname_off), true);
	}

	/* Names and paths */
	json_kv_str(fp, depth + 1, "comm", proc->ep_comm, true);
	json_kv_str(fp, depth + 1, "path",
	    oes_msg_string(msg, proc->ep_path_off), true);
	json_kv_str(fp, depth + 1, "cwd",
	    oes_msg_string(msg, proc->ep_cwd_off), true);
	json_kv_str(fp, depth + 1, "tty", proc->ep_tty, true);
	json_kv_str(fp, depth + 1, "login", proc->ep_login, true);
	json_kv_str(fp, depth + 1, "loginclass", proc->ep_loginclass, true);
	json_kv_bool(fp, depth + 1, "path_unavailable",
	    (proc->ep_meta_flags & OES_PROC_META_PATH_UNAVAILABLE) != 0, true);
	json_kv_bool(fp, depth + 1, "path_truncated",
	    (proc->ep_meta_flags & OES_PROC_META_PATH_TRUNCATED) != 0, true);
	json_kv_bool(fp, depth + 1, "cwd_unavailable",
	    (proc->ep_meta_flags & OES_PROC_META_CWD_UNAVAILABLE) != 0, true);
	json_kv_bool(fp, depth + 1, "groups_truncated",
	    (proc->ep_meta_flags & OES_PROC_META_GROUPS_TRUNCATED) != 0, true);
	json_kv_bool(fp, depth + 1, "parent_unavailable",
	    (proc->ep_meta_flags & OES_PROC_META_PARENT_UNAVAILABLE) != 0, true);
	json_kv_bool(fp, depth + 1, "session_unavailable",
	    (proc->ep_meta_flags & OES_PROC_META_SESSION_UNAVAILABLE) != 0, true);
	json_kv_bool(fp, depth + 1, "credentials_unavailable",
	    (proc->ep_meta_flags & OES_PROC_META_CREDENTIALS_UNAVAILABLE) != 0,
	    true);

	/* All flags */
	json_kv_bool(fp, depth + 1, "setuid",
	    (proc->ep_flags & EP_FLAG_SETUID) != 0, true);
	json_kv_bool(fp, depth + 1, "setgid",
	    (proc->ep_flags & EP_FLAG_SETGID) != 0, true);
	json_kv_bool(fp, depth + 1, "jailed",
	    (proc->ep_flags & EP_FLAG_JAILED) != 0, true);
	json_kv_bool(fp, depth + 1, "capmode",
	    (proc->ep_flags & EP_FLAG_CAPMODE) != 0, true);
	json_kv_bool(fp, depth + 1, "traced",
	    (proc->ep_flags & EP_FLAG_TRACED) != 0, true);
	json_kv_bool(fp, depth + 1, "system",
	    (proc->ep_flags & EP_FLAG_SYSTEM) != 0, true);
	json_kv_bool(fp, depth + 1, "exiting",
	    (proc->ep_flags & EP_FLAG_WEXIT) != 0, true);
	json_kv_bool(fp, depth + 1, "did_exec",
	    (proc->ep_flags & EP_FLAG_EXEC) != 0, true);
	json_kv_bool(fp, depth + 1, "has_ctty",
	    (proc->ep_flags & EP_FLAG_CONTROLT) != 0, true);
	json_kv_bool(fp, depth + 1, "is_oes_client",
	    (proc->ep_flags & EP_FLAG_OES_CLIENT) != 0, true);
	json_kv_bool(fp, depth + 1, "linux",
	    (proc->ep_flags & EP_FLAG_LINUX) != 0, false);

	obj_close(fp, depth, false, comma);
}

/*
 * Emit file info as JSON object
 */
static void
emit_file(FILE *fp, int depth, const char *key, const oes_message_t *msg,
    const oes_file_t *file, bool comma)
{
	const char *type_name;

	switch (file->ef_type) {
	case EF_TYPE_REG:  type_name = "file"; break;
	case EF_TYPE_DIR:  type_name = "directory"; break;
	case EF_TYPE_LNK:  type_name = "symlink"; break;
	case EF_TYPE_CHR:  type_name = "chardev"; break;
	case EF_TYPE_BLK:  type_name = "blockdev"; break;
	case EF_TYPE_FIFO: type_name = "fifo"; break;
	case EF_TYPE_SOCK: type_name = "socket"; break;
	default:           type_name = "unknown"; break;
	}

	obj_open(fp, depth, key, false);

	/* Token (for cache/muting correlation) */
	json_kv_uint(fp, depth + 1, "token_id", file->ef_token.eft_id, true);
	json_kv_uint(fp, depth + 1, "token_dev", file->ef_token.eft_dev, true);

	/* Identity */
	json_kv_str(fp, depth + 1, "path",
	    oes_msg_string(msg, file->ef_path_off), true);
	json_kv_str(fp, depth + 1, "type", type_name, true);
	json_kv_uint(fp, depth + 1, "ino", file->ef_ino, true);
	json_kv_uint(fp, depth + 1, "dev", file->ef_dev, true);
	json_kv_bool(fp, depth + 1, "path_unavailable",
	    (file->ef_meta_flags & OES_FILE_META_PATH_UNAVAILABLE) != 0, true);
	json_kv_bool(fp, depth + 1, "path_requested",
	    (file->ef_meta_flags & OES_FILE_META_PATH_REQUESTED) != 0, true);
	json_kv_bool(fp, depth + 1, "path_truncated",
	    (file->ef_meta_flags & OES_FILE_META_PATH_TRUNCATED) != 0, true);

	/* Size */
	json_kv_uint(fp, depth + 1, "size", file->ef_size, true);
	json_kv_uint(fp, depth + 1, "blocks", file->ef_blocks, true);
	json_kv_uint(fp, depth + 1, "allocated_bytes",
	    file->ef_allocated_bytes, true);
	json_kv_uint(fp, depth + 1, "block_size", file->ef_block_size, true);
	json_kv_uint(fp, depth + 1, "generation", file->ef_generation, true);
	json_kv_uint(fp, depth + 1, "rdev", file->ef_rdev, true);
	json_kv_uint(fp, depth + 1, "filerev", file->ef_filerev, true);

	/* Ownership and permissions */
	json_kv_int(fp, depth + 1, "uid", file->ef_uid, true);
	json_kv_int(fp, depth + 1, "gid", file->ef_gid, true);
	json_kv_uint(fp, depth + 1, "mode", file->ef_mode, true);
	{
		char obuf[16];
		snprintf(obuf, sizeof(obuf), "%07o", file->ef_mode);
		json_kv_str(fp, depth + 1, "mode_octal", obuf, true);
	}
	json_kv_uint(fp, depth + 1, "flags", file->ef_flags, true);
	json_kv_uint(fp, depth + 1, "nlink", file->ef_nlink, true);

	/* Timestamps */
	json_kv_int(fp, depth + 1, "atime", file->ef_atime, true);
	json_kv_int(fp, depth + 1, "mtime", file->ef_mtime, true);
	json_kv_int(fp, depth + 1, "ctime", file->ef_ctime, true);
	json_kv_int(fp, depth + 1, "birthtime", file->ef_birthtime, true);
	json_kv_int(fp, depth + 1, "atime_nsec", file->ef_atime_nsec, true);
	json_kv_int(fp, depth + 1, "mtime_nsec", file->ef_mtime_nsec, true);
	json_kv_int(fp, depth + 1, "ctime_nsec", file->ef_ctime_nsec, true);
	json_kv_int(fp, depth + 1, "birthtime_nsec",
	    file->ef_birthtime_nsec, true);
	json_kv_uint(fp, depth + 1, "vattr_flags", file->ef_vaflags, true);
	json_kv_bool(fp, depth + 1, "attributes_unavailable",
	    (file->ef_meta_flags & OES_FILE_META_ATTR_UNAVAILABLE) != 0, true);
	json_kv_bool(fp, depth + 1, "proposed_attributes",
	    (file->ef_meta_flags & OES_FILE_META_PROPOSED_ATTRS) != 0, true);
	json_kv_bool(fp, depth + 1, "filesystem_type_unavailable",
	    (file->ef_meta_flags & OES_FILE_META_FSTYPE_UNAVAILABLE) != 0, true);
	json_kv_bool(fp, depth + 1, "presented",
	    (file->ef_meta_flags & OES_FILE_META_PRESENTED) != 0, true);

	/* Filesystem */
	json_kv_str(fp, depth + 1, "fstype", file->ef_fstype, false);

	obj_close(fp, depth, false, comma);
}

/*
 * Emit a socket address
 */
static void
emit_sockaddr(FILE *fp, int depth, const char *key,
    const oes_sockaddr_t *addr, bool comma)
{
	char addrbuf[INET6_ADDRSTRLEN];

	obj_open(fp, depth, key, false);
	json_kv_int(fp, depth + 1, "family", addr->esa_family, true);

	switch (addr->esa_family) {
	case AF_INET:
		inet_ntop(AF_INET, &addr->esa_addr.v4,
		    addrbuf, sizeof(addrbuf));
		json_kv_str(fp, depth + 1, "address", addrbuf, true);
		json_kv_int(fp, depth + 1, "port",
		    ntohs(addr->esa_port), false);
		break;
	case AF_INET6:
		inet_ntop(AF_INET6, addr->esa_addr.v6,
		    addrbuf, sizeof(addrbuf));
		json_kv_str(fp, depth + 1, "address", addrbuf, true);
		json_kv_int(fp, depth + 1, "port",
		    ntohs(addr->esa_port), false);
		break;
	case AF_UNIX:
		json_kv_str(fp, depth + 1, "path",
		    addr->esa_addr.path, false);
		break;
	default:
		json_kv_int(fp, depth + 1, "raw_family",
		    addr->esa_family, false);
		break;
	}
	obj_close(fp, depth, false, comma);
}

/*
 * Emit event-specific data.
 *
 * Dispatch by exact event type to avoid offset collisions between
 * AUTH and NOTIFY enums (e.g., NOTIFY_EXIT=0x1002 vs AUTH_OPEN=0x0002
 * would both be base 0x0002).
 */
static void
emit_event_data(FILE *fp, int depth, const oes_message_t *msg)
{
	oes_event_type_t ev = msg->em_event;

	switch (ev) {
	/* --- EXEC --- */
	case OES_EVENT_AUTH_EXEC:
	case OES_EVENT_NOTIFY_EXEC:
		obj_open(fp, depth, "event_data", false);
		emit_process(fp, depth + 1, "target", msg,
		    &msg->em_event_data.exec.target, true);
		emit_file(fp, depth + 1, "executable", msg,
		    &msg->em_event_data.exec.executable, true);
		json_kv_int(fp, depth + 1, "argc",
		    msg->em_event_data.exec.argc, true);
		json_kv_int(fp, depth + 1, "envc",
		    msg->em_event_data.exec.envc, true);
		json_kv_uint(fp, depth + 1, "argv_len",
		    msg->em_event_data.exec.argv_len, true);
		json_kv_uint(fp, depth + 1, "envp_len",
		    msg->em_event_data.exec.envp_len, true);
		json_kv_bool(fp, depth + 1, "argv_truncated",
		    (msg->em_event_data.exec.flags & EE_FLAG_ARGV_TRUNCATED) != 0, true);
		json_kv_bool(fp, depth + 1, "envp_truncated",
		    (msg->em_event_data.exec.flags & EE_FLAG_ENVP_TRUNCATED) != 0, true);

		/*
		 * Always emit both argv and envp arrays (empty if no data)
		 * to avoid trailing comma issues with conditional blocks.
		 * Use json_escape_n for bounded access into the args buffer.
		 */
		{
			uint32_t argv_off = msg->em_event_data.exec.argv_off;
			uint32_t argv_len = msg->em_event_data.exec.argv_len;
			uint32_t envp_off = msg->em_event_data.exec.envp_off;
			uint32_t envp_len = msg->em_event_data.exec.envp_len;
			const char *argv_data = (argv_off > 0 &&
			    message_range_valid(msg, argv_off, argv_len)) ?
			    (const char *)msg + argv_off : NULL;
			const char *envp_data = (envp_off > 0 &&
			    message_range_valid(msg, envp_off, envp_len)) ?
			    (const char *)msg + envp_off : NULL;

			obj_open(fp, depth + 1, "argv", true);
			if (argv_data != NULL && argv_len > 0) {
				const char *p = argv_data;
				const char *end = p + argv_len;
				size_t slen;

				while (p < end) {
					slen = strnlen(p, (size_t)(end - p));
					indent(fp, depth + 2);
					json_escape_n(p, slen, fp);
					p += slen + 1;
					if (p < end) fputc(',', fp);
					nl(fp);
				}
			}
			obj_close(fp, depth + 1, true, true);

			obj_open(fp, depth + 1, "envp", true);
			if (envp_data != NULL && envp_len > 0) {
				const char *p = envp_data;
				const char *end = p + envp_len;
				size_t slen;

				while (p < end) {
					slen = strnlen(p, (size_t)(end - p));
					indent(fp, depth + 2);
					json_escape_n(p, slen, fp);
					p += slen + 1;
					if (p < end) fputc(',', fp);
					nl(fp);
				}
			}
			obj_close(fp, depth + 1, true, false);
		}

		obj_close(fp, depth, false, false);
		break;

	/* --- OPEN --- */
	case OES_EVENT_AUTH_OPEN:
	case OES_EVENT_NOTIFY_OPEN:
		obj_open(fp, depth, "event_data", false);
		emit_file(fp, depth + 1, "file", msg,
		    &msg->em_event_data.open.file, true);
		json_kv_int(fp, depth + 1, "flags",
		    msg->em_event_data.open.flags, true);
		json_kv_uint(fp, depth + 1, "mode",
		    msg->em_event_data.open.mode, false);
		obj_close(fp, depth, false, false);
		break;

	/* --- CREATE --- */
	case OES_EVENT_AUTH_CREATE:
	case OES_EVENT_NOTIFY_CREATE:
		obj_open(fp, depth, "event_data", false);
		emit_file(fp, depth + 1, "dir", msg,
		    &msg->em_event_data.create.dir, true);
		emit_file(fp, depth + 1, "file", msg,
		    &msg->em_event_data.create.file, true);
		json_kv_uint(fp, depth + 1, "mode",
		    msg->em_event_data.create.mode, false);
		obj_close(fp, depth, false, false);
		break;

	/* --- UNLINK --- */
	case OES_EVENT_AUTH_UNLINK:
	case OES_EVENT_NOTIFY_UNLINK:
		obj_open(fp, depth, "event_data", false);
		emit_file(fp, depth + 1, "dir", msg,
		    &msg->em_event_data.unlink.dir, true);
		emit_file(fp, depth + 1, "file", msg,
		    &msg->em_event_data.unlink.file, false);
		obj_close(fp, depth, false, false);
		break;

	/* --- RENAME --- */
	case OES_EVENT_AUTH_RENAME:
	case OES_EVENT_NOTIFY_RENAME:
		obj_open(fp, depth, "event_data", false);
		emit_file(fp, depth + 1, "src_dir", msg,
		    &msg->em_event_data.rename.src_dir, true);
		emit_file(fp, depth + 1, "src_file", msg,
		    &msg->em_event_data.rename.src_file, true);
		emit_file(fp, depth + 1, "dst_dir", msg,
		    &msg->em_event_data.rename.dst_dir, true);
		json_kv_str(fp, depth + 1, "dst_name",
		    oes_msg_string(msg, msg->em_event_data.rename.dst_name_off),
		    false);
		obj_close(fp, depth, false, false);
		break;

	/* --- LINK --- */
	case OES_EVENT_AUTH_LINK:
	case OES_EVENT_NOTIFY_LINK:
		obj_open(fp, depth, "event_data", false);
		emit_file(fp, depth + 1, "target", msg,
		    &msg->em_event_data.link.target, true);
		emit_file(fp, depth + 1, "dir", msg,
		    &msg->em_event_data.link.dir, true);
		json_kv_str(fp, depth + 1, "name",
		    oes_msg_string(msg, msg->em_event_data.link.name_off),
		    false);
		obj_close(fp, depth, false, false);
		break;

	/* --- MOUNT --- */
	case OES_EVENT_AUTH_MOUNT:
	case OES_EVENT_NOTIFY_MOUNT:
		obj_open(fp, depth, "event_data", false);
		emit_file(fp, depth + 1, "mountpoint", msg,
		    &msg->em_event_data.mount.mountpoint, true);
		json_kv_str(fp, depth + 1, "fstype",
		    msg->em_event_data.mount.fstype, true);
		json_kv_str(fp, depth + 1, "source",
		    oes_msg_string(msg, msg->em_event_data.mount.source_off),
		    true);
		json_kv_uint(fp, depth + 1, "flags",
		    msg->em_event_data.mount.flags, false);
		obj_close(fp, depth, false, false);
		break;

	/* --- KLDLOAD --- */
	case OES_EVENT_AUTH_KLDLOAD:
	case OES_EVENT_NOTIFY_KLDLOAD:
		obj_open(fp, depth, "event_data", false);
		emit_file(fp, depth + 1, "file", msg,
		    &msg->em_event_data.kldload.file, true);
		json_kv_str(fp, depth + 1, "name",
		    msg->em_event_data.kldload.name, false);
		obj_close(fp, depth, false, false);
		break;

	/* --- MMAP --- */
	case OES_EVENT_AUTH_MMAP:
	case OES_EVENT_NOTIFY_MMAP:
	case OES_EVENT_AUTH_FILE_MMAP:
	case OES_EVENT_NOTIFY_FILE_MMAP:
		obj_open(fp, depth, "event_data", false);
		emit_file(fp, depth + 1, "file", msg,
		    &msg->em_event_data.mmap.file, true);
		json_kv_uint(fp, depth + 1, "addr",
		    msg->em_event_data.mmap.addr, true);
		json_kv_uint(fp, depth + 1, "len",
		    msg->em_event_data.mmap.len, true);
		json_kv_int(fp, depth + 1, "prot",
		    msg->em_event_data.mmap.prot, true);
		json_kv_int(fp, depth + 1, "flags",
		    msg->em_event_data.mmap.flags, false);
		obj_close(fp, depth, false, false);
		break;

	/* --- MPROTECT --- */
	case OES_EVENT_AUTH_MPROTECT:
	case OES_EVENT_NOTIFY_MPROTECT:
		obj_open(fp, depth, "event_data", false);
		emit_file(fp, depth + 1, "file", msg,
		    &msg->em_event_data.mprotect.file, true);
		json_kv_int(fp, depth + 1, "prot",
		    msg->em_event_data.mprotect.prot, false);
		obj_close(fp, depth, false, false);
		break;

	/* --- CHDIR --- */
	case OES_EVENT_AUTH_CHDIR:
	case OES_EVENT_NOTIFY_CHDIR:
		obj_open(fp, depth, "event_data", false);
		emit_file(fp, depth + 1, "dir", msg,
		    &msg->em_event_data.chdir.dir, false);
		obj_close(fp, depth, false, false);
		break;

	/* --- CHROOT --- */
	case OES_EVENT_AUTH_CHROOT:
	case OES_EVENT_NOTIFY_CHROOT:
		obj_open(fp, depth, "event_data", false);
		emit_file(fp, depth + 1, "dir", msg,
		    &msg->em_event_data.chroot.dir, false);
		obj_close(fp, depth, false, false);
		break;

	/* --- SETEXTATTR --- */
	case OES_EVENT_AUTH_SETEXTATTR:
	case OES_EVENT_NOTIFY_SETEXTATTR:
		obj_open(fp, depth, "event_data", false);
		emit_file(fp, depth + 1, "file", msg,
		    &msg->em_event_data.setextattr.file, true);
		json_kv_int(fp, depth + 1, "namespace",
		    msg->em_event_data.setextattr.attrnamespace, true);
		json_kv_str(fp, depth + 1, "name",
		    oes_msg_string(msg, msg->em_event_data.setextattr.name_off),
		    false);
		obj_close(fp, depth, false, false);
		break;

	/* --- PTRACE --- */
	case OES_EVENT_AUTH_PTRACE:
	case OES_EVENT_NOTIFY_PTRACE:
		obj_open(fp, depth, "event_data", false);
		emit_process(fp, depth + 1, "target", msg,
		    &msg->em_event_data.ptrace.target, true);
		json_kv_int(fp, depth + 1, "request",
		    msg->em_event_data.ptrace.request, false);
		obj_close(fp, depth, false, false);
		break;

	/* --- ACCESS --- */
	case OES_EVENT_AUTH_ACCESS:
	case OES_EVENT_NOTIFY_ACCESS:
		obj_open(fp, depth, "event_data", false);
		emit_file(fp, depth + 1, "file", msg,
		    &msg->em_event_data.access.file, true);
		json_kv_int(fp, depth + 1, "accmode",
		    msg->em_event_data.access.accmode, false);
		obj_close(fp, depth, false, false);
		break;

	/* --- READ / WRITE (FILE_READ is the served-descriptor read) --- */
	case OES_EVENT_AUTH_READ:
	case OES_EVENT_NOTIFY_READ:
	case OES_EVENT_AUTH_WRITE:
	case OES_EVENT_NOTIFY_WRITE:
	case OES_EVENT_AUTH_FILE_READ:
	case OES_EVENT_NOTIFY_FILE_READ:
	case OES_EVENT_AUTH_FILE_WRITE:
	case OES_EVENT_NOTIFY_FILE_WRITE:
		obj_open(fp, depth, "event_data", false);
		emit_file(fp, depth + 1, "file", msg,
		    &msg->em_event_data.rw.file, false);
		obj_close(fp, depth, false, false);
		break;

	/* --- LOOKUP --- */
	case OES_EVENT_AUTH_LOOKUP:
	case OES_EVENT_NOTIFY_LOOKUP:
		obj_open(fp, depth, "event_data", false);
		emit_file(fp, depth + 1, "dir", msg,
		    &msg->em_event_data.lookup.dir, true);
		json_kv_str(fp, depth + 1, "name",
		    oes_msg_string(msg, msg->em_event_data.lookup.name_off),
		    false);
		obj_close(fp, depth, false, false);
		break;

	/* --- SETMODE --- */
	case OES_EVENT_AUTH_SETMODE:
	case OES_EVENT_NOTIFY_SETMODE:
		obj_open(fp, depth, "event_data", false);
		emit_file(fp, depth + 1, "file", msg,
		    &msg->em_event_data.setmode.file, true);
		json_kv_uint(fp, depth + 1, "mode",
		    msg->em_event_data.setmode.mode, false);
		obj_close(fp, depth, false, false);
		break;

	/* --- SETOWNER --- */
	case OES_EVENT_AUTH_SETOWNER:
	case OES_EVENT_NOTIFY_SETOWNER:
		obj_open(fp, depth, "event_data", false);
		emit_file(fp, depth + 1, "file", msg,
		    &msg->em_event_data.setowner.file, true);
		json_kv_int(fp, depth + 1, "uid",
		    msg->em_event_data.setowner.uid, true);
		json_kv_int(fp, depth + 1, "gid",
		    msg->em_event_data.setowner.gid, false);
		obj_close(fp, depth, false, false);
		break;

	/* --- SETFLAGS --- */
	case OES_EVENT_AUTH_SETFLAGS:
	case OES_EVENT_NOTIFY_SETFLAGS:
		obj_open(fp, depth, "event_data", false);
		emit_file(fp, depth + 1, "file", msg,
		    &msg->em_event_data.setflags.file, true);
		json_kv_uint(fp, depth + 1, "flags",
		    msg->em_event_data.setflags.flags, false);
		obj_close(fp, depth, false, false);
		break;

	/* --- SETUTIMES --- */
	case OES_EVENT_AUTH_SETUTIMES:
	case OES_EVENT_NOTIFY_SETUTIMES:
		obj_open(fp, depth, "event_data", false);
		emit_file(fp, depth + 1, "file", msg,
		    &msg->em_event_data.setutimes.file, true);
		json_kv_int(fp, depth + 1, "atime_sec",
		    msg->em_event_data.setutimes.atime.tv_sec, true);
		json_kv_int(fp, depth + 1, "atime_nsec",
		    msg->em_event_data.setutimes.atime.tv_nsec, true);
		json_kv_int(fp, depth + 1, "mtime_sec",
		    msg->em_event_data.setutimes.mtime.tv_sec, true);
		json_kv_int(fp, depth + 1, "mtime_nsec",
		    msg->em_event_data.setutimes.mtime.tv_nsec, false);
		obj_close(fp, depth, false, false);
		break;

	/* --- STAT / POLL / REVOKE / READLINK / RELABEL (simple file events) --- */
	case OES_EVENT_AUTH_STAT:
	case OES_EVENT_NOTIFY_STAT:
	case OES_EVENT_AUTH_POLL:
	case OES_EVENT_NOTIFY_POLL:
	case OES_EVENT_AUTH_REVOKE:
	case OES_EVENT_NOTIFY_REVOKE:
	case OES_EVENT_AUTH_READLINK:
	case OES_EVENT_NOTIFY_READLINK:
	case OES_EVENT_AUTH_RELABEL:
	case OES_EVENT_NOTIFY_RELABEL:
	case OES_EVENT_AUTH_FILE_STAT:
	case OES_EVENT_NOTIFY_FILE_STAT:
		obj_open(fp, depth, "event_data", false);
		emit_file(fp, depth + 1, "file", msg,
		    &msg->em_event_data.stat.file, false);
		obj_close(fp, depth, false, false);
		break;

	/* --- READDIR --- */
	case OES_EVENT_AUTH_READDIR:
	case OES_EVENT_NOTIFY_READDIR:
		obj_open(fp, depth, "event_data", false);
		emit_file(fp, depth + 1, "dir", msg,
		    &msg->em_event_data.readdir.dir, false);
		obj_close(fp, depth, false, false);
		break;

	/* --- GETEXTATTR / DELETEEXTATTR / LISTEXTATTR --- */
	case OES_EVENT_AUTH_GETEXTATTR:
	case OES_EVENT_NOTIFY_GETEXTATTR:
	case OES_EVENT_AUTH_DELETEEXTATTR:
	case OES_EVENT_NOTIFY_DELETEEXTATTR:
	case OES_EVENT_AUTH_LISTEXTATTR:
	case OES_EVENT_NOTIFY_LISTEXTATTR:
		obj_open(fp, depth, "event_data", false);
		emit_file(fp, depth + 1, "file", msg,
		    &msg->em_event_data.getextattr.file, true);
		json_kv_int(fp, depth + 1, "namespace",
		    msg->em_event_data.getextattr.attrnamespace, true);
		json_kv_str(fp, depth + 1, "name",
		    oes_msg_string(msg, msg->em_event_data.getextattr.name_off),
		    false);
		obj_close(fp, depth, false, false);
		break;

	/* --- GETACL / SETACL / DELETEACL --- */
	case OES_EVENT_AUTH_GETACL:
	case OES_EVENT_NOTIFY_GETACL:
	case OES_EVENT_AUTH_SETACL:
	case OES_EVENT_NOTIFY_SETACL:
	case OES_EVENT_AUTH_DELETEACL:
	case OES_EVENT_NOTIFY_DELETEACL:
		obj_open(fp, depth, "event_data", false);
		emit_file(fp, depth + 1, "file", msg,
		    &msg->em_event_data.getacl.file, true);
		json_kv_int(fp, depth + 1, "acl_type",
		    msg->em_event_data.getacl.type, false);
		obj_close(fp, depth, false, false);
		break;

	/* --- SWAPON --- */
	case OES_EVENT_AUTH_SWAPON:
	case OES_EVENT_NOTIFY_SWAPON:
		obj_open(fp, depth, "event_data", false);
		emit_file(fp, depth + 1, "file", msg,
		    &msg->em_event_data.swapon.file, false);
		obj_close(fp, depth, false, false);
		break;

	/* --- SWAPOFF --- */
	case OES_EVENT_AUTH_SWAPOFF:
	case OES_EVENT_NOTIFY_SWAPOFF:
		obj_open(fp, depth, "event_data", false);
		emit_file(fp, depth + 1, "file", msg,
		    &msg->em_event_data.swapoff.file, false);
		obj_close(fp, depth, false, false);
		break;

	/* --- NOTIFY-only events below (no AUTH equivalent) --- */

	/* --- Served-descriptor stage 1b operations --- */
	case OES_EVENT_AUTH_FILE_FSYNC:
	case OES_EVENT_NOTIFY_FILE_FSYNC:
		obj_open(fp, depth, "event_data", false);
		emit_file(fp, depth + 1, "file", msg,
		    &msg->em_event_data.fsync.file, false);
		obj_close(fp, depth, false, false);
		break;

	case OES_EVENT_AUTH_FILE_SETATTR:
	case OES_EVENT_NOTIFY_FILE_SETATTR: {
		const oes_event_file_setattr_t *sa =
		    &msg->em_event_data.file_setattr;

		obj_open(fp, depth, "event_data", false);
		emit_file(fp, depth + 1, "file", msg, &sa->file, true);
		json_kv_uint(fp, depth + 1, "mask", sa->mask, true);
		if (sa->mask & OES_FILE_SETATTR_MODE)
			json_kv_uint(fp, depth + 1, "mode", sa->mode, true);
		if (sa->mask & OES_FILE_SETATTR_UID)
			json_kv_uint(fp, depth + 1, "uid", sa->uid, true);
		if (sa->mask & OES_FILE_SETATTR_GID)
			json_kv_uint(fp, depth + 1, "gid", sa->gid, true);
		if (sa->mask & OES_FILE_SETATTR_FLAGS)
			json_kv_uint(fp, depth + 1, "flags", sa->flags, true);
		if (sa->mask & OES_FILE_SETATTR_SIZE)
			json_kv_uint(fp, depth + 1, "size", sa->size, true);
		if (sa->mask & OES_FILE_SETATTR_ATIME) {
			json_kv_int(fp, depth + 1, "atime_sec",
			    sa->atime.tv_sec, true);
			json_kv_int(fp, depth + 1, "atime_nsec",
			    sa->atime.tv_nsec, true);
		}
		if (sa->mask & OES_FILE_SETATTR_MTIME) {
			json_kv_int(fp, depth + 1, "mtime_sec",
			    sa->mtime.tv_sec, true);
			json_kv_int(fp, depth + 1, "mtime_nsec",
			    sa->mtime.tv_nsec, true);
		}
		json_kv_uint(fp, depth + 1, "vattr_flags", sa->vaflags, false);
		obj_close(fp, depth, false, false);
		break;
	}

	case OES_EVENT_AUTH_FILE_LOCK:
	case OES_EVENT_NOTIFY_FILE_LOCK: {
		const oes_event_file_lock_t *lk = &msg->em_event_data.file_lock;

		obj_open(fp, depth, "event_data", false);
		emit_file(fp, depth + 1, "file", msg, &lk->file, true);
		json_kv_int(fp, depth + 1, "op", lk->op, true);
		json_kv_int(fp, depth + 1, "type", lk->type, true);
		json_kv_int(fp, depth + 1, "start", lk->start, true);
		json_kv_int(fp, depth + 1, "len", lk->len, true);
		json_kv_int(fp, depth + 1, "whence", lk->whence, true);
		json_kv_int(fp, depth + 1, "pid", lk->pid, false);
		obj_close(fp, depth, false, false);
		break;
	}

	case OES_EVENT_AUTH_FILE_IOCTL:
	case OES_EVENT_NOTIFY_FILE_IOCTL:
		obj_open(fp, depth, "event_data", false);
		emit_file(fp, depth + 1, "file", msg,
		    &msg->em_event_data.file_ioctl.file, true);
		json_kv_uint(fp, depth + 1, "cmd",
		    msg->em_event_data.file_ioctl.cmd, false);
		obj_close(fp, depth, false, false);
		break;

	/* --- FILE_CLOSE (served descriptor; the vnode CLOSE has no payload) --- */
	case OES_EVENT_NOTIFY_FILE_CLOSE:
		obj_open(fp, depth, "event_data", false);
		emit_file(fp, depth + 1, "file", msg,
		    &msg->em_event_data.close.file, false);
		obj_close(fp, depth, false, false);
		break;

	/* --- DQ_REPLY: controller reply metadata, never the payload --- */
	case OES_EVENT_NOTIFY_DQ_REPLY:
		obj_open(fp, depth, "event_data", false);
		emit_file(fp, depth + 1, "file", msg,
		    &msg->em_event_data.dq_reply.file, true);
		json_kv_uint(fp, depth + 1, "object",
		    msg->em_event_data.dq_reply.object, true);
		json_kv_uint(fp, depth + 1, "controller_imageid",
		    msg->em_event_data.dq_reply.controller_imageid, true);
		json_kv_int(fp, depth + 1, "op",
		    msg->em_event_data.dq_reply.op, true);
		json_kv_int(fp, depth + 1, "error",
		    msg->em_event_data.dq_reply.error, true);
		json_kv_uint(fp, depth + 1, "count",
		    msg->em_event_data.dq_reply.count, false);
		obj_close(fp, depth, false, false);
		break;

	case OES_EVENT_NOTIFY_EXIT:
		obj_open(fp, depth, "event_data", false);
		json_kv_int(fp, depth + 1, "status",
		    msg->em_event_data.exit.status, false);
		obj_close(fp, depth, false, false);
		break;

	case OES_EVENT_NOTIFY_FORK:
		obj_open(fp, depth, "event_data", false);
		emit_process(fp, depth + 1, "child", msg,
		    &msg->em_event_data.fork.child, false);
		obj_close(fp, depth, false, false);
		break;

	case OES_EVENT_NOTIFY_SIGNAL:
		obj_open(fp, depth, "event_data", false);
		emit_process(fp, depth + 1, "target", msg,
		    &msg->em_event_data.signal.target, true);
		json_kv_int(fp, depth + 1, "signum",
		    msg->em_event_data.signal.signum, false);
		obj_close(fp, depth, false, false);
		break;

	case OES_EVENT_NOTIFY_SETUID:
		obj_open(fp, depth, "event_data", false);
		json_kv_int(fp, depth + 1, "uid",
		    msg->em_event_data.setuid.uid, false);
		obj_close(fp, depth, false, false);
		break;

	case OES_EVENT_NOTIFY_SETGID:
		obj_open(fp, depth, "event_data", false);
		json_kv_int(fp, depth + 1, "gid",
		    msg->em_event_data.setgid.gid, false);
		obj_close(fp, depth, false, false);
		break;

	case OES_EVENT_NOTIFY_SOCKET_CONNECT:
	case OES_EVENT_NOTIFY_SOCKET_BIND:
		obj_open(fp, depth, "event_data", false);
		json_kv_int(fp, depth + 1, "domain",
		    msg->em_event_data.socket_connect.socket.es_domain, true);
		json_kv_int(fp, depth + 1, "type",
		    msg->em_event_data.socket_connect.socket.es_type, true);
		json_kv_int(fp, depth + 1, "protocol",
		    msg->em_event_data.socket_connect.socket.es_protocol, true);
		emit_sockaddr(fp, depth + 1, "address",
		    &msg->em_event_data.socket_connect.address, false);
		obj_close(fp, depth, false, false);
		break;

	case OES_EVENT_NOTIFY_SOCKET_LISTEN:
	case OES_EVENT_NOTIFY_SOCKET_ACCEPT:
	case OES_EVENT_NOTIFY_SOCKET_SEND:
	case OES_EVENT_NOTIFY_SOCKET_RECEIVE:
	case OES_EVENT_NOTIFY_SOCKET_STAT:
	case OES_EVENT_NOTIFY_SOCKET_POLL:
		obj_open(fp, depth, "event_data", false);
		json_kv_int(fp, depth + 1, "domain",
		    msg->em_event_data.socket_listen.socket.es_domain, true);
		json_kv_int(fp, depth + 1, "type",
		    msg->em_event_data.socket_listen.socket.es_type, true);
		json_kv_int(fp, depth + 1, "protocol",
		    msg->em_event_data.socket_listen.socket.es_protocol, false);
		obj_close(fp, depth, false, false);
		break;

	case OES_EVENT_NOTIFY_SOCKET_CREATE:
		obj_open(fp, depth, "event_data", false);
		json_kv_int(fp, depth + 1, "domain",
		    msg->em_event_data.socket_create.domain, true);
		json_kv_int(fp, depth + 1, "type",
		    msg->em_event_data.socket_create.type, true);
		json_kv_int(fp, depth + 1, "protocol",
		    msg->em_event_data.socket_create.protocol, false);
		obj_close(fp, depth, false, false);
		break;

	case OES_EVENT_NOTIFY_SYSCTL:
		obj_open(fp, depth, "event_data", false);
		json_kv_str(fp, depth + 1, "name",
		    oes_msg_string(msg, msg->em_event_data.sysctl.name_off),
		    true);
		json_kv_int(fp, depth + 1, "op",
		    msg->em_event_data.sysctl.op, false);
		obj_close(fp, depth, false, false);
		break;

	case OES_EVENT_NOTIFY_KENV:
		obj_open(fp, depth, "event_data", false);
		json_kv_str(fp, depth + 1, "name",
		    oes_msg_string(msg, msg->em_event_data.kenv.name_off),
		    true);
		json_kv_int(fp, depth + 1, "op",
		    msg->em_event_data.kenv.op, false);
		obj_close(fp, depth, false, false);
		break;

	case OES_EVENT_NOTIFY_REBOOT:
		obj_open(fp, depth, "event_data", false);
		json_kv_int(fp, depth + 1, "howto",
		    msg->em_event_data.reboot.howto, false);
		obj_close(fp, depth, false, false);
		break;

	case OES_EVENT_NOTIFY_UNMOUNT:
		obj_open(fp, depth, "event_data", false);
		emit_file(fp, depth + 1, "mountpoint", msg,
		    &msg->em_event_data.unmount.mountpoint, true);
		json_kv_str(fp, depth + 1, "fstype",
		    msg->em_event_data.unmount.fstype, true);
		json_kv_str(fp, depth + 1, "source",
		    oes_msg_string(msg, msg->em_event_data.unmount.source_off),
		    true);
		json_kv_uint(fp, depth + 1, "flags",
		    msg->em_event_data.unmount.flags, false);
		obj_close(fp, depth, false, false);
		break;

	case OES_EVENT_NOTIFY_KLDUNLOAD:
		obj_open(fp, depth, "event_data", false);
		emit_file(fp, depth + 1, "file", msg,
		    &msg->em_event_data.kldunload.file, true);
		json_kv_str(fp, depth + 1, "name",
		    msg->em_event_data.kldunload.name, false);
		obj_close(fp, depth, false, false);
		break;

	case OES_EVENT_NOTIFY_PIPE_READ:
	case OES_EVENT_NOTIFY_PIPE_WRITE:
	case OES_EVENT_NOTIFY_PIPE_STAT:
	case OES_EVENT_NOTIFY_PIPE_POLL:
	case OES_EVENT_NOTIFY_PIPE_IOCTL:
		obj_open(fp, depth, "event_data", false);
		json_kv_uint(fp, depth + 1, "pipe_id",
		    msg->em_event_data.pipe.pipe_id, true);
		json_kv_uint(fp, depth + 1, "ioctl_cmd",
		    msg->em_event_data.pipe.ioctl_cmd, false);
		obj_close(fp, depth, false, false);
		break;

	case OES_EVENT_NOTIFY_MOUNT_STAT:
		obj_open(fp, depth, "event_data", false);
		json_kv_str(fp, depth + 1, "fstype",
		    msg->em_event_data.mount_stat.fstype, true);
		json_kv_str(fp, depth + 1, "fspath",
		    oes_msg_string(msg, msg->em_event_data.mount_stat.fspath_off),
		    false);
		obj_close(fp, depth, false, false);
		break;

	case OES_EVENT_NOTIFY_PRIV_CHECK:
		obj_open(fp, depth, "event_data", false);
		json_kv_int(fp, depth + 1, "priv",
		    msg->em_event_data.priv.priv, false);
		obj_close(fp, depth, false, false);
		break;

	/* --- Events this client lost (not an event) --- */
	case OES_EVENT_NOTIFY_LOST:
		obj_open(fp, depth, "event_data", false);
		json_kv_uint(fp, depth + 1, "count",
		    msg->em_event_data.lost.el_count, true);
		json_kv_uint(fp, depth + 1, "unsent",
		    msg->em_event_data.lost.el_unsent, true);
		json_kv_uint(fp, depth + 1, "queue",
		    msg->em_event_data.lost.el_queue, false);
		obj_close(fp, depth, false, false);
		break;

	case OES_EVENT_NOTIFY_PROC_SCHED:
		obj_open(fp, depth, "event_data", false);
		emit_process(fp, depth + 1, "target", msg,
		    &msg->em_event_data.proc_sched.target, false);
		obj_close(fp, depth, false, false);
		break;

	default:
		/* Unknown event -- emit type number for debugging */
		obj_open(fp, depth, "event_data", false);
		json_kv_uint(fp, depth + 1, "raw_event_type", ev, false);
		obj_close(fp, depth, false, false);
		break;
	}
}

static oes_event_type_t
lookup_event(const char *name)
{
#define OES_EVENT_NAME_CASE(short_name, notify_event) \
	if (strcasecmp((short_name), name) == 0) return (notify_event);
	OES_NOTIFY_EVENT_NAME_LIST(OES_EVENT_NAME_CASE)
#undef OES_EVENT_NAME_CASE
	return (0);
}

static void
list_events(void)
{
	fprintf(stderr, "Available event names:\n");
#define OES_EVENT_NAME_CASE(short_name, notify_event) \
	fprintf(stderr, "  %s\n", (short_name));
	OES_NOTIFY_EVENT_NAME_LIST(OES_EVENT_NAME_CASE)
#undef OES_EVENT_NAME_CASE
}


/*
 * The processes the kernel excludes from OES (cap_process(2) BASE
 * EXCLUSION): they produce no events.  With list, print each as
 * "pid ppid comm path"; return how many there are, or -1.
 */
static int
excluded_processes(bool list)
{
	struct kinfo_proc *kp;
	int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PROC, 0 };
	int pmib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PATHNAME, 0 };
	char path[PATH_MAX];
	size_t len, plen;
	int n = 0;

	len = 0;
	if (sysctl(mib, 3, NULL, &len, NULL, 0) != 0)
		return (-1);
	/* Room for processes created between the two calls. */
	len += len / 4;
	kp = malloc(len);
	if (kp == NULL)
		return (-1);
	if (sysctl(mib, 3, kp, &len, NULL, 0) != 0) {
		free(kp);
		return (-1);
	}
	for (size_t i = 0; i < len / sizeof(*kp); i++) {
		if ((kp[i].ki_flag2 & P2_CAP_EXCLUDED) == 0)
			continue;
		n++;
		if (!list)
			continue;
		pmib[3] = kp[i].ki_pid;
		plen = sizeof(path);
		if (sysctl(pmib, 4, path, &plen, NULL, 0) != 0)
			strlcpy(path, "-", sizeof(path));
		printf("%d %d %s %s\n", kp[i].ki_pid, kp[i].ki_ppid,
		    kp[i].ki_comm, path);
	}
	free(kp);
	return (n);
}

static void
usage(void)
{
	fprintf(stderr,
	    "usage: oeslogger [-dinp] [-j jail | -J jail] [-m path] [-o file]\n"
	    "       oeslogger -X\n"
	    "                 [event_type ...]\n"
	    "  -d       Observe this process and descendants only\n"
	    "  -j jail  Observe one jail (ID or name) and the jails nested in it\n"
	    "  -J jail  Observe one jail only, without nested jails\n"
	    "  -i       With -j/-J: include signals, ptrace and scheduling\n"
	    "           requests sent into the jail from outside\n"
	    "  -n       Disable automatic self and /dev/ noise mutes\n"
	    "  -m path  Mute a path prefix (may be repeated)\n"
	    "  -o file  Write JSON output to file (default: stdout)\n"
	    "  -p       Pretty-print JSON output\n"
	    "  -l       List available event names\n"
	    "  -X       List the processes excluded from OES and exit\n"
	    "\n"
	    "With no event names, subscribes to all NOTIFY events.\n"
	    "Event names: exec, open, create, unlink, fork, exit, etc.\n"
	    "\n"
	    "Examples:\n"
	    "  oeslogger                        # All events to stdout\n"
	    "  oeslogger -o /var/log/oes.ndjson  # Log to file\n"
	    "  oeslogger -p exec fork exit       # Pretty-print selected events\n"
	    "  oeslogger exec open | jq .        # Pipe NDJSON to jq\n"
	    "  oeslogger -j web exec open        # One jail, nested jails included\n");
	exit(EX_USAGE);
}

/*
 * Check if an event type has an AUTH variant (can block operations).
 *
 * AUTH events are trivially auth_capable. For NOTIFY events, we check
 * if the corresponding AUTH event exists. NOTIFY-only events (exit, fork,
 * signal, setuid, setgid, all socket/pipe/reboot/sysctl/kenv/mount_stat/
 * priv_check/proc_sched, file_close, dq_reply) return false.
 */
static bool
event_has_auth(oes_event_type_t ev)
{

	if (OES_EVENT_IS_AUTH(ev))
		return (true);

#define OES_EVENT_AUTH_CASE(auth_event, notify_event) case notify_event: return (true);
	switch (ev) {
	OES_AUTH_NOTIFY_EVENT_LIST(OES_EVENT_AUTH_CASE)
	default:
		return (false);
	}
#undef OES_EVENT_AUTH_CASE
}

/*
 * Main event handler callback
 */
static bool
handle_event(oes_client_t *client __unused, const oes_message_t *msg,
    void *ctx __unused)
{
	FILE *fp = outfp;
	int d = pretty ? 1 : 0;

	if (!running)
		return (false);

	obj_open(fp, 0, NULL, false);
	json_kv_str(fp, d, "event_type",
	    oes_event_name(msg->em_event), true);
	json_kv_uint(fp, d, "event_type_raw", msg->em_event, true);
	json_kv_uint(fp, d, "msg_id", msg->em_id, true);
	json_kv_uint(fp, d, "seq_num", msg->em_seq_num, true);
	json_kv_uint(fp, d, "global_seq_num", msg->em_global_seq_num, true);
	json_kv_str(fp, d, "action",
	    msg->em_action == OES_ACTION_AUTH ? "auth" : "notify", true);
	if (oes_message_has_auth_result(msg))
		json_kv_str(fp, d, "auth_result",
		    msg->em_result == OES_AUTH_ALLOW ? "allow" : "deny", true);

	/*
	 * Indicate whether this event type has an AUTH variant.
	 * Useful for passive/notify observers to know which events
	 * could block operations when an AUTH client is present.
	 */
	json_kv_bool(fp, d, "auth_capable",
	    event_has_auth(msg->em_event), true);

	json_kv_uint(fp, d, "version", msg->em_version, true);
	json_kv_bool(fp, d, "strings_truncated",
	    (msg->em_flags & OES_MSG_FLAG_STRINGS_TRUNCATED) != 0, true);
	json_kv_bool(fp, d, "path_unavailable",
	    (msg->em_flags & OES_MSG_FLAG_PATH_UNAVAILABLE) != 0, true);

	/* Wall-clock timestamp for log correlation */
	{
		char tbuf[64];
		struct tm tm;
		time_t sec = msg->em_wall_time.tv_sec;

		gmtime_r(&sec, &tm);
		snprintf(tbuf, sizeof(tbuf),
		    "%04d-%02d-%02dT%02d:%02d:%02d.%09ldZ",
		    tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
		    tm.tm_hour, tm.tm_min, tm.tm_sec,
		    (long)msg->em_wall_time.tv_nsec);
		json_kv_str(fp, d, "timestamp", tbuf, true);
	}
	json_kv_int(fp, d, "wall_time_sec",
	    msg->em_wall_time.tv_sec, true);
	json_kv_int(fp, d, "wall_time_nsec",
	    msg->em_wall_time.tv_nsec, true);

	/* Monotonic event time from kernel */
	json_kv_int(fp, d, "event_time_sec",
	    msg->em_time.tv_sec, true);
	json_kv_int(fp, d, "event_time_nsec",
	    msg->em_time.tv_nsec, true);

	/* AUTH deadline (non-zero for AUTH events) */
	if (msg->em_deadline.tv_sec != 0 || msg->em_deadline.tv_nsec != 0) {
		json_kv_int(fp, d, "deadline_sec",
		    msg->em_deadline.tv_sec, true);
		json_kv_int(fp, d, "deadline_nsec",
		    msg->em_deadline.tv_nsec, true);
	}
	if ((msg->em_thread.et_flags & OES_THREAD_META_PRESENT) != 0) {
		obj_open(fp, d, "thread", false);
		json_kv_uint(fp, d + 1, "id", msg->em_thread.et_id, true);
		json_kv_str(fp, d + 1, "name", msg->em_thread.et_name, false);
		obj_close(fp, d, false, true);
	}

	emit_process(fp, d, "process", msg, &msg->em_process, true);
	emit_event_data(fp, d, msg);

	obj_close(fp, 0, false, false);
	if (!pretty)
		fputc('\n', fp);
	fflush(fp);

	return (running != 0);
}

static int
dispatch_events(oes_client_t *client)
{
	const oes_message_t *msg;
	struct pollfd pfd;
	int fd, flags, nready;

	fd = oes_client_fd(client);
	if (fd < 0)
		return (-1);
	flags = fcntl(fd, F_GETFL);
	if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0)
		return (-1);
	pfd.fd = fd;
	pfd.events = POLLIN;

	while (running) {
		while (oes_read_event(client, &msg, false) == 0) {
			OESLOGGER_TRACE_EVENT_HANDLED(msg->em_event, msg->em_size);
			if (!handle_event(client, msg, NULL))
				return (0);
		}
		if (errno != EAGAIN && errno != EWOULDBLOCK) {
			OESLOGGER_TRACE_DISPATCH_ERROR(1, errno);
			return (-1);
		}
		pfd.revents = 0;
		nready = poll(&pfd, 1, 250);
		OESLOGGER_TRACE_WAIT_DONE(nready, nready < 0 ? errno : 0);
		if (nready < 0) {
			if (errno == EINTR)
				continue;
			return (-1);
		}
		/*
		 * Hangup with data still readable (a jail scope that ended with
		 * events queued): go round again and read them first.
		 */
		if (nready > 0 && (pfd.revents & POLLIN) == 0 &&
		    (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
			OESLOGGER_TRACE_DISPATCH_ERROR(2, ENXIO);
			errno = ENXIO;
			return (-1);
		}
	}
	return (0);
}

/*
 * Create a client scoped to the jail named by -j or -J.  An argument made
 * only of digits is a jail ID, anything else a jail name; the kernel
 * resolves either once, now, relative to the jail this process is in.
 */
static oes_client_t *
create_jail_client(const char *jail, bool jail_only, bool inbound,
    int *scope_jid)
{
	oes_client_t *client;
	const char *errstr;
	uint32_t flags;
	int error, jid;

	flags = (jail_only ? OES_JAIL_SCOPE_NOCHILDREN : 0) |
	    (inbound ? OES_JAIL_SCOPE_INBOUND : 0);
	client = oes_client_create();
	if (client == NULL)
		err(EX_OSERR, "oes_client_create (are you root?)");
	if (jail[0] != '\0' && jail[strspn(jail, "0123456789")] == '\0') {
		jid = (int)strtonum(jail, 0, INT_MAX, &errstr);
		if (errstr != NULL)
			errx(EX_USAGE, "jail %s: jail ID is %s", jail, errstr);
		error = oes_set_jail_scope(client, jid, flags);
	} else
		error = oes_set_jail_scope_name(client, jail, flags);
	if (error < 0) {
		if (errno == ENOENT)
			errx(EX_NOINPUT, "jail %s: no such jail", jail);
		if (errno == ENAMETOOLONG || errno == EINVAL)
			errx(EX_USAGE, "jail %s: invalid jail name", jail);
		err(EX_OSERR, "jail %s", jail);
	}
	if (oes_get_jail_scope(client, scope_jid, NULL, NULL, 0) < 0)
		err(EX_OSERR, "oes_get_jail_scope");
	return (client);
}

int
main(int argc, char *argv[])
{
	oes_client_t *client;
	oes_event_type_t events[128];
	const char *mute_paths[64];
	size_t nevents = 0;
	size_t nmute_paths = 0;
	const char *outpath = NULL;
	const char *jail_arg = NULL;
	bool descendants = false;
	bool inbound = false;
	bool jail_only = false;
	bool jail_removed = false;
	bool no_default_mutes = false;
	uint32_t scope_flags;
	int ch, i, saved_errno, scope_jid = 0;

	while ((ch = getopt(argc, argv, "dhij:J:lm:no:pX")) != -1) {
		switch (ch) {
		case 'd':
			descendants = true;
			break;
		case 'i':
			inbound = true;
			break;
		case 'j':
		case 'J':
			if (jail_arg != NULL)
				usage();
			jail_arg = optarg;
			jail_only = (ch == 'J');
			break;
		case 'm':
			if (nmute_paths == nitems(mute_paths))
				errx(EX_USAGE, "too many -m path options");
			mute_paths[nmute_paths++] = optarg;
			break;
		case 'n':
			no_default_mutes = true;
			break;
		case 'o':
			outpath = optarg;
			break;
		case 'p':
			pretty = true;
			break;
		case 'l':
			list_events();
			exit(0);
		case 'X':
			if (excluded_processes(true) < 0)
				err(EX_OSERR, "kern.proc");
			exit(0);
		case 'h':
		default:
			usage();
		}
	}
	/* One scope at most; -i qualifies a jail scope. */
	if ((descendants && jail_arg != NULL) ||
	    (inbound && jail_arg == NULL))
		usage();
	argc -= optind;
	argv += optind;

	/* Open output file or default to stdout */
	if (outpath != NULL) {
		outfp = fopen(outpath, "a");
		if (outfp == NULL)
			err(EX_CANTCREAT, "%s", outpath);
	} else {
		outfp = stdout;
	}

	/* Parse event names from remaining arguments */
	for (i = 0; i < argc; i++) {
		oes_event_type_t ev = lookup_event(argv[i]);
		if (ev == 0) {
			fprintf(stderr, "oeslogger: unknown event: %s\n",
			    argv[i]);
			list_events();
			exit(EX_USAGE);
		}
		if (nevents < nitems(events))
			events[nevents++] = ev;
	}

	/* Excluded processes produce no events (oes(4)). */
	i = excluded_processes(false);
	if (i >= 0)
		fprintf(stderr, "oeslogger: %d processes are excluded from OES\n",
		    i);

	/* Create client */
	if (jail_arg != NULL)
		client = create_jail_client(jail_arg, jail_only, inbound,
		    &scope_jid);
	else
		client = descendants ? oes_client_create_descendants() :
		    oes_client_create();
	if (client == NULL)
		err(EX_OSERR, "oes_client_create (are you root?)");

	/*
	 * Always use NOTIFY mode. oeslogger is a passive observer --
	 * it never blocks operations. AUTH events are delivered as their
	 * NOTIFY equivalents; the auth_capable field in the JSON output
	 * indicates whether an AUTH client could block the operation.
	 */
	if (oes_set_mode(client, OES_MODE_NOTIFY, 0, 0) < 0)
		err(EX_OSERR, "oes_set_mode");

	if (nevents > 0) {
		if (oes_subscribe(client, events, nevents, OES_SUB_REPLACE) < 0)
			err(EX_OSERR, "oes_subscribe");
	} else {
		/* No specific events requested -- subscribe to everything */
		if (oes_subscribe_all(client, false, true) < 0)
			err(EX_OSERR, "oes_subscribe_all");
	}

	if (no_default_mutes) {
		/* Also remove defaults installed by the kernel at first mode set. */
		if (oes_unmute_all_processes(client) < 0 ||
		    oes_unmute_all_paths(client) < 0 ||
		    oes_unmute_all_target_paths(client) < 0)
			err(EX_OSERR, "clear default mutes");
	} else {
		/* A descendants client must retain root NOTIFY visibility. */
		if (!descendants && oes_mute_self(client) < 0)
			err(EX_OSERR, "oes_mute_self");
		if (oes_mute_path(client, "/dev/", OES_MUTE_PATH_PREFIX) < 0)
			err(EX_OSERR, "mute /dev/");
	}
	for (i = 0; i < (int)nmute_paths; i++) {
		if (oes_mute_path(client, mute_paths[i],
		    OES_MUTE_PATH_PREFIX) < 0)
			err(EX_OSERR, "mute %s", mute_paths[i]);
	}

	signal(SIGINT, sighandler);
	signal(SIGTERM, sighandler);
	signal(SIGPIPE, SIG_IGN);

	/* Line-buffered output for piping */
	setvbuf(outfp, NULL, _IOLBF, 0);

	fprintf(stderr, "oeslogger: listening for events (Ctrl-C to stop)\n");
	if (jail_arg != NULL)
		fprintf(stderr, "oeslogger: jail %s (jid %d)%s%s\n", jail_arg,
		    scope_jid, jail_only ? ", this jail only" : "",
		    inbound ? ", inbound" : "");
	if (outpath != NULL)
		fprintf(stderr, "oeslogger: writing to %s\n", outpath);

	/* Run the event loop */
	if (dispatch_events(client) < 0 && running) {
		/*
		 * A jail scope whose jail was removed reads as a hangup once
		 * every queued event has been written: that is the end of the
		 * log, not a failure.  A jail created later with the same name
		 * or ID is another jail and is not waited for.
		 */
		saved_errno = errno;
		if (jail_arg != NULL && saved_errno == ENXIO &&
		    oes_get_jail_scope(client, NULL, &scope_flags, NULL, 0) == 0 &&
		    (scope_flags & OES_JAIL_SCOPE_DEAD) != 0)
			jail_removed = true;
		else {
			errno = saved_errno;
			err(EX_OSERR, "oes_dispatch");
		}
	}

	oes_client_destroy(client);

	/* Flush and close output file */
	if (outfp != stdout) {
		fflush(outfp);
		fclose(outfp);
	}

	if (jail_removed)
		warnx("jail %s (jid %d) was removed; stopping", jail_arg,
		    scope_jid);

	return (0);
}
