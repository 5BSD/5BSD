/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * OES event ABI consistency tests.
 *
 * This catches enum/mask drift in the public header.  The kernel and liboes
 * consume these same masks for bitmap subscription.
 */
#include <stdint.h>
#include <inttypes.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

#include <security/oes/oes.h>

_Static_assert(OES_API_VERSION == 3, "update API version coverage");
_Static_assert(sizeof(struct oes_jail_scope_args) == 264,
    "jail scope ioctl layout changed");
_Static_assert(OES_SCOPE_JAIL == 2, "jail scope value changed");
_Static_assert(OES_MESSAGE_VERSION == 2,
    "scope API must not silently change the message ABI");
_Static_assert(sizeof(void *) == 8, "OES is available only on LP64 targets");
/*
 * v2 (API 2): oes_process_t grew by 24 bytes at its end for the capability
 * plane's coalition identity (ep_coalition, ep_responsible_coalition,
 * ep_responsible_pid), which moves the event payload by the same amount.
 * Slice R1 of kernel-identity-and-coalitions.md appended the responsible
 * and parent audit tokens after em_event_data (oes_process_tokens_t, once
 * for em_process and once for the event's own process; the extension
 * rule of oes.h): no earlier offset moved, the message grew by 256 bytes.
 */
_Static_assert(sizeof(oes_message_t) == 1504,
    "message v2 wire size changed");
_Static_assert(offsetof(oes_message_t, em_process_tokens) == 1248 &&
    offsetof(oes_message_t, em_target_tokens) == 1376 &&
    sizeof(oes_process_tokens_t) == 128,
    "the audit tokens follow the earlier message layout unchanged");
_Static_assert(sizeof(oes_process_t) == 432,
    "process v2 wire size changed");
_Static_assert(offsetof(oes_process_t, ep_coalition) == 408,
    "coalition identity must follow the v1 process layout unchanged");
/* Base exclusion: ep_cap_roles took ep_pad3's place, same size and offset. */
_Static_assert(offsetof(oes_process_t, ep_cap_roles) == 428 &&
    sizeof(((oes_process_t *)0)->ep_cap_roles) == 4,
    "ep_cap_roles must keep ep_pad3's offset and size");
_Static_assert(sizeof(oes_file_t) == 208,
    "file v1 wire size changed");
/*
 * Served-descriptor reply payload: added within the v2 union, which must not
 * grow (the message size assertion above) and keeps its reserved tail.
 */
/* Identity T1 renamed these in place: the offsets are the ABI. */
_Static_assert(sizeof(oes_proc_token_t) == 16 &&
    offsetof(oes_proc_token_t, ept_uniqueid) == 8,
    "oes_proc_token_t layout");
_Static_assert(offsetof(oes_process_t, ep_imageid) == 16,
    "oes_process_t ep_imageid offset");
_Static_assert(sizeof(oes_cache_key_t) == 72 &&
    offsetof(oes_cache_key_t, eck_imageid) == 32,
    "oes_cache_key_t layout");
_Static_assert(sizeof(oes_event_presented_t) == 240,
    "presented payload wire size changed");
_Static_assert(offsetof(oes_event_presented_t, object) == 208 &&
    offsetof(oes_event_presented_t, controller_imageid) == 216 &&
    offsetof(oes_event_presented_t, op) == 224 &&
    offsetof(oes_event_presented_t, error) == 228 &&
    offsetof(oes_event_presented_t, count) == 232,
    "presented payload layout changed");
_Static_assert(sizeof(oes_event_presented_t) <=
    sizeof(((oes_message_t *)0)->em_event_data),
    "presented payload exceeds the event union");
_Static_assert(OES_FILE_META_PRESENTED == 0x40,
    "presented meta flag value changed");
/* Served-descriptor stage 1b payloads, inside the same v2 union. */
_Static_assert(sizeof(oes_event_file_setattr_t) == 280,
    "file setattr payload wire size changed");
_Static_assert(offsetof(oes_event_file_setattr_t, mask) == 208 &&
    offsetof(oes_event_file_setattr_t, mode) == 212 &&
    offsetof(oes_event_file_setattr_t, uid) == 216 &&
    offsetof(oes_event_file_setattr_t, gid) == 220 &&
    offsetof(oes_event_file_setattr_t, flags) == 224 &&
    offsetof(oes_event_file_setattr_t, size) == 232 &&
    offsetof(oes_event_file_setattr_t, atime) == 240 &&
    offsetof(oes_event_file_setattr_t, mtime) == 256 &&
    offsetof(oes_event_file_setattr_t, vaflags) == 272,
    "file setattr payload layout changed");
_Static_assert(sizeof(oes_event_file_lock_t) == 240,
    "file lock payload wire size changed");
_Static_assert(offsetof(oes_event_file_lock_t, op) == 208 &&
    offsetof(oes_event_file_lock_t, type) == 212 &&
    offsetof(oes_event_file_lock_t, start) == 216 &&
    offsetof(oes_event_file_lock_t, len) == 224 &&
    offsetof(oes_event_file_lock_t, whence) == 232 &&
    offsetof(oes_event_file_lock_t, pid) == 236,
    "file lock payload layout changed");
_Static_assert(sizeof(oes_event_file_ioctl_t) == 216 &&
    offsetof(oes_event_file_ioctl_t, cmd) == 208,
    "file ioctl payload layout changed");
_Static_assert(sizeof(oes_event_mmap_t) == 232,
    "mmap payload (shared by MMAP and FILE_MMAP) changed");
_Static_assert(sizeof(oes_event_file_setattr_t) <=
    sizeof(((oes_message_t *)0)->em_event_data),
    "file setattr payload exceeds the event union");
_Static_assert(OES_FILE_SETATTR_MODE == 0x01 &&
    OES_FILE_SETATTR_UID == 0x02 && OES_FILE_SETATTR_GID == 0x04 &&
    OES_FILE_SETATTR_FLAGS == 0x08 && OES_FILE_SETATTR_ATIME == 0x10 &&
    OES_FILE_SETATTR_MTIME == 0x20 && OES_FILE_SETATTR_SIZE == 0x40,
    "file setattr mask bits changed");
_Static_assert(sizeof(oes_thread_t) == 40,
    "thread v1 wire size changed");
_Static_assert(offsetof(oes_process_t, ep_audit_flags) == 256,
    "process audit metadata offset changed");
_Static_assert(offsetof(oes_process_t, ep_path_off) == 384,
    "process string-table offset fields changed");
_Static_assert(offsetof(oes_file_t, ef_allocated_bytes) == 48,
    "file allocation metadata offset changed");
_Static_assert(offsetof(oes_file_t, ef_atime) == 112,
    "file timestamp metadata offset changed");
_Static_assert(offsetof(oes_file_t, ef_path_off) == 192,
    "file string-table offset changed");
_Static_assert(offsetof(oes_message_t, em_wall_time) == 88,
    "wall timestamp offset changed");
_Static_assert(offsetof(oes_message_t, em_thread) == 104,
    "thread metadata offset changed");
_Static_assert(offsetof(oes_message_t, em_process) == 144,
    "process metadata offset changed");
_Static_assert(offsetof(oes_message_t, em_event_data) == 576,
    "event payload offset changed");
_Static_assert(sizeof(oes_event_type_t) == 4,
    "event enum elements must remain 32-bit-wide on the ioctl ABI");
_Static_assert(sizeof(oes_auth_result_t) == 4,
    "authorization enum must remain 32-bit-wide");
_Static_assert(sizeof(oes_timespec_t) == 16,
    "wire timestamps must remain fixed-width");
_Static_assert(sizeof(struct oes_subscribe_args) == 24,
    "subscribe ioctl LP64 layout changed");
_Static_assert(sizeof(struct oes_get_muted_processes_args) == 24,
    "process query ioctl LP64 layout changed");
_Static_assert(sizeof(struct oes_get_muted_paths_args) == 32,
    "path query ioctl LP64 layout changed");
_Static_assert(__builtin_types_compatible_p(
    __typeof__(((struct oes_subscribe_args *)0)->esa_events),
    const oes_event_type_t *),
    "subscribe events must be a native pointer, not a compatibility union");
_Static_assert(__builtin_types_compatible_p(
    __typeof__(((struct oes_subscribe_args *)0)->esa_count), size_t),
    "subscribe count must use the native LP64 size_t");
_Static_assert(__builtin_types_compatible_p(
    __typeof__(((struct oes_get_muted_processes_args *)0)->egmp_entries),
    struct oes_muted_process_entry *),
    "muted-process output must be a native pointer");
_Static_assert(__builtin_types_compatible_p(
    __typeof__(((struct oes_get_muted_paths_args *)0)->egmpa_entries),
    struct oes_muted_path_entry *),
    "muted-path output must be a native pointer");
_Static_assert(sizeof(struct oes_scope_args) == 8,
    "scope ioctl layout changed");
_Static_assert(sizeof(struct oes_event_deadline_args) == 16,
    "deadline ioctl layout changed");

static void
add_event_mask(oes_event_type_t event, uint64_t auth[2], uint64_t notify[2])
{
	uint64_t *mask;
	uint32_t bit, word;

	bit = (uint32_t)event & 0x0FFF;
	word = bit / 64;
	if (bit >= 128) {
		printf("    FAIL: event 0x%x bit out of range\n", event);
		return;
	}

	mask = OES_EVENT_IS_NOTIFY(event) ? notify : auth;
	mask[word] |= 1ULL << (bit % 64);
}

static int
test_event_masks(void)
{
	uint64_t auth[2] = { 0, 0 };
	uint64_t notify[2] = { 0, 0 };
	size_t i;
	static const oes_event_type_t auth_events[] = {
#define OES_EVENT_ITEM(name, value) name,
		OES_AUTH_EVENT_LIST(OES_EVENT_ITEM)
#undef OES_EVENT_ITEM
	};
	static const oes_event_type_t notify_events[] = {
#define OES_EVENT_ITEM(name, value) name,
		OES_NOTIFY_EVENT_LIST(OES_EVENT_ITEM)
#undef OES_EVENT_ITEM
	};

	for (i = 0; i < sizeof(auth_events) / sizeof(auth_events[0]); i++) {
		if (!OES_EVENT_IS_AUTH(auth_events[i])) {
			printf("    FAIL: AUTH event 0x%x classified as NOTIFY\n",
			    auth_events[i]);
			return (1);
		}
		add_event_mask(auth_events[i], auth, notify);
	}
	for (i = 0; i < sizeof(notify_events) / sizeof(notify_events[0]); i++) {
		if (!OES_EVENT_IS_NOTIFY(notify_events[i])) {
			printf("    FAIL: NOTIFY event 0x%x classified as AUTH\n",
			    notify_events[i]);
			return (1);
		}
		add_event_mask(notify_events[i], auth, notify);
	}

	if (auth[0] != OES_AUTH_EVENT_MASK_LO ||
	    auth[1] != OES_AUTH_EVENT_MASK_HI ||
	    notify[0] != OES_NOTIFY_EVENT_MASK_LO ||
	    notify[1] != OES_NOTIFY_EVENT_MASK_HI) {
		printf("    FAIL: event masks drifted\n");
		printf("      auth   got 0x%jx 0x%jx expected 0x%jx 0x%jx\n",
		    (uintmax_t)auth[0], (uintmax_t)auth[1],
		    (uintmax_t)OES_AUTH_EVENT_MASK_LO,
		    (uintmax_t)OES_AUTH_EVENT_MASK_HI);
		printf("      notify got 0x%jx 0x%jx expected 0x%jx 0x%jx\n",
		    (uintmax_t)notify[0], (uintmax_t)notify[1],
		    (uintmax_t)OES_NOTIFY_EVENT_MASK_LO,
		    (uintmax_t)OES_NOTIFY_EVENT_MASK_HI);
		return (1);
	}

	printf("    PASS: public event masks match enum list\n");
	return (0);
}

static int
test_message_version(void)
{
	struct {
		oes_message_t msg;
		uint64_t future_data;
	} storage;
	oes_message_t *msg;

	memset(&storage, 0, sizeof(storage));
	msg = &storage.msg;
	msg->em_version = OES_MESSAGE_VERSION;
	msg->em_size = sizeof(*msg);
	msg->em_struct_size = sizeof(*msg);
	msg->em_reserved = 0;
	if (!oes_message_is_compatible(msg)) {
		printf("    FAIL: current message version rejected\n");
		return (1);
	}

	msg->em_version = OES_MESSAGE_VERSION + 1;
	msg->em_size = sizeof(storage);
	msg->em_struct_size = sizeof(storage);
	if (!oes_message_is_compatible(msg)) {
		printf("    FAIL: additive future message version rejected\n");
		return (1);
	}

	msg->em_version = OES_MESSAGE_VERSION;
	msg->em_size = sizeof(*msg);
	msg->em_struct_size = sizeof(*msg) - 1;
	if (oes_message_is_compatible(msg)) {
		printf("    FAIL: undersized fixed structure accepted\n");
		return (1);
	}

	msg->em_struct_size = sizeof(*msg);
	msg->em_flags |= OES_MSG_FLAG_AUTH_RESULT;
	msg->em_result = OES_AUTH_DENY;
	if (!oes_message_has_auth_result(msg)) {
		printf("    FAIL: valid applied AUTH result rejected\n");
		return (1);
	}
	msg->em_flags &= ~OES_MSG_FLAG_AUTH_RESULT;
	msg->em_reserved = 1;
	if (oes_message_is_compatible(msg)) {
		printf("    FAIL: nonzero reserved field accepted\n");
		return (1);
	}

	printf("    PASS: message version compatibility checks work\n");
	return (0);
}

static int
test_string_bounds(void)
{
	struct {
		oes_message_t msg;
		char string[8];
	} storage;
	uint32_t off;

	memset(&storage, 'x', sizeof(storage));
	storage.msg.em_version = OES_MESSAGE_VERSION;
	storage.msg.em_size = sizeof(storage);
	storage.msg.em_struct_size = sizeof(storage.msg);
	storage.msg.em_flags = 0;
	storage.msg.em_reserved = 0;
	off = sizeof(storage.msg);
	if (oes_msg_string(&storage.msg, off)[0] != '\0') {
		printf("    FAIL: unterminated message string accepted\n");
		return (1);
	}
	storage.string[sizeof(storage.string) - 1] = '\0';
	if (strcmp(oes_msg_string(&storage.msg, off), "xxxxxxx") != 0) {
		printf("    FAIL: bounded message string rejected\n");
		return (1);
	}

	printf("    PASS: message strings are bounds checked\n");
	return (0);
}

int
main(void)
{
	int errors = 0;

	printf("Testing event ABI tables...\n");
	errors += test_event_masks();
	errors += test_message_version();
	errors += test_string_bounds();
	return (errors != 0);
}
