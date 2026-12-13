/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * Tag lookups in containers that hold several definitions of one struct,
 * union or enum tag, as ctfmerge output does.  ctf_lookup_by_name() of
 * "struct foo *" must resolve whenever the container holds a pointer to
 * any definition of struct foo.
 */

#include <sys/param.h>
#include <sys/ctf_api.h>

#include <atf-c.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#define	DUP_TAG		"dup"
#define	DUP_FILE	"dup.ctf"
#define	KERNEL_FILE	"/boot/kernel/kernel"

static ctf_id_t
add_tag(ctf_file_t *fp, uint_t kind, ctf_id_t member)
{
	ctf_id_t id;

	switch (kind) {
	case CTF_K_STRUCT:
		id = ctf_add_struct(fp, CTF_ADD_ROOT, DUP_TAG);
		break;
	case CTF_K_UNION:
		id = ctf_add_union(fp, CTF_ADD_ROOT, DUP_TAG);
		break;
	case CTF_K_ENUM:
		id = ctf_add_enum(fp, CTF_ADD_ROOT, DUP_TAG);
		break;
	default:
		atf_tc_fail("kind %u", kind);
	}
	ATF_REQUIRE_MSG(id != CTF_ERR, "add tag: %s",
	    ctf_errmsg(ctf_errno(fp)));
	ATF_REQUIRE(ctf_update(fp) == 0);
	if (kind == CTF_K_ENUM)
		ATF_REQUIRE(ctf_add_enumerator(fp, id, "DUP_ZERO", 0) == 0);
	else
		ATF_REQUIRE(ctf_add_member(fp, id, "value", member) == 0);
	ATF_REQUIRE(ctf_update(fp) == 0);
	return (id);
}

/*
 * Write a container holding two definitions of the tag, with a pointer to
 * the first (pointer_to_last false) or the last, and open it again as
 * ctf_open() opens a kernel.  Returns the ids, which a write and reopen
 * keep, of the two definitions and of the pointer.
 */
static ctf_file_t *
dup_container(uint_t kind, bool pointer_to_last, ctf_id_t *first,
    ctf_id_t *last, ctf_id_t *ptr)
{
	ctf_encoding_t enc = { CTF_INT_SIGNED, 0, 32 };
	ctf_file_t *fp;
	ctf_id_t integer;
	int error, fd;

	fp = ctf_create(&error);
	ATF_REQUIRE_MSG(fp != NULL, "ctf_create: %s", ctf_errmsg(error));
	integer = ctf_add_integer(fp, CTF_ADD_ROOT, "int", &enc);
	ATF_REQUIRE(integer != CTF_ERR && ctf_update(fp) == 0);

	*first = add_tag(fp, kind, integer);
	if (!pointer_to_last) {
		*ptr = ctf_add_pointer(fp, CTF_ADD_NONROOT, *first);
		ATF_REQUIRE(*ptr != CTF_ERR && ctf_update(fp) == 0);
	}
	*last = add_tag(fp, kind, integer);
	if (pointer_to_last) {
		*ptr = ctf_add_pointer(fp, CTF_ADD_NONROOT, *last);
		ATF_REQUIRE(*ptr != CTF_ERR && ctf_update(fp) == 0);
	}

	fd = open(DUP_FILE, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	ATF_REQUIRE(fd >= 0);
	ATF_REQUIRE_MSG(ctf_write(fp, fd) == 0, "ctf_write: %s",
	    ctf_errmsg(ctf_errno(fp)));
	ATF_REQUIRE(close(fd) == 0);
	ctf_close(fp);

	fp = ctf_open(DUP_FILE, &error);
	ATF_REQUIRE_MSG(fp != NULL, "ctf_open: %s", ctf_errmsg(error));
	return (fp);
}

static void
check_dup(uint_t kind, const char *prefix, bool pointer_to_last)
{
	char tag[64], ptrname[64];
	ctf_file_t *fp;
	ctf_id_t first, last, ptr, id;

	(void)snprintf(tag, sizeof(tag), "%s %s", prefix, DUP_TAG);
	(void)snprintf(ptrname, sizeof(ptrname), "%s *", tag);
	fp = dup_container(kind, pointer_to_last, &first, &last, &ptr);

	id = ctf_lookup_by_name(fp, ptrname);
	ATF_REQUIRE_MSG(id != CTF_ERR, "\"%s\": %s", ptrname,
	    ctf_errmsg(ctf_errno(fp)));
	ATF_CHECK_EQ(id, ptr);

	/* The tag itself names the definition the pointer refers to. */
	id = ctf_lookup_by_name(fp, tag);
	ATF_REQUIRE_MSG(id != CTF_ERR, "\"%s\": %s", tag,
	    ctf_errmsg(ctf_errno(fp)));
	ATF_CHECK_EQ(id, pointer_to_last ? last : first);
	ATF_CHECK_EQ(ctf_type_pointer(fp, id), ptr);

	ctf_close(fp);
}

ATF_TC_WITHOUT_HEAD(dup_struct_pointer_to_first);
ATF_TC_BODY(dup_struct_pointer_to_first, tc)
{
	check_dup(CTF_K_STRUCT, "struct", false);
}

ATF_TC_WITHOUT_HEAD(dup_union_pointer_to_first);
ATF_TC_BODY(dup_union_pointer_to_first, tc)
{
	check_dup(CTF_K_UNION, "union", false);
}

ATF_TC_WITHOUT_HEAD(dup_enum_pointer_to_first);
ATF_TC_BODY(dup_enum_pointer_to_first, tc)
{
	check_dup(CTF_K_ENUM, "enum", false);
}

/* With a pointer to the last definition the lookup is unchanged. */
ATF_TC_WITHOUT_HEAD(dup_struct_pointer_to_last);
ATF_TC_BODY(dup_struct_pointer_to_last, tc)
{
	check_dup(CTF_K_STRUCT, "struct", true);
}

/*
 * Every "struct foo *", "union foo *" and "enum foo *" for which the
 * running kernel's CTF holds a pointer type resolves by name, as DTrace
 * resolves kernel`struct thread * for curthread in psinfo.d.
 */
ATF_TC_WITHOUT_HEAD(kernel_tag_pointers_resolve);
ATF_TC_BODY(kernel_tag_pointers_resolve, tc)
{
	char name[512], ptrname[520];
	ctf_file_t *fp;
	ctf_id_t id, ref;
	int error, kind, nchecked, nfailed;

	/* 5BSD kernels carry CTF: DTrace needs it. */
	fp = ctf_open(KERNEL_FILE, &error);
	ATF_REQUIRE_MSG(fp != NULL, "ctf_open %s: %s", KERNEL_FILE,
	    ctf_errmsg(error));

	nchecked = nfailed = 0;
	for (id = 1; (kind = ctf_type_kind(fp, id)) != CTF_ERR; id++) {
		if (kind != CTF_K_POINTER)
			continue;
		ref = ctf_type_reference(fp, id);
		kind = ctf_type_kind(fp, ref);
		if (kind != CTF_K_STRUCT && kind != CTF_K_UNION &&
		    kind != CTF_K_ENUM)
			continue;
		/* An anonymous tag is named "struct ", without a tag. */
		if (ctf_type_name(fp, ref, name, sizeof(name)) == NULL ||
		    name[strlen(name) - 1] == ' ')
			continue;
		(void)snprintf(ptrname, sizeof(ptrname), "%s *", name);
		nchecked++;
		if (ctf_lookup_by_name(fp, ptrname) == CTF_ERR) {
			if (nfailed++ < 20)
				printf("unresolved: %s: %s\n", ptrname,
				    ctf_errmsg(ctf_errno(fp)));
		}
	}
	ctf_close(fp);
	printf("%d tag pointers checked, %d unresolved\n", nchecked, nfailed);
	ATF_REQUIRE(nchecked > 0);
	ATF_CHECK_EQ_MSG(nfailed, 0, "%d tag pointers do not resolve by name",
	    nfailed);
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, dup_struct_pointer_to_first);
	ATF_TP_ADD_TC(tp, dup_union_pointer_to_first);
	ATF_TP_ADD_TC(tp, dup_enum_pointer_to_first);
	ATF_TP_ADD_TC(tp, dup_struct_pointer_to_last);
	ATF_TP_ADD_TC(tp, kernel_tag_pointers_resolve);
	return (atf_no_error());
}
