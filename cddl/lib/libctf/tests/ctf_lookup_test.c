/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

/*
 * Tag lookups in containers that hold several definitions of one struct,
 * union or enum tag, as ctfmerge output does.  ctf_lookup_by_name() of
 * "struct foo *" must resolve whenever the container holds a pointer to a
 * definition of struct foo laid out as the one the tag names.  A copy with
 * another size or member count is a different type that shares the name,
 * and the tag must keep naming the definition it named before.
 */

#include <sys/param.h>
#include <sys/ctf_api.h>
#include <sys/sysctl.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

/* The ECTF_* error codes are private to libctf. */
#include <ctf_impl.h>

#define	DUP_TAG		"dup"
#define	DUP_FILE	"dup.ctf"

/*
 * Add a definition of the tag with nmembers members (enumerators for an
 * enum) of type member.
 */
static ctf_id_t
add_tag(ctf_file_t *fp, uint_t kind, ctf_id_t member, int nmembers)
{
	char mname[32];
	ctf_id_t id;
	int i;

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
	for (i = 0; i < nmembers; i++) {
		if (kind == CTF_K_ENUM) {
			(void)snprintf(mname, sizeof(mname), "DUP_%d", i);
			ATF_REQUIRE(ctf_add_enumerator(fp, id, mname, i) == 0);
		} else {
			(void)snprintf(mname, sizeof(mname), "value%d", i);
			ATF_REQUIRE(ctf_add_member(fp, id, mname, member) == 0);
		}
	}
	ATF_REQUIRE(ctf_update(fp) == 0);
	return (id);
}

enum dup_layout {
	DUP_SAME,		/* both definitions alike */
	DUP_LAST_LARGER,	/* last: same member count, wider members */
	DUP_LAST_MORE,		/* last: one member more, the same size (a
				   struct: one long long, then two ints) */
};

/*
 * Write a container holding two definitions of the tag, with a pointer to
 * the first (pointer_to_last false) or the last, and open it again as
 * ctf_open() opens a kernel.  Returns the ids, which a write and reopen
 * keep, of the two definitions and of the pointer.
 */
static ctf_file_t *
dup_container(uint_t kind, enum dup_layout layout, bool pointer_to_last,
    ctf_id_t *first, ctf_id_t *last, ctf_id_t *ptr)
{
	ctf_encoding_t enc = { CTF_INT_SIGNED, 0, 32 };
	ctf_encoding_t wenc = { CTF_INT_SIGNED, 0, 64 };
	ctf_file_t *fp;
	ctf_id_t integer, wide;
	int error, fd;

	fp = ctf_create(&error);
	ATF_REQUIRE_MSG(fp != NULL, "ctf_create: %s", ctf_errmsg(error));
	integer = ctf_add_integer(fp, CTF_ADD_ROOT, "int", &enc);
	ATF_REQUIRE(integer != CTF_ERR && ctf_update(fp) == 0);
	wide = ctf_add_integer(fp, CTF_ADD_ROOT, "long long", &wenc);
	ATF_REQUIRE(wide != CTF_ERR && ctf_update(fp) == 0);

	*first = add_tag(fp, kind, layout == DUP_LAST_MORE ? wide : integer, 1);
	if (!pointer_to_last) {
		*ptr = ctf_add_pointer(fp, CTF_ADD_NONROOT, *first);
		ATF_REQUIRE(*ptr != CTF_ERR && ctf_update(fp) == 0);
	}
	*last = add_tag(fp, kind, layout == DUP_LAST_LARGER ? wide : integer,
	    layout == DUP_LAST_MORE ? 2 : 1);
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
	fp = dup_container(kind, DUP_SAME, pointer_to_last, &first, &last,
	    &ptr);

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

/*
 * The last definition, which the tag names, is laid out differently from
 * the first, which alone has a pointer: they are distinct types sharing the
 * name.  The tag keeps naming the last definition, and "struct dup *" stays
 * unresolved (ECTF_NOTYPE), rather than the tag silently changing meaning.
 */
static void
check_distinct(uint_t kind, const char *prefix, enum dup_layout layout)
{
	char tag[64], ptrname[64];
	ctf_file_t *fp;
	ctf_id_t first, last, ptr, id;

	(void)snprintf(tag, sizeof(tag), "%s %s", prefix, DUP_TAG);
	(void)snprintf(ptrname, sizeof(ptrname), "%s *", tag);
	fp = dup_container(kind, layout, false, &first, &last, &ptr);
	if (layout == DUP_LAST_LARGER)
		ATF_REQUIRE(ctf_type_size(fp, first) != ctf_type_size(fp, last));
	/* Same size: only the member count tells them apart (as aac_sim). */
	else if (layout == DUP_LAST_MORE)
		ATF_REQUIRE_EQ(ctf_type_size(fp, first),
		    ctf_type_size(fp, last));

	id = ctf_lookup_by_name(fp, tag);
	ATF_REQUIRE_MSG(id != CTF_ERR, "\"%s\": %s", tag,
	    ctf_errmsg(ctf_errno(fp)));
	ATF_CHECK_EQ_MSG(id, last, "\"%s\" names type %ld, not the last "
	    "definition %ld", tag, (long)id, (long)last);

	id = ctf_lookup_by_name(fp, ptrname);
	ATF_CHECK_EQ_MSG(id, CTF_ERR, "\"%s\" resolved to %ld", ptrname,
	    (long)id);
	if (id == CTF_ERR)
		ATF_CHECK_EQ(ctf_errno(fp), ECTF_NOTYPE);

	ctf_close(fp);
}

ATF_TC_WITHOUT_HEAD(dup_struct_different_size_last_unpointed);
ATF_TC_BODY(dup_struct_different_size_last_unpointed, tc)
{
	check_distinct(CTF_K_STRUCT, "struct", DUP_LAST_LARGER);
}

ATF_TC_WITHOUT_HEAD(dup_struct_different_count_last_unpointed);
ATF_TC_BODY(dup_struct_different_count_last_unpointed, tc)
{
	check_distinct(CTF_K_STRUCT, "struct", DUP_LAST_MORE);
}

/* Enums all have one size: only the enumerator count tells them apart. */
ATF_TC_WITHOUT_HEAD(dup_enum_different_count_last_unpointed);
ATF_TC_BODY(dup_enum_different_count_last_unpointed, tc)
{
	check_distinct(CTF_K_ENUM, "enum", DUP_LAST_MORE);
}

/* With a pointer to the last definition the lookup is unchanged. */
ATF_TC_WITHOUT_HEAD(dup_struct_pointer_to_last);
ATF_TC_BODY(dup_struct_pointer_to_last, tc)
{
	check_dup(CTF_K_STRUCT, "struct", true);
}

static int
count_member(const char *name __unused, ctf_id_t type __unused,
    ulong_t offset __unused, void *arg)
{
	(*(int *)arg)++;
	return (0);
}

static int
count_enumerator(const char *name __unused, int value __unused, void *arg)
{
	(*(int *)arg)++;
	return (0);
}

/* Number of members (enumerators of an enum) of a tag definition. */
static int
tag_vlen(ctf_file_t *fp, ctf_id_t id)
{
	int n;

	n = 0;
	if (ctf_type_kind(fp, id) == CTF_K_ENUM)
		(void)ctf_enum_iter(fp, id, count_enumerator, &n);
	else
		(void)ctf_member_iter(fp, id, count_member, &n);
	return (n);
}

/*
 * Every "struct foo *", "union foo *" and "enum foo *" pointer type in the
 * running kernel's CTF resolves by name, as DTrace resolves
 * kernel`struct thread * for curthread in psinfo.d, when the definition it
 * refers to has the size and member count of the one "struct foo" names.
 * Pointers to a differently laid-out definition of the same name refer to
 * a distinct type, which the name does not reach; they are listed, not
 * counted.  The counts are of pointer types: one tag can have several.
 */
ATF_TC(kernel_tag_pointers_resolve);
ATF_TC_HEAD(kernel_tag_pointers_resolve, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "Tag pointer types of the running kernel's CTF resolve by name");
}
ATF_TC_BODY(kernel_tag_pointers_resolve, tc)
{
	char kernel[MAXPATHLEN], name[512], ptrname[520];
	ctf_file_t *fp;
	ctf_id_t id, ref, tag;
	size_t len;
	int error, kind, nchecked, ndistinct, nfailed;

	len = sizeof(kernel);
	ATF_REQUIRE_MSG(sysctlbyname("kern.bootfile", kernel, &len, NULL,
	    0) == 0, "kern.bootfile: %s", strerror(errno));
	fp = ctf_open(kernel, &error);
	if (fp == NULL && error == ECTF_NOCTFDATA)
		atf_tc_skip("%s carries no CTF", kernel);
	ATF_REQUIRE_MSG(fp != NULL, "ctf_open %s: %s", kernel,
	    ctf_errmsg(error));

	nchecked = ndistinct = nfailed = 0;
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
		tag = ctf_lookup_by_name(fp, name);
		if (tag != CTF_ERR && tag != ref &&
		    (ctf_type_size(fp, tag) != ctf_type_size(fp, ref) ||
		    tag_vlen(fp, tag) != tag_vlen(fp, ref))) {
			ndistinct++;
			printf("distinct: %s -> %ld (size %zd, %d members), "
			    "not %ld (size %zd, %d members)\n", name,
			    (long)tag, ctf_type_size(fp, tag), tag_vlen(fp, tag),
			    (long)ref, ctf_type_size(fp, ref),
			    tag_vlen(fp, ref));
			continue;
		}
		(void)snprintf(ptrname, sizeof(ptrname), "%s *", name);
		nchecked++;
		if (ctf_lookup_by_name(fp, ptrname) == CTF_ERR) {
			nfailed++;
			printf("unresolved: %s: %s\n", ptrname,
			    ctf_errmsg(ctf_errno(fp)));
		}
	}
	ctf_close(fp);
	printf("%s: %d tag pointer types checked, %d unresolved; %d to a "
	    "distinct same-named type not checked\n", kernel, nchecked,
	    nfailed, ndistinct);
	ATF_REQUIRE(nchecked > 0);
	ATF_CHECK_EQ_MSG(nfailed, 0,
	    "%d tag pointer types do not resolve by name", nfailed);
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, dup_struct_pointer_to_first);
	ATF_TP_ADD_TC(tp, dup_union_pointer_to_first);
	ATF_TP_ADD_TC(tp, dup_enum_pointer_to_first);
	ATF_TP_ADD_TC(tp, dup_struct_pointer_to_last);
	ATF_TP_ADD_TC(tp, dup_struct_different_size_last_unpointed);
	ATF_TP_ADD_TC(tp, dup_struct_different_count_last_unpointed);
	ATF_TP_ADD_TC(tp, dup_enum_different_count_last_unpointed);
	ATF_TP_ADD_TC(tp, kernel_tag_pointers_resolve);
	return (atf_no_error());
}
