/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * kldload(2), kldunload(2) and kldunloadf(2) in capability mode
 * (global-privileges slice GP3, pins GP3-1 to GP3-3).
 *
 * The three calls are not CAPENABLED: capability mode refuses them with
 * ECAPMODE at the system call boundary, as upstream does, even for root.
 * Before GP3 a root process in capability mode could unload any module
 * loaded with a user reference, including loader-preloaded ones.
 *
 * Each case loads the empty module kldcap.ko (installed beside this
 * program, off the kernel module path) by absolute path, then lets a
 * pdfork(2)ed child enter capability mode and try the call.  The parent
 * waits for the child's exit with pdwait(2) and then checks the module from
 * outside capability mode.  The cleanup unloads kldcap whatever the body
 * did.
 */

#include <sys/param.h>
#include <sys/capsicum.h>
#include <sys/linker.h>
#include <sys/procdesc.h>
#include <sys/wait.h>

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <atf-c.h>

#define	KLDCAP_FILE	"kldcap.ko"
#define	KLDCAP_MODULE	"kldcap"

/* Child exit codes: the call returned this errno, or it succeeded. */
#define	CHILD_SUCCEEDED	200
#define	CHILD_NO_CAPMODE 201

static int
kldcap_load(const atf_tc_t *tc)
{
	char path[MAXPATHLEN];
	int id;

	ATF_REQUIRE_MSG(kldfind(KLDCAP_FILE) == -1 && errno == ENOENT,
	    "kldcap is already loaded before the case starts");
	snprintf(path, sizeof(path), "%s/%s",
	    atf_tc_get_config_var(tc, "srcdir"), KLDCAP_FILE);
	id = kldload(path);
	ATF_REQUIRE_MSG(id != -1, "kldload %s: %s", path, strerror(errno));
	return (id);
}

static int
kldcap_refs(int id)
{
	struct kld_file_stat st;

	memset(&st, 0, sizeof(st));
	st.version = sizeof(st);
	ATF_REQUIRE_MSG(kldstat(id, &st) == 0, "kldstat %d: %s", id,
	    strerror(errno));
	return (st.refs);
}

static void
kldcap_cleanup(void)
{
	int id;

	id = kldfind(KLDCAP_FILE);
	if (id != -1 && kldunload(id) == -1)
		fprintf(stderr, "cleanup: kldunload %d: %s\n", id,
		    strerror(errno));
}

enum kld_op { OP_UNLOAD, OP_UNLOADF_FORCE, OP_LOAD_NAME };

/*
 * Run op in a pdfork(2)ed child in capability mode and return the child's
 * exit code: the call's errno, CHILD_SUCCEEDED, or CHILD_NO_CAPMODE when
 * cap_enter(2) failed.
 */
static int
run_in_capmode(enum kld_op op, int id)
{
	pid_t pid;
	int pd, rc, status;

	pid = pdfork(&pd, 0);
	ATF_REQUIRE_MSG(pid != -1, "pdfork: %s", strerror(errno));
	if (pid == 0) {
		if (cap_enter() == -1)
			_exit(CHILD_NO_CAPMODE);
		switch (op) {
		case OP_UNLOAD:
			rc = kldunload(id);
			break;
		case OP_UNLOADF_FORCE:
			rc = kldunloadf(id, LINKER_UNLOAD_FORCE);
			break;
		case OP_LOAD_NAME:
			rc = kldload(KLDCAP_MODULE);
			break;
		default:
			rc = -1;
			errno = EINVAL;
			break;
		}
		_exit(rc != -1 ? CHILD_SUCCEEDED : errno);
	}
	/* pdwait(2) blocks until the child exits; no time bound is needed. */
	ATF_REQUIRE_MSG(pdwait(pd, &status, WEXITED, NULL, NULL) == 0,
	    "pdwait: %s", strerror(errno));
	(void)close(pd);
	ATF_REQUIRE_MSG(WIFEXITED(status), "child did not exit: status %#x",
	    status);
	ATF_REQUIRE_MSG(WEXITSTATUS(status) != CHILD_NO_CAPMODE,
	    "child: cap_enter failed");
	return (WEXITSTATUS(status));
}

/* GP3-1 */
ATF_TC_WITH_CLEANUP(kldunload_refused_in_capmode);
ATF_TC_HEAD(kldunload_refused_in_capmode, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "kldunload(2) returns ECAPMODE in capability mode and the module "
	    "stays loaded");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(kldunload_refused_in_capmode, tc)
{
	int id, rc;

	id = kldcap_load(tc);
	rc = run_in_capmode(OP_UNLOAD, id);
	ATF_CHECK_MSG(rc == ECAPMODE,
	    "capability-mode kldunload: expected ECAPMODE, child exit %d", rc);
	ATF_CHECK_MSG(kldfind(KLDCAP_FILE) == id,
	    "kldcap (id %d) is gone after the capability-mode kldunload", id);
}
ATF_TC_CLEANUP(kldunload_refused_in_capmode, tc)
{

	kldcap_cleanup();
}

/* GP3-2 */
ATF_TC_WITH_CLEANUP(kldunloadf_force_refused_in_capmode);
ATF_TC_HEAD(kldunloadf_force_refused_in_capmode, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "kldunloadf(2) with LINKER_UNLOAD_FORCE returns ECAPMODE in "
	    "capability mode and the module stays loaded");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(kldunloadf_force_refused_in_capmode, tc)
{
	int id, rc;

	id = kldcap_load(tc);
	rc = run_in_capmode(OP_UNLOADF_FORCE, id);
	ATF_CHECK_MSG(rc == ECAPMODE,
	    "capability-mode kldunloadf(FORCE): expected ECAPMODE, child exit %d",
	    rc);
	ATF_CHECK_MSG(kldfind(KLDCAP_FILE) == id,
	    "kldcap (id %d) is gone after the capability-mode kldunloadf", id);
}
ATF_TC_CLEANUP(kldunloadf_force_refused_in_capmode, tc)
{

	kldcap_cleanup();
}

/*
 * GP3-3.  Before GP3 the same call returned EEXIST (the module name is
 * found before any path lookup), so capability mode learned which modules
 * were present through the load path; it changes no reference either way.
 */
ATF_TC_WITH_CLEANUP(kldload_loaded_name_refused_in_capmode);
ATF_TC_HEAD(kldload_loaded_name_refused_in_capmode, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "kldload(2) of an already-loaded module name returns ECAPMODE in "
	    "capability mode and the file's references are unchanged");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(kldload_loaded_name_refused_in_capmode, tc)
{
	int id, refs, rc;

	id = kldcap_load(tc);
	refs = kldcap_refs(id);
	rc = run_in_capmode(OP_LOAD_NAME, id);
	ATF_CHECK_MSG(rc == ECAPMODE,
	    "capability-mode kldload of a loaded name: expected ECAPMODE, "
	    "child exit %d", rc);
	ATF_CHECK_MSG(kldfind(KLDCAP_FILE) == id,
	    "kldcap (id %d) is gone after the capability-mode kldload", id);
	ATF_CHECK_MSG(kldcap_refs(id) == refs,
	    "kldcap references changed from %d to %d", refs, kldcap_refs(id));
}
ATF_TC_CLEANUP(kldload_loaded_name_refused_in_capmode, tc)
{

	kldcap_cleanup();
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, kldunload_refused_in_capmode);
	ATF_TP_ADD_TC(tp, kldunloadf_force_refused_in_capmode);
	ATF_TP_ADD_TC(tp, kldload_loaded_name_refused_in_capmode);
	return (atf_no_error());
}
