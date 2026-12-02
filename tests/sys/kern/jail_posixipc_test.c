/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * POSIX shared memory and message queue names seen from a jail (confine
 * pin CF0-13, confine-and-learning-mode.md H6).  shm_open(2) names are
 * prefixed with the jail's path unless it is "/" (uipc_shm.c,
 * shm_copyin_path), and mqueue names are kept per root (uipc_mqueue.c,
 * mqfs_search under pr_root).  So root in a jail whose path is "/" opens
 * the host's objects by name, and root in a jail with another path finds
 * neither (ENOENT).
 */

#include <sys/param.h>
#include <sys/jail.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/wait.h>

#include <atf-c.h>
#include <errno.h>
#include <fcntl.h>
#include <mqueue.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define	JAILDIR		"jroot"

/*
 * The names, unique per run and kept in the work directory for the cleanup
 * (another process): "/cf0.<pid>" and "/cf0q.<pid>" of the body.
 */
#define	NAMES_FILE	"names"
static bool
names(bool make, char *shm, size_t shmlen, char *mq, size_t mqlen)
{
	FILE *f;
	bool ok;

	if (make) {
		snprintf(shm, shmlen, "/cf0.%d", (int)getpid());
		snprintf(mq, mqlen, "/cf0q.%d", (int)getpid());
		f = fopen(NAMES_FILE, "w");
		ATF_REQUIRE(f != NULL);
		fprintf(f, "%s\n%s\n", shm, mq);
		ATF_REQUIRE_EQ(0, fclose(f));
		return (true);
	}
	f = fopen(NAMES_FILE, "r");
	if (f == NULL)
		return (false);
	ok = fgets(shm, (int)shmlen, f) != NULL &&
	    fgets(mq, (int)mqlen, f) != NULL;
	fclose(f);
	shm[strcspn(shm, "\n")] = '\0';
	mq[strcspn(mq, "\n")] = '\0';
	return (ok);
}

/* A persistent jail at path; the owning descriptor removes it at close. */
static int
jail_own(const char *path, const char *name)
{
	struct iovec iov[8];
	int desc, jid;

	desc = -1;
	iov[0].iov_base = __DECONST(char *, "path");
	iov[0].iov_len = sizeof("path");
	iov[1].iov_base = __DECONST(char *, path);
	iov[1].iov_len = strlen(path) + 1;
	iov[2].iov_base = __DECONST(char *, "name");
	iov[2].iov_len = sizeof("name");
	iov[3].iov_base = __DECONST(char *, name);
	iov[3].iov_len = strlen(name) + 1;
	iov[4].iov_base = __DECONST(char *, "persist");
	iov[4].iov_len = sizeof("persist");
	iov[5].iov_base = NULL;
	iov[5].iov_len = 0;
	iov[6].iov_base = __DECONST(char *, "desc");
	iov[6].iov_len = sizeof("desc");
	iov[7].iov_base = &desc;
	iov[7].iov_len = sizeof(desc);
	jid = jail_set(iov, 8, JAIL_CREATE | JAIL_OWN_DESC);
	ATF_REQUIRE_MSG(jid > 0, "jail_set %s: %s", name, strerror(errno));
	ATF_REQUIRE(desc >= 0);
	return (desc);
}

/*
 * In a child attached to the jail behind jd: open the shm object and the
 * message queue by name, without creating them; the two errnos (0: opened).
 */
static void
open_in_jail(int jd, const char *shm, const char *mq, int *res)
{
	int p[2], status, r[2], fd;
	mqd_t q;
	pid_t pid;

	ATF_REQUIRE_EQ(0, pipe(p));
	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		close(p[0]);
		r[0] = r[1] = -1;
		if (jail_attach_jd(jd) == 0) {
			fd = shm_open(shm, O_RDWR, 0);
			r[0] = fd == -1 ? errno : 0;
			q = mq_open(mq, O_RDWR);
			r[1] = q == (mqd_t)-1 ? errno : 0;
		}
		_exit(write(p[1], r, sizeof(r)) == sizeof(r) ? 0 : 3);
	}
	close(p[1]);
	ATF_REQUIRE_EQ(sizeof(r), read(p[0], r, sizeof(r)));
	ATF_REQUIRE_EQ(pid, waitpid(pid, &status, 0));
	ATF_REQUIRE_MSG(r[0] != -1 && r[1] != -1, "the child could not "
	    "attach to the jail");
	close(p[0]);
	res[0] = r[0];
	res[1] = r[1];
}

ATF_TC_WITH_CLEANUP(jail_path_prefixes_posixipc);
ATF_TC_HEAD(jail_path_prefixes_posixipc, tc)
{
	atf_tc_set_md_var(tc, "descr", "CF0-13: root in a jail whose path is "
	    "\"/\" opens the host's POSIX shm object and message queue by "
	    "name; in a jail with another path both are ENOENT");
	atf_tc_set_md_var(tc, "require.user", "root");
}
ATF_TC_BODY(jail_path_prefixes_posixipc, tc)
{
	char shm[64], mq[64], jname[64], path[PATH_MAX];
	struct mq_attr attr;
	int res[2], fd, jd;
	mqd_t q;

	names(true, shm, sizeof(shm), mq, sizeof(mq));
	fd = shm_open(shm, O_RDWR | O_CREAT | O_EXCL, 0600);
	ATF_REQUIRE_MSG(fd >= 0, "shm_open %s: %s", shm, strerror(errno));
	memset(&attr, 0, sizeof(attr));
	attr.mq_maxmsg = 1;
	attr.mq_msgsize = 16;
	q = mq_open(mq, O_RDWR | O_CREAT | O_EXCL, 0600, &attr);
	ATF_REQUIRE_MSG(q != (mqd_t)-1, "mq_open %s: %s (mqueuefs, options "
	    "P1003_1B_MQUEUE)", mq, strerror(errno));

	snprintf(jname, sizeof(jname), "cf0ipcr_%d", (int)getpid());
	jd = jail_own("/", jname);
	open_in_jail(jd, shm, mq, res);
	ATF_CHECK_EQ_MSG(0, res[0], "jail path=/: shm_open: %s",
	    strerror(res[0]));
	ATF_CHECK_EQ_MSG(0, res[1], "jail path=/: mq_open: %s",
	    strerror(res[1]));
	close(jd);

	ATF_REQUIRE_EQ(0, mkdir(JAILDIR, 0755));
	ATF_REQUIRE(realpath(JAILDIR, path) != NULL);
	snprintf(jname, sizeof(jname), "cf0ipcp_%d", (int)getpid());
	jd = jail_own(path, jname);
	open_in_jail(jd, shm, mq, res);
	ATF_CHECK_EQ_MSG(ENOENT, res[0], "jail path=%s: shm_open: %s", path,
	    strerror(res[0]));
	ATF_CHECK_EQ_MSG(ENOENT, res[1], "jail path=%s: mq_open: %s", path,
	    strerror(res[1]));
	close(jd);

	close(fd);
	mq_close(q);
	ATF_CHECK_EQ(0, shm_unlink(shm));
	ATF_CHECK_EQ(0, mq_unlink(mq));
}
ATF_TC_CLEANUP(jail_path_prefixes_posixipc, tc)
{
	char shm[64], mq[64];

	(void)tc;
	if (!names(false, shm, sizeof(shm), mq, sizeof(mq)))
		return;
	(void)shm_unlink(shm);
	(void)mq_unlink(mq);
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, jail_path_prefixes_posixipc);
	return (atf_no_error());
}
