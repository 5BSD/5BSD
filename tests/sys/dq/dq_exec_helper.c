/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * dq_exec_test's image: a dynamic program that prints what the kernel
 * gave it (AT_EXECPATH, kern.proc.pathname, the cwd, its arguments) and,
 * with "wait" as an argument, waits for its standard input to close so
 * the test can look at its mappings.  With "queue" it first opens a queue
 * of its own and prints "queue=ok" (or the error): dq_observe_test lists a
 * queue whose controller is a new execution.  With "fork", a child prints
 * its own kern.proc.pathname ("childpath=") before the parent goes on.
 * With "reexec" it executes its own kern.proc.pathname again, without
 * arguments, as a Go or Rust program re-runs itself ("reexec=" and the
 * errno when that fails).
 * With "jdk" it finds its home as the OpenJDK launcher does (SetExecname,
 * GetApplicationHome: kern.proc.pathname of pid -1 without its trailing
 * "/bin/<name>") and opens <home>/lib/server/libfakejvm.so ("jvm=").
 */

#include <sys/param.h>
#include <sys/auxv.h>
#include <sys/sysctl.h>
#include <sys/wait.h>

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* kern.proc.pathname of pid -1 into buf: 0, or the errno. */
static int
selfpath(char *buf, size_t len)
{
	int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PATHNAME, -1 };

	if (sysctl(mib, nitems(mib), buf, &len, NULL, 0) != 0) {
		buf[0] = '\0';
		return (errno);
	}
	return (0);
}

/*
 * The launcher's home (java_md_common.c GetApplicationHome): the
 * executable's path with its last two components ("bin/<name>") removed.
 */
static void
jdk(void)
{
	char exe[PATH_MAX], jvm[PATH_MAX], rp[PATH_MAX], ep[PATH_MAX];
	char *s;
	int error, fd;

	error = selfpath(exe, sizeof(exe));
	if (error != 0) {
		printf("jvm=%s\n", strerror(error));
		return;
	}
	s = strrchr(exe, '/');
	if (s == NULL || s == exe) {
		printf("jvm=no home in %s\n", exe);
		return;
	}
	*s = '\0';
	s = strrchr(exe, '/');
	if (s == NULL || strcmp(s, "/bin") != 0) {
		printf("jvm=no /bin in %s\n", exe);
		return;
	}
	*s = '\0';
	snprintf(jvm, sizeof(jvm), "%s/lib/server/libfakejvm.so", exe);
	fd = open(jvm, O_RDONLY | O_CLOEXEC);
	printf("jvm=%s\n", fd >= 0 ? "ok" : strerror(errno));
	if (fd >= 0)
		close(fd);
	printf("jvmreal=%s\n", realpath(jvm, rp) != NULL ? rp :
	    strerror(errno));
	error = elf_aux_info(AT_EXECPATH, ep, sizeof(ep));
	if (error == 0)
		printf("execreal=%s\n", realpath(ep, rp) != NULL ? rp :
		    strerror(errno));
	else
		printf("execreal=%s\n", strerror(error));
}

int
main(int argc, char **argv)
{
	char path[PATH_MAX], cwd[PATH_MAX];
	char *rargv[2];
	int error, i, status;
	pid_t pid;
	char c;

	error = elf_aux_info(AT_EXECPATH, path, sizeof(path));
	printf("execpath=%s\n", error == 0 ? path : strerror(error));
	error = selfpath(path, sizeof(path));
	printf("pathname=%s\n", error == 0 ? path : strerror(error));
	printf("cwd=%s\n", getcwd(cwd, sizeof(cwd)) != NULL ? cwd :
	    strerror(errno));
	for (i = 1; i < argc; i++) {
		if (strcmp(argv[i], "reexec") == 0) {
			/* As a Go or Rust program re-runs itself. */
			error = selfpath(path, sizeof(path));
			if (error == 0) {
				fflush(stdout);
				rargv[0] = path;
				rargv[1] = NULL;
				execv(path, rargv);
				error = errno;
			}
			printf("reexec=%s\n", strerror(error));
		}
		if (strcmp(argv[i], "jdk") == 0)
			jdk();
		if (strcmp(argv[i], "fork") == 0) {
			fflush(stdout);
			pid = fork();
			if (pid == 0) {
				error = selfpath(path, sizeof(path));
				printf("childpath=%s\n", error == 0 ? path :
				    strerror(error));
				fflush(stdout);
				_exit(0);
			}
			if (pid < 0 || waitpid(pid, &status, 0) != pid)
				printf("childpath=fork failed\n");
		}
	}
	for (i = 0; i < argc; i++)
		printf("argv%d=%s\n", i, argv[i]);
	fflush(stdout);
	for (i = 1; i < argc; i++) {
		if (strcmp(argv[i], "queue") == 0) {
			/* Held until exit; the queue dies with this process. */
			printf("queue=%s\n", open("/dev/dq", O_RDWR) >= 0 ?
			    "ok" : strerror(errno));
			fflush(stdout);
		}
	}
	for (i = 1; i < argc; i++) {
		if (strcmp(argv[i], "wait") == 0) {
			while (read(STDIN_FILENO, &c, 1) == 1)
				;
		}
	}
	return (0);
}
