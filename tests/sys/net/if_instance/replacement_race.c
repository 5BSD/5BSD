/* Disposable WITNESS guest only: repeatedly destroys/recreates named clone. */
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <sys/sockio.h>
#include <sys/wait.h>
#include <net/if.h>
#include <err.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void
cloneop(int fd, unsigned long op, const char *name)
{
	struct ifreq r = {0};
	if (strlcpy(r.ifr_name, name, sizeof(r.ifr_name)) >= sizeof(r.ifr_name))
		errx(1, "name too long");
	if (ioctl(fd, op, &r) != 0) err(1, "clone operation");
}

int
main(int argc, char **argv)
{
	struct if_instance_req old = {0}, current;
	int fd, ready[2], status = 0;
	pid_t child;
	char token;
	if (argc != 2) errx(1, "one unused numbered bridge name required");
	fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0) err(1, "socket");
	cloneop(fd, SIOCIFCREATE2, argv[1]);
	if (strlcpy(old.ifir_name, argv[1], sizeof(old.ifir_name)) >= sizeof(old.ifir_name))
		errx(1, "name too long");
	if (ioctl(fd, SIOCGIFINSTANCE, &old) != 0) err(1, "query old");
	if (ioctl(fd, SIOCIFDESTROYINSTANCE, &old) != 0) err(1, "remove old");
	cloneop(fd, SIOCIFCREATE2, argv[1]);
	if (pipe(ready) != 0) err(1, "pipe");
	child = fork();
	if (child < 0) err(1, "fork");
	if (child == 0) {
		close(ready[0]);
		if (write(ready[1], "x", 1) != 1) _exit(2);
		close(ready[1]);
		for (int i = 0; i < 1000; i++) {
			cloneop(fd, SIOCIFDESTROY, argv[1]);
			cloneop(fd, SIOCIFCREATE2, argv[1]);
		}
		_exit(0);
	}
	close(ready[1]);
	if (read(ready[0], &token, 1) != 1) errx(1, "child did not start");
	close(ready[0]);
	for (int i = 0; i < 10000; i++) {
		errno = 0;
		if (ioctl(fd, SIOCIFDESTROYINSTANCE, &old) != -1 ||
		    (errno != ESTALE && errno != ENXIO))
			errx(1, "stale request succeeded or returned unexpected error: %d", errno);
	}
	if (waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status) != 0)
		errx(1, "replacement worker failed: %d", status);
	current = old;
	if (ioctl(fd, SIOCGIFINSTANCE, &current) != 0) err(1, "replacement missing");
	if (current.ifir_instance_hi == old.ifir_instance_hi &&
	    current.ifir_instance_lo == old.ifir_instance_lo)
		errx(1, "replacement reused identity");
	if (ioctl(fd, SIOCIFDESTROYINSTANCE, &current) != 0) err(1, "cleanup replacement");
	puts("PASS concurrent stale destroy and name replacement");
	return 0;
}
