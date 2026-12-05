/* Run only in a disposable guest on two freshly created disposable clones. */
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <net/if.h>
#include <sys/sockio.h>
#include <err.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static struct if_instance_req
query(int fd, const char *name)
{
	struct if_instance_req r = {0};
	if (strlcpy(r.ifir_name, name, sizeof(r.ifir_name)) >= sizeof(r.ifir_name))
		errx(1, "name too long");
	if (ioctl(fd, SIOCGIFINSTANCE, &r) != 0)
		err(1, "query %s", name);
	if ((r.ifir_instance_hi | r.ifir_instance_lo) == 0)
		errx(1, "zero instance");
	return r;
}

int
main(int argc, char **argv)
{
	struct if_instance_req a, b, wrong, now;
	struct ifreq create = {0};
	int fd, status = 0;
	pid_t child;
	if (argc != 4 || strcmp(argv[1], argv[2]) == 0 ||
	    strcmp(argv[1], argv[3]) == 0 || strcmp(argv[2], argv[3]) == 0)
		errx(1, "two disposable interface names and one unused rename target required");
	fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0) err(1, "socket");
	a = query(fd, argv[1]); b = query(fd, argv[2]);
	/* Invalid names and an invalid generation must not affect either clone. */
	memset(&wrong, 0, sizeof(wrong));
	errno = 0;
	if (ioctl(fd, SIOCGIFINSTANCE, &wrong) != -1 || errno != EINVAL)
		errx(1, "empty query name accepted");
	memset(wrong.ifir_name, 'x', sizeof(wrong.ifir_name));
	errno = 0;
	if (ioctl(fd, SIOCGIFINSTANCE, &wrong) != -1 || errno != EINVAL)
		errx(1, "unterminated query name accepted");
	wrong = a; wrong.ifir_instance_hi = wrong.ifir_instance_lo = 0;
	errno = 0;
	if (ioctl(fd, SIOCIFDESTROYINSTANCE, &wrong) != -1 || errno != EINVAL)
		errx(1, "zero generation accepted");

	child = fork();
	if (child < 0) err(1, "fork");
	if (child == 0) {
		if (setgid(65534) != 0 || setuid(65534) != 0) _exit(10);
		errno = 0;
		if (ioctl(fd, SIOCGIFINSTANCE, &a) != -1 || errno != EPERM)
			_exit(11);
		errno = 0;
		if (ioctl(fd, SIOCIFDESTROYINSTANCE, &a) != -1 || errno != EPERM)
			_exit(12);
		_exit(0);
	}
	if (waitpid(child, &status, 0) != child || !WIFEXITED(status) ||
	    WEXITSTATUS(status) != 0)
		errx(1, "unprivileged ioctl rejection failed (status=%d)", status);
	wrong = a; wrong.ifir_bootid[0] ^= 1;
	errno = 0;
	if (ioctl(fd, SIOCIFDESTROYINSTANCE, &wrong) != -1 || errno != ESTALE)
		errx(1, "wrong boot identity did not fail with ESTALE");
	if (a.ifir_instance_hi == b.ifir_instance_hi && a.ifir_instance_lo == b.ifir_instance_lo) errx(1, "duplicate identity");
	wrong = a; wrong.ifir_instance_hi = b.ifir_instance_hi; wrong.ifir_instance_lo = b.ifir_instance_lo;
	errno = 0;
	if (ioctl(fd, SIOCIFDESTROYINSTANCE, &wrong) != -1 || errno != ESTALE)
		errx(1, "wrong identity did not fail with ESTALE");
	now = query(fd, argv[1]);
	if (now.ifir_instance_hi != a.ifir_instance_hi || now.ifir_instance_lo != a.ifir_instance_lo) errx(1, "wrong destroy changed identity");
	if (ioctl(fd, SIOCIFDESTROYINSTANCE, &a) != 0) err(1, "conditional destroy");
	errno = 0;
	if (ioctl(fd, SIOCIFDESTROYINSTANCE, &a) != -1 || errno != ENXIO)
		errx(1, "repeated destroy did not report absent");
	/* The caller must supply a specifically numbered clone, e.g. bridge42. */
	strlcpy(create.ifr_name, argv[1], sizeof(create.ifr_name));
	if (ioctl(fd, SIOCIFCREATE2, &create) != 0) err(1, "recreate same name");
	now = query(fd, argv[1]);
	if (now.ifir_instance_hi == a.ifir_instance_hi && now.ifir_instance_lo == a.ifir_instance_lo) errx(1, "recreated identity reused");
	errno = 0;
	if (ioctl(fd, SIOCIFDESTROYINSTANCE, &a) != -1 || errno != ESTALE)
		errx(1, "stale destroy accepted for replacement");
	if (ioctl(fd, SIOCIFDESTROYINSTANCE, &now) != 0) err(1, "destroy replacement");
	memset(&create, 0, sizeof(create));
	strlcpy(create.ifr_name, argv[1], sizeof(create.ifr_name));
	if (ioctl(fd, SIOCIFCREATE2, &create) != 0) err(1, "create rename subject");
	a = query(fd, argv[1]);
	memset(&create, 0, sizeof(create));
	strlcpy(create.ifr_name, argv[1], sizeof(create.ifr_name));
	create.ifr_data = argv[3];
	if (ioctl(fd, SIOCSIFNAME, &create) != 0) err(1, "rename subject");
	strlcpy(a.ifir_name, argv[3], sizeof(a.ifir_name));
	now = query(fd, argv[3]);
	if (now.ifir_instance_hi != a.ifir_instance_hi ||
	    now.ifir_instance_lo != a.ifir_instance_lo ||
	    memcmp(now.ifir_bootid, a.ifir_bootid, sizeof(a.ifir_bootid)) != 0)
		errx(1, "rename changed object identity");
	if (ioctl(fd, SIOCIFDESTROYINSTANCE, &a) != 0) err(1, "destroy renamed subject");
	now = query(fd, argv[2]);
	if (now.ifir_instance_hi != b.ifir_instance_hi || now.ifir_instance_lo != b.ifir_instance_lo) errx(1, "other interface changed");
	puts("PASS conditional identity and stale refusal");
	return 0;
}
