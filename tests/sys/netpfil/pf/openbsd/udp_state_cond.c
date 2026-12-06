/* SPDX-License-Identifier: BSD-2-Clause */
/* Typed K1 regression/diagnostic helper. No old-ioctl mutation fallback. */
#include <sys/types.h>
#include <sys/capsicum.h>
#include <sys/endian.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <net/if.h>
#include <net/pfvar.h>
#include <arpa/inet.h>
#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

_Static_assert(sizeof(struct pf_udp_cond_key) == 16, "key ABI");
_Static_assert(sizeof(struct pfioc_udp_cond) == 1248, "request ABI");
_Static_assert(offsetof(struct pfioc_udp_cond, key) == 32, "key offset");
_Static_assert(offsetof(struct pfioc_udp_cond, anchor) == 80, "anchor offset");
_Static_assert(offsetof(struct pfioc_udp_cond, reserved) == 1232, "tail offset");
_Static_assert(IOCPARM_LEN(DIOCUDPSTATECOND) == 1248, "ioctl size");

static void
copystr(char *dst, const char *src, size_t size)
{
	if (strlcpy(dst, src, size) >= size)
		errx(1, "argument too long");
}
static uint16_t
port(const char *text)
{
	char *end;
	unsigned long n = strtoul(text, &end, 10);
	if (!*text || strspn(text, "0123456789") != strlen(text) || *end || n == 0 || n > 65535)
		errx(1, "invalid port");
	return (htons(n));
}
static uint32_t
ip(const char *text)
{
	struct in_addr a;
	if (inet_pton(AF_INET, text, &a) != 1)
		errx(1, "invalid IPv4 address");
	return (a.s_addr);
}
static void
write_request(const char *path, const struct pfioc_udp_cond *q)
{
	int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
	if (fd < 0 || write(fd, q, sizeof(*q)) != sizeof(*q) || close(fd))
		err(1, "write new private request");
}
static void
read_request(const char *path, struct pfioc_udp_cond *q)
{
	struct stat st;
	int fd = open(path, O_RDONLY | O_NOFOLLOW);
	if (fd < 0 || fstat(fd, &st) || !S_ISREG(st.st_mode) ||
	    st.st_size != sizeof(*q) || read(fd, q, sizeof(*q)) != sizeof(*q) || close(fd))
		errx(1, "invalid fixed-size request file");
	if (q->version != PF_UDP_COND_VERSION || q->result != 0 || q->flags != 0 || q->ticket != 0)
		errx(1, "unsupported stored request");
}
static void
present(int fd, const struct pfioc_udp_cond *q)
{
	struct pfioc_state state = {0};
	state.state.id = q->id;
	state.state.creatorid = q->creatorid;
	if (ioctl(fd, DIOCGETSTATE, &state))
		err(1, "original state disappeared");
}
static void
expect(int fd, struct pfioc_udp_cond q, int result, int error)
{
	int rc, saved;
	unsigned in_result = q.result;
	errno = 0;
	rc = ioctl(fd, DIOCUDPSTATECOND, &q);
	saved = errno;
	/* A refused request must leave the result field as the caller set it. */
	if ((error && (rc != -1 || saved != error || q.result != in_result)) ||
	    (!error && (rc || q.result != (unsigned)result)))
		errx(1, "conditional ioctl: rc=%d errno=%d result=%u; expected errno=%d result=%d",
		    rc, saved, q.result, error, result);
}
static void
capture(int fd, int argc, char **argv)
{
	struct pfioc_udp_cond q = {0};
	struct pfioc_rule rules = {0};
	struct pfioc_states io = {0};
	struct pfsync_state *states;
	uint32_t source, front, backend;
	uint16_t sport, fport, bport;
	unsigned capacity = 256, i, j, found = 0;
	int original, translated, src, dst;
	if (argc != 12)
		errx(1, "capture file anchor old-label new-label source sport frontend fport backend bport");
	copystr(q.anchor, argv[3], sizeof(q.anchor));
	copystr(q.owner, argv[4], sizeof(q.owner));
	copystr(q.generation, argv[5], sizeof(q.generation));
	copystr(rules.anchor, q.anchor, sizeof(rules.anchor));
	if (ioctl(fd, DIOCGETRULES, &rules)) err(1, "get active anchor");
	/* Inventory files never carry a live descriptor authorization. */
	if (ioctl(fd, DIOCXEND, &rules.ticket)) err(1, "release capture ticket");
	q.ticket = 0;
	q.version = PF_UDP_COND_VERSION;
	q.proto = !strcmp(argv[1], "capture-tcp") ? IPPROTO_TCP : IPPROTO_UDP;
	source = ip(argv[6]); sport = port(argv[7]);
	front = ip(argv[8]); fport = port(argv[9]);
	backend = ip(argv[10]); bport = port(argv[11]);
	for (;;) {
		states = calloc(capacity, sizeof(*states));
		if (!states) err(1, "allocate bounded inventory");
		io.ps_len = capacity * sizeof(*states); io.ps_states = states;
		if (ioctl(fd, DIOCGETSTATES, &io)) err(1, "inventory");
		if (io.ps_len > capacity * sizeof(*states) || io.ps_len % sizeof(*states))
			errx(1, "invalid inventory length");
		if (io.ps_len < capacity * sizeof(*states)) break;
		free(states);
		if (capacity == 65536) errx(1, "inventory truncated");
		capacity *= 2;
	}
	for (i = 0; i < io.ps_len / sizeof(*states); i++) {
		struct pfsync_state *s = &states[i];
		if (s->proto != q.proto || (s->direction != PF_IN && s->direction != PF_OUT)) continue;
		original = s->direction == PF_IN ? PF_SK_WIRE : PF_SK_STACK;
		translated = 1 - original;
		src = s->direction == PF_IN ? 0 : 1; dst = 1 - src;
		if (s->key[original].af != AF_INET || s->key[translated].af != AF_INET ||
		    s->key[original].addr[src].addr32[0] != source || s->key[original].port[src] != sport ||
		    s->key[original].addr[dst].addr32[0] != front || s->key[original].port[dst] != fport ||
		    s->key[translated].addr[dst].addr32[0] != backend || s->key[translated].port[dst] != bport) continue;
		found++; q.id = s->id; q.creatorid = s->creatorid; q.direction = s->direction;
		copystr(q.ifname, s->ifname, sizeof(q.ifname));
		for (j = 0; j < 2; j++) {
			q.key[j].addr[0] = s->key[j].addr[0].addr32[0];
			q.key[j].addr[1] = s->key[j].addr[1].addr32[0];
			q.key[j].port[0] = s->key[j].port[0]; q.key[j].port[1] = s->key[j].port[1];
			q.key[j].rdomain = ntohs(s->key[j].rdomain); q.key[j].af = s->key[j].af;
		}
	}
	free(states);
	if (found != 1) errx(1, "expected unique original+backend tuple, found %u", found);
	write_request(argv[2], &q);
	printf("{\"captured\":true,\"id\":\"%016jx\",\"creator\":\"%08x\",\"ticket\":%u}\n",
	    (uintmax_t)be64toh(q.id), ntohl(q.creatorid), q.ticket);
}
static void
matrix(int fd, struct pfioc_udp_cond q)
{
	struct pfioc_udp_cond bad;
	unsigned i, j;
	pid_t pid;
	int status, ro;
	q.flags = PF_UDP_COND_DRYRUN;
	expect(fd, q, PF_UDP_COND_MATCH, 0);
#define BAD(member, value, result, error) do { bad = q; bad.member = (value); \
    expect(fd, bad, result, error); present(fd, &q); \
    bad.flags &= ~PF_UDP_COND_DRYRUN; \
    expect(fd, bad, result, error); present(fd, &q); } while (0)
	BAD(version, 2, 0, EINVAL); BAD(id, 0, 0, EINVAL);
	BAD(creatorid, 0, 0, EINVAL); BAD(proto, IPPROTO_TCP, 0, EINVAL);
	BAD(direction, 255, 0, EINVAL); BAD(reserved0, 1, 0, EINVAL);
	BAD(result, 1, 0, EINVAL); BAD(flags, 0x80000000, 0, EINVAL);
	BAD(ticket, q.ticket + 1, PF_UDP_COND_STALE, 0);
	BAD(direction, q.direction == PF_IN ? PF_OUT : PF_IN, PF_UDP_COND_MISMATCH, 0);
	for (i = 0; i < 4; i++) { BAD(reserved[i], 1, 0, EINVAL); }
	for (i = 0; i < 2; i++) {
		BAD(key[i].af, AF_INET6, 0, EINVAL); BAD(key[i].reserved, 1, 0, EINVAL);
		BAD(key[i].rdomain, q.key[i].rdomain + 1, 0, EINVAL);
		for (j = 0; j < 2; j++) {
			BAD(key[i].port[j], 0, 0, EINVAL);
			BAD(key[i].port[j], htons(ntohs(q.key[i].port[j]) + 1), PF_UDP_COND_MISMATCH, 0);
			BAD(key[i].addr[j], q.key[i].addr[j] ^ htonl(1), PF_UDP_COND_MISMATCH, 0);
		}
	}
	bad = q; memset(bad.owner, 0, sizeof(bad.owner)); copystr(bad.owner, "foreign-owner", sizeof(bad.owner));
	expect(fd, bad, PF_UDP_COND_MISMATCH, 0); present(fd, &q);
	bad.flags = 0; expect(fd, bad, PF_UDP_COND_MISMATCH, 0); present(fd, &q);
	bad = q; memset(bad.generation, 0, sizeof(bad.generation)); copystr(bad.generation, "wrong-generation", sizeof(bad.generation));
	expect(fd, bad, PF_UDP_COND_STALE, 0); present(fd, &q);
	bad = q; memset(bad.anchor, 'x', sizeof(bad.anchor)); expect(fd, bad, 0, EINVAL);
	/* Fixed-size strings require a zero-filled tail after their NUL. */
	bad = q; memset(bad.ifname, 0, sizeof(bad.ifname));
	bad.ifname[0] = 'e'; bad.ifname[1] = '\0'; bad.ifname[2] = 'x';
	expect(fd, bad, 0, EINVAL); present(fd, &q);
	/* Anchor components cannot be empty, dot, or parent traversal. */
	bad = q; memset(bad.anchor, 0, sizeof(bad.anchor));
	copystr(bad.anchor, "udp-owned//child", sizeof(bad.anchor));
	expect(fd, bad, 0, EINVAL); present(fd, &q);
	bad = q; memset(bad.anchor, 0, sizeof(bad.anchor));
	copystr(bad.anchor, "udp-owned/../udp-foreign", sizeof(bad.anchor));
	expect(fd, bad, 0, EINVAL); present(fd, &q);
	bad = q; memset(bad.ifname, 0, sizeof(bad.ifname)); copystr(bad.ifname, "wrong-interface", sizeof(bad.ifname));
	expect(fd, bad, PF_UDP_COND_MISMATCH, 0); present(fd, &q);
	bad.flags = 0; expect(fd, bad, PF_UDP_COND_MISMATCH, 0); present(fd, &q);
	ro = open("/dev/pf", O_RDONLY);
	if (ro < 0) err(1, "read-only PF");
	expect(ro, q, 0, EACCES); close(ro);
	pid = fork();
	if (pid < 0) err(1, "fork capability test");
	if (pid == 0) {
		unsigned long allowed = DIOCGETSTATE;
		if (cap_ioctls_limit(fd, &allowed, 1)) err(1, "limit ioctls");
		expect(fd, q, 0, ENOTCAPABLE); _exit(0);
	}
	if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status)) errx(1, "capability test failed");
	present(fd, &q); puts("matrix PASS");
}
static void
imported_ownership(int fd, struct pfioc_udp_cond q)
{
	struct pfioc_state state = {0}, restored = {0};
	struct pf_status status = {0};
	unsigned i, j;

	if (ioctl(fd, DIOCGETSTATUS, &status)) err(1, "get local creator");
	if (status.hostid == 0 || q.creatorid != status.hostid)
		errx(1, "fixture creator is not current local hostid");
	state.state.id = q.id; state.state.creatorid = q.creatorid;
	if (ioctl(fd, DIOCGETSTATE, &state)) err(1, "get pre-removal state");
	expect(fd, q, PF_UDP_COND_DELETED, 0);
	expect(fd, q, PF_UDP_COND_ABSENT, 0);
	/* TEST ONLY: import identical keys/ID/local creator, without ownership. */
	state.state.expire = htonl(120);
	if (ioctl(fd, DIOCADDSTATE, &state)) err(1, "import identity replacement");
	for (i = 0; i < 2; i++) {
		q.flags = i == 0 ? PF_UDP_COND_DRYRUN : 0;
		expect(fd, q, PF_UDP_COND_MISMATCH, 0);
		restored.state.id = q.id; restored.state.creatorid = q.creatorid;
		if (ioctl(fd, DIOCGETSTATE, &restored)) err(1, "imported state removed");
		if (restored.state.id != q.id || restored.state.creatorid != q.creatorid ||
		    restored.state.direction != q.direction || restored.state.proto != q.proto ||
		    strcmp(restored.state.ifname, q.ifname))
			errx(1, "imported state identity changed");
		for (j = 0; j < 2; j++) {
			if (restored.state.key[j].af != q.key[j].af ||
			    ntohs(restored.state.key[j].rdomain) != q.key[j].rdomain ||
			    restored.state.key[j].addr[0].addr32[0] != q.key[j].addr[0] ||
			    restored.state.key[j].addr[1].addr32[0] != q.key[j].addr[1] ||
			    restored.state.key[j].port[0] != q.key[j].port[0] ||
			    restored.state.key[j].port[1] != q.key[j].port[1])
				errx(1, "imported state key changed");
		}
	}
}
static void
reuse(int fd, struct pfioc_udp_cond q)
{
	struct pfioc_state_kill old = {0};
	imported_ownership(fd, q);
	/* Existing ID-kill ABI remains unchanged; TEST ONLY, never fallback. */
	old.psk_pfcmp.id = q.id; old.psk_pfcmp.creatorid = q.creatorid;
	if (ioctl(fd, DIOCKILLSTATES, &old) || old.psk_killed != 1) errx(1, "legacy ID-kill regression");
	puts("reuse PASS");
}
static void
acquire_fence(int fd, struct pfioc_udp_cond *q)
{
	struct pfioc_rule rules = {0};
	copystr(rules.anchor, q->anchor, sizeof(rules.anchor));
	if (ioctl(fd, DIOCGETRULES, &rules)) err(1, "acquire same-fd fence");
	q->ticket = rules.ticket;
}
static void
release_fence(int fd, struct pfioc_udp_cond *q)
{
	if (ioctl(fd, DIOCXEND, &q->ticket)) err(1, "release same-fd fence");
	q->ticket = 0;
}
static void
held_fence(int fd, struct pfioc_udp_cond q, const char *path)
{
	char ready[PATH_MAX], go[PATH_MAX];
	unsigned i;
	int marker;
	if (snprintf(ready, sizeof(ready), "%s.fence-ready", path) >= (int)sizeof(ready) ||
	    snprintf(go, sizeof(go), "%s.fence-go", path) >= (int)sizeof(go))
		errx(1, "fence marker path too long");
	q.flags = PF_UDP_COND_DRYRUN;
	expect(fd, q, PF_UDP_COND_MATCH, 0);
	marker = open(ready, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
	if (marker < 0 || close(marker)) err(1, "write held-fence readiness");
	for (i = 0; i < 1200; i++) {
		if (access(go, F_OK) == 0) break;
		if (errno != ENOENT) err(1, "inspect held-fence release");
		usleep(100000);
	}
	if (i == 1200) errx(1, "held-fence release deadline exhausted");
	expect(fd, q, PF_UDP_COND_STALE, 0);
	q.flags = 0; expect(fd, q, PF_UDP_COND_STALE, 0);
	present(fd, &q); puts("held fence PASS");
}
static void
transaction_lifetime(int fd, struct pfioc_udp_cond q)
{
	struct pfioc_rule released = {0};
	unsigned i;
	int other = open("/dev/pf", O_RDWR);
	if (other < 0) err(1, "open independent descriptor");
	q.flags = PF_UDP_COND_DRYRUN;
	expect(other, q, PF_UDP_COND_STALE, 0);
	q.flags = 0; expect(other, q, PF_UDP_COND_STALE, 0);
	close(other); present(fd, &q);
	/* Exceed the per-descriptor capacity cumulatively, releasing each one.
	 * Explicit post-release rejection verifies no reusable authorization. */
	for (i = 0; i < PF_ANCHOR_STACK_MAX * 8 + 1; i++) {
		released.ticket = q.ticket;
		release_fence(fd, &q);
		errno = 0;
		if (ioctl(fd, DIOCGETRULE, &released) != -1 || errno != ENXIO)
			errx(1, "released rule transaction remained usable");
		q.ticket = released.ticket;
		expect(fd, q, PF_UDP_COND_STALE, 0);
		q.ticket = 0; acquire_fence(fd, &q);
		q.flags = PF_UDP_COND_DRYRUN;
		expect(fd, q, PF_UDP_COND_MATCH, 0);
		q.flags = 0;
	}
	release_fence(fd, &q); present(fd, &q);
	puts("transaction lifetime PASS");
}

static void
rule_evidence(int fd, const char *anchor, const char *label, int action)
{
	struct pfioc_rule rules = {0};
	unsigned count, i, found = 0;
	copystr(rules.anchor, anchor, sizeof(rules.anchor));
	if (ioctl(fd, DIOCGETRULES, &rules)) err(1, "get rule evidence ticket");
	count = rules.nr;
	if (count > 32) errx(1, "unexpected fixture rule count");
	for (i = 0; i < count; i++) {
		if (ioctl(fd, DIOCGETRULE, &rules)) err(1, "read rule evidence");
		if (strcmp(rules.rule.label, label)) continue;
		if (rules.rule.action != action || rules.rule.rdr.addr.type == PF_ADDR_NONE ||
		    rules.rule.states_cur != 1)
			errx(1, "fixture rule does not retain exactly one translating state");
		found++;
	}
	if (found != 1) errx(1, "missing or ambiguous fixture rule evidence");
	if (ioctl(fd, DIOCXEND, &rules.ticket)) err(1, "close evidence ticket");
	puts("rule evidence PASS");
}

/* Fixed-size fixture evidence, not a general rule enumeration interface. */
static void
long_rule_evidence(int fd, const char *anchor, int ambiguous)
{
	struct pfioc_rule rules = {0};
	unsigned i, fillers = 0, owners = 0;
	char label[64];
	copystr(rules.anchor, anchor, sizeof(rules.anchor));
	if (ioctl(fd, DIOCGETRULES, &rules)) err(1, "get long rule ticket");
	if (rules.nr != (unsigned)(ambiguous ? 258 : 257))
		errx(1, "unexpected long fixture rule count");
	for (i = 0; i < (unsigned)(ambiguous ? 258 : 257); i++) {
		/* Current ABI advances a transaction cursor; keep index explicit. */
		rules.nr = i;
		rules.action = PF_GET_NONE;
		if (ioctl(fd, DIOCGETRULE, &rules)) err(1, "read long rule");
		if (rules.rule.action != PF_MATCH || rules.rule.states_cur != 1)
			errx(1, "long fixture rule not retained by exactly one state");
		if (rules.rule.rdr.addr.type == PF_ADDR_NONE) {
			snprintf(label, sizeof(label), "filler-%u", fillers);
			if (strcmp(label, rules.rule.label)) errx(1, "filler order/identity");
			fillers++;
		} else {
			const char *expected = owners == 0 ? "old-generation" : "second-owner";
			if (strcmp(expected, rules.rule.label)) errx(1, "owner identity");
			owners++;
		}
	}
	if (fillers != 256 || owners != (unsigned)(ambiguous ? 2 : 1))
		errx(1, "long fixture ownership counts");
	if (ioctl(fd, DIOCXEND, &rules.ticket)) err(1, "close long rule ticket");
	puts("long rule evidence PASS");
}

static void
stress_delete(int fd, struct pfioc_udp_cond q)
{
	unsigned counts[PF_UDP_COND_MATCH + 1] = {0}, i;
	for (i = 0; i < 32; i++) {
		q.flags = 0; q.result = 0;
		if (ioctl(fd, DIOCUDPSTATECOND, &q)) err(1, "bounded stress ioctl");
		if (q.result < PF_UDP_COND_DELETED || q.result > PF_UDP_COND_STALE)
			errx(1, "unexpected destructive-mode stress result");
		counts[q.result]++;
		if (counts[PF_UDP_COND_DELETED] > 1)
			errx(1, "same captured state deleted more than once");
		usleep(50000);
	}
	if (counts[PF_UDP_COND_DELETED] != 1)
		errx(1, "stress never deleted the captured state");
	printf("{\"calls\":32,\"deleted\":%u,\"absent\":%u,\"mismatch\":%u,\"stale\":%u}\n",
	    counts[PF_UDP_COND_DELETED], counts[PF_UDP_COND_ABSENT],
	    counts[PF_UDP_COND_MISMATCH], counts[PF_UDP_COND_STALE]);
}

int
main(int argc, char **argv)
{
	struct pfioc_udp_cond q;
	int fd, rc;
	if (argc < 3) errx(1, "capture|inspect|check|delete|matrix|reuse|stale|securelevel|no-rules request ...");
	fd = open("/dev/pf", (!strcmp(argv[1], "capture") || !strcmp(argv[1], "capture-tcp") || !strcmp(argv[1], "inspect")) ? O_RDONLY : O_RDWR);
	if (fd < 0) err(1, "open PF");
	if (!strcmp(argv[1], "capture") || !strcmp(argv[1], "capture-tcp")) { capture(fd, argc, argv); return (0); }
	if (!strcmp(argv[1], "long-rule-evidence")) {
		if (argc != 4 || (strcmp(argv[3], "single") && strcmp(argv[3], "ambiguous")))
			errx(1, "long-rule-evidence anchor single|ambiguous");
		long_rule_evidence(fd, argv[2], !strcmp(argv[3], "ambiguous"));
		close(fd);
		return (0);
	}
	if (!strcmp(argv[1], "rule-evidence")) {
		if (argc != 5 || (strcmp(argv[4], "match") && strcmp(argv[4], "pass")))
			errx(1, "rule-evidence anchor label match|pass");
		rule_evidence(fd, argv[2], argv[3], !strcmp(argv[4], "match") ? PF_MATCH : PF_PASS);
		return (0);
	}
	if (argc != 3) errx(1, "one request path required");
	read_request(argv[2], &q);
	if (strcmp(argv[1], "inspect") && strcmp(argv[1], "direction-in") &&
	    strcmp(argv[1], "direction-out") && strcmp(argv[1], "no-rules") &&
	    strcmp(argv[1], "no-rules-blocked") && strcmp(argv[1], "no-rules-delete") &&
	    strcmp(argv[1], "securelevel"))
		acquire_fence(fd, &q);
	if (!strcmp(argv[1], "inspect")) { present(fd, &q); puts("present (ownership not verified)"); }
	else if (!strcmp(argv[1], "matrix")) matrix(fd, q);
	else if (!strcmp(argv[1], "stress")) stress_delete(fd, q);
	else if (!strcmp(argv[1], "held-fence")) held_fence(fd, q, argv[2]);
	else if (!strcmp(argv[1], "transactions")) {
		transaction_lifetime(fd, q); close(fd); return (0);
	}
	else if (!strcmp(argv[1], "direction-in") || !strcmp(argv[1], "direction-out")) {
		if (q.direction != (!strcmp(argv[1], "direction-in") ? PF_IN : PF_OUT))
			errx(1, "actual captured state direction differs");
		present(fd, &q); puts("direction PASS");
	}
	else if (!strcmp(argv[1], "reuse")) reuse(fd, q);
	else if (!strcmp(argv[1], "imported-ownership")) { imported_ownership(fd, q); puts("imported ownership PASS"); }
	else if (!strcmp(argv[1], "securelevel")) {
		q.ticket = 0;
		expect(fd, q, 0, EPERM);
	}
	else if (!strcmp(argv[1], "stale")) { q.flags = PF_UDP_COND_DRYRUN; expect(fd, q, PF_UDP_COND_STALE, 0); }
	else if (!strcmp(argv[1], "no-rules")) {
		q.flags = PF_UDP_COND_NO_RULES | PF_UDP_COND_DRYRUN; q.ticket = 0;
		memset(q.generation, 0, sizeof(q.generation)); expect(fd, q, PF_UDP_COND_MATCH, 0);
	} else if (!strcmp(argv[1], "no-rules-blocked")) {
		q.flags = PF_UDP_COND_NO_RULES | PF_UDP_COND_DRYRUN;
		memset(q.generation, 0, sizeof(q.generation));
		expect(fd, q, PF_UDP_COND_STALE, 0); present(fd, &q);
		q.flags = PF_UDP_COND_NO_RULES;
		expect(fd, q, PF_UDP_COND_STALE, 0); present(fd, &q);
		puts("nonempty anchor preserved");
	} else if (!strcmp(argv[1], "no-rules-delete")) {
		q.flags = PF_UDP_COND_NO_RULES | PF_UDP_COND_DRYRUN;
		memset(q.generation, 0, sizeof(q.generation));
		expect(fd, q, PF_UDP_COND_MATCH, 0); present(fd, &q);
		q.flags = PF_UDP_COND_NO_RULES;
		expect(fd, q, PF_UDP_COND_DELETED, 0);
		expect(fd, q, PF_UDP_COND_ABSENT, 0);
		puts("no-rules deletion PASS");
	} else if (!strcmp(argv[1], "check") || !strcmp(argv[1], "delete")) {
		q.flags = !strcmp(argv[1], "check") ? PF_UDP_COND_DRYRUN : 0;
		rc = ioctl(fd, DIOCUDPSTATECOND, &q);
		if (rc) err(1, "conditional ioctl (no fallback)");
		printf("{\"result\":%u,\"dry_run\":%s}\n", q.result, q.flags ? "true" : "false");
	} else errx(1, "unknown operation");
	if (q.ticket != 0) release_fence(fd, &q);
	close(fd); return (0);
}
