/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard <koryheard@icloud.com>
 *
 * Frame helper for ns0_bridge_test (NS0-11, NS0-12).  It writes one raw
 * Ethernet frame through bpf(4), or watches an interface with bpf(4) until
 * a frame of a given ethertype arrives.
 *
 *   ns0_frame send IF SRCMAC DSTMAC ETHERTYPE
 *	Write one minimum-size frame.  ETHERTYPE 0x0800 builds an IPv4/UDP
 *	datagram from 192.0.2.99 to 192.0.2.255 with valid checksums, so an
 *	IP filter sees a well-formed packet; any other ethertype carries a
 *	zero payload.
 *
 *   ns0_frame watch IF STOP COUNT [DSTMAC]
 *	Open IF in promiscuous, immediate mode, write "ready" to descriptor 3
 *	and close it, then read frames until one of ethertype STOP arrives.
 *	Frames of ethertype COUNT (with destination DSTMAC, if given) seen
 *	before it are counted; "count N" is printed on exit.
 *
 * The watcher ends on an event the caller produces (the STOP frame).  The
 * callers send STOP after the frames under test from the same interface, so
 * it trails them on every hop: epair(4) without options RSS has one queue
 * per side and the bridge forwards in that queue's context.  Under RSS an
 * IPv4 frame is hashed to its own queue and can overtake a non-IP frame, so
 * a caller whose STOP is IPv4 and whose COUNT is not needs a kernel without
 * RSS (ns0_bridge_test skips NS0-11 there).
 */

#include <sys/param.h>
#include <sys/ioctl.h>
#include <sys/socket.h>

#include <net/bpf.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/in_systm.h>
#include <netinet/ip.h>
#include <netinet/udp.h>
#include <arpa/inet.h>

#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void __dead2
usage(void)
{
	fprintf(stderr, "usage: ns0_frame send IF SRCMAC DSTMAC ETHERTYPE\n"
	    "       ns0_frame watch IF STOP COUNT [DSTMAC]\n");
	exit(2);
}

static uint16_t
parse_type(const char *s)
{
	unsigned long v;
	char *end;

	errno = 0;
	v = strtoul(s, &end, 16);
	if (errno != 0 || *s == '\0' || *end != '\0' || v < ETHERTYPE_IP ||
	    v > 0xffff)
		errx(2, "bad ethertype %s", s);
	return ((uint16_t)v);
}

static void
parse_mac(const char *s, uint8_t mac[ETHER_ADDR_LEN])
{
	struct ether_addr *ea;

	ea = ether_aton(s);
	if (ea == NULL)
		errx(2, "bad MAC address %s", s);
	memcpy(mac, ea->octet, ETHER_ADDR_LEN);
}

static int
bpf_open_if(const char *ifname)
{
	struct ifreq ifr;
	int fd;

	fd = open("/dev/bpf", O_RDWR);
	if (fd == -1)
		err(1, "open /dev/bpf");
	memset(&ifr, 0, sizeof(ifr));
	if (strlcpy(ifr.ifr_name, ifname, sizeof(ifr.ifr_name)) >=
	    sizeof(ifr.ifr_name))
		errx(2, "interface name too long: %s", ifname);
	if (ioctl(fd, BIOCSETIF, &ifr) == -1)
		err(1, "BIOCSETIF %s", ifname);
	return (fd);
}

static uint16_t
inet_sum(const void *buf, size_t len)
{
	const uint8_t *p;
	uint32_t sum;
	size_t i;

	p = buf;
	sum = 0;
	for (i = 0; i + 1 < len; i += 2)
		sum += (uint32_t)p[i] << 8 | p[i + 1];
	if (i < len)
		sum += (uint32_t)p[i] << 8;
	while (sum > 0xffff)
		sum = (sum & 0xffff) + (sum >> 16);
	return (htons((uint16_t)~sum));
}

static int
do_send(int argc, char **argv)
{
	/* ETHER_MIN_LEN less the CRC the interface appends. */
	uint8_t frame[ETHER_MIN_LEN - ETHER_CRC_LEN];
	struct ether_header *eh;
	struct ip *ip;
	struct udphdr *uh;
	u_int one;
	int fd;

	if (argc != 6)
		usage();
	memset(frame, 0, sizeof(frame));
	eh = (struct ether_header *)frame;
	parse_mac(argv[3], eh->ether_shost);
	parse_mac(argv[4], eh->ether_dhost);
	eh->ether_type = htons(parse_type(argv[5]));
	if (ntohs(eh->ether_type) == ETHERTYPE_IP) {
		ip = (struct ip *)(eh + 1);
		uh = (struct udphdr *)(ip + 1);
		ip->ip_v = IPVERSION;
		ip->ip_hl = sizeof(*ip) >> 2;
		ip->ip_len = htons(sizeof(*ip) + sizeof(*uh));
		ip->ip_ttl = 64;
		ip->ip_p = IPPROTO_UDP;
		if (inet_pton(AF_INET, "192.0.2.99", &ip->ip_src) != 1 ||
		    inet_pton(AF_INET, "192.0.2.255", &ip->ip_dst) != 1)
			errx(1, "inet_pton");
		uh->uh_sport = htons(9);
		uh->uh_dport = htons(9);
		uh->uh_ulen = htons(sizeof(*uh));
		/* A zero UDP checksum means "none" for IPv4. */
		ip->ip_sum = inet_sum(ip, sizeof(*ip));
	}
	fd = bpf_open_if(argv[2]);
	/* Keep the forged source address instead of the interface's own. */
	one = 1;
	if (ioctl(fd, BIOCSHDRCMPLT, &one) == -1)
		err(1, "BIOCSHDRCMPLT");
	if (write(fd, frame, sizeof(frame)) != (ssize_t)sizeof(frame))
		err(1, "write frame to %s", argv[2]);
	(void)close(fd);
	return (0);
}

static int
do_watch(int argc, char **argv)
{
	uint8_t dst[ETHER_ADDR_LEN];
	struct ether_header *eh;
	struct bpf_hdr *bh;
	uint16_t stop, count;
	u_int blen, one;
	char *buf, *p;
	ssize_t n;
	long seen;
	int fd, match_dst;

	if (argc != 5 && argc != 6)
		usage();
	stop = parse_type(argv[3]);
	count = parse_type(argv[4]);
	match_dst = argc == 6;
	if (match_dst)
		parse_mac(argv[5], dst);
	fd = bpf_open_if(argv[2]);
	one = 1;
	if (ioctl(fd, BIOCIMMEDIATE, &one) == -1)
		err(1, "BIOCIMMEDIATE");
	if (ioctl(fd, BIOCPROMISC) == -1)
		err(1, "BIOCPROMISC");
	if (ioctl(fd, BIOCGBLEN, &blen) == -1)
		err(1, "BIOCGBLEN");
	buf = malloc(blen);
	if (buf == NULL)
		err(1, "malloc");
	/* The caller's read of descriptor 3 is the readiness event. */
	if (write(3, "ready\n", 6) != 6)
		err(1, "write ready");
	(void)close(3);
	seen = 0;
	for (;;) {
		n = read(fd, buf, blen);
		if (n == -1)
			err(1, "read bpf");
		for (p = buf; p < buf + n;
		    p += BPF_WORDALIGN(bh->bh_hdrlen + bh->bh_caplen)) {
			bh = (struct bpf_hdr *)(void *)p;
			if (bh->bh_caplen < ETHER_HDR_LEN)
				continue;
			eh = (struct ether_header *)(void *)(p + bh->bh_hdrlen);
			if (ntohs(eh->ether_type) == stop) {
				printf("count %ld\n", seen);
				return (0);
			}
			if (ntohs(eh->ether_type) == count && (!match_dst ||
			    memcmp(eh->ether_dhost, dst, sizeof(dst)) == 0))
				seen++;
		}
	}
}

int
main(int argc, char **argv)
{

	if (argc < 2)
		usage();
	if (strcmp(argv[1], "send") == 0)
		return (do_send(argc, argv));
	if (strcmp(argv[1], "watch") == 0)
		return (do_watch(argc, argv));
	usage();
}
