/*-
 * Copyright (c) 2026 Kory Heard
 *
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * bsdtrace decode — offline re-decode a saved .pt + .meta file pair.
 *
 * Reads the raw PT data and binary mapping metadata, rebuilds the
 * libipt image, and decodes with optional software filters.
 * Enables the "trace once, analyze many times" workflow.
 */

#include <sys/types.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/pmc.h>
#include <sys/pmclog.h>

#include <err.h>
#include <fcntl.h>
#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "bsdtrace.h"

/* ------------------------------------------------------------------ */
/* Entry point                                                         */
/* ------------------------------------------------------------------ */

int
cmd_decode(int argc, char **argv)
{
	struct pt_image_info *sections;
	struct pt_decode_opts dopts;
	enum bsdtrace_fmt fmt;
	struct stat sb;
	const char *pt_path;
	char meta_path[MAXPATHLEN] = "";
	void *buf;
	bool meta_explicit, sample_metadata = false, filter_explicit = false;
	const char *input_format = "auto";
	static const struct option options[] = {
		{"input-format", required_argument, NULL, 256},
		{"metadata", no_argument, NULL, 257},
		{NULL, 0, NULL, 0}
	};
	int rc;
	int nsections;
	int fd;
	int ch;

	fmt = FMT_TEXT;
	sections = NULL;
	nsections = 0;
	meta_explicit = false;
	memset(&dopts, 0, sizeof(dopts));

	optind = 1;
	while ((ch = getopt_long(argc, argv, "f:m:F:h", options, NULL)) != -1) {
		switch (ch) {
		case 256:
			if (strcmp(optarg, "auto") && strcmp(optarg, "pt") &&
			    strcmp(optarg, "pmc")) {
				warnx("input format must be auto, pt or pmc");
				return (1);
			}
			input_format = optarg;
			break;
		case 257:
			sample_metadata = true;
			break;
		case 'f':
			if (strcmp(optarg, "json") == 0)
				fmt = FMT_JSON;
			else if (strcmp(optarg, "text") == 0)
				fmt = FMT_TEXT;
			else if (strcmp(optarg, "profile") == 0)
				fmt = FMT_PROFILE;
			else if (strcmp(optarg, "tree") == 0)
				fmt = FMT_TREE;
			else if (strcmp(optarg, "collapsed") == 0)
				fmt = FMT_COLLAPSED;
			else if (strcmp(optarg, "speedscope") == 0)
				fmt = FMT_SPEEDSCOPE;
			else if (strcmp(optarg, "callers") == 0)
				fmt = FMT_CALLERS;
			else {
				fprintf(stderr,
				    "bsdtrace decode: unknown format '%s'\n",
				    optarg);
				return (1);
			}
			break;
		case 'm':
			/* Explicit .meta file path; a repeated -m wins. */
			free(sections);
			sections = NULL;
			nsections = 0;
			if (strlcpy(meta_path, optarg, sizeof(meta_path)) >= sizeof(meta_path)) {
				warnx("metadata path too long");
				return (1);
			}
			meta_explicit = true;
			break;
		case 'F': {
			char *fstr, *tok, *saveptr;
			int nf, j;

			filter_explicit = true;
			/* A repeated -F replaces the earlier list. */
			for (j = 0; j < dopts.nfilter_funcs; j++)
				free(__DECONST(char *, dopts.filter_funcs[j]));
			free(dopts.filter_funcs);
			dopts.filter_funcs = NULL;
			fstr = strdup(optarg);
			if (fstr == NULL)
				err(1, NULL);
			nf = 0;
			tok = strtok_r(fstr, ",", &saveptr);
			while (tok != NULL) { nf++; tok = strtok_r(NULL, ",", &saveptr); }
			free(fstr);
			dopts.filter_funcs = calloc(nf, sizeof(char *));
			if (dopts.filter_funcs == NULL && nf > 0)
				err(1, NULL);
			dopts.nfilter_funcs = 0;
			fstr = strdup(optarg);
			if (fstr == NULL)
				err(1, NULL);
			tok = strtok_r(fstr, ",", &saveptr);
			while (tok != NULL) {
				dopts.filter_funcs[dopts.nfilter_funcs] =
				    strdup(tok);
				if (dopts.filter_funcs[dopts.nfilter_funcs] ==
				    NULL)
					err(1, NULL);
				dopts.nfilter_funcs++;
				tok = strtok_r(NULL, ",", &saveptr);
			}
			free(fstr);
			break;
		}
		case 'h':
			fprintf(stderr,
			    "usage: bsdtrace decode [options] file\n"
			    "\n"
			    "Decode Intel PT + metadata or an AMD hwpmc recording offline.\n"
			    "\n"
			    "Options:\n"
			    "  -f format   Output format: text, json, profile, tree, or collapsed\n"
			    "  -m file     Intel PT .meta sidecar (default: auto-discover)\n"
			    "  --input-format auto|pt|pmc  Default: detect from file header\n"
			    "  --metadata  Include AMD mapping and lifecycle records\n"
			    "  -h          Show this help\n");
			return (0);
		default:
			fprintf(stderr,
			    "usage: bsdtrace decode [options] file\n"
			    "       (use -h for help)\n");
			return (1);
		}
	}
	argc -= optind;
	argv += optind;

	if (argc != 1) {
		fprintf(stderr,
		    "bsdtrace decode: exactly one recording file required\n");
		return (1);
	}
	pt_path = argv[0];

	/* Probe the recording, never the local CPU or filename extension. */
	if (strcmp(input_format, "pt") != 0) {
		uint32_t header;
		bool samples = strcmp(input_format, "pmc") == 0;
		fd = open(pt_path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
		if (fd >= 0 && pread(fd, &header, sizeof(header), 0) == sizeof(header) &&
		    ((PMCLOG_HEADER_CHECK_MAGIC(header) &&
		    PMCLOG_HEADER_TO_TYPE(header) == PMCLOG_TYPE_INITIALIZE) ||
		    header == ((PMCLOG_TYPE_INITIALIZE << 16) |
		    sizeof(struct pmclog_initialize))))
			samples = true;
		if (samples) {
			if (fd < 0) { warn("open %s", pt_path); return (1); }
			if (meta_explicit || filter_explicit ||
			    (fmt != FMT_TEXT && fmt != FMT_JSON)) {
				warnx("AMD sample decoding supports text/json and --metadata; -m and -F require Intel PT");
				close(fd);
				for (int i = 0; i < dopts.nfilter_funcs; i++)
					free(__DECONST(char *, dopts.filter_funcs[i]));
				free(dopts.filter_funcs);
				return (1);
			}
			return (sample_decode_fd(fd, sample_metadata, fmt == FMT_JSON));
		}
		if (fd >= 0) close(fd);
	}
	if (sample_metadata) {
		warnx("--metadata requires an AMD hwpmc recording"); return (1);
	}
	if (meta_explicit && meta_read_sections(meta_path, &sections, &nsections) != 0)
		return (1);

	/* If no explicit -m, derive .meta path from .pt path. */
	if (!meta_explicit) {
		size_t len = strlen(pt_path);

		if (len > 3 && strcmp(pt_path + len - 3, ".pt") == 0) {
			snprintf(meta_path, sizeof(meta_path),
			    "%.*s.meta", (int)(len - 3), pt_path);
		} else {
			snprintf(meta_path, sizeof(meta_path),
			    "%s.meta", pt_path);
		}

		if (meta_read_sections(meta_path,
		    &sections, &nsections) != 0) {
			fprintf(stderr,
			    "bsdtrace decode: cannot read metadata "
			    "from %s\n"
			    "  Use -m to specify the .meta file path\n",
			    meta_path);
			return (1);
		}
	}

	/* mmap the .pt file. */
	fd = open(pt_path, O_RDONLY);
	if (fd < 0) {
		warn("open %s", pt_path);
		free(sections);
		return (1);
	}

	if (fstat(fd, &sb) != 0) {
		warn("fstat %s", pt_path);
		close(fd);
		free(sections);
		return (1);
	}

	if (sb.st_size == 0) {
		warnx("%s: empty file", pt_path);
		close(fd);
		free(sections);
		return (1);
	}

	buf = mmap(NULL, sb.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
	close(fd);
	if (buf == MAP_FAILED) {
		warn("mmap %s", pt_path);
		free(sections);
		return (1);
	}

	/* Line-buffer stdout — see cmd_trace.c comment. */
	setvbuf(stdout, NULL, _IOLBF, 0);

	if (fmt == FMT_TEXT)
		fprintf(stderr,
		    "Decoding %s (%lld bytes, %d binaries from %s)\n",
		    pt_path, (long long)sb.st_size, nsections,
		    meta_path);

	dopts.tid = meta_path[0] != '\0' ? meta_read_tid(meta_path) : -1;
	if (meta_path[0] != '\0' &&
	    meta_read_capture_env(meta_path, &dopts.env) != 0 &&
	    fmt == FMT_TEXT)
		fprintf(stderr,
		    "note: no capture_env record in %s — using local "
		    "CPU identity; timing decode may be degraded\n",
		    meta_path);
	/*
	 * Timing values from the sidecar are untrusted input: valid
	 * hardware encodings are 1-15, and the readers return negative
	 * on error — clamp before the uint8_t narrowing so neither a
	 * bogus value nor an error sentinel reaches libipt.
	 */
	if (meta_path[0] != '\0') {
		int v;

		v = meta_read_mtc_freq(meta_path);
		dopts.mtc_freq = (v >= 1 && v <= 15) ? (uint8_t)v : 0;
		v = meta_read_cyc_thresh(meta_path);
		dopts.cyc_thresh = (v >= 1 && v <= 15) ? (uint8_t)v : 0;
	}
	rc = decode_pt_insn(buf, (size_t)sb.st_size, sections, nsections,
	    fmt, &dopts);

	munmap(buf, sb.st_size);
	free(sections);
	return (rc == 0 ? 0 : 1);
}
