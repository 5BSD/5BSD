/*-
 * SPDX-License-Identifier: BSD-2-Clause
 * Copyright (c) 2026 Kory Heard
 *
 * Bounded decoder for native amd64 hwpmc logs. Never infer continuity
 * between snapshots or treat a multipart payload as a call stack.
 */
#include <sys/param.h>
#include <sys/pmc.h>
#include <sys/pmclog.h>
#include <dev/hwpmc/hwpmc_ibs.h>
#include <err.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include "bsdtrace.h"
#include "sample_options.h"

struct sample_cpu {
 unsigned family, model, stepping;
 bool valid;
};

/* The producer prints decimal family, hexadecimal model and stepping. */
static void
sample_cpu_parse(const char *id, size_t size, struct sample_cpu *cpu)
{
 char text[PMC_CPUID_LEN + 1], canonical[PMC_CPUID_LEN + 1];
 unsigned family, model, stepping;
 int end = 0;
 const char *nul = memchr(id, 0, size);
 cpu->valid = false;
 if (nul == NULL || (size_t)(nul - id) >= sizeof(text)) return;
 memcpy(text, id, nul - id + 1);
 if (sscanf(text, "AuthenticAMD-%3u-%2x-%1x%n", &family, &model,
     &stepping, &end) != 3 || text[end] != 0 || family > 0x10e) return;
 snprintf(canonical, sizeof(canonical), "AuthenticAMD-%u-%02X-%X", family, model, stepping);
 if (strcmp(text, canonical) != 0) return;
 cpu->family = family; cpu->model = model; cpu->stepping = stepping; cpu->valid = true;
}

struct sample_source {
 const char *level;
 int remote; /* -1: unavailable, 0: local, 1: remote (not socket identity). */
 bool modified, erratum;
};

/* Interpret the register encodings; retain unknown future sources as unknown. */
static struct sample_source
sample_source_decode(uint64_t data2, uint64_t data3, uint32_t caps,
    bool valid, const struct sample_cpu *cpu)
{
 struct sample_source result = { .remote = -1 };
 bool load = (data3 & IBS_OP_DATA3_LOAD) != 0;
 bool store = (data3 & IBS_OP_DATA3_STORE) != 0;
 bool extended = (caps & CPUID_IBSID_ZEN4IBSEXTENSIONS) != 0;
 bool cache = false, locality = false;
 unsigned code = extended ? IBS_OP_DATA2_DATASRC(data2) : data2 & 7;
 bool streaming = (caps & CPUID_IBSID_STRMSTANDRMTSOCKET) && store &&
     (data2 & IBS_OP_DATA2_STRMST);
 if (!valid || !cpu->valid || (!load && !store)) return result;
 /* A streaming store does not update any other Data2 fields. */
 if (streaming) code = 0;
 result.erratum = cpu->family == 0x19 && cpu->model <= 0xf &&
     (data3 & (IBS_OP_DATA3_PREFETCH | IBS_OP_DATA3_NOMABALLOC));
 if (result.erratum) code = 0;
 /* Cache flags and cache-miss latency are invalid for uncacheable accesses. */
 if (data3 & IBS_OP_DATA3_UCMEMACCESS) {
  result.level = load && code == 7 ? "io" : "uncached";
  return result;
 }
 if (!(data3 & IBS_OP_DATA3_DCMISS)) {
  result.level = "l1"; result.remote = 0; return result;
 }
 if (!(data3 & IBS_OP_DATA3_L2MISS) && !result.erratum) {
  result.level = "l2"; result.remote = 0; return result;
 }
 if (load) {
  if (extended) {
   switch (code) {
   case 1: result.level = "l3"; result.remote = 0; cache = true; break;
   case 2: result.level = "near_ccx_cache"; result.remote = 1; cache = true; break;
   case 3: result.level = "dram"; locality = true; break;
   case 5: result.level = "far_ccx_cache"; result.remote = 1; cache = true; break;
   case 6: result.level = "persistent_memory"; locality = true; break;
   case 7: result.level = "io"; break;
   case 8: result.level = "cxl"; locality = true; break;
   }
  } else {
   switch (code) {
   case 2: result.level = "local_cache"; result.remote = 0; cache = true; break;
   case 3: result.level = "dram"; locality = true; break;
   case 4: result.level = "remote_cache"; result.remote = 1; break;
   case 7: result.level = "io"; break;
   }
  }
 }
 if (locality) result.remote = (data2 & IBS_OP_DATA2_RMTNODE) != 0;
 if (cache && !(data2 & IBS_OP_DATA2_HITO) &&
     !(cpu->family == 0x19 && (cpu->model <= 0xf ||
     (cpu->model >= 0x20 && cpu->model <= 0x5f)))) result.modified = true;
 if (result.level == NULL && (data3 & IBS_OP_DATA3_NOMABALLOC))
  result.level = "miss_buffer";
 return result;
}

static void
raw_words(const uint64_t *v, unsigned n)
{
	unsigned i;
	printf(",\"raw\":[");
	for (i = 0; i < n; i++)
		printf("%s\"0x%016" PRIx64 "\"", i ? "," : "", v[i]);
	putchar(']');
}

static void
sample_address(const char *name, uint64_t address, bool valid, bool json)
{
	if (json) {
		printf(",\"%s\":", name);
		if (valid) printf("\"0x%" PRIx64 "\"", address);
		else printf("null");
	} else {
		printf(" %s=", name);
		if (valid) printf("0x%" PRIx64, address);
		else printf("unavailable");
	}
}

static void
sample_boolean(const char *name, bool value, bool valid, bool json)
{
 if (json) printf(",\"%s\":%s", name, valid ? (value ? "true" : "false") : "null");
 else printf(" %s=%s", name, valid ? (value ? "yes" : "no") : "unavailable");
}

static void
sample_capabilities(uint32_t caps, bool present, bool json)
{
 if (json) {
  printf(",\"ibs_caps\":");
  if (present) printf("\"0x%08" PRIx32 "\"", caps);
  else printf("null");
 } else {
  printf(" ibs_caps=");
  if (present) printf("0x%08" PRIx32, caps);
  else printf("unavailable");
 }
}

/* MaxCnt describes the programmed interval, not CurCnt's randomized seed. */
static void
sample_period(unsigned type, uint64_t control, uint32_t caps,
    bool caps_present, bool json)
{
 uint64_t period;
 const char *unit = "cycles";
 bool known = true;
 bool caps_valid = caps_present && (caps & CPUID_IBSID_IBSFFV);

 if (type == PMC_CC_MULTIPART_IBS_FETCH) {
  period = IBS_FETCH_CTL_TO_INTERVAL(control);
 } else {
  period = IBS_OP_CTL_TO_INTERVAL(control & ~IBS_OP_CTL_MAXCNTEXTMASK);
  if (caps_valid && (caps & CPUID_IBSID_OPCNTEXT))
   period = IBS_OP_CTL_TO_INTERVAL(control);
  else if (!caps_valid && (control & IBS_OP_CTL_MAXCNTEXTMASK))
   known = false;
  if (control & IBS_OP_CTL_COUNTERCONTROL)
   unit = caps_valid && (caps & CPUID_IBSID_OPCNT) ? "dispatched_ops" : NULL;
 }
 known = known && period != 0;
 if (json) {
  printf(",\"hardware_period\":");
  if (known) printf("\"%" PRIu64 "\"", period);
  else printf("null");
  printf(",\"hardware_period_unit\":");
  if (unit != NULL) printf("\"%s\"", unit);
  else printf("null");
 } else {
  printf(" hardware_period=");
  if (known) printf("%" PRIu64, period);
  else printf("unavailable");
  printf(" hardware_period_unit=%s", unit != NULL ? unit : "unavailable");
 }
}

static void
sample_memory(const uint64_t *v, uint32_t caps, bool caps_valid,
    const struct sample_cpu *cpu, bool json)
{
	uint64_t data = v[PMC_MPIDX_OP_DATA3];
	bool load = (data & IBS_OP_DATA3_LOAD) != 0;
	bool store = (data & IBS_OP_DATA3_STORE) != 0;
	bool memory = load || store;
	bool miss = (data & IBS_OP_DATA3_DCMISS) != 0;
	bool cache_valid = memory && !(data & IBS_OP_DATA3_UCMEMACCESS);
	bool latency = load && miss && cache_valid;
	bool linear = memory && (data & IBS_OP_DATA3_DCLINADDRVALID) != 0;
	bool physical = memory && (data & IBS_OP_DATA3_DCPHYADDRVALID) != 0;
	const char *op = load ? (store ? "load_store" : "load") :
	    (store ? "store" : "none");

	if (json) {
		printf(",\"memory_op\":\"%s\",\"dc_miss\":%s,"
		    "\"data_address_valid\":%s,\"physical_address_valid\":%s,"
		    "\"dc_miss_latency_cycles\":", op,
		    cache_valid ? (miss ? "true" : "false") : "null",
		    linear ? "true" : "false", physical ? "true" : "false");
		if (latency) printf("%" PRIu64, (uint64_t)IBS_OP_DATA3_TO_DCLAT(data));
		else printf("null");
		printf(",\"complete_to_retire_cycles\":%" PRIu64,
		    (uint64_t)IBS_OP_DATA_TO_COMPTORET(v[PMC_MPIDX_OP_DATA]));
	} else {
		printf(" memory_op=%s dc_miss=%s dc_miss_latency_cycles=", op,
		    cache_valid ? (miss ? "yes" : "no") : "unavailable");
		if (latency) printf("%" PRIu64, (uint64_t)IBS_OP_DATA3_TO_DCLAT(data));
		else printf("unavailable");
		printf(" complete_to_retire_cycles=%" PRIu64,
		    (uint64_t)IBS_OP_DATA_TO_COMPTORET(v[PMC_MPIDX_OP_DATA]));
	}
	/* As in Linux, a clear locked-op bit does not establish unlocked. */
	sample_boolean("locked_op", true, memory &&
	    (data & IBS_OP_DATA3_LOCKEDOP) != 0, json);
	struct sample_source source = sample_source_decode(v[PMC_MPIDX_OP_DATA2],
	    data, caps, caps_valid, cpu);
	if (json) {
		printf(",\"memory_source\":");
		if (source.level) printf("\"%s\"", source.level);
		else printf("null");
	} else printf(" memory_source=%s", source.level ? source.level : "unavailable");
	sample_boolean("memory_remote", source.remote == 1, source.remote >= 0, json);
	/* A missing modified-cache indication is not evidence of an unmodified line. */
	sample_boolean("cache_hit_modified", source.modified, source.modified, json);
	sample_boolean("data_source_erratum_1293", source.erratum,
	    caps_valid && cpu->valid && memory, json);
	/* Updated DTLB semantics additionally require a valid physical address. */
	bool tlb_valid = caps_valid && linear &&
	    (!(caps & CPUID_IBSID_IBSUPDTDDTLBSTATS) || physical);
	bool erratum_1541_cpu = cpu->valid && cpu->family == 0x1a &&
	    cpu->model == 0x02 && cpu->stepping == 1;
	bool erratum_1541_possible = erratum_1541_cpu && tlb_valid &&
	    (data & IBS_OP_DATA3_DCL1TLBMISS) != 0;
	const char *tlb = !(data & IBS_OP_DATA3_DCL1TLBMISS) ? "l1_hit" :
	    !(data & IBS_OP_DATA3_DCL2TLBMISS) ? "l2_hit" : "l2_miss";
	sample_boolean("dtlb_erratum_1541_possible", erratum_1541_possible,
	    erratum_1541_cpu && tlb_valid, json);
	tlb_valid = tlb_valid && !erratum_1541_possible;
	if (json) {
		printf(",\"dtlb\":");
		if (tlb_valid) printf("\"%s\"", tlb);
		else printf("null");
	} else printf(" dtlb=%s", tlb_valid ? tlb : "unavailable");
	/* DATA4 is reserved on CPUs without its advertised feature. */
	sample_boolean("load_resync", caps_valid && (caps & CPUID_IBSID_IBSOPDATA4) &&
	    (v[PMC_MPIDX_OP_DATA4] & IBS_OP_DATA4_LDRESYNC),
	    caps_valid && (caps & CPUID_IBSID_IBSOPDATA4) && load, json);
	sample_boolean("streaming_store",
	    (v[PMC_MPIDX_OP_DATA2] & IBS_OP_DATA2_STRMST) != 0,
	    caps_valid && (caps & CPUID_IBSID_STRMSTANDRMTSOCKET) && store, json);
	/* Data2 is stale for streaming stores; require a cacheable L2 miss. */
	sample_boolean("remote_socket",
	    (v[PMC_MPIDX_OP_DATA2] & IBS_OP_DATA2_RMTSOCKET) != 0,
	    caps_valid && (caps & CPUID_IBSID_STRMSTANDRMTSOCKET) &&
	    memory && cache_valid && miss && (data & IBS_OP_DATA3_L2MISS) &&
	    !(store && (v[PMC_MPIDX_OP_DATA2] & IBS_OP_DATA2_STRMST)), json);
	sample_address("data_address", v[PMC_MPIDX_OP_DC_LINADDR], linear, json);
	sample_address("physical_address", v[PMC_MPIDX_OP_DC_PHYSADDR], physical, json);
}

static const char *
sample_speculation(uint64_t to)
{
	switch (to >> 62) {
	case 1: return ("wrong_path");
	case 2: return ("non_speculative_correct_path");
	case 3: return ("speculative_correct_path");
	default: return ("unavailable");
	}
}

static void
sample_part(const struct pmclog_callchain *cc, unsigned type,
    const uint64_t *v, unsigned n, const uint64_t *frames, unsigned nframes,
    const struct sample_cpu *sample_cpu, uint64_t lbr_period, bool json)
{
	const char *backend = type == PMC_CC_MULTIPART_IBS_OP ? "ibs-op" :
	    type == PMC_CC_MULTIPART_IBS_FETCH ? "ibs-fetch" : "lbr";
	unsigned cpu = PMC_CALLCHAIN_CPUFLAGS_TO_CPU(cc->pl_cpuflags), i;
	bool caps_present = false;
	uint32_t caps = 0;
	if (type == PMC_CC_MULTIPART_IBS_OP && n > PMC_MPIDX_OP_CAPS) {
		caps_present = true; caps = v[PMC_MPIDX_OP_CAPS];
	} else if (type == PMC_CC_MULTIPART_IBS_FETCH && n > PMC_MPIDX_FETCH_CAPS) {
		caps_present = true; caps = v[PMC_MPIDX_FETCH_CAPS];
	}
	uint64_t ip, flags, from, to;

	if (json) printf("{\"type\":\"sample\",\"backend\":\"%s\","
	    "\"continuous\":false,\"pid\":%u,\"tid\":%u,\"cpu\":%u,"
	    "\"tsc\":\"%" PRIu64 "\",\"pmcid\":%u,\"interrupt_usermode\":%s",
	    backend, cc->pl_pid, cc->pl_tid, cpu, cc->pl_tsc, cc->pl_pmcid,
	    (cc->pl_cpuflags & PMC_CC_F_USERSPACE) ? "true" : "false");
	else printf("%s sample pid=%u tid=%u cpu=%u tsc=%" PRIu64 " pmcid=%u",
	    backend, cc->pl_pid, cc->pl_tid, cpu, cc->pl_tsc, cc->pl_pmcid);
	if (type != PMC_CC_MULTIPART_AMD_LBR) {
		sample_capabilities(caps, caps_present, json);
		sample_period(type, v[0], caps, caps_present, json);
		unsigned index = type == PMC_CC_MULTIPART_IBS_OP ?
		    PMC_MPIDX_OP_PERIOD : PMC_MPIDX_FETCH_PERIOD;
		bool period_present = n > index && v[index] != 0;
		if (json) {
			printf(",\"sample_period\":");
			if (period_present) printf("\"%" PRIu64 "\"", v[index]);
			else printf("null");
		} else {
			printf(" sample_period=");
			if (period_present) printf("%" PRIu64, v[index]);
			else printf("unavailable");
		}
	}
	if (type == PMC_CC_MULTIPART_AMD_LBR) {
		if (json) {
			printf(",\"sample_period\":");
			if (lbr_period != 0) printf("\"%" PRIu64 "\"", lbr_period);
			else printf("null");
		} else {
			printf(" sample_period=");
			if (lbr_period != 0) printf("%" PRIu64, lbr_period);
			else printf("unavailable");
		}
	}
	if (type == PMC_CC_MULTIPART_IBS_OP) {
		bool risk = sample_cpu->valid && sample_ibs_erratum_1285(
		    sample_cpu->family, sample_cpu->model, sample_cpu->stepping);
		/* Outside the documented revisions, applicability is unknown. */
		sample_boolean("ibs_op_erratum_1285_risk", true, risk, json);
		bool caps_valid = caps_present && (caps & CPUID_IBSID_IBSFFV);
		bool rip_checked = caps_valid && (caps & CPUID_IBSID_RIPINVALIDCHK);
		ip = v[PMC_MPIDX_OP_RIP]; flags = v[PMC_MPIDX_OP_DATA];
		if (json) printf(",\"ip\":\"0x%" PRIx64 "\"", ip);
		else printf(" ip=0x%" PRIx64, ip);
		sample_boolean("ip_valid", !(flags & IBS_OP_DATA_RIPINVALID),
		    rip_checked, json);
		bool branch = (flags & IBS_OP_DATA_BRANCHRETIRED) != 0;
		if (json) printf(",\"branch_retired\":%s", branch ? "true" : "false");
		else printf(" branch=%d", branch);
		/* AMD defines taken and misprediction as properties of a branch op. */
		if (json) {
			sample_boolean("branch_taken", (flags & IBS_OP_DATA_BRANCHTAKEN) != 0,
			    branch, true);
			sample_boolean("branch_mispredicted",
			    (flags & IBS_OP_DATA_BRANCHMISPREDICTED) != 0, branch, true);
			printf(",\"tag_to_retire_cycles\":%" PRIu64,
			    (uint64_t)IBS_OP_DATA_TO_TAGTORET(flags));
		} else {
			printf(" taken=%s mispredicted=%s", !branch ? "unavailable" :
			    (flags & IBS_OP_DATA_BRANCHTAKEN) ? "1" : "0", !branch ?
			    "unavailable" : (flags & IBS_OP_DATA_BRANCHMISPREDICTED) ? "1" : "0");
		}
		bool target_valid = caps_valid && (caps & CPUID_IBSID_BRNTRGT) &&
		    (flags & IBS_OP_DATA_BRANCHRETIRED);
		sample_address("branch_target", target_valid ? v[PMC_MPIDX_OP_TGT_RIP] : 0,
		    target_valid, json);
		sample_memory(v, caps, caps_valid, sample_cpu, json);
	} else if (type == PMC_CC_MULTIPART_IBS_FETCH) {
		bool affected = sample_cpu->valid && sample_cpu->family == 0x1a &&
		    ((sample_cpu->model == 0x02 && sample_cpu->stepping == 1) ||
		    (sample_cpu->model == 0x10 && sample_cpu->stepping == 0));
		bool uncertain = affected && !(v[0] & IBS_FETCH_CTL_COMPLETE);
		bool icmiss = (v[0] & IBS_FETCH_CTL_ICMISS) != 0;
		bool l1miss = (v[0] & IBS_FETCH_CTL_L1TLBMISS) != 0;
		bool l2miss = (v[0] & IBS_FETCH_CTL_L2TLBMISS) != 0;
		uint64_t latency = IBS_FETCH_CTL_TO_LAT(v[0]);
		bool zero_1544 = affected && !icmiss && latency == 0;
		bool zero_unreliable = zero_1544 || (uncertain && latency == 0);
		ip = v[PMC_MPIDX_FETCH_LINADDR];
		if (json) {
			printf(",\"ip\":\"0x%" PRIx64 "\",\"fetch_latency\":", ip);
			if (zero_unreliable) printf("null");
			else printf("%" PRIu64, latency);
		} else {
			printf(" ip=0x%" PRIx64 " latency=", ip);
			if (zero_unreliable) printf("unavailable");
			else printf("%" PRIu64, latency);
		}
		/* Older CPUs describe the extended latency only when an ITLB refill occurs. */
		bool refill_valid = caps_present && (caps & CPUID_IBSID_IBSFFV) &&
		    (caps & CPUID_IBSID_IBSFETCHCTLEXTD) && l1miss && !affected;
		if (json) {
			printf(",\"itlb_refill_latency_cycles\":");
			if (refill_valid) printf("%u", (unsigned)(v[PMC_MPIDX_FETCH_EXTCTL] & 0xffff));
			else printf("null");
		} else {
			printf(" itlb_refill_latency_cycles=");
			if (refill_valid) printf("%u", (unsigned)(v[PMC_MPIDX_FETCH_EXTCTL] & 0xffff));
			else printf("unavailable");
		}
		sample_boolean("fetch_complete", (v[0] & IBS_FETCH_CTL_COMPLETE) != 0, true, json);
		/* Errata 1544 and 1550 can corrupt either value of IbsIcMiss. */
		sample_boolean("ic_miss", icmiss, !affected, json);
		/* Erratum 1551 can turn hits into misses; clear bits remain meaningful. */
		sample_boolean("l1_itlb_miss", l1miss, !(affected && l1miss), json);
		sample_boolean("l2_itlb_miss", l2miss, !(affected && l2miss), json);
		sample_boolean("physical_address_valid", (v[0] & IBS_FETCH_CTL_PHYSADDRVALID) != 0,
		    !uncertain || !(v[0] & IBS_FETCH_CTL_PHYSADDRVALID), json);
		sample_boolean("fetch_erratum_1543_possible", uncertain, affected, json);
		sample_boolean("fetch_erratum_1544_possible", zero_1544, affected, json);
		sample_boolean("fetch_erratum_1550_possible", icmiss, affected, json);
		sample_boolean("fetch_erratum_1551_possible", l1miss || l2miss, affected, json);
		sample_address("physical_address", v[PMC_MPIDX_FETCH_PHYSADDR],
		    !uncertain && (v[0] & IBS_FETCH_CTL_PHYSADDRVALID) != 0, json);
	} else {
		if (json) printf(",\"order\":\"newest_first\",\"branches\":[");
		else printf(" (newest first)");
		unsigned emitted = 0;
		for (i = 0; i < n; i += 2) {
			/* Reserved bit 61 marks invalid entries (AMD erratum 1452). */
			if (!(v[i + 1] >> 62) || (v[i + 1] & (1ULL << 61))) continue;
			from = (uint64_t)((int64_t)(v[i] << 6) >> 6);
			to = (uint64_t)((int64_t)(v[i + 1] << 6) >> 6);
			if (json) printf("%s{\"slot\":%u,\"from\":\"0x%" PRIx64
			    "\",\"to\":\"0x%" PRIx64 "\",\"mispredicted\":%s,"
			    "\"valid_bit\":%s,\"spec_bit\":%s,\"speculation\":\"%s\"}", emitted++ ? "," : "",
			    i / 2, from, to, v[i] >> 63 ? "true" : "false",
			    v[i + 1] >> 63 ? "true" : "false",
			    (v[i + 1] & (1ULL << 62)) ? "true" : "false",
			    sample_speculation(v[i + 1]));
			else printf("\n  [%u] 0x%" PRIx64 " -> 0x%" PRIx64
			    " mispredicted=%u valid=%u spec=%u speculation=%s", i / 2, from, to,
			    (unsigned)(v[i] >> 63), (unsigned)(v[i + 1] >> 63),
			    (unsigned)((v[i + 1] >> 62) & 1), sample_speculation(v[i + 1]));
		}
		if (json) putchar(']');
	}
	/* These PCs describe the interrupt context, not necessarily the IBS IP. */
	if (json) {
		printf(",\"interrupt_callchain\":[");
		for (i = 0; i < nframes; i++)
			printf("%s\"0x%" PRIx64 "\"", i ? "," : "", frames[i]);
		putchar(']');
	} else if (nframes != 0) {
		printf("\n  interrupt callchain:");
		for (i = 0; i < nframes; i++)
			printf(" 0x%" PRIx64, frames[i]);
	}
	if (json) { raw_words(v, n); puts("}"); }
	else putchar('\n');
}

static int
sample_record(const unsigned char *buf, size_t len, const struct sample_cpu *cpu, bool json,
    unsigned *samples)
{
	struct pmclog_callchain cc;
	uint64_t words[PMC_CALLCHAIN_DEPTH_MAX];
	unsigned count, off = 1, i, type, n, frameoff, nframes;
	uint64_t lbr_period = 0;
	unsigned lbr_parts = 0, period_parts = 0;
	const unsigned char *hdr;
	size_t base = offsetof(struct pmclog_callchain, pl_pc);
	if (len < base || (len - base) % 8 != 0) return (-1);
	memset(&cc, 0, sizeof(cc));
	memcpy(&cc, buf, base);
	count = (len - base) / 8;
	if (count > nitems(words)) return (-1);
	if (!(cc.pl_cpuflags & PMC_CC_F_MULTIPART)) return (0);
	if (count == 0) return (-1);
	memcpy(words, buf + base, count * 8);
	hdr = (const unsigned char *)words;
	/* Validate the entire multipart header before emitting anything. */
	for (i = 0; i < PMC_MULTIPART_HEADER_ENTRIES; i++) {
		type = hdr[2 * i]; n = hdr[2 * i + 1];
		if (type == 0) { if (n != 0) return (-1); continue; }
		if (n == 0 || n > count - off) return (-1);
		if (type == PMC_CC_MULTIPART_IBS_OP && (n < 7 || n > PMC_MPIDX_OP_MAX)) return (-1);
		if (type == PMC_CC_MULTIPART_IBS_FETCH && (n < 4 || n > PMC_MPIDX_FETCH_MAX)) return (-1);
		if (type == PMC_CC_MULTIPART_IBS_OP && n > PMC_MPIDX_OP_CAPS &&
		    (words[off + PMC_MPIDX_OP_CAPS] >> 32) != 0) return (-1);
		if (type == PMC_CC_MULTIPART_IBS_FETCH && n > PMC_MPIDX_FETCH_CAPS &&
		    (words[off + PMC_MPIDX_FETCH_CAPS] >> 32) != 0) return (-1);
		if (type == PMC_CC_MULTIPART_AMD_LBR) {
			if ((n & 1) || n > 64) return (-1);
			lbr_parts++;
		}
		if (type == PMC_CC_MULTIPART_AMD_LBR_PERIOD) {
			if (n != 1 || words[off] == 0) return (-1);
			lbr_period = words[off];
			period_parts++;
		}
		off += n;
	}
	if (period_parts != 0 && (period_parts != 1 || lbr_parts != 1)) return (-1);
	/* hwpmc places the stack after all explicitly described payloads. */
	frameoff = off;
	nframes = count - frameoff;
	off = 1;
	for (i = 0; i < PMC_MULTIPART_HEADER_ENTRIES; i++) {
		type = hdr[2 * i]; n = hdr[2 * i + 1];
		if (type >= PMC_CC_MULTIPART_IBS_FETCH && type <= PMC_CC_MULTIPART_AMD_LBR) {
			sample_part(&cc, type, words + off, n, words + frameoff,
			    nframes, cpu, lbr_period, json); (*samples)++;
		}
		off += n;
	}
	return (0);
}


/* Quote valid UTF-8 as Unicode, and escape malformed bytes individually. */
static void
sample_string(const char *s)
{
	const unsigned char *p = (const unsigned char *)s;
	uint32_t cp;
	unsigned n, i;

	putchar('"');
	while (*p != 0) {
		if (*p == '"' || *p == '\\') {
			printf("\\%c", *p++);
			continue;
		}
		if (*p < 0x7f) {
			if (*p < 0x20) printf("\\u%04x", *p);
			else putchar(*p);
			p++;
			continue;
		}
		/* Reject overlong forms, surrogates, and values above U+10FFFF. */
		n = *p >= 0xc2 && *p <= 0xdf ? 2 :
		    *p >= 0xe0 && *p <= 0xef ? 3 :
		    *p >= 0xf0 && *p <= 0xf4 ? 4 : 0;
		cp = n == 2 ? *p & 0x1f : n == 3 ? *p & 0x0f : *p & 0x07;
		for (i = 1; i < n && p[i] != 0 && (p[i] & 0xc0) == 0x80; i++)
			cp = (cp << 6) | (p[i] & 0x3f);
		if (n == 0 || i != n || (n == 3 && cp < 0x800) ||
		    (n == 4 && cp < 0x10000) || (cp >= 0xd800 && cp <= 0xdfff) ||
		    cp > 0x10ffff) {
			printf("\\u%04x", *p++);
			continue;
		}
		if (cp <= 0xffff) printf("\\u%04x", cp);
		else {
			cp -= 0x10000;
			printf("\\u%04x\\u%04x", 0xd800 + (cp >> 10),
			    0xdc00 + (cp & 0x3ff));
		}
		p += n;
	}
	putchar('"');
}

/* Byte-preserving representation for paths that are not valid UTF-8. */
static void
sample_bytes(const char *s)
{
 const unsigned char *p = (const unsigned char *)s;
 putchar('"');
 for (; *p != 0; p++) printf("%02x", *p);
 putchar('"');
}

/* Allocation records identify PMC IDs; their rate is an initial value. */
static int
sample_allocation(const unsigned char *buf, size_t len, unsigned type,
    bool emit, bool json)
{
 struct pmclog_pmcallocate fixed;
 struct pmclog_pmcallocatedyn dynamic;
 uint32_t id, event, flags;
 uint64_t tsc, rate = 0;
 const char *name = NULL;
 bool is_dynamic = type == PMCLOG_TYPE_PMCALLOCATEDYN, period_available;

 if (is_dynamic) {
  if (len != sizeof(dynamic)) return (-1);
  memcpy(&dynamic, buf, sizeof(dynamic));
  if (memchr(dynamic.pl_evname, 0, sizeof(dynamic.pl_evname)) == NULL)
   return (-1);
  id = dynamic.pl_pmcid; event = dynamic.pl_event; flags = dynamic.pl_flags;
  tsc = dynamic.pl_tsc; name = dynamic.pl_evname;
 } else {
  if (len != sizeof(fixed)) return (-1);
  memcpy(&fixed, buf, sizeof(fixed));
  id = fixed.pl_pmcid; event = fixed.pl_event; flags = fixed.pl_flags;
  tsc = fixed.pl_tsc; rate = fixed.pl_rate;
 }
 period_available = !is_dynamic && PMC_IS_SAMPLING_MODE(PMC_ID_TO_MODE(id));
 if (!emit) return (0);
 if (json) {
  printf("{\"type\":\"counter_allocate\",\"tsc\":\"%" PRIu64
      "\",\"pmcid\":%u,\"event\":%u,\"flags\":%u,\"recorded_period\":",
      tsc, id, event, flags);
  if (!period_available) printf("null"); else printf("\"%" PRIu64 "\"", rate);
  printf(",\"event_name\":");
  if (name) sample_string(name); else printf("null");
  if (name) { printf(",\"event_name_bytes\":"); sample_bytes(name); }
  puts("}");
 } else {
  printf("counter_allocate tsc=%" PRIu64 " pmcid=%u event=%u flags=%u recorded_period=",
      tsc, id, event, flags);
  if (!period_available) printf("unavailable"); else printf("%" PRIu64, rate);
  if (name) { printf(" event_name="); sample_string(name); printf(" event_name_bytes="); sample_bytes(name); }
  putchar('\n');
 }
 return (0);
}

/* Validate even when hidden: these records will drive offline map lifetimes. */
static int
sample_metadata(const unsigned char *buf, size_t len, unsigned type,
    bool emit, bool json)
{
	union pmclog_entry e;
	const char *name, *path = NULL;
	size_t expected, pathoff = 0, pathmax = 0;
	uint32_t pid;
	uint64_t tsc;

	switch (type) {
	case PMCLOG_TYPE_MAP_IN:
		name = "map_in"; expected = sizeof(e.pl_mi);
		pathoff = offsetof(struct pmclog_map_in, pl_pathname);
		pathmax = sizeof(e.pl_mi.pl_pathname); break;
	case PMCLOG_TYPE_MAP_IN_EXT:
		name = "map_in"; expected = sizeof(e.pl_mix);
		pathoff = offsetof(struct pmclog_map_in_ext, pl_pathname);
		pathmax = sizeof(e.pl_mix.pl_pathname); break;
	case PMCLOG_TYPE_MAP_OUT:
		name = "map_out"; expected = sizeof(e.pl_mo); break;
	case PMCLOG_TYPE_MAP_PROTECT:
		name = "map_protect"; expected = sizeof(e.pl_mp); break;
	case PMCLOG_TYPE_PROC_CREATE:
		name = "process_create"; expected = sizeof(e.pl_pc); break;
	case PMCLOG_TYPE_PROCEXEC:
		name = "process_exec"; expected = sizeof(e.pl_x);
		pathoff = offsetof(struct pmclog_procexec, pl_pathname);
		pathmax = sizeof(e.pl_x.pl_pathname); break;
	case PMCLOG_TYPE_PROCFORK:
		name = "process_fork"; expected = sizeof(e.pl_f); break;
	case PMCLOG_TYPE_PROCEXIT:
		name = "counter_exit"; expected = sizeof(e.pl_e); break;
	case PMCLOG_TYPE_SYSEXIT:
		name = "process_exit"; expected = sizeof(e.pl_se); break;
	default:
		return (0);
	}
	if (pathoff != 0) {
		if (len <= pathoff || len > expected ||
		    memchr(buf + pathoff, 0, MIN(len - pathoff, pathmax)) == NULL)
			return (-1);
		path = (const char *)buf + pathoff;
	} else if (len != expected) return (-1);
	memset(&e, 0, sizeof(e));
	memcpy(&e, buf, len);
	/* All these records share a timestamp and a PID as their first field. */
	tsc = e.pl_mi.pl_tsc;
	memcpy(&pid, buf + sizeof(struct pmclog_header), sizeof(pid));
	if (type == PMCLOG_TYPE_PROCEXIT) pid = e.pl_e.pl_pid;
	if (type == PMCLOG_TYPE_PROC_CREATE &&
	    memchr(e.pl_pc.pl_pcomm, 0, sizeof(e.pl_pc.pl_pcomm)) == NULL)
		return (-1);
	if (type == PMCLOG_TYPE_MAP_OUT && e.pl_mo.pl_end < e.pl_mo.pl_start)
		return (-1);
	if (type == PMCLOG_TYPE_MAP_PROTECT &&
	    (e.pl_mp.pl_reserved != 0 || e.pl_mp.pl_end <= e.pl_mp.pl_start ||
	    ((e.pl_mp.pl_oldprot | e.pl_mp.pl_newprot) & ~7U) != 0 ||
	    e.pl_mp.pl_oldprot == e.pl_mp.pl_newprot ||
	    ((e.pl_mp.pl_oldprot | e.pl_mp.pl_newprot) & 4U) == 0))
		return (-1);
	if (type == PMCLOG_TYPE_MAP_IN_EXT &&
	    (e.pl_mix.pl_end <= e.pl_mix.pl_start || e.pl_mix.pl_pageshift >= 64 ||
	    e.pl_mix.pl_offset > UINT64_MAX - (e.pl_mix.pl_end - e.pl_mix.pl_start)))
		return (-1);
	if (!emit) return (0);
	if (json) printf("{\"type\":\"%s\",\"pid\":%u,\"tsc\":\"%" PRIu64 "\"",
	    name, pid, tsc);
	else printf("%s pid=%u tsc=%" PRIu64, name, pid, tsc);
	switch (type) {
	case PMCLOG_TYPE_MAP_IN:
		if (json) printf(",\"start\":\"0x%" PRIx64 "\",\"pageshift\":%u,"
		    "\"end\":null,\"file_offset\":null,\"build_id\":null",
		    (uint64_t)e.pl_mi.pl_start, e.pl_mi.pl_pageshift);
		else printf(" start=0x%" PRIx64 " pageshift=%u",
		    (uint64_t)e.pl_mi.pl_start, e.pl_mi.pl_pageshift);
		break;
	case PMCLOG_TYPE_MAP_IN_EXT:
		if (json) printf(",\"start\":\"0x%" PRIx64 "\",\"pageshift\":%u,"
		    "\"end\":\"0x%" PRIx64 "\",\"file_offset\":\"0x%" PRIx64 "\",\"build_id\":null",
		    e.pl_mix.pl_start, e.pl_mix.pl_pageshift, e.pl_mix.pl_end, e.pl_mix.pl_offset);
		else printf(" start=0x%" PRIx64 " pageshift=%u end=0x%" PRIx64 " file_offset=0x%" PRIx64,
		    e.pl_mix.pl_start, e.pl_mix.pl_pageshift, e.pl_mix.pl_end, e.pl_mix.pl_offset);
		break;
	case PMCLOG_TYPE_MAP_PROTECT:
		if (json) printf(",\"start\":\"0x%" PRIx64 "\",\"end\":\"0x%" PRIx64
		    "\",\"old_protection\":%u,\"new_protection\":%u",
		    e.pl_mp.pl_start, e.pl_mp.pl_end, e.pl_mp.pl_oldprot, e.pl_mp.pl_newprot);
		else printf(" start=0x%" PRIx64 " end=0x%" PRIx64 " old_protection=%u new_protection=%u",
		    e.pl_mp.pl_start, e.pl_mp.pl_end, e.pl_mp.pl_oldprot, e.pl_mp.pl_newprot);
		break;
	case PMCLOG_TYPE_MAP_OUT:
		if (json) printf(",\"start\":\"0x%" PRIx64 "\",\"end\":\"0x%" PRIx64 "\"",
		    (uint64_t)e.pl_mo.pl_start, (uint64_t)e.pl_mo.pl_end);
		else printf(" start=0x%" PRIx64 " end=0x%" PRIx64,
		    (uint64_t)e.pl_mo.pl_start, (uint64_t)e.pl_mo.pl_end);
		break;
	case PMCLOG_TYPE_PROCEXEC:
		if (json) printf(",\"pmcid\":%u,\"interpreter_base\":\"0x%" PRIx64
		    "\",\"pie_base\":\"0x%" PRIx64 "\"", e.pl_x.pl_pmcid,
		    (uint64_t)e.pl_x.pl_base, (uint64_t)e.pl_x.pl_dyn);
		else printf(" pmcid=%u interpreter_base=0x%" PRIx64 " pie_base=0x%" PRIx64,
		    e.pl_x.pl_pmcid, (uint64_t)e.pl_x.pl_base, (uint64_t)e.pl_x.pl_dyn);
		break;
	case PMCLOG_TYPE_PROCFORK:
		printf(json ? ",\"child_pid\":%u" : " child_pid=%u", e.pl_f.pl_newpid);
		break;
	case PMCLOG_TYPE_PROC_CREATE:
		printf(json ? ",\"flags\":%u,\"comm\":" : " flags=%u comm=", e.pl_pc.pl_flags);
		sample_string(e.pl_pc.pl_pcomm);
		printf(json ? ",\"comm_bytes\":" : " comm_bytes=");
		sample_bytes(e.pl_pc.pl_pcomm);
		break;
	case PMCLOG_TYPE_PROCEXIT:
		if (json) printf(",\"pmcid\":%u,\"value\":\"%" PRIu64 "\"",
		    e.pl_e.pl_pmcid, e.pl_e.pl_value);
		else printf(" pmcid=%u value=%" PRIu64, e.pl_e.pl_pmcid, e.pl_e.pl_value);
		break;
	}
	if (path != NULL) {
		printf(json ? ",\"path\":" : " path=");
		sample_string(path);
		printf(json ? ",\"path_bytes\":" : " path_bytes=");
		sample_bytes(path);
	}
	puts(json ? "}" : "");
	return (0);
}

int
cmd_sample_decode(int argc, char **argv)
{
 bool metadata = false, json = false;
 int ch, fd;
	while ((ch = getopt(argc, argv, "f:mh")) != -1) {
		if (ch == 'f') {
			if (!strcmp(optarg, "json")) json = true;
			else if (strcmp(optarg, "text")) errx(1, "sample format must be text or json");
		} else if (ch == 'm') {
			metadata = true;
		} else {
			fprintf(stderr, "usage: bsdtrace sample-decode [-m] [-f text|json] file.pmc\n");
			return (ch == 'h' ? 0 : 1);
		}
	}
	if (argc - optind != 1) errx(1, "sample-decode requires one .pmc file");

 fd = open(argv[optind], O_RDONLY | O_CLOEXEC);
 if (fd < 0) err(1, "%s", argv[optind]);
 return (sample_decode_fd(fd, metadata, json));
}

/* Takes ownership of fd, including on fdopen failure. */
int
sample_decode_fd(int fd, bool metadata, bool json)
{
 unsigned char buf[sizeof(union pmclog_entry)];
 struct pmclog_header h;
 struct pmclog_initialize init;
 struct sample_cpu cpu = {0};
 FILE *fp;
 bool throttled = false, gap_seen = false, initialized = false, closed = false;
 unsigned samples = 0, drops = 0, type;
 size_t got, len;
 int rc = 1;

 fp = fdopen(fd, "rb");
 if (fp == NULL) { warn("open sample stream"); close(fd); return (1); }
	while ((got = fread(&h, 1, sizeof(h), fp)) != 0) {
		if (got != sizeof(h) || closed || !PMCLOG_HEADER_CHECK_MAGIC(h.pl_header)) goto malformed;
		len = PMCLOG_HEADER_TO_LENGTH(h.pl_header);
		type = PMCLOG_HEADER_TO_TYPE(h.pl_header);
		if (len < sizeof(h) || len > sizeof(buf) || (len & 3)) goto malformed;
		memcpy(buf, &h, sizeof(h));
		if (fread(buf + sizeof(h), 1, len - sizeof(h), fp) != len - sizeof(h)) goto malformed;
		if (!initialized && type != PMCLOG_TYPE_INITIALIZE) goto malformed;
		switch (type) {
		case PMCLOG_TYPE_INITIALIZE:
			if (initialized || len != sizeof(init)) goto malformed;
			memcpy(&init, buf, sizeof(init));
			if (sizeof(uintptr_t) != 8 ||
			    memcmp(init.pl_cpuid, "AuthenticAMD-", 13) != 0) {
				warnx("sample decoder requires a native amd64 AMD log"); goto done;
			}
			if ((init.pl_version >> 24) != PMC_VERSION_MAJOR) {
				warnx("unsupported hwpmc log ABI version"); goto done;
			}
			sample_cpu_parse(init.pl_cpuid, sizeof(init.pl_cpuid), &cpu);
			initialized = true;
			if (json) {
				printf("{\"type\":\"capture\",\"continuous\":false,"
				    "\"pmc_version\":%u,\"tsc_frequency\":\"%" PRIu64 "\"",
				    init.pl_version, init.pl_tsc_freq);
				if (cpu.valid) printf(",\"cpu_family\":%u,\"cpu_model\":%u", cpu.family, cpu.model);
				else printf(",\"cpu_family\":null,\"cpu_model\":null");
				bool risk = cpu.valid && sample_ibs_erratum_1285(
				    cpu.family, cpu.model, cpu.stepping);
				sample_boolean("ibs_op_erratum_1285_cpu_risk", true, risk, true);
				puts("}");
			} else if (cpu.valid && sample_ibs_erratum_1285(
			    cpu.family, cpu.model, cpu.stepping)) {
				puts("CPU risk: AMD erratum 1285 can stall IBS Op sampling if used; missed samples unknown");
			}
			break;
		case PMCLOG_TYPE_CALLCHAIN:
			if (sample_record(buf, len, &cpu, json, &samples) != 0) goto malformed;
			break;
		case PMCLOG_TYPE_PMCALLOCATE:
		case PMCLOG_TYPE_PMCALLOCATEDYN:
			if (sample_allocation(buf, len, type, metadata, json) != 0) goto malformed;
			break;
		case PMCLOG_TYPE_SAMPLE_STATS: {
			struct pmclog_sample_stats stats;
			if (len != sizeof(stats)) goto malformed;
			memcpy(&stats, buf, sizeof(stats));
			if (stats.pl_reserved != 0) goto malformed;
			if (stats.pl_rate_throttles != 0) throttled = true;
			if (json)
				printf("{\"type\":\"sample_stats\",\"pmcid\":%u,"
				    "\"rate_throttles\":\"%" PRIu64 "\",\"missed_samples\":null}\n",
				    stats.pl_pmcid, stats.pl_rate_throttles);
			else
				printf("sample_stats pmcid=%u rate_throttles=%" PRIu64
				    " missed_samples=unknown\n", stats.pl_pmcid, stats.pl_rate_throttles);
			break;
		}
		case PMCLOG_TYPE_SAMPLE_GAP: {
			struct pmclog_sample_gap gap;
			const char *reason;
			if (len != sizeof(gap)) goto malformed;
			memcpy(&gap, buf, sizeof(gap));
			if (gap.pl_reasons == 0 ||
			    (gap.pl_reasons & ~PMCLOG_GAP_KNOWN) != 0 ||
			    ((gap.pl_reasons & (PMCLOG_GAP_IBS_UNATTRIBUTED | PMCLOG_GAP_SYSTEM_LOSS)) != 0 &&
			    ((gap.pl_reasons != PMCLOG_GAP_IBS_UNATTRIBUTED &&
			    gap.pl_reasons != PMCLOG_GAP_SYSTEM_LOSS) ||
			    gap.pl_pmcid != PMC_ID_INVALID))) goto malformed;
			reason = gap.pl_reasons == PMCLOG_GAP_SYSTEM_LOSS ?
			    "systemwide_loss_or_unverified" :
			    gap.pl_reasons == PMCLOG_GAP_IBS_UNATTRIBUTED ?
			    "ibs_unattributed_or_unverified_systemwide" :
			    gap.pl_reasons == PMCLOG_GAP_THREAD_STATE ?
			    "missing_thread_state" : gap.pl_reasons == PMCLOG_GAP_IBS_STOP ?
			    "ibs_stop_race" : "missing_thread_state+ibs_stop_race";
			gap_seen = true;
			if (json && (gap.pl_reasons == PMCLOG_GAP_IBS_UNATTRIBUTED ||
			    gap.pl_reasons == PMCLOG_GAP_SYSTEM_LOSS))
				printf("{\"type\":\"coverage_gap\",\"pmcid\":null,"
				    "\"reason\":\"%s\",\"duration\":null,"
				    "\"missed_samples\":null}\n", reason);
			else if (json)
				printf("{\"type\":\"coverage_gap\",\"pmcid\":%u,"
				    "\"reason\":\"%s\",\"duration\":null,"
				    "\"missed_samples\":null}\n", gap.pl_pmcid, reason);
			else if ((gap.pl_reasons == PMCLOG_GAP_IBS_UNATTRIBUTED ||
			    gap.pl_reasons == PMCLOG_GAP_SYSTEM_LOSS))
				printf("COVERAGE GAP: system-wide reason=%s "
				    "(duration and missed samples unknown)\n", reason);
			else
				printf("COVERAGE GAP: PMC %#x reason=%s "
				    "(duration and missed samples unknown)\n", gap.pl_pmcid, reason);
			break;
		}
		case PMCLOG_TYPE_DROPNOTIFY:
			if (len != sizeof(h)) goto malformed;
			drops++;
			if (json) puts("{\"type\":\"loss\",\"count\":null}");
			else puts("LOSS: hwpmc dropped records (count unknown)");
			break;
		case PMCLOG_TYPE_CLOSELOG:
			if (len != sizeof(h)) goto malformed;
			closed = true; break;
		default:
			if (sample_metadata(buf, len, type, metadata, json) != 0)
				goto malformed;
			break;
		}
	}
	if (ferror(fp)) { warn("read sample log"); goto done; }
	if (!initialized || !closed) { warnx("incomplete sample log (missing initialize/close)"); goto done; }
	if (throttled) { warnx("sample log contains rate-throttled intervals (missed sample count unknown)"); goto done; }
	if (gap_seen) { warnx("sample log contains coverage gaps (duration and missed samples unknown)"); goto done; }
	if (samples == 0) { warnx("no AMD samples in log"); goto done; }
	if (drops) { warnx("sample log contains loss notifications"); goto done; }
	rc = 0;
	goto done;
malformed:
	warnx("malformed or truncated sample log");
done:
	fclose(fp);
	if (fflush(stdout) != 0) { warn("write decoded samples"); rc = 1; }
	return (rc);
}
