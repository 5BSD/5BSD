/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2011 NetApp, Inc.
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY NETAPP, INC ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL NETAPP, INC OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

#include <sys/param.h>
#include <sys/cpuset.h>
#include <sys/lock.h>
#include <sys/mutex.h>
#include <sys/pcpu.h>
#include <sys/proc.h>
#include <sys/sched.h>
#include <sys/smp.h>
#include <sys/systm.h>
#include <sys/sysctl.h>

#include <machine/clock.h>
#include <machine/cpufunc.h>
#include <machine/md_var.h>
#include <machine/segments.h>
#include <machine/specialreg.h>
#include <machine/vmm.h>
#include <x86/bhyve.h>

#include <dev/vmm/vmm_ktr.h>
#include <dev/vmm/vmm_vm.h>

#include "vmm_host.h"
#include "vmm_util.h"
#include "vpvclock.h"
#include <machine/bhyve_hypercall.h>
#include "x86.h"
#include "amd/nested_svm_cpuid.h"
#include "x86_cpuid.h"

SYSCTL_DECL(_hw_vmm);
static SYSCTL_NODE(_hw_vmm, OID_AUTO, topology, CTLFLAG_RD | CTLFLAG_MPSAFE, 0,
    NULL);

#define CPUID_VM_SIGNATURE	0x40000000
/* VM_MAXUSER_ADDRESS_LA48 is 2^47, both nested translation roots' limit. */
#define NESTED_LA48_GPA_WIDTH	47U
#define NESTED_SVM_CPUID_NPT	(1U << 0)
#define NESTED_SVM_CPUID_LBRV	(1U << 1)
#define NESTED_SVM_CPUID_NRIPS	(1U << 3)

/*
 * When the KVM paravirtual clock interface is advertised, the KVM signature
 * occupies the base hypervisor leaf (0x40000000) with its feature leaf at
 * 0x40000001 -- the fixed locations the guest kvm_clock driver assumes.  The
 * bhyve signature is also written to a secondary block (0x40000100), mirroring
 * how QEMU lays out multiple paravirtual interfaces, but that block is NOT
 * actually discoverable by a stock guest: identify_hypervisor_cpuid_base() in
 * sys/x86/x86/identcpu.c stops scanning at the first signature it recognizes --
 * which is KVM at 0x40000000 -- and never advances to 0x40000100.  bhyve's
 * EXT_DEST_ID capability is therefore preserved for the guest not through the
 * secondary block but through the KVM feature bit KVM_FEATURE_MSI_EXT_DEST_ID
 * advertised in the KVM feature leaf (see vpvclock_kvm_features()).  When the
 * interface is disabled the historical single-block bhyve layout is used
 * unchanged.
 */
#define	CPUID_BHYVE_SIGNATURE_ALT	0x40000100
#define	CPUID_BHYVE_FEATURES_ALT	0x40000101

static const char bhyve_id[12] = "bhyve bhyve ";
static const char kvm_id[12] = "KVMKVMKVM";	/* "KVMKVMKVM\0\0\0" */

static uint64_t bhyve_xcpuids;
SYSCTL_ULONG(_hw_vmm, OID_AUTO, bhyve_xcpuids, CTLFLAG_RW, &bhyve_xcpuids, 0,
    "Number of times an unknown cpuid leaf was accessed");

static int cpuid_leaf_b = 1;
SYSCTL_INT(_hw_vmm_topology, OID_AUTO, cpuid_leaf_b, CTLFLAG_RDTUN,
    &cpuid_leaf_b, 0, NULL);

/*
 * Host CPUID values that the emulation passes through or derives from are
 * read once, on the boot processor, when vmm loads.  Executing CPUID on
 * whichever host CPU handles the exit would make the guest's view depend on
 * host scheduling: on hybrid Intel parts the cache (4H), TLB (18H) and L2
 * (8000_0006H) leaves differ between P- and E-cores, and the leaves that
 * describe the executing logical processor (1AH, 8000_0026H) differ on every
 * CPU.  A vCPU would then see different values as it migrates and two
 * compatibility queries on the same host would disagree.  KVM likewise
 * serves the CPUID table that userspace configured once per vCPU.
 *
 * Leaves 1 and 7 are the exception: they are identical on every core of a
 * supported CPU, and the kernel re-evaluates them at run time (a microcode
 * update through cpuctl(4), or TSX_CPUID_CLEAR from the TAA mitigation,
 * changes HLE, RTM and MD_CLEAR).  They are read live so that guests see
 * the current host features.
 *
 * Each range keeps its first HOST_CPUID_LEAVES leaves.  A leaf whose
 * subleaves all repeat subleaf 0 ignores ECX and is stored once; an indexed
 * leaf keeps its subleaves up to the last non-zero one.
 */
#define	HOST_CPUID_LEAVES	0x40
#define	HOST_CPUID_SUBLEAVES	32
#define	HOST_CPUID_VALUES	1024

struct host_cpuid_leaf {
	uint16_t	first;		/* index in host_cpuid_values */
	uint8_t		count;		/* stored subleaves, 0 if absent */
	bool		indexed;	/* the leaf is selected by ECX */
};

static struct host_cpuid_leaf host_cpuid_leaves[2][HOST_CPUID_LEAVES];
static u_int host_cpuid_values[HOST_CPUID_VALUES][4];

/*
 * Leaves the emulation never serves from the table: the live leaves, the
 * synthesized topology leaves and the per-logical-CPU leaves.
 */
static bool
host_cpuid_tabled(u_int func)
{

	switch (func) {
	case CPUID_0000_0001:
	case CPUID_0000_0007:
	case CPUID_0000_000B:
	case CPUID_0000_001F:
		return (false);
	default:
		return (!x86_cpuid_leaf_host_cpu_local(func));
	}
}

static void
host_cpuid_capture(void)
{
	static const u_int zero[4];
	struct host_cpuid_leaf *leaf;
	u_int base, func, high, i, n, range, sub, used;
	u_int regs[HOST_CPUID_SUBLEAVES + 1][4];
	bool truncated;

	used = 0;
	truncated = false;
	memset(host_cpuid_leaves, 0, sizeof(host_cpuid_leaves));
	for (range = 0; range < 2; range++) {
		base = range == 0 ? 0 : 0x80000000;
		high = range == 0 ? cpu_high : cpu_exthigh;
		if (high < base)
			continue;
		for (i = 0; i < HOST_CPUID_LEAVES && i <= high - base; i++) {
			func = base + i;
			if (!host_cpuid_tabled(func))
				continue;
			leaf = &host_cpuid_leaves[range][i];
			for (sub = 0; sub <= HOST_CPUID_SUBLEAVES; sub++)
				cpuid_count(func, sub, regs[sub]);
			for (sub = 1; sub < HOST_CPUID_SUBLEAVES; sub++)
				if (memcmp(regs[sub], regs[0],
				    sizeof(regs[0])) != 0)
					break;
			leaf->indexed = sub < HOST_CPUID_SUBLEAVES;
			n = 1;
			if (leaf->indexed) {
				for (n = HOST_CPUID_SUBLEAVES; n > 1; n--)
					if (memcmp(regs[n - 1], zero,
					    sizeof(zero)) != 0)
						break;
				if (n == HOST_CPUID_SUBLEAVES &&
				    memcmp(regs[n], zero, sizeof(zero)) != 0 &&
				    !truncated) {
					printf("vmm: host CPUID leaf %#x has "
					    "more than %d subleaves; the rest "
					    "read as zero\n", func,
					    HOST_CPUID_SUBLEAVES);
					truncated = true;
				}
			}
			if (n > HOST_CPUID_VALUES - used) {
				if (!truncated)
					printf("vmm: host CPUID table is full "
					    "(%d values) at leaf %#x; omitted "
					    "leaves read as zero\n",
					    HOST_CPUID_VALUES, func);
				truncated = true;
				continue;
			}
			memcpy(host_cpuid_values[used], regs, n *
			    sizeof(regs[0]));
			leaf->first = used;
			leaf->count = n;
			used += n;
		}
	}
}

/*
 * Capture the host CPUID values on the boot processor (CPU 0) at module
 * load, before any guest can execute CPUID.  Binding the loading thread is
 * enough: CPUID needs no interrupt-free section, and each CPUID exits to
 * the hypervisor when vmm runs nested.
 */
void
x86_host_cpuid_init(void)
{
	struct thread *td;

	td = curthread;
	thread_lock(td);
	sched_bind(td, 0);
	thread_unlock(td);
	host_cpuid_capture();
	thread_lock(td);
	sched_unbind(td);
	thread_unlock(td);
}

/*
 * The boot processor's CPUID(func, param), or the current one for the live
 * leaves; zeros for an absent leaf.
 */
static void
host_cpuid(u_int func, u_int param, u_int regs[4])
{
	const struct host_cpuid_leaf *leaf;
	u_int i, range;

	if (func == CPUID_0000_0001 || func == CPUID_0000_0007) {
		cpuid_count(func, param, regs);
		return;
	}
	range = func >= 0x80000000 ? 1 : 0;
	i = func - (range == 0 ? 0 : 0x80000000);
	leaf = i < HOST_CPUID_LEAVES ? &host_cpuid_leaves[range][i] : NULL;
	if (leaf == NULL || !leaf->indexed)
		param = 0;
	if (leaf == NULL || param >= leaf->count) {
		regs[0] = regs[1] = regs[2] = regs[3] = 0;
		return;
	}
	memcpy(regs, host_cpuid_values[leaf->first + param],
	    sizeof(host_cpuid_values[0]));
}


/*
 * Compute ceil(log2(x)).  Returns -1 if x is zero.
 */
static __inline int
log2(u_int x)
{

	return (x == 0 ? -1 : order_base_2(x));
}

static int
x86_emulate_cpuid_impl(struct vcpu *vcpu, uint64_t *rax, uint64_t *rbx,
    uint64_t *rcx, uint64_t *rdx, bool baseline,
    const uint64_t *guest_cr4, bool nested_svm_l2)
{
	struct vm *vm = vcpu_vm(vcpu);
	int vcpu_id = vcpu_vcpuid(vcpu);
	const struct xsave_limits *limits;
	uint64_t cr4;
	int error, enable_invpcid, enable_rdpid, enable_rdtscp, level,
	    nested_vmx, nested_svm, width;
	unsigned int func, regs[4], logical_cpus, param;
	enum x2apic_state x2apic_state;
	uint16_t cores, maxcpus, sockets, threads;
	bool pvclock;
	u_int vm_high;

	/*
	 * Whether to advertise the KVM paravirtual clock interface, which also
	 * determines the layout of the hypervisor CPUID leaves (see above).
	 */
	pvclock = vpvclock_capable();
	vm_high = pvclock ? CPUID_BHYVE_FEATURES_ALT : CPUID_BHYVE_FEATURES;

	/*
	 * The function of CPUID is controlled through the provided value of
	 * %eax (and secondarily %ecx, for certain leaf data).
	 */
	func = (uint32_t)*rax;
	param = (uint32_t)*rcx;

	VCPU_CTR2(vm, vcpu_id, "cpuid %#x,%#x", func, param);

	/*
	 * Requests for invalid CPUID levels should map to the highest
	 * available level instead.
	 */
	if (cpu_exthigh != 0 && func >= 0x80000000) {
		if (func > cpu_exthigh)
			func = cpu_exthigh;
	} else if (func >= CPUID_VM_SIGNATURE) {
		if (func > vm_high)
			func = vm_high;
	} else if (func > cpu_high) {
		func = cpu_high;
	}

	/*
	 * In general the approach used for CPU topology is to
	 * advertise a flat topology where all CPUs are packages with
	 * no multi-core or SMT.
	 */
	switch (func) {
		/*
		 * Pass these through to the guest
		 */
		case CPUID_0000_0000:
		case CPUID_0000_0002:
		case CPUID_0000_0003:
		case CPUID_8000_0000:
		case CPUID_8000_0002:
		case CPUID_8000_0003:
		case CPUID_8000_0004:
		case CPUID_8000_0006:
			host_cpuid(func, param, regs);
			break;
		case CPUID_8000_0008:
			host_cpuid(func, param, regs);
			/*
			 * Variable MTRR address fields currently expose at most 52
			 * physical-address bits.  Keep the guest's MAXPHYADDR in
			 * lockstep with the width enforced by its emulated MSRs.
			 */
			regs[0] = (regs[0] & ~0xffU) |
			    vm_mtrr_maxphyaddr(regs[0] & 0xffU);
			/*
			 * Nested VMX currently backs EPT02 with an LA48 user vmspace.
			 * The VMX capability model bounds L2 physical addresses to that
			 * root, so L1 must see the same limit in MAXPHYADDR.  Otherwise
			 * an L1 can legitimately place a VMCS12 or L2 page beyond the
			 * region the nested pmap can represent.
			 */
			error = vm_get_capability(vcpu, VM_CAP_NESTED_VMX,
			    &nested_vmx);
			if (error == 0 && nested_vmx != 0)
				regs[0] = (regs[0] & ~0xffU) |
				    MIN(regs[0] & 0xffU, NESTED_LA48_GPA_WIDTH);
			/* NPT02 has the same guest-physical root limit as EPT02. */
			error = vm_get_capability(vcpu, VM_CAP_NESTED_SVM,
			    &nested_svm);
			if (error == 0 && nested_svm != 0)
				regs[0] = (regs[0] & ~0xffU) |
				    MIN(regs[0] & 0xffU, NESTED_LA48_GPA_WIDTH);
			if (vmm_is_svm()) {
				/*
				 * As on Intel (0000_0007:0, EDX), mask out
				 * unsupported or unsafe AMD extended features
				 * (8000_0008 EBX).
				 */
				regs[1] &= (AMDFEID_CLZERO | AMDFEID_IRPERF |
				    AMDFEID_XSAVEERPTR);

				vm_get_topology(vm, &sockets, &cores, &threads,
				    &maxcpus);
				/*
				 * Here, width is ApicIdCoreIdSize, present on
				 * at least Family 15h and newer.  It
				 * represents the "number of bits in the
				 * initial apicid that indicate thread id
				 * within a package."
				 *
				 * Our topo_probe_amd() uses it for
				 * pkg_id_shift and other OSes may rely on it.
				 */
				width = MIN(0xF, log2(threads * cores));
				logical_cpus = MIN(0xFF, threads * cores - 1);
				regs[2] = (width << AMDID_COREID_SIZE_SHIFT) | logical_cpus;
			}
			break;

		case 0x8000000a:
			/*
			 * Expose only SVM facilities implemented by this VMM.  In
			 * particular, AVIC and virtual GIF cannot be passed to L1.
			 */
			if (vmm_is_svm()) {
				error = vm_get_capability(vcpu, VM_CAP_NESTED_SVM,
				    &nested_svm);
				if (error == 0 && nested_svm != 0) {
					host_cpuid(func, param, regs);
					regs[3] &= NESTED_SVM_CPUID_NPT |
					    NESTED_SVM_CPUID_LBRV |
					    NESTED_SVM_CPUID_NRIPS;
				} else {
					regs[0] = 0;
					regs[1] = 0;
					regs[2] = 0;
					regs[3] = 0;
				}
			} else {
				host_cpuid(func, param, regs);
			}
			break;

		case CPUID_8000_0001:
			host_cpuid(func, param, regs);

			/* Keep the SVM bit consistent with the optional backend. */
			error = vm_get_capability(vcpu, VM_CAP_NESTED_SVM,
			    &nested_svm);
			if (error != 0 || nested_svm == 0)
				regs[2] &= ~AMDID2_SVM;

			/*
			 * Don't advertise extended performance counter MSRs
			 * to the guest.
			 */
			regs[2] &= ~AMDID2_PCXC;
			regs[2] &= ~AMDID2_PNXC;
			regs[2] &= ~AMDID2_PTSCEL2I;

			/*
			 * Don't advertise Instruction Based Sampling feature.
			 */
			regs[2] &= ~AMDID2_IBS;

			/* NodeID MSR not available */
			regs[2] &= ~AMDID2_NODE_ID;

			/* Don't advertise the OS visible workaround feature */
			regs[2] &= ~AMDID2_OSVW;

			/* Hide mwaitx/monitorx capability from the guest */
			regs[2] &= ~AMDID2_MWAITX;

			/* Advertise RDTSCP if it is enabled. */
			error = vm_get_capability(vcpu,
			    VM_CAP_RDTSCP, &enable_rdtscp);
			if (error == 0 && enable_rdtscp)
				regs[3] |= AMDID_RDTSCP;
			else
				regs[3] &= ~AMDID_RDTSCP;
			break;

		case CPUID_8000_0007:
			/*
			 * AMD uses this leaf to advertise the processor's
			 * power monitoring and RAS capabilities. These
			 * features are hardware-specific and exposing
			 * them to a guest doesn't make a lot of sense.
			 *
			 * Intel uses this leaf only to advertise the
			 * "Invariant TSC" feature with all other bits
			 * being reserved (set to zero).
			 */
			regs[0] = 0;
			regs[1] = 0;
			regs[2] = 0;
			regs[3] = 0;

			/*
			 * "Invariant TSC" can be advertised to the guest if:
			 * - host TSC frequency is invariant
			 * - host TSCs are synchronized across physical cpus
			 *
			 * XXX This still falls short because the vcpu
			 * can observe the TSC moving backwards as it
			 * migrates across physical cpus. But at least
			 * it should discourage the guest from using the
			 * TSC to keep track of time.
			 */
			if (tsc_is_invariant && smp_tsc)
				regs[3] |= AMDPM_TSC_INVARIANT;
			break;

		case CPUID_8000_001D:
			/* AMD Cache topology, like 0000_0004 for Intel. */
			if (!vmm_is_svm())
				goto default_leaf;

			/*
			 * Similar to Intel, generate a fictitious cache
			 * topology for the guest with L3 shared by the
			 * package, and L1 and L2 local to a core.
			 */
			vm_get_topology(vm, &sockets, &cores, &threads,
			    &maxcpus);
			switch (param) {
			case 0:
				logical_cpus = threads;
				level = 1;
				func = 1;	/* data cache */
				break;
			case 1:
				logical_cpus = threads;
				level = 2;
				func = 3;	/* unified cache */
				break;
			case 2:
				logical_cpus = threads * cores;
				level = 3;
				func = 3;	/* unified cache */
				break;
			default:
				logical_cpus = sockets * threads * cores;
				level = 0;
				func = 0;
				break;
			}

			logical_cpus = MIN(0xfff, logical_cpus - 1);
			regs[0] = (logical_cpus << 14) | (1 << 8) |
			    (level << 5) | func;
			regs[1] = (func > 0) ? (CACHE_LINE_SIZE - 1) : 0;

			/*
			 * ecx: Number of cache ways for non-fully
			 * associative cache, minus 1.  Reported value
			 * of zero means there is one way.
			 */
			regs[2] = 0;

			regs[3] = 0;
			break;

		case CPUID_8000_001E:
			/*
			 * AMD Family 16h+ and Hygon Family 18h additional
			 * identifiers.
			 */
			if (!vmm_is_svm() || CPUID_TO_FAMILY(cpu_id) < 0x16)
				goto default_leaf;

			vm_get_topology(vm, &sockets, &cores, &threads,
			    &maxcpus);
			regs[0] = vcpu_id;
			threads = MIN(0xFF, threads - 1);
			regs[1] = (threads << 8) |
			    (vcpu_id >> log2(threads + 1));
			/*
			 * XXX Bhyve topology cannot yet represent >1 node per
			 * processor.
			 */
			regs[2] = 0;
			regs[3] = 0;
			break;

		case CPUID_8000_0022:
			/*
			 * AMD uses this leaf to advertise performance
			 * counters and PerfMonV2. vmm implements neither.
			 */
			regs[0] = 0;
			regs[1] = 0;
			regs[2] = 0;
			regs[3] = 0;
			break;

		case CPUID_0000_0001:
			host_cpuid(1, 0, regs);

			if (baseline)
				x2apic_state = X2APIC_DISABLED;
			else {
				error = vm_get_x2apic_state(vcpu, &x2apic_state);
				if (error) {
					panic("x86_emulate_cpuid: error %d "
					    "fetching x2apic state", error);
				}
			}

			/*
			 * Override the APIC ID only in ebx
			 */
			regs[1] &= ~(CPUID_LOCAL_APIC_ID);
			regs[1] |= (vcpu_id << CPUID_0000_0001_APICID_SHIFT);

			/*
			 * VMX is exposed only through the explicit backend
			 * capability.  The Intel backend additionally requires
			 * the boot-time host policy and its complete nested
			 * implementation predicate; AMD reports this capability
			 * unsupported.
			 */
			error = vm_get_capability(vcpu, VM_CAP_NESTED_VMX,
			    &nested_vmx);
			if (error != 0 || nested_vmx == 0)
				regs[2] &= ~CPUID2_VMX;

			/*
			 * Don't expose SpeedStep, TME or SMX capability.
			 * Advertise x2APIC capability and Hypervisor guest.
			 */
			regs[2] &= ~(CPUID2_EST | CPUID2_TM2);
			regs[2] &= ~(CPUID2_SMX);

			regs[2] |= CPUID2_HV;

			if (x2apic_state != X2APIC_DISABLED)
				regs[2] |= CPUID2_X2APIC;
			else
				regs[2] &= ~CPUID2_X2APIC;

			/*
			 * Only advertise CPUID2_XSAVE in the guest if
			 * the host is using XSAVE.
			 */
			if (!(regs[2] & CPUID2_OSXSAVE))
				regs[2] &= ~CPUID2_XSAVE;

			/*
			 * If CPUID2_XSAVE is being advertised and the
			 * guest has set CR4_XSAVE, set
			 * CPUID2_OSXSAVE.
			 */
			regs[2] &= ~CPUID2_OSXSAVE;
			if (!baseline && (regs[2] & CPUID2_XSAVE)) {
				if (guest_cr4 != NULL)
					cr4 = *guest_cr4;
				else {
					error = vm_get_register(vcpu,
					    VM_REG_GUEST_CR4, &cr4);
					if (error)
						panic("x86_emulate_cpuid: error %d "
						    "fetching %%cr4", error);
				}
				if (cr4 & CR4_XSAVE)
					regs[2] |= CPUID2_OSXSAVE;
			}

			/*
			 * Hide monitor/mwait until we know how to deal with
			 * these instructions.
			 */
			regs[2] &= ~CPUID2_MON;

                        /*
			 * Hide the performance and debug features.
			 */
			regs[2] &= ~CPUID2_PDCM;

			/*
			 * No TSC deadline support in the APIC yet
			 */
			regs[2] &= ~CPUID2_TSCDLT;

			/*
			 * Hide thermal monitoring
			 */
			regs[3] &= ~(CPUID_ACPI | CPUID_TM);

			/*
			 * Hide the debug store capability.
			 */
			regs[3] &= ~CPUID_DS;

			/*
			 * Advertise the Machine Check and MTRR capability.
			 *
			 * Some guest OSes (e.g. Windows) will not boot if
			 * these features are absent.
			 */
			regs[3] |= (CPUID_MCA | CPUID_MCE | CPUID_MTRR);

			vm_get_topology(vm, &sockets, &cores, &threads,
			    &maxcpus);
			logical_cpus = threads * cores;
			regs[1] &= ~CPUID_HTT_CORES;
			regs[1] |= (logical_cpus & 0xff) << 16;
			regs[3] |= CPUID_HTT;
			break;

		case CPUID_0000_0004:
			host_cpuid(func, param, regs);

			if (regs[0] || regs[1] || regs[2] || regs[3]) {
				vm_get_topology(vm, &sockets, &cores, &threads,
				    &maxcpus);
				regs[0] &= 0x3ff;
				regs[0] |= (cores - 1) << 26;
				/*
				 * Cache topology:
				 * - L1 and L2 are shared only by the logical
				 *   processors in a single core.
				 * - L3 and above are shared by all logical
				 *   processors in the package.
				 */
				logical_cpus = threads;
				level = (regs[0] >> 5) & 0x7;
				if (level >= 3)
					logical_cpus *= cores;
				regs[0] |= (logical_cpus - 1) << 14;
			}
			break;

		case CPUID_0000_0007:
			regs[0] = 0;
			regs[1] = 0;
			regs[2] = 0;
			regs[3] = 0;

			/* leaf 0 */
			if (param == 0) {
				host_cpuid(func, param, regs);

				/* Only leaf 0 is supported */
				regs[0] = 0;

				/*
				 * Expose known-safe features.
				 */
				regs[1] &= CPUID_STDEXT_FSGSBASE |
				    CPUID_STDEXT_BMI1 | CPUID_STDEXT_HLE |
				    CPUID_STDEXT_AVX2 | CPUID_STDEXT_SMEP |
				    CPUID_STDEXT_BMI2 |
				    CPUID_STDEXT_ERMS | CPUID_STDEXT_RTM |
				    CPUID_STDEXT_AVX512F |
				    CPUID_STDEXT_AVX512DQ |
				    CPUID_STDEXT_RDSEED |
				    CPUID_STDEXT_SMAP |
				    CPUID_STDEXT_AVX512PF |
				    CPUID_STDEXT_AVX512ER |
				    CPUID_STDEXT_AVX512CD | CPUID_STDEXT_SHA |
				    CPUID_STDEXT_AVX512BW |
				    CPUID_STDEXT_AVX512VL |
				    CPUID_STDEXT_AVX512IFMA;
				regs[2] = x86_cpuid_guest_stdext2(regs[2]);
				regs[3] &= CPUID_STDEXT3_MD_CLEAR |
				    CPUID_STDEXT3_AVX5124VNNIW |
				    CPUID_STDEXT3_AVX5124FMAPS |
				    CPUID_STDEXT3_AVX512VP2INTERSECT;

				/* Advertise RDPID if it is enabled. */
				error = vm_get_capability(vcpu, VM_CAP_RDPID,
				    &enable_rdpid);
				if (error == 0 && enable_rdpid)
					regs[2] |= CPUID_STDEXT2_RDPID;

				/* Advertise INVPCID if it is enabled. */
				error = vm_get_capability(vcpu,
				    VM_CAP_ENABLE_INVPCID, &enable_invpcid);
				if (error == 0 && enable_invpcid)
					regs[1] |= CPUID_STDEXT_INVPCID;
			}
			break;

		case CPUID_0000_0006:
			regs[0] = CPUTPM1_ARAT;
			regs[1] = 0;
			regs[2] = 0;
			regs[3] = 0;
			break;

		case CPUID_0000_000A:
			/*
			 * Handle the access, but report 0 for
			 * all options
			 */
			regs[0] = 0;
			regs[1] = 0;
			regs[2] = 0;
			regs[3] = 0;
			break;

		case CPUID_0000_000B:
		case CPUID_0000_001F:
			/*
			 * Intel processor topology enumeration.  Leaf 1Fh
			 * is the V2 form of leaf 0Bh and uses the same
			 * encoding for the SMT and core levels.  Newer
			 * guests prefer leaf 1Fh when the basic CPUID range
			 * contains it, so both leaves must describe the
			 * virtual topology rather than the host.
			 */
			if (vmm_is_intel()) {
				vm_get_topology(vm, &sockets, &cores, &threads,
				    &maxcpus);
				error = x86_cpuid_topology(func, param, cores,
				    threads, vcpu_id, cpuid_leaf_b, regs);
				KASSERT(error == 0,
				    ("invalid virtual CPUID topology: %d",
				    error));
			} else {
				regs[0] = 0;
				regs[1] = 0;
				regs[2] = 0;
				regs[3] = 0;
			}
			break;

		case CPUID_0000_000D:
			limits = vmm_get_xsave_limits();
			if (!limits->xsave_enabled) {
				regs[0] = 0;
				regs[1] = 0;
				regs[2] = 0;
				regs[3] = 0;
				break;
			}

			/*
			 * Executed live: subleaf 0 EBX reports the save area
			 * size for the XCR0 the guest has loaded, which is
			 * the same on every host CPU.
			 */
			cpuid_count(func, param, regs);
			switch (param) {
			case 0:
				/*
				 * Only permit the guest to use bits
				 * that are active in the host in
				 * %xcr0.  Also, claim that the
				 * maximum save area size is
				 * equivalent to the host's current
				 * save area size.  A compatibility
				 * query is not a guest CPUID
				 * execution, so canonicalize EBX to
				 * the maximum instead of exposing
				 * whichever XCR0 happened to be active
				 * on the calling thread.
				 */
				regs[0] &= limits->xcr0_allowed;
				regs[2] = limits->xsave_max_size;
				regs[3] &= (limits->xcr0_allowed >> 32);
				if (baseline)
					regs[1] = limits->xsave_max_size;
				break;
			case 1:
				/* Only permit XSAVEOPT. */
				regs[0] &= CPUID_EXTSTATE_XSAVEOPT;
				regs[1] = 0;
				regs[2] = 0;
				regs[3] = 0;
				break;
			default:
				/*
				 * If the leaf is for a permitted feature,
				 * pass through as-is, otherwise return
				 * all zeroes.
				 */
				if (!(limits->xcr0_allowed & (1ul << param))) {
					regs[0] = 0;
					regs[1] = 0;
					regs[2] = 0;
					regs[3] = 0;
				}
				break;
			}
			break;

		case CPUID_0000_000F:
		case CPUID_0000_0010:
			/*
			 * Do not report any Resource Director Technology
			 * capabilities.  Exposing control of cache or memory
			 * controller resource partitioning to the guest is not
			 * at all sensible.
			 *
			 * This is already hidden at a high level by masking of
			 * leaf 0x7.  Even still, a guest may look here for
			 * detailed capability information.
			 */
			regs[0] = 0;
			regs[1] = 0;
			regs[2] = 0;
			regs[3] = 0;
			break;

		case CPUID_0000_0015:
			/*
			 * Don't report CPU TSC/Crystal ratio and clock
			 * values since guests may use these to derive the
			 * local APIC frequency..
			 */
			regs[0] = 0;
			regs[1] = 0;
			regs[2] = 0;
			regs[3] = 0;
			break;

		case CPUID_VM_SIGNATURE:
			if (pvclock) {
				/*
				 * KVM occupies the base leaf; %eax is the
				 * highest leaf in the KVM block (its feature
				 * leaf at 0x40000001).
				 */
				regs[0] = VPVCLOCK_CPUID_KVM_FEATURES;
				bcopy(kvm_id, &regs[1], 4);
				bcopy(kvm_id + 4, &regs[2], 4);
				bcopy(kvm_id + 8, &regs[3], 4);
			} else {
				regs[0] = CPUID_BHYVE_FEATURES;
				bcopy(bhyve_id, &regs[1], 4);
				bcopy(bhyve_id + 4, &regs[2], 4);
				bcopy(bhyve_id + 8, &regs[3], 4);
			}
			break;

		case CPUID_BHYVE_FEATURES:
			if (pvclock) {
				/* KVM feature leaf (0x40000001). */
				regs[0] = vpvclock_kvm_features();
				regs[1] = 0;
				regs[2] = 0;
				regs[3] = 0;
			} else {
				regs[0] = CPUID_BHYVE_FEAT_EXT_DEST_ID;
				regs[1] = BHYVE_HYPERTRACE_SIGNATURE;
				regs[2] = BHYVE_HYPERTRACE_VERSION;
				regs[3] = hypercalls_enabled != 0;
			}
			break;

		case CPUID_BHYVE_SIGNATURE_ALT:
			/*
			 * Preserved bhyve signature at the secondary block;
			 * only reachable when the KVM interface is advertised
			 * (otherwise clamped away by 'vm_high').
			 */
			regs[0] = CPUID_BHYVE_FEATURES_ALT;
			bcopy(bhyve_id, &regs[1], 4);
			bcopy(bhyve_id + 4, &regs[2], 4);
			bcopy(bhyve_id + 8, &regs[3], 4);
			break;

		case CPUID_BHYVE_FEATURES_ALT:
			regs[0] = CPUID_BHYVE_FEAT_EXT_DEST_ID;
			regs[1] = BHYVE_HYPERTRACE_SIGNATURE;
			regs[2] = BHYVE_HYPERTRACE_VERSION;
			regs[3] = hypercalls_enabled != 0;
			break;

		default:
default_leaf:
			/*
			 * An unhandled leaf inside the hypervisor CPUID range
			 * (e.g. a gap between the KVM and bhyve blocks) reports
			 * zeros rather than leaking host CPUID data.  So does a
			 * leaf describing the executing host logical CPU
			 * (x86_cpuid_leaf_host_cpu_local()): its value would
			 * follow host scheduling, not the VM configuration.
			 */
			if ((func >= CPUID_VM_SIGNATURE && func <= vm_high) ||
			    x86_cpuid_leaf_host_cpu_local(func)) {
				regs[0] = 0;
				regs[1] = 0;
				regs[2] = 0;
				regs[3] = 0;
				break;
			}

			/*
			 * The leaf value has already been clamped so
			 * simply pass this through, keeping count of
			 * how many unhandled leaf values have been seen.
			 * A compatibility-baseline query is introspection,
			 * not a guest CPUID execution, and must not perturb
			 * that operational counter.
			 */
			if (!baseline)
				atomic_add_long(&bhyve_xcpuids, 1);
			host_cpuid(func, param, regs);
			break;
	}
	if (nested_svm_l2)
		svm_nested_l2_cpuid_filter(func, regs);

	/*
	 * CPUID clears the upper 32-bits of the long-mode registers.
	 */
	*rax = regs[0];
	*rbx = regs[1];
	*rcx = regs[2];
	*rdx = regs[3];

	return (1);
}

int
x86_emulate_cpuid(struct vcpu *vcpu, uint64_t *rax, uint64_t *rbx,
    uint64_t *rcx, uint64_t *rdx)
{

	return (x86_emulate_cpuid_impl(vcpu, rax, rbx, rcx, rdx, false,
	    NULL, false));
}

int
x86_emulate_cpuid_nested_svm_l2(struct vcpu *vcpu, uint64_t guest_cr4,
    uint64_t *rax, uint64_t *rbx, uint64_t *rcx, uint64_t *rdx)
{

	return (x86_emulate_cpuid_impl(vcpu, rax, rbx, rcx, rdx, false,
	    &guest_cr4, true));
}

/*
 * CPUID for a caller that has read the guest's %cr4 itself and handled a
 * failure to read it; the emulation then reads no guest register.
 */
int
x86_emulate_cpuid_with_cr4(struct vcpu *vcpu, uint64_t guest_cr4,
    uint64_t *rax, uint64_t *rbx, uint64_t *rcx, uint64_t *rdx)
{

	return (x86_emulate_cpuid_impl(vcpu, rax, rbx, rcx, rdx, false,
	    &guest_cr4, false));
}

int
x86_emulate_cpuid_baseline(struct vcpu *vcpu, uint64_t *rax, uint64_t *rbx,
    uint64_t *rcx, uint64_t *rdx)
{

	return (x86_emulate_cpuid_impl(vcpu, rax, rbx, rcx, rdx, true,
	    NULL, false));
}

bool
vm_cpuid_capability(struct vcpu *vcpu, enum vm_cpuid_capability cap)
{
	bool rv;

	KASSERT(cap > 0 && cap < VCC_LAST, ("%s: invalid vm_cpu_capability %d",
	    __func__, cap));

	/*
	 * Simply passthrough the capabilities of the host cpu for now.
	 */
	rv = false;
	switch (cap) {
	case VCC_NO_EXECUTE:
		if (amd_feature & AMDID_NX)
			rv = true;
		break;
	case VCC_FFXSR:
		if (amd_feature & AMDID_FFXSR)
			rv = true;
		break;
	case VCC_TCE:
		if (amd_feature2 & AMDID2_TCE)
			rv = true;
		break;
	default:
		panic("%s: unknown vm_cpu_capability %d", __func__, cap);
	}
	return (rv);
}
