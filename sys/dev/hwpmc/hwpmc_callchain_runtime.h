/* SPDX-License-Identifier: BSD-2-Clause */
/* Private hwpmc callchain capture implementation. */
static void
pmc_capture_user_callchain(int cpu, int ring, struct trapframe *tf)
{
	struct pmc *pm;
	struct pmc_sample *ps;
	struct pmc_samplebuffer *psb;
	struct thread *td;
	uintptr_t *scratch;
	uint64_t considx, prodidx;
	int nsamples, prefix, nrecords, pass, iter;
	int start_ticks __diagused;

	psb = pmc_pcpu[cpu]->pc_sb[ring];
	td = curthread;
	nrecords = INT_MAX;
	pass = 0;
	start_ticks = ticks;

	/* The user walk may fault while hardclock retires and reuses its slot. */
	scratch = malloc(pmc_callchaindepth * sizeof(*scratch), M_PMC, M_NOWAIT);
	if (scratch == NULL) {
		/* Let the normal timeout account for an uncompleted sample. */
		DPCPU_SET(pmc_sampled, 1);
		return;
	}

	KASSERT(ring == PMC_UR || (td->td_pflags & TDP_CALLCHAIN) != 0,
	    ("[pmc,%d] Retrieving callchain for thread that doesn't want it",
	    __LINE__));
restart:
	if (ring == PMC_UR)
		nrecords = atomic_readandclear_32(&td->td_pmcpend);

	for (iter = 0, considx = psb->ps_considx, prodidx = psb->ps_prodidx;
	    considx < prodidx && iter < pmc_nsamples; considx++, iter++) {
		/* Only this CPU consumes the ring; exclude hardclock during checks. */
		spinlock_enter();
		if (considx - psb->ps_considx >= psb->ps_prodidx - psb->ps_considx) {
			spinlock_exit();
			continue;
		}
		ps = PMC_CONS_SAMPLE_OFF(psb, considx);
		if (ps->ps_td != td ||
		    ps->ps_nsamples != PMC_USER_CALLCHAIN_PENDING ||
		    ps->ps_pmc->pm_state != PMC_STATE_RUNNING) {
			spinlock_exit();
			continue;
		}
		KASSERT(ps->ps_cpu == cpu,
		    ("[pmc,%d] cpu mismatch ps_cpu=%d pcpu=%d", __LINE__,
		    ps->ps_cpu, PCPU_GET(cpuid)));
		KASSERT(ps->ps_pmc->pm_flags & PMC_F_CALLCHAIN,
		    ("[pmc,%d] Retrieving callchain for PMC that doesn't want it",
		    __LINE__));
		prefix = ps->ps_nsamples_actual;
		spinlock_exit();

		if (ring == PMC_UR)
			counter_u64_add(pmc_stats.pm_merges, 1);
		nsamples = 0;
		if (__predict_true(prefix < pmc_callchaindepth - 1))
			nsamples = pmc_save_user_callchain(scratch,
			    pmc_callchaindepth - prefix - 1, tf);

		/* The ring sequence, not its reused slot address, identifies it. */
		spinlock_enter();
		if (considx - psb->ps_considx < psb->ps_prodidx - psb->ps_considx &&
		    ps->ps_nsamples == PMC_USER_CALLCHAIN_PENDING) {
			pm = ps->ps_pmc;
			KASSERT(counter_u64_fetch(pm->pm_runcount) > 0,
			    ("[pmc,%d] runcount %ju", __LINE__,
			    (uintmax_t)counter_u64_fetch(pm->pm_runcount)));
			memcpy(ps->ps_pc + prefix, scratch, nsamples * sizeof(*scratch));
			ps->ps_nsamples = prefix + nsamples;
			if (ps->ps_nsamples == 0)
				counter_u64_add(pm->pm_runcount, -1);
		}
		spinlock_exit();
		if (nrecords-- == 1)
			break;
	}
	if (__predict_false(ring == PMC_UR && td->td_pmcpend)) {
		if (pass == 0) {
			pass = 1;
			goto restart;
		}
		/* only collect samples for this part once */
		td->td_pmcpend = 0;
	}

#ifdef INVARIANTS
	if ((ticks - start_ticks) > hz)
		log(LOG_ERR, "%s took %d ticks\n", __func__, (ticks - start_ticks));
#endif
	free(scratch, M_PMC);
	/* mark CPU as needing processing */
	DPCPU_SET(pmc_sampled, 1);
}
