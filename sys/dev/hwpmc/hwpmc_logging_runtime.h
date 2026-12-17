/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2005-2007 Joseph Koshy
 * Copyright (c) 2007 The FreeBSD Foundation
 * Copyright (c) 2018 Matthew Macy
 * All rights reserved.
 *
 * Portions of this software were developed by A. Joseph Koshy under
 * sponsorship from the FreeBSD Foundation and Google, Inc.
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
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 *
 */

/*
 * Logging code for hwpmc(4)
 */

/* Private logger shutdown path, also compiled by the inert lifecycle test. */
#ifndef _DEV_HWPMC_LOGGING_RUNTIME_H_
#define _DEV_HWPMC_LOGGING_RUNTIME_H_
/* An opted-in stream cannot be mistaken for complete before publication. */
static inline uint32_t
pmclog_initial_header(uint32_t header, int flags)
{
	return ((flags & PMC_LOG_F_UNCOMMITTED) != 0 ?
	    PMCLOG_HEADER_UNCOMMITTED(header) : header);
}

static uint32_t *
pmclog_reserve(struct pmc_owner *po, int length, bool terminal)
{
	uintptr_t newptr, oldptr __diagused;
	struct pmclog_buffer *plb, **pplb;

	PMCDBG2(LOG,ALL,1, "po=%p len=%d", po, length);

	KASSERT(length % sizeof(uint32_t) == 0,
	    ("[pmclog,%d] length not a multiple of word size", __LINE__));

	/* No more data when shutdown in progress. */
	if ((po->po_flags & PMC_PO_SHUTDOWN) != 0 && !terminal)
		return (NULL);

	pplb = &po->po_curbuf[curcpu];
	if (*pplb == NULL && pmclog_get_buffer(po) != 0)
		goto fail;

	KASSERT(*pplb != NULL,
	    ("[pmclog,%d] po=%p no current buffer", __LINE__, po));

	plb = *pplb;
	KASSERT(plb->plb_ptr >= plb->plb_base &&
	    plb->plb_ptr <= plb->plb_fence,
	    ("[pmclog,%d] po=%p buffer invariants: ptr=%p base=%p fence=%p",
		__LINE__, po, plb->plb_ptr, plb->plb_base,
		plb->plb_fence));

	oldptr = (uintptr_t) plb->plb_ptr;
	newptr = oldptr + length;

	KASSERT(oldptr != (uintptr_t) NULL,
	    ("[pmclog,%d] po=%p Null log buffer pointer", __LINE__, po));

	/*
	 * If we have space in the current buffer, return a pointer to
	 * available space with the PO structure locked.
	 */
	if (newptr <= (uintptr_t) plb->plb_fence) {
		plb->plb_ptr = (char *) newptr;
		goto done;
	}

	/*
	 * Otherwise, schedule the current buffer for output and get a
	 * fresh buffer.
	 */
	pmclog_schedule_io(po, 0);

	if (pmclog_get_buffer(po) != 0)
		goto fail;

	plb = *pplb;
	KASSERT(plb != NULL,
	    ("[pmclog,%d] po=%p no current buffer", __LINE__, po));

	KASSERT(plb->plb_ptr != NULL,
	    ("[pmclog,%d] null return from pmc_get_log_buffer", __LINE__));

	KASSERT(plb->plb_ptr == plb->plb_base &&
	    plb->plb_ptr <= plb->plb_fence,
	    ("[pmclog,%d] po=%p buffer invariants: ptr=%p base=%p fence=%p",
		__LINE__, po, plb->plb_ptr, plb->plb_base,
		plb->plb_fence));

	oldptr = (uintptr_t) plb->plb_ptr;
	plb->plb_ptr += length;

 done:
	return ((uint32_t *) oldptr);
 fail:
	return (NULL);
}

static void
pmclog_stop_kthread(struct pmc_owner *po, bool drain)
{

	mtx_lock(&pmc_kthread_mtx);
	/* Explicit deconfiguration drains a closed log; owner exit cancels it. */
	if (!drain || (po->po_flags & PMC_PO_SHUTDOWN) == 0) {
		po->po_flags &= ~PMC_PO_OWNS_LOGFILE;
		if (po->po_kthread != NULL) {
			PROC_LOCK(po->po_kthread);
			kern_psignal(po->po_kthread, SIGHUP);
			PROC_UNLOCK(po->po_kthread);
		}
	}
	wakeup_one(po);
	while (po->po_kthread)
		msleep(po->po_kthread, &pmc_kthread_mtx, PPAUSE, "pmckstp", 0);
	po->po_flags &= ~PMC_PO_OWNS_LOGFILE;
	mtx_unlock(&pmc_kthread_mtx);
}

int
pmclog_close(struct pmc_owner *po)
{

	PMCDBG1(LOG,CLO,1, "po=%p", po);

	/* Required summaries and loss markers follow PMC release. */
	if ((po->po_flags & PMC_PO_SAMPLE_STATS) != 0 &&
	    !LIST_EMPTY(&po->po_pmcs))
		return (EBUSY);
	mtx_lock(&pmc_kthread_mtx);
	if ((po->po_flags & PMC_PO_SHUTDOWN) != 0) {
		mtx_unlock(&pmc_kthread_mtx);
		return (0);
	}
	/*
	 * Initiate shutdown: no new data queued,
	 * thread will close file on last block.
	 */
	po->po_flags |= PMC_PO_SHUTDOWN;
	/* give time for all to see */
	DELAY(50);

	/*
	 * Queue every CPU's existing records before the terminal marker.
	 * The writer holds this mutex when checking shutdown, so it cannot
	 * mistake the temporary empty queue for the end of the stream.
	 */
	pmclog_schedule_all(po);
	/* A required record failed: leave the stream visibly incomplete. */
	if (po->po_error == 0)
		pmclog_process_closelog(po);
	wakeup_one(po);

	mtx_unlock(&pmc_kthread_mtx);

	return (0);
}

/* Fixed-size dynamic allocation payload, after the common log header. */
static inline void
pmclog_write_dynamic(uint32_t *payload, uint32_t id, uint32_t event,
    uint32_t flags, const char *name)
{
	payload[0] = id;
	payload[1] = event;
	payload[2] = flags;
	payload[3] = 0;
	if (name != NULL)
		memcpy(&payload[4], name, PMC_NAME_MAX);
	else
		memset(&payload[4], 0, PMC_NAME_MAX);
}

#endif

/* Record writers here run in process context, never in an NMI. */
static void
pmclog_record_failure(struct pmc_owner *po, int error)
{
	mtx_lock(&pmc_kthread_mtx);
	if (po->po_error == 0)
		po->po_error = error;
	mtx_unlock(&pmc_kthread_mtx);
}

/* Final summary is emitted after this PMC is off hardware and queues drained. */
void
pmclog_process_sample_stats(struct pmc *pm, uint64_t throttles)
{
	struct pmc_owner *po;
	int error;

	po = pm->pm_owner;
	if (po == NULL || (po->po_flags & (PMC_PO_OWNS_LOGFILE |
	    PMC_PO_SAMPLE_STATS)) != (PMC_PO_OWNS_LOGFILE | PMC_PO_SAMPLE_STATS))
		return;
	PMCLOG_RESERVE_WITH_ERROR(po, PMCLOG_TYPE_SAMPLE_STATS,
	    sizeof(struct pmclog_sample_stats));
	PMCLOG_EMIT32(pm->pm_id);
	PMCLOG_EMIT32(0);
	PMCLOG_EMIT64(throttles);
	PMCLOG_DESPATCH(po);
	return;
error:
	pmclog_record_failure(po, error);
}

void
pmclog_process_sample_gap(struct pmc_owner *po, uint32_t pmcid,
    uint32_t reasons)
{
	int error;

	PMCLOG_RESERVE_WITH_ERROR(po, PMCLOG_TYPE_SAMPLE_GAP,
	    sizeof(struct pmclog_sample_gap));
	PMCLOG_EMIT32(pmcid);
	PMCLOG_EMIT32(reasons);
	PMCLOG_DESPATCH(po);
	return;
error:
	pmclog_record_failure(po, error);
}

void
pmclog_process_dropnotify(struct pmc_owner *po)
{
	int error;

	PMCLOG_RESERVE_WITH_ERROR(po, PMCLOG_TYPE_DROPNOTIFY,
	    sizeof(struct pmclog_dropnotify));
	PMCLOG_DESPATCH(po);
	return;
error:
	pmclog_record_failure(po, error);
}
