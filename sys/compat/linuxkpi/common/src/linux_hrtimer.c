/*-
 * Copyright (c) 2017 Mark Johnston <markj@FreeBSD.org>
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice unmodified, this list of conditions, and the following
 *    disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/lock.h>
#include <sys/mutex.h>
#include <sys/time.h>

#include <machine/cpu.h>

#include <linux/hrtimer.h>

static void
hrtimer_call_handler(void *arg)
{
	struct hrtimer *hrtimer;
	enum hrtimer_restart ret;

	hrtimer = arg;
	ret = hrtimer->function(hrtimer);

	if (ret == HRTIMER_RESTART) {
		callout_schedule_sbt(&hrtimer->callout,
		    nstosbt(hrtimer->node.expires), nstosbt(hrtimer->precision), 0);
	} else {
		callout_deactivate(&hrtimer->callout);
	}
}

bool
linux_hrtimer_active(struct hrtimer *hrtimer)
{
	bool ret;

	mtx_lock(&hrtimer->mtx);
	ret = callout_active(&hrtimer->callout);
	mtx_unlock(&hrtimer->mtx);

	return (ret);
}

/*
 * Try to cancel active hrtimer.
 * Return 1 if timer was active and cancellation succeeded, 0 if timer was
 * inactive, or -1 if the timer is being serviced and can't be cancelled.
 */
int
linux_hrtimer_try_to_cancel(struct hrtimer *hrtimer)
{
	int ret;

	mtx_lock(&hrtimer->mtx);
	ret = callout_stop(&hrtimer->callout);
	mtx_unlock(&hrtimer->mtx);
	if (ret > 0) {
		return (1);
	} else if (ret < 0) {
		return (0);
	} else {
		return (-1);
	}
}

/*
 * Cancel active hrtimer.
 * Return 1 if timer was active and cancellation succeeded, or 0 otherwise.
 */
int
linux_hrtimer_cancel(struct hrtimer *hrtimer)
{

	return (callout_drain(&hrtimer->callout) > 0);
}

void
linux_hrtimer_init(struct hrtimer *hrtimer)
{

	memset(hrtimer, 0, sizeof(*hrtimer));
	mtx_init(&hrtimer->mtx, "hrtimer", NULL,
	    MTX_DEF | MTX_RECURSE | MTX_NOWITNESS);
	callout_init_mtx(&hrtimer->callout, &hrtimer->mtx, 0);
}

enum hrtimer_restart
linuxkpi_hrtimer_dummy_timeout(struct hrtimer *unused __unused)
{
	return (HRTIMER_NORESTART);
}

void
linuxkpi_hrtimer_setup(struct hrtimer *hrtimer,
    enum hrtimer_restart (*function)(struct hrtimer *))
{
	linux_hrtimer_init(hrtimer);
	if (function != NULL)
		hrtimer->function = function;
	else
		hrtimer->function = linuxkpi_hrtimer_dummy_timeout;
}

void
linux_hrtimer_set_expires(struct hrtimer *hrtimer, ktime_t time)
{
	hrtimer->node.expires = ktime_to_ns(time);
}

void
linux_hrtimer_start(struct hrtimer *hrtimer, ktime_t time)
{

	linux_hrtimer_start_range_ns(hrtimer, time, 0);
}

void
linux_hrtimer_start_range_ns(struct hrtimer *hrtimer, ktime_t time,
    int64_t nsec)
{

	mtx_lock(&hrtimer->mtx);
	hrtimer->precision = nsec;
	callout_reset_sbt(&hrtimer->callout, nstosbt(ktime_to_ns(time)),
	    nstosbt(nsec), hrtimer_call_handler, hrtimer, 0);
	mtx_unlock(&hrtimer->mtx);
}

/*
 * Move the timer's expiry forward by whole intervals until it lies after
 * the current time, arm the timer for the new expiry, and return the number
 * of intervals added (the overrun count): 1 for the usual call from the
 * handler, more when the handler ran late by more than one interval.
 *
 * A timer whose expiry is still in the future is not touched and the
 * result is 0.
 *
 * The expiry is the time the callout was last set for, which the callout
 * keeps (c_time, stable under the callout's mutex).  A timer that was
 * never started has expiry 0, the boot time, as a fresh Linux timer has.
 * The phase of a periodic timer is kept: the new expiry is the old one
 * plus a multiple of the interval, not the current time plus one interval.
 */
u64
linux_hrtimer_forward_now(struct hrtimer *hrtimer, ktime_t interval)
{
	sbintime_t expiry, now, step;
	u64 added;

	step = nstosbt(ktime_to_ns(interval));
	if (step <= 0)
		return (0);

	added = 0;
	mtx_lock(&hrtimer->mtx);
	now = sbinuptime();
	expiry = hrtimer->callout.c_time;
	if (expiry <= now) {
		added = (now - expiry) / step + 1;
		callout_reset_sbt(&hrtimer->callout, expiry + added * step,
		    nstosbt(hrtimer->precision), hrtimer_call_handler,
		    hrtimer, C_ABSOLUTE);
	}
	mtx_unlock(&hrtimer->mtx);
	return (added);
}
