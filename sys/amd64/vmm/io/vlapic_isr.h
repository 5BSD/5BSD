/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 */

#ifndef _VLAPIC_ISR_H_
#define	_VLAPIC_ISR_H_

/*
 * The in-service vectors of a local APIC as the stack of nested interrupts
 * that vlapic.c keeps in 'isrvec_stk': entry 0 is 0, entries 1 to 'top' are
 * the in-service vectors from the lowest priority class to the highest.  A
 * local APIC accepts an interrupt only above the class of the ones in
 * service, so no two in-service vectors share a class.
 *
 * Without virtual interrupt delivery vlapic.c pushes and pops the stack as it
 * accepts and ends interrupts.  With it the processor sets and clears the ISR
 * bits in the virtual-APIC page and the stack is not kept, so a snapshot
 * builds it from the ISR.  Both functions are pure, so that the snapshot
 * record can be tested without a vCPU.
 */

#define	VLAPIC_ISR_BIT(isrptr, vector)					\
	(((isrptr)[((vector) / 32) * 4] >> ((vector) % 32)) & 1)

/*
 * Fills stk[0 .. size - 1] from the ISR of 'lapic'.  Returns the index of the
 * top entry, or -1 if the vectors do not fit.
 */
static __inline int
vlapic_isr_stack_build(const struct LAPIC *lapic, uint8_t *stk, int size)
{
	const uint32_t *isrptr;
	int i, top, vector;

	for (i = 0; i < size; i++)
		stk[i] = 0;
	isrptr = &lapic->isr0;
	top = 0;
	for (vector = 0; vector < 256; vector++) {
		if (VLAPIC_ISR_BIT(isrptr, vector) == 0)
			continue;
		if (++top >= size)
			return (-1);
		stk[top] = (uint8_t)vector;
	}
	return (top);
}

/* Whether stk[0 .. top] is the stack that the ISR of 'lapic' implies. */
static __inline bool
vlapic_isr_stack_valid(const struct LAPIC *lapic, const uint8_t *stk,
    int top, int size)
{
	const uint32_t *isrptr;
	int i, lastprio, vector;

	if (top < 0 || top >= size || stk[0] != 0)
		return (false);

	lastprio = -1;
	for (i = 1; i <= top; i++) {
		if ((stk[i] >> 4) <= lastprio)
			return (false);
		lastprio = stk[i] >> 4;
	}

	isrptr = &lapic->isr0;
	i = 1;
	for (vector = 0; vector < 256; vector++) {
		if (VLAPIC_ISR_BIT(isrptr, vector) == 0)
			continue;
		if (i > top || stk[i] != vector)
			return (false);
		i++;
	}
	return (i == top + 1);
}

#endif /* !_VLAPIC_ISR_H_ */
