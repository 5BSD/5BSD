/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Kory Heard
 *
 * Model tests for the in-service stack of the STRUCT_VLAPIC snapshot record
 * (sys/amd64/vmm/io/vlapic_isr.h).  With virtual interrupt delivery the
 * processor keeps the ISR and vlapic.c does not keep its stack, so a record
 * that copied the stack carried an empty one next to ISR bits and restore
 * refused it with EINVAL whenever a vCPU was frozen inside an interrupt
 * handler.  The record now builds the stack from the ISR.
 */

#include <sys/param.h>
#include <sys/types.h>

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include <atf-c.h>

#include <x86/apicreg.h>

#include "../../../../sys/amd64/vmm/io/vlapic_isr.h"

/* As ISRVEC_STK_SIZE in vlapic_priv.h: 16 priority classes and entry 0. */
#define	STK_SIZE	(16 + 1)

static void
isr_set(struct LAPIC *lapic, int vector)
{
	uint32_t *isrptr;

	isrptr = &lapic->isr0;
	isrptr[(vector / 32) * 4] |= UINT32_C(1) << (vector % 32);
}

ATF_TC_WITHOUT_HEAD(empty_isr);
ATF_TC_BODY(empty_isr, tc)
{
	struct LAPIC lapic;
	uint8_t stk[STK_SIZE];

	memset(&lapic, 0, sizeof(lapic));
	memset(stk, 0xff, sizeof(stk));
	ATF_REQUIRE_EQ(0, vlapic_isr_stack_build(&lapic, stk, STK_SIZE));
	ATF_REQUIRE_EQ(0, stk[0]);
	ATF_REQUIRE(vlapic_isr_stack_valid(&lapic, stk, 0, STK_SIZE));
}

/* Nested interrupts of three classes, in every ISR register used. */
ATF_TC_WITHOUT_HEAD(nested_round_trip);
ATF_TC_BODY(nested_round_trip, tc)
{
	static const int vectors[] = { 0x22, 0x31, 0x61, 0x9f, 0xef };
	struct LAPIC lapic;
	uint8_t stk[STK_SIZE];
	int i, top;

	memset(&lapic, 0, sizeof(lapic));
	for (i = 0; i < (int)nitems(vectors); i++)
		isr_set(&lapic, vectors[i]);
	top = vlapic_isr_stack_build(&lapic, stk, STK_SIZE);
	ATF_REQUIRE_EQ((int)nitems(vectors), top);
	ATF_REQUIRE_EQ(0, stk[0]);
	for (i = 0; i < (int)nitems(vectors); i++)
		ATF_REQUIRE_EQ(vectors[i], stk[i + 1]);
	ATF_REQUIRE(vlapic_isr_stack_valid(&lapic, stk, top, STK_SIZE));
}

/* One vector of each of the 16 classes fills the stack exactly. */
ATF_TC_WITHOUT_HEAD(all_classes);
ATF_TC_BODY(all_classes, tc)
{
	struct LAPIC lapic;
	uint8_t stk[STK_SIZE];
	int c, top;

	memset(&lapic, 0, sizeof(lapic));
	for (c = 0; c < 16; c++)
		isr_set(&lapic, c * 16 + 5);
	top = vlapic_isr_stack_build(&lapic, stk, STK_SIZE);
	ATF_REQUIRE_EQ(16, top);
	ATF_REQUIRE(vlapic_isr_stack_valid(&lapic, stk, top, STK_SIZE));
	/* A smaller stack cannot hold them. */
	ATF_REQUIRE_EQ(-1, vlapic_isr_stack_build(&lapic, stk, 8));
}

/* What the record carried before: ISR bits and the stack left empty. */
ATF_TC_WITHOUT_HEAD(empty_stack_with_isr_refused);
ATF_TC_BODY(empty_stack_with_isr_refused, tc)
{
	struct LAPIC lapic;
	uint8_t stk[STK_SIZE];

	memset(&lapic, 0, sizeof(lapic));
	memset(stk, 0, sizeof(stk));
	isr_set(&lapic, 0xef);
	ATF_REQUIRE(!vlapic_isr_stack_valid(&lapic, stk, 0, STK_SIZE));
	ATF_REQUIRE_EQ(1, vlapic_isr_stack_build(&lapic, stk, STK_SIZE));
	ATF_REQUIRE(vlapic_isr_stack_valid(&lapic, stk, 1, STK_SIZE));
}

/* Two vectors of one class cannot both be in service, nor be restored. */
ATF_TC_WITHOUT_HEAD(same_class_refused);
ATF_TC_BODY(same_class_refused, tc)
{
	struct LAPIC lapic;
	uint8_t stk[STK_SIZE];
	int top;

	memset(&lapic, 0, sizeof(lapic));
	isr_set(&lapic, 0x30);
	isr_set(&lapic, 0x31);
	top = vlapic_isr_stack_build(&lapic, stk, STK_SIZE);
	ATF_REQUIRE_EQ(2, top);
	ATF_REQUIRE(!vlapic_isr_stack_valid(&lapic, stk, top, STK_SIZE));
}

/* A stack that names a vector out of service is refused. */
ATF_TC_WITHOUT_HEAD(stale_stack_refused);
ATF_TC_BODY(stale_stack_refused, tc)
{
	struct LAPIC lapic;
	uint8_t stk[STK_SIZE];

	memset(&lapic, 0, sizeof(lapic));
	memset(stk, 0, sizeof(stk));
	stk[1] = 0x41;
	ATF_REQUIRE(!vlapic_isr_stack_valid(&lapic, stk, 1, STK_SIZE));
	ATF_REQUIRE(!vlapic_isr_stack_valid(&lapic, stk, -1, STK_SIZE));
	ATF_REQUIRE(!vlapic_isr_stack_valid(&lapic, stk, STK_SIZE, STK_SIZE));
}

ATF_TP_ADD_TCS(tp)
{

	ATF_TP_ADD_TC(tp, empty_isr);
	ATF_TP_ADD_TC(tp, nested_round_trip);
	ATF_TP_ADD_TC(tp, all_classes);
	ATF_TP_ADD_TC(tp, empty_stack_with_isr_refused);
	ATF_TP_ADD_TC(tp, same_class_refused);
	ATF_TP_ADD_TC(tp, stale_stack_refused);
	return (atf_no_error());
}
