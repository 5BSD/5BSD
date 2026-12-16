/* SPDX-License-Identifier: BSD-2-Clause */
#include <assert.h>
#include "bsdtrace.h"

int
main(void)
{
 struct bin_range ranges[] = {
  { .name = "same", .lo = 0x1000, .hi = 0x2000, .is_executable = true },
  { .name = "same", .lo = 0x3000, .hi = 0x4000, .is_executable = false },
 };
 assert(bin_range_is_executable(ranges, 2, 0x1000));
 assert(bin_range_is_executable(ranges, 2, 0x1fff));
 assert(!bin_range_is_executable(ranges, 2, 0x2000));
 assert(!bin_range_is_executable(ranges, 2, 0x3000));
 assert(!bin_range_is_executable(ranges, 2, 0x4000));
 return (0);
}
