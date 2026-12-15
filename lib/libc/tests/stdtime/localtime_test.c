/*-
 * SPDX-License-Identifier: BSD-2-Clause
 */
#include <stdlib.h>
#include <time.h>
#include <atf-c.h>

ATF_TC_WITHOUT_HEAD(posix_tz_weekday);
ATF_TC_BODY(posix_tz_weekday, tc)
{
	static const struct {
		const char *tz;
		time_t timestamp;
		int year, mon, mday, hour, wday;
	} cases[] = {
		{ "UTC0", 1296000, 1970, 1, 16, 0, 5 },
		{ "UTC0UTC", 1296000, 1970, 1, 16, 0, 5 },
		{ "EST5EDT,M3.2.0/2,M11.1.0/2", 1275250155,
		    2010, 5, 30, 16, 0 },
	};
	struct tm result;

	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		ATF_REQUIRE(setenv("TZ", cases[i].tz, 1) == 0);
		tzset();
		ATF_REQUIRE(localtime_r(&cases[i].timestamp, &result) != NULL);
		ATF_CHECK_MSG(result.tm_year + 1900 == cases[i].year &&
		    result.tm_mon + 1 == cases[i].mon &&
		    result.tm_mday == cases[i].mday &&
		    result.tm_hour == cases[i].hour &&
		    result.tm_wday == cases[i].wday,
		    "TZ=%s: got %04d-%02d-%02d %02d:00 weekday %d, expected "
		    "%04d-%02d-%02d %02d:00 weekday %d", cases[i].tz,
		    result.tm_year + 1900, result.tm_mon + 1, result.tm_mday,
		    result.tm_hour, result.tm_wday, cases[i].year, cases[i].mon,
		    cases[i].mday, cases[i].hour, cases[i].wday);
	}
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, posix_tz_weekday);
	return (atf_no_error());
}
