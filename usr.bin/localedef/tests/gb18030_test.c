/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Kory Heard */
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/wait.h>

#include <atf-c.h>
#include <limits.h>
#include <locale.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <wchar.h>
#include <wctype.h>

static void
write_input(const char *path, const char *text)
{
	FILE *f = fopen(path, "w");
	ATF_REQUIRE(f != NULL);
	ATF_REQUIRE(fputs(text, f) >= 0);
	ATF_REQUIRE(fclose(f) == 0);
}

static void
generate(const char *input, const char *category)
{
	char generated[PATH_MAX], installed[PATH_MAX];
	int status;
	pid_t pid;

	pid = fork();
	ATF_REQUIRE(pid >= 0);
	if (pid == 0) {
		execlp("localedef", "localedef", "-D", "-U", "-c", "-f",
		    "map", "-i", input, "locale/zh_CN.GB18030", (char *)NULL);
		_exit(127);
	}
	ATF_REQUIRE(waitpid(pid, &status, 0) == pid);
	ATF_REQUIRE(WIFEXITED(status) && WEXITSTATUS(status) == 0);
	ATF_REQUIRE(snprintf(generated, sizeof(generated),
	    "locale/zh_CN.GB18030.%s", category) > 0);
	ATF_REQUIRE(snprintf(installed, sizeof(installed),
	    "locale/zh_CN.GB18030/%s", category) > 0);
	ATF_REQUIRE(rename(generated, installed) == 0);
}

ATF_TC(gb18030_roundtrip);
ATF_TC_HEAD(gb18030_roundtrip, tc)
{
	atf_tc_set_md_var(tc, "descr",
	    "localedef stores four-byte GB18030 runes as libc does");
	atf_tc_set_md_var(tc, "require.progs", "localedef");
}
ATF_TC_BODY(gb18030_roundtrip, tc)
{
	static const char encoded[] = "\201\060\204\071";
	char root[PATH_MAX], output[MB_LEN_MAX];
	mbstate_t state = {0};
	wchar_t wc;
	size_t n;

	(void)tc;
	write_input("map", "<code_set_name> \"GB18030\"\n"
	    "<mb_cur_min> 1\n<mb_cur_max> 4\nCHARMAP\n"
	    "<FULLWIDTH_M> \\xA3\\xCD\n"
	    "<FULLWIDTH_m> \\xA3\\xED\n"
	    "<FOUR_BYTE_LOWER> \\x81\\x30\\x84\\x39\n"
	    "END CHARMAP\n");
	write_input("ctype", "LC_CTYPE\nupper <FULLWIDTH_M>\n"
	    "lower <FULLWIDTH_m>;<FOUR_BYTE_LOWER>\n"
	    "toupper (<FULLWIDTH_m>,<FULLWIDTH_M>)\n"
	    "tolower (<FULLWIDTH_M>,<FULLWIDTH_m>)\nEND LC_CTYPE\n");
	write_input("numeric", "LC_NUMERIC\ndecimal_point "
	    "\"<FOUR_BYTE_LOWER>\"\nthousands_sep \"\"\n"
	    "grouping -1\nEND LC_NUMERIC\n");
	ATF_REQUIRE(mkdir("locale", 0755) == 0);
	ATF_REQUIRE(mkdir("locale/zh_CN.GB18030", 0755) == 0);
	generate("ctype", "LC_CTYPE");
	generate("numeric", "LC_NUMERIC");
	ATF_REQUIRE(getcwd(root, sizeof(root)) != NULL);
	ATF_REQUIRE(strlcat(root, "/locale", sizeof(root)) < sizeof(root));
	ATF_REQUIRE(setenv("PATH_LOCALE", root, 1) == 0);
	ATF_REQUIRE(setlocale(LC_CTYPE, "zh_CN.GB18030") != NULL);
	ATF_REQUIRE(setlocale(LC_NUMERIC, "zh_CN.GB18030") != NULL);
	ATF_REQUIRE(iswlower(0xa3ed));
	ATF_REQUIRE(towupper(0xa3ed) == 0xa3cd);
	n = mbrtowc(&wc, encoded, sizeof(encoded) - 1, &state);
	ATF_REQUIRE(n == sizeof(encoded) - 1);
	ATF_REQUIRE(wc == 0x01308439 && iswlower(wc));
	memset(&state, 0, sizeof(state));
	n = wcrtomb(output, wc, &state);
	ATF_REQUIRE(n == sizeof(encoded) - 1);
	ATF_REQUIRE(memcmp(output, encoded, n) == 0);
	ATF_REQUIRE(strcmp(localeconv()->decimal_point, encoded) == 0);
}

ATF_TP_ADD_TCS(tp)
{
	ATF_TP_ADD_TC(tp, gb18030_roundtrip);
	return (atf_no_error());
}
