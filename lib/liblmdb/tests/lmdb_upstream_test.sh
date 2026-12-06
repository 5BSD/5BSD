#
# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c) 2026 Kory Heard
#
# LMDB's own test programs (contrib/lmdb/mtest*.c, as upstream's "make test"
# builds them), each in a fresh environment, then the pread verifier on both
# snapshots of the database it left: main, named, sorted-duplicate and
# fixed-size duplicate databases, written by LMDB's own code paths.

run_mtest()
{
	mkdir testdb
	atf_check -o ignore -e ignore "$(atf_get_srcdir)/$1"
	atf_check -o save:verify.out "$(atf_get_srcdir)/lmdb_verify" \
	    testdb/data.mdb
	cat verify.out
}

atf_test_case mtest
mtest_head()
{
	atf_set "descr" "mtest: random puts and deletes in the main database (1 KB pages)"
}
mtest_body()
{
	run_mtest mtest
}

atf_test_case mtest2
mtest2_head()
{
	atf_set "descr" "mtest2: mtest on a named database"
}
mtest2_body()
{
	run_mtest mtest2
}

atf_test_case mtest3
mtest3_head()
{
	atf_set "descr" "mtest3: sorted duplicates"
}
mtest3_body()
{
	run_mtest mtest3
}

atf_test_case mtest4
mtest4_head()
{
	atf_set "descr" "mtest4: fixed-size sorted duplicates"
}
mtest4_body()
{
	run_mtest mtest4
}

atf_test_case mtest5
mtest5_head()
{
	atf_set "descr" "mtest5: sorted duplicates written through cursors"
}
mtest5_body()
{
	run_mtest mtest5
}

atf_init_test_cases()
{
	atf_add_test_case mtest
	atf_add_test_case mtest2
	atf_add_test_case mtest3
	atf_add_test_case mtest4
	atf_add_test_case mtest5
}
