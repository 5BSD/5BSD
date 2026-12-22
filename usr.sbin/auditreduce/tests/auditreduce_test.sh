#
# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c) 2026 Kory Heard
#

#
# auditreduce(1) and malformed records.  The trails are written here, record
# by record, so that each case states the bytes it depends on:
#
#	header32 token	0x14, record length (4 bytes), version 11,
#			event (2), modifier (2), seconds (4), milliseconds (4)
#	text token	0x28, text length (2), text
#	trailer token	0x13, magic 0xb105, record length (4)
#
# All numbers are big-endian.  An event is given as the three octal digits
# of its number: 052 is 42, 053 is 43 and 054 is 44.
#

# The exit status for a run that skipped a malformed record: EX_DATAERR.
MALFORMED=65

# A well-formed record of 25 bytes: a header and a trailer.
good_record()
{
	printf '\024\000\000\000\031\013\000'"\\$1"'\000\000'
	printf '\000\000\000\001\000\000\000\000'
	printf '\023\261\005\000\000\000\031'
}

# A record of 28 bytes whose text token claims 65535 bytes of text: the
# token runs past the end of the record.
truncated_token_record()
{
	printf '\024\000\000\000\034\013\000'"\\$1"'\000\000'
	printf '\000\000\000\001\000\000\000\000'
	printf '\050\377\377'
	printf '\023\261\005\000\000\000\034'
}

# A record of 9 bytes: its header token is cut off inside the modifier.
truncated_header_record()
{
	printf '\024\000\000\000\011\013\000'"\\$1"'\000'
}

# good (42), truncated token (42), good (43)
make_trail()
{
	good_record 052 > good42
	good_record 053 > good43
	good_record 054 > good44
	truncated_token_record 052 > bad42
	cat good42 bad42 good43 > trail
	cat good42 good43 > both
}

atf_test_case well_formed
well_formed_head()
{
	atf_set "descr" "A trail of well-formed records is selected as" \
	    "before and the exit status is 0"
	atf_set "require.progs" auditreduce
}

well_formed_body()
{
	make_trail
	atf_check -o file:both auditreduce both
	atf_check -o file:both -x "auditreduce < both"
	atf_check -o file:good43 auditreduce -m 43 both
	atf_check -o file:good42 auditreduce -v -m 43 both
	atf_check auditreduce -v both
}

atf_test_case malformed_skipped
malformed_skipped_head()
{
	atf_set "descr" "A malformed record is skipped, the records before" \
	    "and after it are selected, and the exit status reports it"
	atf_set "require.progs" auditreduce
}

malformed_skipped_body()
{
	make_trail
	atf_check -s exit:$MALFORMED -o file:both -e match:"malformed" \
	    auditreduce trail
}

atf_test_case malformed_stdin
malformed_stdin_head()
{
	atf_set "descr" "A malformed record read from standard input is" \
	    "skipped and reported in the same way"
	atf_set "require.progs" auditreduce
}

malformed_stdin_body()
{
	make_trail
	atf_check -s exit:$MALFORMED -o file:both -e match:"malformed" \
	    -x "auditreduce < trail"
}

atf_test_case malformed_never_inverted
malformed_never_inverted_head()
{
	atf_set "descr" "-v does not select a malformed record, nor the" \
	    "well-formed record after it"
	atf_set "require.progs" auditreduce
}

malformed_never_inverted_body()
{
	make_trail
	atf_check -s exit:$MALFORMED -e match:"malformed" \
	    auditreduce -v trail
}

atf_test_case malformed_deselected
malformed_deselected_head()
{
	atf_set "descr" "A malformed record is found although its header" \
	    "already failed the selection"
	atf_set "require.progs" auditreduce
}

malformed_deselected_body()
{
	make_trail
	# The malformed record is of event 42: -m 43 rejects it at its
	# header, before the bad token is reached.
	atf_check -s exit:$MALFORMED -o file:good43 -e match:"malformed" \
	    auditreduce -m 43 trail
	atf_check -s exit:$MALFORMED -o file:good42 -e match:"malformed" \
	    auditreduce -v -m 43 trail
}

atf_test_case malformed_header
malformed_header_head()
{
	atf_set "descr" "A record whose header token is cut off is skipped" \
	    "like any other malformed record"
	atf_set "require.progs" auditreduce
}

malformed_header_body()
{
	make_trail
	truncated_header_record 052 > short42
	cat good42 short42 good43 > trail
	atf_check -s exit:$MALFORMED -o file:both -e match:"malformed" \
	    auditreduce trail
	atf_check -s exit:$MALFORMED -e match:"malformed" \
	    auditreduce -v trail
}

atf_test_case malformed_file_then_file
malformed_file_then_file_head()
{
	atf_set "descr" "The files after one with a malformed record are" \
	    "still processed; the exit status reports the malformed record"
	atf_set "require.progs" auditreduce
}

malformed_file_then_file_body()
{
	make_trail
	cat good42 good43 good44 > expected
	atf_check -s exit:$MALFORMED -o file:expected -e match:"trail" \
	    auditreduce trail good44
	cat good44 good42 good43 > expected
	atf_check -s exit:$MALFORMED -o file:expected -e match:"trail" \
	    auditreduce good44 trail
}

atf_test_case write_error
write_error_head()
{
	atf_set "descr" "Selected records that cannot be written are an error"
	atf_set "require.progs" auditreduce
	atf_set "require.files" /dev/full
}

write_error_body()
{
	make_trail
	atf_check -s exit:1 -e match:"Couldn't select records both" \
	    -x "auditreduce both > /dev/full"
	atf_check -s exit:1 -e match:"Couldn't select records from stdin" \
	    -x "auditreduce < both > /dev/full"
}

atf_test_case reader_gone
reader_gone_head()
{
	atf_set "descr" "A per-file child that dies writing to a pipe" \
	    "without a reader is an error"
	atf_set "require.progs" auditreduce
}

reader_gone_body()
{
	make_trail
	atf_check mkfifo pipe
	# Each open of the FIFO waits for the other.  Once the reader has
	# been reaped the FIFO has a writer, descriptor 8, and no reader.
	: < pipe &
	exec 8> pipe
	wait $!
	# The child's write raises SIGPIPE, or fails with EPIPE where
	# SIGPIPE is ignored.  Either way no record was delivered.
	auditreduce both >&8 && status=0 || status=$?
	exec 8>&-
	[ $status -eq 1 ] ||
	    atf_fail "exit status $status writing to a pipe without a reader"
}

atf_init_test_cases()
{
	atf_add_test_case well_formed
	atf_add_test_case malformed_skipped
	atf_add_test_case malformed_stdin
	atf_add_test_case malformed_never_inverted
	atf_add_test_case malformed_deselected
	atf_add_test_case malformed_header
	atf_add_test_case malformed_file_then_file
	atf_add_test_case write_error
	atf_add_test_case reader_gone
}
