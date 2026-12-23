#
# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c) 2026 Kory Heard
#

#
# auditreduce(1) and malformed records or trails.  The trails are written
# here, record by record, so that each case states the bytes it depends on:
#
#	header32 token	0x14, record length (4 bytes), version 11,
#			event (2), modifier (2), seconds (4), milliseconds (4)
#	text token	0x28, text length (2), text
#	trailer token	0x13, magic 0xb105, record length (4)
#
# All numbers are big-endian.  An event is given as the three octal digits
# of its number: 052 is 42, 053 is 43 and 054 is 44.
#

# The exit status for a run that met malformed data: EX_DATAERR.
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
	atf_check -s exit:$MALFORMED -o file:both \
	    -e match:"Skipped 1 malformed record in trail" \
	    auditreduce trail
	cat bad42 good42 bad42 good43 > trail
	atf_check -s exit:$MALFORMED -o file:both \
	    -e match:"Skipped 2 malformed records in trail" \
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

# au_read_rec(3) answers a truncated record and a byte that starts no record
# just as it answers the end of the file.  An auditreduce that does not tell
# them apart selects the records before that point, says nothing and exits 0.
atf_test_case truncated_last_record
truncated_last_record_head()
{
	atf_set "descr" "A last record cut short by the end of the file is" \
	    "reported; the records before it and later files are selected"
	atf_set "require.progs" auditreduce
}

truncated_last_record_body()
{
	local len

	make_trail
	cat good42 good44 > expected
	# Cut after the first byte, inside the length, right after the
	# length, and one byte before the end.
	for len in 1 3 5 24; do
		{ cat good42; head -c $len good43; } > trail
		atf_check -s exit:$MALFORMED -o file:good42 \
		    -e match:"trail after 1 record: truncated" \
		    auditreduce trail
		atf_check -s exit:$MALFORMED -o file:good42 \
		    -e match:"stdin after 1 record: truncated" \
		    -x "auditreduce < trail"
		atf_check -s exit:$MALFORMED -o file:expected \
		    -e match:"trail after 1 record: truncated" \
		    auditreduce trail good44
	done
}

atf_test_case stray_byte
stray_byte_head()
{
	atf_set "descr" "A byte between two records that starts no record" \
	    "is reported; the records before it and later files are selected"
	atf_set "require.progs" auditreduce
}

stray_byte_body()
{
	local byte

	make_trail
	cat good42 good44 > expected
	# \377 is also what EOF looks like once it is stored in a char.
	for byte in 000 377; do
		{ cat good42; printf "\\$byte"; cat good43; } > trail
		atf_check -s exit:$MALFORMED -o file:good42 \
		    -e match:"trail after 1 record: malformed" \
		    auditreduce trail
		atf_check -s exit:$MALFORMED -o file:good42 \
		    -e match:"stdin after 1 record: malformed" \
		    -x "auditreduce < trail"
		atf_check -s exit:$MALFORMED -o file:expected \
		    -e match:"trail after 1 record: malformed" \
		    auditreduce trail good44
	done
}

atf_test_case read_error
read_error_head()
{
	atf_set "descr" "A trail that cannot be read is an error and not an" \
	    "empty trail"
	atf_set "require.progs" auditreduce
}

read_error_body()
{
	# A directory can be opened for reading; read(2) then fails.
	atf_check mkdir dir
	[ "$(sysctl -n security.bsd.allow_read_dir)" = 0 ] ||
	    atf_skip "security.bsd.allow_read_dir lets read(2) succeed"
	atf_check -s exit:1 -e match:"Couldn't read dir: Is a directory" \
	    auditreduce dir
	atf_check -s exit:1 -e match:"Couldn't read stdin: Is a directory" \
	    -x "auditreduce < dir"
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
	atf_check -s exit:1 \
	    -e match:"Couldn't select records from both: No space left" \
	    -x "auditreduce both > /dev/full"
	atf_check -s exit:1 \
	    -e match:"Couldn't select records from stdin: No space left" \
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
	atf_add_test_case truncated_last_record
	atf_add_test_case stray_byte
	atf_add_test_case read_error
	atf_add_test_case write_error
	atf_add_test_case reader_gone
}
