# SPDX-License-Identifier: BSD-2-Clause
fixture()
{
    if [ -x "$(atf_get_srcdir)/sample_fixture" ]; then
        sample_fixture_path="$(atf_get_srcdir)/sample_fixture"
    else
        sample_fixture_path=sample_fixture
    fi
    "$sample_fixture_path" "$1" > input.pmc || atf_fail "fixture failed"
}
atf_test_case amd_decode
amd_decode_head() { atf_set descr "AMD IBS and LBR decode as discontinuous samples"; }
amd_decode_body()
{
    for mode in erratum1285-b1 erratum1285-b2; do
        fixture "$mode"
        atf_check -o match:'"ibs_op_erratum_1285_risk":true' \
            bsdtrace sample-decode -f json input.pmc
        atf_check -o match:'ibs_op_erratum_1285_risk=yes' \
            bsdtrace sample-decode input.pmc
    done
    fixture erratum1285-other
    atf_check -o match:'"ibs_op_erratum_1285_risk":null' \
        bsdtrace sample-decode -f json input.pmc
    fixture erratum1285-empty
    atf_check -s exit:1 -o match:'"ibs_op_erratum_1285_cpu_risk":true' \
        -e match:'no AMD samples in log' bsdtrace sample-decode -f json input.pmc
    atf_check -s exit:1 -o match:'CPU risk: AMD erratum 1285' \
        -e match:'no AMD samples in log' bsdtrace sample-decode input.pmc
    fixture erratum1285-other
    atf_check -o match:'"ibs_op_erratum_1285_cpu_risk":null' \
        bsdtrace sample-decode -f json input.pmc
    fixture ibs-op
    bsdtrace sample-decode -f json input.pmc > expected.json
    cat input.pmc > arbitrary-name.pt
    atf_check -o file:expected.json bsdtrace decode -f json arbitrary-name.pt
    atf_check -o file:expected.json bsdtrace decode --input-format pmc -f json input.pmc
    atf_check -s exit:1 -e match:'AMD sample decoding supports' \
        bsdtrace decode -m nonexistent.meta input.pmc
    atf_check -s exit:1 -e match:'AMD sample decoding supports' \
        bsdtrace decode -F main input.pmc
    atf_check -s exit:1 -e match:'AMD sample decoding supports' \
        bsdtrace decode -f profile input.pmc
    atf_check -s exit:1 -e match:'metadata' \
        bsdtrace decode --input-format pt input.pmc
    atf_check -s exit:1 -e match:'input format must be' \
        bsdtrace decode --input-format invalid input.pmc
    atf_check -s exit:1 -e match:'exactly one' \
        bsdtrace decode input.pmc input.pmc
    atf_check -o match:'"backend":"ibs-op"' -o match:'"continuous":false' \
        -o match:'"branch_mispredicted":true' -o match:'"ip":"0x401020"' \
        bsdtrace sample-decode -f json input.pmc
    fixture stack
    atf_check -o match:'"interrupt_callchain":\["0x1234","0x5678"\]' \
        bsdtrace sample-decode -f json input.pmc
    atf_check -o match:'interrupt callchain: 0x1234 0x5678' \
        bsdtrace sample-decode input.pmc
    fixture lbr-stack
    atf_check -o match:'"backend":"lbr"' \
        -o match:'"interrupt_callchain":\["0x1234","0x5678"\]' \
        bsdtrace sample-decode -f json input.pmc
    fixture caps-rip-valid
    atf_check -o match:'"ip_valid":true' bsdtrace sample-decode -f json input.pmc
    fixture caps-rip-invalid
    atf_check -o match:'"ip_valid":false' bsdtrace sample-decode -f json input.pmc
    fixture caps-rip-unsupported
    atf_check -o match:'"ip_valid":null' bsdtrace sample-decode -f json input.pmc
    fixture legacy-op
    atf_check -o match:'"ip_valid":null' bsdtrace sample-decode -f json input.pmc
    atf_check -o match:'ip_valid=unavailable' bsdtrace sample-decode input.pmc
    fixture period-cycles
    atf_check -o match:'"hardware_period":"65536","hardware_period_unit":"cycles"' \
        bsdtrace sample-decode -f json input.pmc
    fixture period-ops
    atf_check -o match:'"hardware_period":"65536","hardware_period_unit":"dispatched_ops"' \
        bsdtrace sample-decode -f json input.pmc
    fixture weight-op
    atf_check -o match:'"hardware_period":"65536"' \
        -o match:'"sample_period":"131072"' bsdtrace sample-decode -f json input.pmc
    fixture weight-fetch
    atf_check -o match:'sample_period=262144' bsdtrace sample-decode input.pmc
    for mode in weight-legacy weight-zero; do
        fixture "$mode"
        atf_check -o match:'"sample_period":null' bsdtrace sample-decode -f json input.pmc
    done
    fixture weight-wide
    atf_check -o match:'"sample_period":"18446744073709551615"' \
        bsdtrace sample-decode -f json input.pmc
    fixture period-extended
    atf_check -o match:'"hardware_period":"134217712"' \
        bsdtrace sample-decode -f json input.pmc
    fixture period-reserved
    atf_check -o match:'"hardware_period":"1048560"' \
        bsdtrace sample-decode -f json input.pmc
    for mode in period-legacy-ext period-zero; do
        fixture "$mode"
        atf_check -o match:'"hardware_period":null' \
            bsdtrace sample-decode -f json input.pmc
    done
    fixture period-legacy-ops
    atf_check -o match:'"hardware_period":"65536","hardware_period_unit":null' \
        bsdtrace sample-decode -f json input.pmc
    fixture period-fetch
    atf_check -o match:'hardware_period=1048560 hardware_period_unit=cycles' \
        bsdtrace sample-decode input.pmc
    atf_check -o match:'"hardware_period":"1048560","hardware_period_unit":"cycles"' \
        bsdtrace sample-decode -f json input.pmc
    fixture metadata
    atf_check -o save:metadata.json -o match:'"type":"map_in","pid":42,"tsc":"101"' \
        -o match:'"end":null,"file_offset":null,"build_id":null' \
        -o match:'"type":"process_fork".*"child_pid":43' \
        -o match:'"type":"process_exec".*"pie_base":"0x600000"' \
        -o match:'"type":"map_out".*"tsc":"13000"' \
        -o match:'"type":"counter_exit","pid":42.*"pmcid":7' \
        -o match:'"type":"process_exit","pid":43' \
        -o match:'"type":"sample".*"tsc":"12345","pmcid":7' \
        bsdtrace sample-decode -m -f json input.pmc
    atf_check -o ignore grep -F '"path":"/tmp/a\"b\\c\u000a\u00ff"' metadata.json
    atf_check -o ignore grep -F '"comm":"worker\u000a"' metadata.json
    atf_check -o match:'map_in pid=42 tsc=101 start=0x400000' \
        -o match:'counter_exit pid=42 tsc=13001 pmcid=7 value=123456' \
        bsdtrace sample-decode -m input.pmc
    atf_check -o not-match:'"type":"map_in"' -o match:'"type":"sample"' \
        bsdtrace sample-decode -f json input.pmc
    fixture map-protect
    atf_check -o match:'"type":"map_protect","pid":42,"tsc":"101"' \
        -o match:'"start":"0x600000","end":"0x603000","old_protection":3,"new_protection":5' \
        bsdtrace sample-decode -m -f json input.pmc
    atf_check -o not-match:'"type":"map_protect"' bsdtrace sample-decode -f json input.pmc
    for mode in short range reserved prot same noexec; do
        fixture "map-protect-$mode"
        atf_check -s exit:1 -o ignore -e match:'malformed or truncated' \
            bsdtrace sample-decode -f json input.pmc
    done
    fixture mapext
    bsdtrace sample-decode -m -f json input.pmc > expected.json
    atf_check -o file:expected.json bsdtrace decode --metadata -f json input.pmc
    atf_check -o match:'"start":"0x600000","pageshift":12,"end":"0x603000","file_offset":"0x12000"' \
        bsdtrace sample-decode -m -f json input.pmc
    atf_check -o match:'end=0x603000 file_offset=0x12000' \
        bsdtrace sample-decode -m input.pmc
    fixture metadata-alloc
    atf_check -o match:'"type":"counter_allocate","tsc":"90","pmcid":7,"event":123' \
        -o match:'"recorded_period":"4294967296","event_name":null' \
        -o match:'"pmcid":8,"event":456.*"recorded_period":null,"event_name":"soft-event"' \
        -o match:'"event_name_bytes":"736f66742d6576656e74"' \
        -o match:'"pmcid":65545,"event":123.*"recorded_period":null' \
        bsdtrace sample-decode -m -f json input.pmc
    atf_check -o not-match:'"counter_allocate"' bsdtrace sample-decode -f json input.pmc
    atf_check -o match:'counter_allocate tsc=90 pmcid=7 event=123' \
        -o match:'recorded_period=4294967296' bsdtrace sample-decode -m input.pmc
    fixture mapext-utf8
    atf_check -o match:'caf\\u00e9-\\ud83d\\ude00' -o match:'"path_bytes":"2f746d702f636166c3a92df09f9880"' \
        bsdtrace decode --metadata -f json input.pmc
    fixture mapext-invalid-utf8
    atf_check -o match:'\\u00c0\\u00af-\\u00ed\\u00a0\\u0080-\\u00f4\\u0090\\u0080\\u0080-\\u00e2X' -o match:'"path_bytes":"2f746d702fc0af2deda0802df49080802de258"' \
        bsdtrace decode --metadata -f json input.pmc
    fixture fetch
    atf_check -o match:'"backend":"ibs-fetch"' -o match:'"fetch_latency":23' \
        bsdtrace sample-decode -f json input.pmc
    for mode in fetch-e1543-c1 fetch-e1543-b0; do
        fixture "$mode"
        atf_check -o match:'"ic_miss":null' -o match:'"physical_address_valid":null' \
            -o match:'"physical_address":null' -o match:'"fetch_erratum_1543_possible":true' \
            bsdtrace sample-decode -f json input.pmc
        atf_check -o match:'ic_miss=unavailable' -o match:'physical_address=unavailable' \
            bsdtrace sample-decode input.pmc
    done
    fixture fetch-e1543-c1-complete
    atf_check -o match:'"ic_miss":null' -o match:'"physical_address_valid":true' \
        -o match:'"physical_address":"0x56789000"' -o match:'"fetch_erratum_1543_possible":false' \
        bsdtrace sample-decode -f json input.pmc
    fixture fetch-e1543-c1-itlb
    atf_check -o match:'"l1_itlb_miss":null' -o match:'"l2_itlb_miss":null' \
        -o match:'"fetch_erratum_1551_possible":true' bsdtrace sample-decode -f json input.pmc
    fixture fetch-e1543-c1-zero
    atf_check -o match:'"fetch_latency":null' -o match:'"fetch_erratum_1544_possible":true' \
        -o match:'"fetch_erratum_1550_possible":false' bsdtrace sample-decode -f json input.pmc
    fixture fetch-e1543-other
    atf_check -o match:'"ic_miss":true' -o match:'"physical_address":"0x56789000"' \
        -o match:'"fetch_erratum_1543_possible":null' bsdtrace sample-decode -f json input.pmc
    fixture fetch-e1543-unknown
    atf_check -o match:'"fetch_erratum_1543_possible":null' \
        bsdtrace sample-decode -f json input.pmc
    fixture lbr-period-full
    atf_check -o match:'"sample_period":"65536"' bsdtrace sample-decode -f json input.pmc
    fixture lbr-period
    atf_check -o match:'"sample_period":"65536"' bsdtrace sample-decode -f json input.pmc
    fixture lbr
    atf_check -o match:'"sample_period":null' bsdtrace sample-decode -f json input.pmc
    atf_check -o match:'"order":"newest_first"' -o match:'"slot":0' \
        -o match:'"slot":3' -o match:'"speculation":"wrong_path"' \
        -o match:'"speculation":"non_speculative_correct_path"' \
        -o match:'"speculation":"speculative_correct_path"' -o not-match:'"slot":1' -o not-match:'"slot":2' \
        bsdtrace sample-decode -f json input.pmc
}
atf_test_case amd_malformed
amd_malformed_head() { atf_set descr "Reject truncated, malformed and incomplete AMD logs"; }
amd_malformed_body()
{
    for mode in oversized short-ibs odd-lbr lbr-period-zero lbr-period-duplicate lbr-period-orphan truncated-multipart bad-length trailing \
        metadata-bad-comm metadata-bad-path metadata-short-map metadata-short-fork \
        metadata-alloc-short metadata-alloc-dynshort metadata-alloc-badname \
        metadata-bad-exec metadata-bad-range mapext-empty mapext-wrap \
        mapext-offset-wrap mapext-shift mapext-short mapext-bad-path stats-short stats-reserved; do
        fixture "$mode"
        atf_check -s exit:1 -o ignore -e match:'malformed or truncated' \
            bsdtrace sample-decode input.pmc
    done
    fixture trailing
    atf_check -s exit:1 -o ignore -e match:'malformed or truncated' \
        bsdtrace decode input.pmc
    printf '\000\000\000\000' > corrupt-header.pmc
    atf_check -s exit:1 -o ignore -e match:'malformed or truncated' \
        bsdtrace decode --input-format pmc corrupt-header.pmc
    fixture unclosed
    atf_check -s exit:1 -o ignore -e match:'incomplete sample log' \
        bsdtrace decode input.pmc
    atf_check -s exit:1 -o ignore -e match:'incomplete sample log' \
        bsdtrace sample-decode input.pmc
    fixture wrong-cpu
    atf_check -s exit:1 -o ignore -e match:'native amd64 AMD' \
        bsdtrace sample-decode input.pmc
}
atf_test_case amd_loss
amd_loss_head() { atf_set descr "Loss and empty logs never silently pass"; }
amd_loss_body()
{
    fixture uncommitted
    atf_check -s exit:1 -o ignore -e match:'malformed or truncated' \
        bsdtrace sample-decode -f json input.pmc
    atf_check -s exit:1 -o ignore -e match:'malformed or truncated' \
        bsdtrace decode input.pmc
    if [ -x "$(atf_get_srcdir)/sample_gap_test" ]; then
        gap_helper="$(atf_get_srcdir)/sample_gap_test"
    else
        gap_helper=sample_gap_test
    fi
    atf_check "$gap_helper" input.pmc
    atf_check -o match:'"backend":"ibs-op"' \
        bsdtrace decode -f json input.pmc
    fixture loss
    atf_check -s exit:1 -o match:'"type":"loss"' -e match:'loss notifications' \
        bsdtrace sample-decode -f json input.pmc
    fixture gap-valid
    atf_check -s exit:1 -o match:'"type":"coverage_gap","pmcid":7,"reason":"missing_thread_state","duration":null,"missed_samples":null' \
        -e match:'coverage gaps' bsdtrace sample-decode -f json input.pmc
    fixture gap-stop
    atf_check -s exit:1 -o match:'"reason":"ibs_stop_race"' \
        -e match:'coverage gaps' bsdtrace sample-decode -f json input.pmc
    fixture gap-unattributed
    atf_check -s exit:1 -o match:'"pmcid":null,"reason":"ibs_unattributed_or_unverified_systemwide"' \
        -e match:'coverage gaps' bsdtrace sample-decode -f json input.pmc
    fixture gap-system
    atf_check -s exit:1 -o match:'"pmcid":null,"reason":"systemwide_loss_or_unverified"' \
        -e match:'coverage gaps' bsdtrace sample-decode -f json input.pmc
    fixture gap-both
    atf_check -s exit:1 -o match:'"reason":"missing_thread_state[+]ibs_stop_race"' \
        -e match:'coverage gaps' bsdtrace sample-decode -f json input.pmc
    for kind in gap-short gap-zero gap-unknown gap-badowner gap-badcombo gap-system-badowner gap-system-badcombo; do
        fixture "$kind"
        atf_check -s exit:1 -o ignore -e match:'malformed or truncated' \
            bsdtrace sample-decode input.pmc
    done
    fixture stats-zero
    atf_check -o match:'"type":"sample_stats","pmcid":7,"rate_throttles":"0","missed_samples":null' \
        bsdtrace sample-decode -f json input.pmc
    fixture stats-throttled
    atf_check -s exit:1 -o match:'"rate_throttles":"18446744073709551615"' \
        -e match:'rate-throttled intervals' bsdtrace sample-decode -f json input.pmc
    fixture empty
    atf_check -s exit:1 -o ignore -e match:'no AMD samples' \
        bsdtrace sample-decode input.pmc
}
atf_test_case amd_cli
amd_cli_head() { atf_set descr "Sampling help, selection, and capability output"; }
amd_cli_body()
{
    atf_check -e match:'ibs-op\|ibs-fetch\|lbr' bsdtrace sample -h
    atf_check -s exit:1 -e match:'invalid frequency' \
        bsdtrace sample -b ibs-fetch --frequency 0 --dry-run -p 1
    atf_check -s exit:1 -e match:'invalid frequency' \
        bsdtrace sample -b lbr --frequency 100001 --dry-run -p 1
    atf_check -s exit:1 -e match:'unknown sample backend' \
        bsdtrace sample -b invalid -p 1
    atf_check -s exit:1 -e match:'invalid duration' \
        bsdtrace sample -b ibs-op -d -1 -p 1
    atf_check -s exit:1 -e match:'usage: bsdtrace sample' \
        bsdtrace sample -b ibs-op -p 1 -- true
    atf_check -o match:'"amd_sampling"' -o match:'"kernel_lbr_depth"' \
        -o match:'"kernel_ibs_class":(null|true|false)' \
        -o match:'"ibs_max_samples_per_tick":(null|[0-9]+)' \
        -o match:'"ibs_frequency_version":(null|[0-9]+)' \
        -o match:'"ibs_core_nmi_version":(null|[0-9]+)' \
        -o match:'"map_protect_version":(null|[0-9]+)' \
        -o match:'"op_counter_read_write":(true|false)' bsdtrace list -f json
}
atf_test_case amd_options
amd_options_head() { atf_set descr "AMD sample option ranges, combinations and synthetic CPU capabilities"; }
amd_options_body()
{
    if [ -x "$(atf_get_srcdir)/cpu_filter_api_test" ]; then
        api_test="$(atf_get_srcdir)/cpu_filter_api_test"
    else
        api_test=cpu_filter_api_test
    fi
    atf_check -o match:'CPU filter API mock checks passed' "$api_test"
    fixture options
    atf_check -s exit:1 -e match:'usage: bsdtrace sample' \
        bsdtrace sample -b ibs-op -a -C 0 --dry-run
    atf_check -s exit:1 -e match:'requires process scope' \
        bsdtrace sample -b ibs-op -a --inherit --dry-run
    atf_check -s exit:1 -e match:'invalid CPU' \
        bsdtrace sample -b ibs-op -C 0, --dry-run
    atf_check -s exit:1 -e match:'require ibs-op' \
        bsdtrace sample -b lbr --count-mode ops -p 1
    atf_check -s exit:1 -e match:'multiple of 128' \
        bsdtrace sample -b ibs-op --load-latency 129 -p 1
    atf_check -s exit:1 -e match:'user privilege only' \
        bsdtrace sample -b lbr --privilege kernel -p 1
    atf_check -s exit:1 -e match:'invalid LBR branches' \
        bsdtrace sample -b lbr --branches kernel -p 1
    atf_check -s exit:1 -e match:'LBR event must' \
        bsdtrace sample -b lbr --event cycles,os -p 1
}
atf_test_case amd_dry_run
amd_dry_run_head() { atf_set descr "CPU-only capture planning does not create files or execute commands"; }
amd_dry_run_body()
{
    atf_check -s exit:1 -e match:'invalid period' \
        bsdtrace sample -b ibs-op -n 4611686018427387904 --dry-run -- true
    atf_check -s exit:1 -e match:'LBR period' \
        bsdtrace sample -b lbr -n 4294967296 --dry-run -- true
    bsdtrace list -f json > capabilities.json
    grep -q '"ibs_op":true' capabilities.json || atf_skip "AMD IBS Op CPU unavailable"
    atf_check -o match:'event=ibs-op period=65536' \
        -o match:'target not checked' -o match:'inherit=no' \
        bsdtrace sample -b ibs-op --dry-run --count-mode cycles \
        --privilege all -o capture.pmc -- sh -c 'echo ran > command-ran'
    atf_check -o match:'event=ibs-op,usr,swfilt' \
        bsdtrace sample -b ibs-op --dry-run --count-mode cycles \
        --privilege user --software-filter -p 2147483647
    atf_check -o match:'inherit=yes' \
        bsdtrace sample -b ibs-op --inherit --dry-run -p 2147483647
    atf_check -o match:'mode=process' -o match:'process_cpu_filter=0,2-3' \
        bsdtrace sample -b ibs-op -C 0,2-3 -p 2147483647 --dry-run
    atf_check -o match:'mode=system cpus=0,2-3' \
        bsdtrace sample -b ibs-op -C 0,2-3 --dry-run
    atf_check -o match:'mode=system cpus=all-active' \
        bsdtrace sample -b ibs-op -a --dry-run
    atf_check test ! -e capture.pmc
    atf_check test ! -e command-ran
    if grep -q '"lbr_depth":16' capabilities.json; then
        atf_check -o match:'lbr_mask=0x38' \
            bsdtrace sample -b lbr --branches calls,returns --dry-run -p 2147483647
    fi
    if grep -q '"ibs_op":true' capabilities.json; then
        atf_check -o match:'ibs_watchdog=cycles period=1000000' \
            bsdtrace sample -b ibs-op --ibs-watchdog 1000000 --dry-run -p 2147483647
        atf_check -s exit:1 -e match:'IBS watchdog period must be at least' \
            bsdtrace sample -b ibs-op --ibs-watchdog 1 --dry-run -p 2147483647
        atf_check -o match:'period=4611686018427387888' \
            bsdtrace sample -b ibs-op -n 4611686018427387888 --dry-run -- true
        atf_check -o match:'period=4294967296' -e match:'backend=ibs-op' \
            bsdtrace exec -b ibs-op -n --period 4294967296 -- true
    fi
    if grep -q '"ibs_fetch":true' capabilities.json; then
        atf_check -s exit:1 -e match:'IBS watchdog requires ibs-op' \
            bsdtrace sample -b ibs-fetch --ibs-watchdog 1000000 --dry-run -p 2147483647
        atf_check -o match:'event=ibs-fetch,freq=1000 period=65536' \
            bsdtrace sample -b ibs-fetch --dry-run --randomize off \
            --frequency 1000 -p 2147483647
        atf_check -o match:'event=ibs-fetch period=65536' \
            -o not-match:'randomize' \
            bsdtrace sample -b ibs-fetch --dry-run --randomize off -p 2147483647
    fi
}
atf_test_case amd_filter_policy
amd_filter_policy_head() { atf_set descr "IBS software privilege selection uses sampled addresses and validity"; }
amd_filter_policy_body()
{
    fixture filter-policy
    atf_check -s exit:1 -e match:'software filtering requires IBS' \
        bsdtrace sample -b lbr --software-filter -p 1
}
atf_test_case amd_live_ibs_filter
amd_live_ibs_filter_head()
{
    atf_set descr "User-only IBS software filtering on a matching kernel"
    atf_set require.user root
    atf_set timeout 60
}
amd_live_ibs_filter_body()
{
    drain=$(sysctl -n kern.hwpmc.log_drain_version 2>/dev/null) || \
        atf_skip "matching hwpmc logger is not running"
    [ "$drain" = 1 ] || atf_skip "unsupported hwpmc logger"
    loss=$(sysctl -n kern.hwpmc.sample_loss_version 2>/dev/null) || \
        atf_skip "per-PMC sample loss reporting unavailable"
    [ "$loss" = 3 ] || atf_skip "unsupported sample loss reporting"
    support=$(sysctl -n kern.hwpmc.ibs_software_filter 2>/dev/null) || \
        atf_skip "IBS software filter driver unavailable"
    [ "$support" = 1 ] || atf_skip "IBS software filter driver unavailable"
    bsdtrace list -f json > capabilities.json
    grep -q '"ibs_op":true' capabilities.json || atf_skip "IBS Op CPU unavailable"
    grep -q '"ibs_fetch":true' capabilities.json || atf_skip "IBS Fetch CPU unavailable"
    for backend in ibs-op ibs-fetch; do
        atf_check -o empty -e match:'Sampling' \
            bsdtrace sample -b "$backend" --software-filter --privilege user \
            -o "$backend.pmc" -- "$(atf_get_srcdir)/sample_fixture" workload
        atf_check -o match:'"type":"sample"' \
            -o not-match:'"ip":"0x[89abcdef][0-9a-f]{15}"' \
            bsdtrace sample-decode -f json "$backend.pmc"
    done
}
# This test is opt-in even for root on a matching host: it captures real IBS.
atf_test_case amd_live_longperiod_migration
amd_live_longperiod_migration_head()
{
    atf_set descr "Long IBS Fetch period survives repeated CPU migration"
    atf_set require.user root
    atf_set require.arch amd64
    atf_set timeout 120
}
amd_live_longperiod_migration_body()
{
    [ "${BSDTRACE_RUN_HARDWARE_TESTS:-0}" = 1 ] || \
        atf_skip "set BSDTRACE_RUN_HARDWARE_TESTS=1 on a matching test kernel"
    drain=$(sysctl -n kern.hwpmc.log_drain_version 2>/dev/null) || \
        atf_skip "matching hwpmc logger is not running"
    [ "$drain" = 1 ] || atf_skip "unsupported hwpmc logger"
    loss=$(sysctl -n kern.hwpmc.sample_loss_version 2>/dev/null) || \
        atf_skip "per-PMC sample loss reporting unavailable"
    [ "$loss" = 3 ] || atf_skip "unsupported sample loss reporting"
    bsdtrace list -f json > capabilities.json
    grep -q '"ibs_fetch":true' capabilities.json || atf_skip "IBS Fetch CPU unavailable"
    helper="$(atf_get_srcdir)/sample_fixture"
    "$helper" migration-cpus > cpus || atf_skip "two allowed CPUs are required"
    read -r cpu_a cpu_b < cpus
    [ -n "$cpu_a" ] && [ -n "$cpu_b" ] && [ "$cpu_a" != "$cpu_b" ] || \
        atf_fail "invalid migration CPU selection"
    # Above Fetch MaxCnt: every emitted sample must represent the full period.
    atf_check -o empty -e match:'Sampling' \
        bsdtrace sample -b ibs-fetch --randomize off -n 1114096 \
        -o migration.pmc -- "$helper" migration-workload
    atf_check -o save:samples.json bsdtrace sample-decode -f json migration.pmc
    atf_check -s exit:0 awk -v a="$cpu_a" -v b="$cpu_b" '
        /"type":"sample"/ && /"backend":"ibs-fetch"/ {
            if ($0 !~ /"sample_period":"1114096"/) exit 1
            if (index($0, "\"cpu\":" a ",")) seen_a++
            if (index($0, "\"cpu\":" b ",")) seen_b++
        }
        END { if (!seen_a || !seen_b) exit 1 }
    ' samples.json
}

atf_test_case amd_live_ibs_op_latency
amd_live_ibs_op_latency_head()
{
    atf_set descr "IBS Op latency samples honor the requested threshold"
    atf_set require.user root
    atf_set require.arch amd64
    atf_set timeout 120
}
amd_live_ibs_op_latency_body()
{
    [ "${BSDTRACE_RUN_HARDWARE_TESTS:-0}" = 1 ] || \
        atf_skip "set BSDTRACE_RUN_HARDWARE_TESTS=1 on a matching test kernel"
    loss=$(sysctl -n kern.hwpmc.sample_loss_version 2>/dev/null) || \
        atf_skip "per-PMC sample loss reporting unavailable"
    [ "$loss" = 3 ] || atf_skip "unsupported sample loss reporting"
    sysctl -n kern.hwpmc.missing_thread_state >/dev/null 2>&1 || \
        atf_skip "matching hwpmc thread-state accounting is unavailable"
    bsdtrace list -f json > capabilities.json
    grep -q '"ibs_op":true' capabilities.json || atf_skip "IBS Op CPU unavailable"
    grep -q '"load_latency":true' capabilities.json || atf_skip "IBS Op load latency filter unavailable"
    helper="$(atf_get_srcdir)/sample_fixture"
    atf_check -o empty -e match:'Sampling' \
        bsdtrace sample -b ibs-op --count-mode cycles -n 1048576 \
        --load-latency 128 -o latency.pmc -- "$helper" latency-workload
    atf_check -o save:samples.json bsdtrace sample-decode -f json latency.pmc
    # Inspect the raw Data3 word, including uncacheable records whose decoded
    # cache-latency field is intentionally unavailable.
    atf_check -s exit:0 awk '
        function hex(s, i, n, c) {
            n = 0; s = tolower(s)
            for (i = 1; i <= length(s); i++) {
                c = index("0123456789abcdef", substr(s, i, 1)) - 1
                if (c < 0) return -1
                n = n * 16 + c
            }
            return n
        }
        /"type":"sample"/ && /"backend":"ibs-op"/ {
            if (split($0, parts, /"raw":\[/) != 2) exit 1
            if (split(parts[2], words, ",") < 5) exit 1
            word = words[5]; gsub(/[" ]/, "", word)
            if (substr(word, 1, 2) != "0x" || length(word) != 18) exit 1
            data = substr(word, 3); low = hex(substr(data, 15, 2))
            latency = hex(substr(data, 5, 4))
            if (low < 0 || low % 2 != 1 || int(low / 128) % 2 != 1 || latency <= 128) exit 1
            count++
        }
        END { if (count == 0) exit 1 }
    ' samples.json
}

atf_test_case amd_live_thread_creation
amd_live_thread_creation_head()
{
    atf_set descr "IBS capture follows threads created after attach"
    atf_set require.user root
    atf_set require.arch amd64
    atf_set timeout 120
}
amd_live_thread_creation_body()
{
    [ "${BSDTRACE_RUN_HARDWARE_TESTS:-0}" = 1 ] || \
        atf_skip "set BSDTRACE_RUN_HARDWARE_TESTS=1 on a matching test kernel"
    loss=$(sysctl -n kern.hwpmc.sample_loss_version 2>/dev/null) || \
        atf_skip "per-PMC sample loss reporting unavailable"
    [ "$loss" = 3 ] || atf_skip "unsupported sample loss reporting"
    sysctl -n kern.hwpmc.missing_thread_state >/dev/null 2>&1 || \
        atf_skip "matching hwpmc thread-state accounting is unavailable"
    bsdtrace list -f json > capabilities.json
    grep -q '"ibs_fetch":true' capabilities.json || atf_skip "IBS Fetch CPU unavailable"
    helper="$(atf_get_srcdir)/sample_fixture"
    atf_check -o save:threads -e match:'Sampling' \
        bsdtrace sample -b ibs-fetch --randomize off -n 1048560 \
        -o threads.pmc -- "$helper" thread-workload
    atf_check -o save:samples.json bsdtrace sample-decode -f json threads.pmc
    atf_check -s exit:0 awk '
        FNR == NR { if ($0 !~ /^[0-9]+$/ || wanted[$0]++) exit 1; count++; next }
        /"type":"sample"/ && /"backend":"ibs-fetch"/ && match($0, /"tid":[0-9]+/) {
            tid = substr($0, RSTART + 6, RLENGTH - 6); seen[tid]++
        }
        END { if (count != 4) exit 1; for (tid in wanted) if (!seen[tid]) exit 1 }
    ' threads samples.json
}

atf_test_case amd_runtime
amd_runtime_head() { atf_set descr "Real IBS and LBR runtime code with mocked MSRs and queue failures"; }
amd_runtime_body()
{
    if [ -x "$(atf_get_srcdir)/lbr_runtime_test" ]; then
        lbr_test="$(atf_get_srcdir)/lbr_runtime_test"
    else
        lbr_test=lbr_runtime_test
    fi
    atf_check -o match:"LBR runtime mock checks passed" "$lbr_test"
    if [ -x "$(atf_get_srcdir)/callchain_runtime_test" ]; then
        callchain_test="$(atf_get_srcdir)/callchain_runtime_test"
    else
        callchain_test=callchain_runtime_test
    fi
    atf_check -o match:'unchanged non-head multipart entry commits correctly' "$callchain_test"
    if [ -x "$(atf_get_srcdir)/ibs_runtime_test" ]; then
        runtime_test="$(atf_get_srcdir)/ibs_runtime_test"
    else
        runtime_test=ibs_runtime_test
    fi
    atf_check -o match:'IBS runtime mock checks passed' "$runtime_test"
    if [ -x "$(atf_get_srcdir)/thread_runtime_test" ]; then
        thread_test="$(atf_get_srcdir)/thread_runtime_test"
    else
        thread_test=thread_runtime_test
    fi
    atf_check -o match:'Thread descriptor mock checks passed' "$thread_test"
    if [ -x "$(atf_get_srcdir)/target_row_concurrency_test" ]; then
        row_test="$(atf_get_srcdir)/target_row_concurrency_test"
    else
        row_test=target_row_concurrency_test
    fi
    atf_check -o match:'Target row concurrency checks passed' "$row_test"
    if [ -x "$(atf_get_srcdir)/tsc_concurrency_test" ]; then
        clock_test="$(atf_get_srcdir)/tsc_concurrency_test"
    else
        clock_test=tsc_concurrency_test
    fi
    atf_check -o match:'TSC frequency concurrency checks passed' "$clock_test"
}
atf_test_case amd_memory_decode
amd_memory_decode_head() { atf_set descr "IBS memory fields honor operation kind and hardware validity"; }
amd_memory_decode_body()
{
    fixture load-memory
    atf_check -o match:'"memory_op":"load"' -o match:'"dc_miss":true' \
        -o match:'"dc_miss_latency_cycles":123' \
        -o match:'"complete_to_retire_cycles":7' \
        -o match:'"data_address":"0x70001234"' \
        -o match:'"physical_address":"0x12345000"' \
        bsdtrace sample-decode -f json input.pmc
    fixture store-memory
    atf_check -o match:'"memory_op":"store"' \
        -o match:'"dc_miss_latency_cycles":null' \
        bsdtrace sample-decode -f json input.pmc
    fixture load-hit
    atf_check -o match:'"memory_op":"load"' -o match:'"dc_miss":false' \
        -o match:'"dc_miss_latency_cycles":null' \
        bsdtrace sample-decode -f json input.pmc
    fixture invalid-memory
    atf_check -o match:'"data_address":null' \
        -o match:'"physical_address_valid":false' \
        -o match:'"physical_address":null' bsdtrace sample-decode -f json input.pmc
    atf_check -o match:'data_address=unavailable' \
        -o match:'physical_address=unavailable' bsdtrace sample-decode input.pmc
    fixture nonmemory
    atf_check -o match:'"memory_op":"none"' -o match:'"dc_miss":null' \
        -o match:'"dc_miss_latency_cycles":null' \
        -o match:'"data_address_valid":false' -o match:'"data_address":null' \
        bsdtrace sample-decode -f json input.pmc
    fixture zero-memory
    atf_check -o match:'"data_address_valid":true' -o match:'"data_address":"0x0"' \
        -o match:'"physical_address":"0x0"' bsdtrace sample-decode -f json input.pmc
    fixture fetch-memory
    atf_check -o match:'"fetch_complete":true' -o match:'"ic_miss":true' \
        -o match:'"l1_itlb_miss":true' -o match:'"l2_itlb_miss":false' \
        -o match:'"physical_address":"0x56789000"' \
        bsdtrace sample-decode -f json input.pmc
    fixture fetch
    atf_check -o match:'"physical_address_valid":false' \
        -o match:'"physical_address":null' bsdtrace sample-decode -f json input.pmc
}
atf_test_case amd_live
amd_live_head()
{
    atf_set descr "Capture and decode real AMD IBS and LBR samples on a matching kernel"
    atf_set require.user root
    atf_set timeout 60
}
amd_live_body()
{
    drain=$(sysctl -n kern.hwpmc.log_drain_version 2>/dev/null) || \
        atf_skip "matching hwpmc logger is not running"
    [ "$drain" = 1 ] || atf_skip "unsupported hwpmc logger"
    loss=$(sysctl -n kern.hwpmc.sample_loss_version 2>/dev/null) || \
        atf_skip "per-PMC sample loss reporting unavailable"
    [ "$loss" = 3 ] || atf_skip "unsupported sample loss reporting"
    transport=$(sysctl -n kern.hwpmc.multipart_samples_version 2>/dev/null) || \
        atf_skip "matching hwpmc multipart transport is not running"
    [ "$transport" = 1 ] || atf_skip "unsupported sample transport"
    depth=$(sysctl -n kern.hwpmc.amd_lbr_depth 2>/dev/null) || \
        atf_skip "LBR driver unavailable"
    [ "$depth" -gt 0 ] || atf_skip "LBR hardware unavailable"
    for backend in ibs-op ibs-fetch lbr; do
        atf_check -o empty -e match:'Sampling' bsdtrace sample -b "$backend" \
            -n 65536 -o "$backend.pmc" -- "$(atf_get_srcdir)/sample_fixture" workload
        atf_check -o match:"\"backend\":\"$backend\"" \
            bsdtrace sample-decode -f json "$backend.pmc"
        # Normal last-target SIGIO must preserve the command's exit status.
        atf_check -s exit:7 -o empty -e match:'Sampling' \
            bsdtrace sample -b "$backend" -o "$backend-exit.pmc" -- \
            "$(atf_get_srcdir)/sample_fixture" workload-exit
        atf_check -o match:'"type":"sample"' \
            bsdtrace sample-decode -f json "$backend-exit.pmc"
        # The child runs the workload; its parent only waits for it.
        atf_check -o save:childpid -e match:'Sampling' \
            bsdtrace sample -b "$backend" --inherit -o "$backend-tree.pmc" -- \
            "$(atf_get_srcdir)/sample_fixture" fork-workload
        child=$(cat childpid)
        atf_check -o match:"\"pid\":$child," \
            bsdtrace sample-decode -f json "$backend-tree.pmc"
        # A readable snapshot must contain at least one actual branch.
        if [ "$backend" = lbr ]; then
            atf_check -o match:'"from":"0x' bsdtrace sample-decode -f json "$backend.pmc"
        fi
    done
}
atf_init_test_cases()
{
    atf_add_test_case amd_decode
    atf_add_test_case amd_malformed
    atf_add_test_case amd_loss
    atf_add_test_case amd_cli
    atf_add_test_case amd_options
    atf_add_test_case amd_dry_run
    atf_add_test_case amd_filter_policy
    atf_add_test_case amd_live_ibs_filter
    atf_add_test_case amd_live_ibs_op_latency
    atf_add_test_case amd_live_thread_creation
    atf_add_test_case amd_live_longperiod_migration
    atf_add_test_case amd_lifecycle
    atf_add_test_case amd_runtime
    atf_add_test_case amd_memory_source
    atf_add_test_case amd_capabilities
    atf_add_test_case amd_memory_decode
    atf_add_test_case amd_live
    atf_add_test_case amd_live_system
}

atf_test_case amd_lifecycle
amd_lifecycle_head() { atf_set descr "Sampling allocation and SIGIO lifecycle with inert driver substitutes"; atf_set require.arch amd64; }
amd_lifecycle_body()
{
    if [ -x "$(atf_get_srcdir)/capture_dispatch_test" ]; then
        helper="$(atf_get_srcdir)/capture_dispatch_test"
    else
        helper=capture_dispatch_test
    fi
    atf_check -o match:'Capture dispatch checks passed' -e ignore "$helper"
    if [ -x "$(atf_get_srcdir)/sample_lifecycle_test" ]; then
        helper="$(atf_get_srcdir)/sample_lifecycle_test"
    else
        helper=sample_lifecycle_test
    fi
    atf_check -o match:'Sampling lifecycle mock checks passed' \
        -e match:'AMD erratum 1285 can stall IBS Op sampling' "$helper"
    if [ -x "$(atf_get_srcdir)/sample_gap_test" ]; then
        helper="$(atf_get_srcdir)/sample_gap_test"
    else
        helper=sample_gap_test
    fi
    atf_check -o match:'Sample gap writer checks passed' "$helper"
    if [ -x "$(atf_get_srcdir)/mapping_snapshot_test" ]; then
        helper="$(atf_get_srcdir)/mapping_snapshot_test"
    else
        helper=mapping_snapshot_test
    fi
    atf_check -o match:'Mapping snapshot race checks passed' "$helper"
    if [ -x "$(atf_get_srcdir)/amd_legacy_intr_test" ]; then
        helper="$(atf_get_srcdir)/amd_legacy_intr_test"
    else
        helper=amd_legacy_intr_test
    fi
    atf_check -o match:'Legacy AMD shared interrupt checks passed' "$helper"
    if [ -x "$(atf_get_srcdir)/pmclog_runtime_test" ]; then
        helper="$(atf_get_srcdir)/pmclog_runtime_test"
    else
        helper=pmclog_runtime_test
    fi
    atf_check -o match:'Logger drain/cancel mock checks passed' "$helper"
}

atf_test_case amd_live_system
amd_live_system_head()
{
    atf_set descr "Capture system-wide IBS samples on all active CPUs"
    atf_set require.user root
    atf_set timeout 60
}
amd_live_system_body()
{
    drain=$(sysctl -n kern.hwpmc.log_drain_version 2>/dev/null) || \
        atf_skip "matching hwpmc logger is not running"
    [ "$drain" = 1 ] || atf_skip "unsupported hwpmc logger"
    loss=$(sysctl -n kern.hwpmc.sample_loss_version 2>/dev/null) || \
        atf_skip "per-PMC sample loss reporting unavailable"
    [ "$loss" = 3 ] || atf_skip "unsupported sample loss reporting"
    transport=$(sysctl -n kern.hwpmc.multipart_samples_version 2>/dev/null) || \
        atf_skip "matching multipart transport is not running"
    [ "$transport" = 1 ] || atf_skip "unsupported multipart transport"
    bsdtrace list -f json > capabilities.json
    grep -q '"ibs_op":true' capabilities.json || atf_skip "IBS Op CPU unavailable"
    grep -q '"ibs_fetch":true' capabilities.json || atf_skip "IBS Fetch CPU unavailable"
    for backend in ibs-op ibs-fetch; do
        atf_check -o empty -e match:'across [0-9]+ CPUs' \
            bsdtrace sample -b "$backend" -a -d 2 -o "$backend.pmc"
        atf_check -o match:"\"backend\":\"$backend\"" \
            bsdtrace sample-decode -f json "$backend.pmc"
    done
}

atf_test_case amd_capabilities
amd_capabilities_head() { atf_set descr "Recorded IBS capabilities gate optional fields and DTLB interpretation"; }
amd_capabilities_body()
{
    fixture caps-op
    atf_check -o match:'"ibs_caps":"0x00000425"' \
        -o match:'"branch_target":"0x403000"' -o match:'"load_resync":true' \
        -o match:'"dtlb":"l1_hit"' bsdtrace sample-decode -f json input.pmc
    fixture fetch-refill-valid
    atf_check -o match:'"itlb_refill_latency_cycles":123' \
        bsdtrace sample-decode -f json input.pmc
    atf_check -o match:'itlb_refill_latency_cycles=123' bsdtrace sample-decode input.pmc
    fixture fetch-refill-zero
    atf_check -o match:'"itlb_refill_latency_cycles":0' bsdtrace sample-decode -f json input.pmc
    for mode in fetch-refill-unsupported fetch-refill-nomiss fetch-refill-old fetch-refill-erratum; do
        fixture "$mode"
        atf_check -o match:'"itlb_refill_latency_cycles":null' \
            bsdtrace sample-decode -f json input.pmc
    done
    fixture caps-fetch
    atf_check -o match:'"ibs_caps":"0x00000203"' \
        -o match:'"backend":"ibs-fetch"' bsdtrace sample-decode -f json input.pmc
    fixture caps-l2-hit
    atf_check -o match:'"dtlb":"l2_hit"' bsdtrace sample-decode -f json input.pmc
    fixture caps-l2-miss
    atf_check -o match:'"dtlb":"l2_miss"' bsdtrace sample-decode -f json input.pmc
    for mode in caps-e1541-c1-hit caps-e1541-c1-miss; do
        fixture "$mode"
        atf_check -o match:'"dtlb":null' -o match:'"dtlb_erratum_1541_possible":true' \
            -o match:'"raw":' bsdtrace sample-decode -f json input.pmc
        atf_check -o match:'dtlb=unavailable' bsdtrace sample-decode input.pmc
    done
    fixture caps-e1541-c1-l1hit
    atf_check -o match:'"dtlb":"l1_hit"' -o match:'"dtlb_erratum_1541_possible":false' \
        bsdtrace sample-decode -f json input.pmc
    for mode in caps-e1541-other caps-e1541-b0; do
        fixture "$mode"
        atf_check -o match:'"dtlb":"l2_hit"' -o match:'"dtlb_erratum_1541_possible":null' \
            bsdtrace sample-decode -f json input.pmc
    done
    fixture caps-e1541-c1-nolinear
    atf_check -o match:'"dtlb":null' -o match:'"dtlb_erratum_1541_possible":null' \
        bsdtrace sample-decode -f json input.pmc
    fixture caps-new-invalid
    atf_check -o match:'"dtlb":null' bsdtrace sample-decode -f json input.pmc
    fixture caps-new-valid
    atf_check -o match:'"dtlb":"l1_hit"' bsdtrace sample-decode -f json input.pmc
    fixture caps-nonmemory
    atf_check -o match:'"dtlb":null' -o match:'"load_resync":null' \
        bsdtrace sample-decode -f json input.pmc
    for mode in caps-nonbranch caps-nonbranch-stale; do
        fixture "$mode"
        atf_check -o match:'"branch_retired":false' -o match:'"branch_taken":null' \
            -o match:'"branch_mispredicted":null' -o match:'"branch_target":null' \
            bsdtrace sample-decode -f json input.pmc
        atf_check -o match:'taken=unavailable mispredicted=unavailable' \
            bsdtrace sample-decode input.pmc
    done
    fixture caps-branch-not-taken
    atf_check -o match:'"branch_retired":true' -o match:'"branch_taken":false' \
        -o match:'"branch_mispredicted":false' bsdtrace sample-decode -f json input.pmc
    for mode in caps-unsupported caps-invalid ibs-op legacy-op; do
        fixture "$mode"
        atf_check -o match:'"load_resync":null' -o match:'"branch_target":null' \
            bsdtrace sample-decode -f json input.pmc
    done
    fixture ibs-op
    atf_check -o match:'"ibs_caps":null' -o match:'"dtlb":null' \
        bsdtrace sample-decode -f json input.pmc
    atf_check -o match:'ibs_caps=unavailable' -o match:'dtlb=unavailable' \
        bsdtrace sample-decode input.pmc
    fixture legacy-fetch
    atf_check -o match:'"ibs_caps":null' -o match:'"backend":"ibs-fetch"' \
        bsdtrace sample-decode -f json input.pmc
    fixture caps-reserved
    atf_check -s exit:1 -o ignore -e match:'malformed or truncated' \
        bsdtrace sample-decode input.pmc
}

atf_test_case amd_memory_source
amd_memory_source_head() { atf_set descr "IBS memory-source encodings, CPU identity and erratum validity"; }
amd_memory_source_body()
{
    for pair in l1:l1 l2:l2 l3:l3 near-cache:near_ccx_cache far-cache:far_ccx_cache \
        dram:dram pmem:persistent_memory cxl:cxl io:io legacy-local:local_cache \
        legacy-remote:remote_cache mab:miss_buffer; do
        fixture "src-${pair%%:*}"
        atf_check -o match:"\"memory_source\":\"${pair#*:}\"" \
            bsdtrace sample-decode -f json input.pmc
    done
    fixture src-socket-remote
    atf_check -o match:'"remote_socket":true' -o match:'"memory_remote":false' \
        bsdtrace sample-decode -f json input.pmc
    atf_check -o match:'remote_socket=yes' bsdtrace sample-decode input.pmc
    fixture src-socket-local
    atf_check -o match:'"remote_socket":false' bsdtrace sample-decode -f json input.pmc
    for mode in src-socket-stream src-socket-nonmemory src-socket-l1 \
        src-socket-unsupported src-socket-uc src-dram; do
        fixture "$mode"
        atf_check -o match:'"remote_socket":null' bsdtrace sample-decode -f json input.pmc
    done
    fixture src-stream-yes
    atf_check -o match:'"streaming_store":true' -o match:'"memory_source":null' \
        -o match:'"memory_remote":null' bsdtrace sample-decode -f json input.pmc
    atf_check -o match:'streaming_store=yes' bsdtrace sample-decode input.pmc
    fixture src-stream-no
    atf_check -o match:'"streaming_store":false' -o match:'"memory_source":"dram"' \
        bsdtrace sample-decode -f json input.pmc
    fixture src-stream-uc
    atf_check -o match:'"streaming_store":true' -o match:'"memory_source":"uncached"' \
        bsdtrace sample-decode -f json input.pmc
    for mode in src-stream-unsupported src-dram; do
        fixture "$mode"
        atf_check -o match:'"streaming_store":null' bsdtrace sample-decode -f json input.pmc
    done
    fixture src-locked
    atf_check -o match:'"locked_op":true' bsdtrace sample-decode -f json input.pmc
    atf_check -o match:'locked_op=yes' bsdtrace sample-decode input.pmc
    for mode in src-dram src-nonmemory-locked; do
        fixture "$mode"
        atf_check -o match:'"locked_op":null' bsdtrace sample-decode -f json input.pmc
    done
    fixture src-dram
    atf_check -o match:'"cpu_family":25,"cpu_model":117' \
        -o match:'"memory_remote":false' bsdtrace sample-decode -f json input.pmc
    fixture src-remote-dram
    atf_check -o match:'"memory_source":"dram"' -o match:'"memory_remote":true' \
        bsdtrace sample-decode -f json input.pmc
    fixture src-l3
    atf_check -o match:'"cache_hit_modified":true' bsdtrace sample-decode -f json input.pmc
    for mode in owned-cache bad-cache-state; do
        fixture "src-$mode"
        atf_check -o match:'"cache_hit_modified":null' bsdtrace sample-decode -f json input.pmc
    done
    fixture src-uc
    atf_check -o match:'"memory_source":"uncached"' -o match:'"dc_miss":null' \
        -o match:'"dc_miss_latency_cycles":null' bsdtrace sample-decode -f json input.pmc
    fixture src-uc-io
    atf_check -o match:'"memory_source":"io"' -o match:'"dc_miss":null' \
        -o match:'"dc_miss_latency_cycles":null' bsdtrace sample-decode -f json input.pmc
    fixture src-erratum-prefetch
    atf_check -o match:'"memory_source":null' -o match:'"data_source_erratum_1293":true' \
        bsdtrace sample-decode -f json input.pmc
    fixture src-erratum-mab
    atf_check -o match:'"memory_source":"miss_buffer"' \
        -o match:'"data_source_erratum_1293":true' bsdtrace sample-decode -f json input.pmc
    for mode in new-code store nonmemory bad-model no-terminator; do
        fixture "src-$mode"
        atf_check -o match:'"memory_source":null' -o match:'"memory_remote":null' \
            bsdtrace sample-decode -f json input.pmc
    done
    fixture src-bad-model
    atf_check -o match:'"cpu_family":null,"cpu_model":null' \
        bsdtrace sample-decode -f json input.pmc
    fixture src-uc
    atf_check -o match:'memory_source=uncached' -o match:'dc_miss_latency_cycles=unavailable' \
        bsdtrace sample-decode input.pmc
}
