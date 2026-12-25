#!/usr/libexec/atf-sh
#
# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c) 2026 Kory Heard

atf_test_case status
status_head()
{
	atf_set "descr" "mac_abac module and control utility expose their basic ABI"
}
status_body()
{
	atf_check -s exit:0 -o match:'security.mac.mac_abac.mode' \
		sysctl security.mac.mac_abac.mode
	atf_check -s exit:0 -o ignore /usr/sbin/mac_abac_ctl status
}

reset_policy()
{
	mac_abac_ctl mode permissive >/dev/null
	mac_abac_ctl default allow >/dev/null
	mac_abac_ctl rule clear >/dev/null
	mac_abac_ctl set enable all >/dev/null
}

atf_test_case mode_and_default cleanup
mode_and_default_head()
{
	atf_set "descr" "mode and default-policy controls validate and round trip"
}
mode_and_default_body()
{
	reset_policy
	atf_check -s exit:0 -o match:permissive mac_abac_ctl mode
	# The round trip goes through "disabled", never "enforcing".  Enforcing
	# is global: for as long as it is set, any rule that matches denies for
	# real, and a test that aborts before restoring the mode leaves the
	# machine in that state.  rtld needs mprotect(2), so the result is a
	# system where nothing can exec.  "disabled" exercises the same
	# setter and getter -- the mode short-circuits every check -- without
	# that exposure.
	atf_check -s exit:0 -o ignore mac_abac_ctl mode disabled
	atf_check -s exit:0 -o match:disabled mac_abac_ctl mode
	atf_check -s exit:0 -o ignore mac_abac_ctl mode permissive
	atf_check -s exit:0 -o match:permissive mac_abac_ctl mode
	atf_check -s exit:0 -o ignore mac_abac_ctl default deny
	atf_check -s exit:0 -o match:deny mac_abac_ctl default
	atf_check -s exit:0 -o ignore mac_abac_ctl default allow
	atf_check -s not-exit:0 -o ignore -e ignore \
	    mac_abac_ctl default invalid
	reset_policy
}
mode_and_default_cleanup()
{
	reset_policy
}

atf_test_case line_atomic_load
line_atomic_load_head()
{
	atf_set "descr" "line policies compile and replace rules atomically"
}
line_atomic_load_body()
{
	reset_policy
	printf '%s\n' 'deny exec type=user -> type=blocked' >policy.rules
	atf_check -s exit:0 -o match:'loaded 1 rules' \
	    mac_abac_ctl rule load policy.rules
	atf_check -s exit:1 -o match:'Result:.*DENY' \
	    mac_abac_ctl test exec type=user type=blocked
	atf_check -s exit:0 -o match:'Loaded rules: 1' mac_abac_ctl rule list
}

atf_test_case malformed_load_preserves
malformed_load_preserves_head()
{
	atf_set "descr" "a malformed replacement leaves the live policy unchanged"
}
malformed_load_preserves_body()
{
	reset_policy
	printf '%s\n' 'deny exec * -> type=blocked' >good.rules
	mac_abac_ctl rule load good.rules >/dev/null
	printf '%s\n' 'allow not-an-operation * -> *' >bad.rules
	atf_check -s exit:1 -e ignore mac_abac_ctl rule load bad.rules
	atf_check -s exit:1 -o match:'Result:.*DENY' \
	    mac_abac_ctl test exec type=user type=blocked
}

atf_test_case long_line_rejected
long_line_rejected_head()
{
	atf_set "descr" "overlong policy lines are rejected, never split into rules"
}
long_line_rejected_body()
{
	reset_policy
	jot -b x 5000 | tr -d '\n' >long.rules
	atf_check -s exit:1 -e match:'exceeds' mac_abac_ctl rule load long.rules
	atf_check -s exit:0 -o match:'no rules' mac_abac_ctl rule list
}

atf_test_case label_lifecycle
label_lifecycle_head()
{
	atf_set "descr" "atomic label set, replace, get, and idempotent remove"
}
label_lifecycle_body()
{
	touch object
	atf_check -s exit:0 -o ignore \
	    mac_abac_ctl label set object type=file,domain=test
	atf_check -s exit:0 -o inline:'type=file,domain=test\n' \
	    mac_abac_ctl label get object
	atf_check -s exit:0 -o ignore \
	    mac_abac_ctl label set object type=replaced
	atf_check -s exit:0 -o inline:'type=replaced\n' mac_abac_ctl label get object
	atf_check -s exit:0 -o ignore mac_abac_ctl label remove object
	atf_check -s exit:0 -o inline:'(no label)\n' mac_abac_ctl label get object
	atf_check -s exit:0 -o ignore mac_abac_ctl label remove object
}

atf_test_case invalid_label_preserves
invalid_label_preserves_head()
{
	atf_set "descr" "invalid labels cannot corrupt the persistent label"
}
invalid_label_preserves_body()
{
	touch object
	mac_abac_ctl label set object type=valid >/dev/null
	atf_check -s exit:65 -e match:'invalid label format' \
	    mac_abac_ctl label set object type=one,type=two
	atf_check -s exit:0 -o inline:'type=valid\n' mac_abac_ctl label get object
}

atf_test_case recursive_labels
recursive_labels_head()
{
	atf_set "descr" "recursive labeling honors file and directory selectors"
}
recursive_labels_body()
{
	mkdir -p tree/sub
	touch tree/a tree/sub/b
	atf_check -s exit:0 -o ignore \
	    mac_abac_ctl label setrecursive tree type=file -f
	atf_check -s exit:0 -o inline:'type=file\n' mac_abac_ctl label get tree/a
	atf_check -s exit:0 -o inline:'(no label)\n' mac_abac_ctl label get tree
	atf_check -s exit:0 -o ignore \
	    mac_abac_ctl label setrecursive tree type=dir -d
	atf_check -s exit:0 -o inline:'type=dir\n' mac_abac_ctl label get tree/sub
}

atf_test_case max_set
max_set_head()
{
	atf_set "descr" "set 65535 and the full set range do not wrap"
}
max_set_body()
{
	reset_policy
	atf_check -s exit:0 -o ignore mac_abac_ctl set disable 65535
	atf_check -s exit:0 -o match:'65535.*no' mac_abac_ctl set list 65535
	atf_check -s exit:0 -o ignore mac_abac_ctl set enable all
}

write_valid_ucl()
{
	cat >policy.ucl <<'EOF'
mode = "permissive";
default_policy = "deny";
rules = [{ action = "allow"; operations = ["exec", "wait", "audit"];
    subject = { type = "user"; }; object = { type = "program"; }; }];
EOF
}

atf_test_case ucl_compile
ucl_compile_head()
{
	atf_set "descr" "daemon and control tool compile a complete UCL policy"
}
ucl_compile_body()
{
	write_valid_ucl
	atf_check -s exit:0 -o match:'configuration OK' -e ignore \
	    mac_abacd -t -c policy.ucl
	atf_check -s exit:0 -o match:'1 valid' -e ignore \
	    mac_abac_ctl rule validate -f policy.ucl
}

define_invalid_ucl_case()
{
	name=$1
	description=$2
	body=$3
	eval "
	atf_test_case ucl_reject_${name}
	ucl_reject_${name}_head() { atf_set 'descr' '${description}'; }
	ucl_reject_${name}_body() {
		cat >bad.ucl <<'EOF'
${body}
EOF
		atf_check -s exit:1 -e ignore mac_abacd -t -c bad.ucl
	}
	"
}

define_invalid_ucl_case unknown_root "unknown policy keys are rejected" \
    'surprise = true; rules = [];'
define_invalid_ucl_case unknown_operation "unknown operations are rejected" \
    'rules = [{ action="allow"; operations=["warp"]; }];'
define_invalid_ucl_case unknown_rule_key "unknown rule keys are rejected" \
    'rules = [{ action="allow"; mystery=true; }];'
define_invalid_ucl_case bad_context "invalid context types are rejected" \
    'rules = [{ action="allow"; operations=["read"]; subj_ctx={ uid="root"; }; }];'
define_invalid_ucl_case removed_transition "transition actions are unsupported" \
    'rules = [{ action="transition"; operations=["read"]; newlabel="type=x"; }];'
define_invalid_ucl_case append "non-atomic append policies are rejected" \
    'append = true; rules = [];'

# A rule without "operations" is refused by both compilers, with the reason;
# it used to be read as every operation.
atf_test_case ucl_reject_missing_operations
ucl_reject_missing_operations_head()
{
	atf_set "descr" "a UCL rule without operations is refused, not read as all"
}
ucl_reject_missing_operations_body()
{
	cat >bad.ucl <<'EOF'
rules = [{ action = "allow"; subject = { type = "user"; };
    object = { type = "program"; }; }];
EOF
	atf_check -s exit:1 -e match:"rule [0-9]+: missing 'operations'" \
	    mac_abacd -t -c bad.ucl
	atf_check -s exit:1 -o match:'ERROR: invalid policy' \
	    -e match:"rule [0-9]+: missing 'operations'" \
	    mac_abac_ctl rule validate -f bad.ucl
}

# The rules below name labels nobody carries and are loaded in permissive mode.
# They are read back, never applied.

atf_test_case rule_list_context cleanup
rule_list_context_head()
{
	atf_set "descr" "rule list shows every context constraint of a rule"
}
rule_list_context_body()
{
	reset_policy
	printf '%s\n' \
	    'deny signal type=toolpin ctx:ruid=1234,tty=true -> * ctx:ruid=4321,tty=false' \
	    'deny signal type=toolpin ctx:sandboxed=true,jail=host,uid=7,gid=8 -> *' \
	    >policy.rules
	atf_check -s exit:0 -o match:'loaded 2 rules' \
	    mac_abac_ctl rule load policy.rules
	atf_check -s exit:0 -o save:list mac_abac_ctl rule list
	atf_check -s exit:0 -o ignore \
	    grep 'subj_context:ruid=1234,tty=true obj_context:' list
	atf_check -s exit:0 -o ignore \
	    grep 'obj_context:ruid=4321,tty=false$' list
	atf_check -s exit:0 -o ignore \
	    grep 'subj_context:sandboxed=true,jail=host,uid=7,gid=8$' list
}
rule_list_context_cleanup()
{
	reset_policy
}

# Every operation a rule can name, as security/mac_abac/mac_abac.h lists them.
all_operations="exec read write mmap link rename unlink chdir stat readdir
    create setextattr getextattr lookup open access debug signal sched connect
    bind listen accept send receive wait mprotect audit deliver"

atf_test_case rule_list_many_operations cleanup
rule_list_many_operations_head()
{
	atf_set "descr" "rule list shows all operations of a rule that has many"
}
rule_list_many_operations_body()
{
	reset_policy
	# All operations together print as "all", so leave exec out.
	ops=$(echo ${all_operations#exec } | tr ' ' ',')
	echo "deny ${ops} type=toolpin -> *" >policy.rules
	atf_check -s exit:0 -o match:'loaded 1 rules' \
	    mac_abac_ctl rule load policy.rules
	atf_check -s exit:0 -o save:list mac_abac_ctl rule list
	sed -n 's/.* deny \([^ ]*\) type=toolpin .*/\1/p' list |
	    tr ',' '\n' | sort >shown
	echo "${ops}" | tr ',' '\n' | sort >expected
	atf_check -s exit:0 diff expected shown
}
rule_list_many_operations_cleanup()
{
	reset_policy
}

atf_test_case limits_every_operation
limits_every_operation_head()
{
	atf_set "descr" "limits lists every operation a rule can name"
}
limits_every_operation_body()
{
	atf_check -s exit:0 -o save:limits mac_abac_ctl limits
	sed -n 's/^ *\([a-z][a-z]*\)  *0x[0-9a-f]*  *.*/\1/p' limits |
	    sort >shown
	for op in ${all_operations} all; do echo "${op}"; done | sort >expected
	atf_check -s exit:0 diff expected shown
}

atf_test_case ucl_label_key_case cleanup
ucl_label_key_case_head()
{
	atf_set "descr" "UCL label keys keep their case; policy keywords ignore it"
}
ucl_label_key_case_body()
{
	reset_policy
	printf '%s\n' \
	    'RULES = [{ Action = "deny"; OPERATIONS = ["signal"];' \
	    '    Subject = { ToolPin = "Yes"; NEGATE = true; };' \
	    '    object = "ToolPin=String";' \
	    '    Subj_Ctx = { UID = 1234; }; }];' \
	    >policy.ucl
	# The UCL parser logs its summary on stderr, and nothing else for a
	# policy it takes whole (a warning about a key would show here).
	atf_check -s exit:0 -o match:'loaded 1 rules' \
	    -e inline:"parsed 1 rules (0 errors)\n" \
	    mac_abac_ctl rule load policy.ucl
	atf_check -s exit:0 -o save:list mac_abac_ctl rule list
	# These hold with and without case-sensitive label keys.
	atf_check -s exit:0 -o ignore grep -F 'deny signal !' list
	atf_check -s exit:0 -o ignore grep -F 'subj_context:uid=1234' list
	atf_check -s exit:0 -o ignore grep -F -e '-> ToolPin=String' list
	# The key of a UCL object is a label key, not a keyword.
	atf_check -s exit:0 -o ignore grep -F '!ToolPin=Yes -> ' list
}
ucl_label_key_case_cleanup()
{
	reset_policy
}

atf_init_test_cases()
{
	atf_add_test_case status
	atf_add_test_case mode_and_default
	atf_add_test_case line_atomic_load
	atf_add_test_case malformed_load_preserves
	atf_add_test_case long_line_rejected
	atf_add_test_case label_lifecycle
	atf_add_test_case invalid_label_preserves
	atf_add_test_case recursive_labels
	atf_add_test_case max_set
	atf_add_test_case ucl_compile
	atf_add_test_case ucl_reject_unknown_root
	atf_add_test_case ucl_reject_unknown_operation
	atf_add_test_case ucl_reject_unknown_rule_key
	atf_add_test_case ucl_reject_bad_context
	atf_add_test_case ucl_reject_removed_transition
	atf_add_test_case ucl_reject_append
	atf_add_test_case ucl_reject_missing_operations
	atf_add_test_case rule_list_context
	atf_add_test_case rule_list_many_operations
	atf_add_test_case limits_every_operation
	atf_add_test_case ucl_label_key_case
}
