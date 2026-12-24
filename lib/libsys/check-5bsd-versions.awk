#
# SPDX-License-Identifier: BSD-2-Clause
#
# Check that every 5BSD system call is a 5BSD interface in libsys.
#
# usage: awk -f check-5bsd-versions.awk syscalls.master Symbol.sys.map...
#
# System calls numbered from FIRST (5BSD's range in syscalls.master) that are
# STD must be exported in version 5BSD_1.0 and in no other version, so that a
# program using one needs 5BSD_1.0 and cannot bind it under an FBSD_*
# version that FreeBSD also defines (lib/libc/Versions.def).  Exits non-zero,
# naming each offending call, when that is not so.
#

BEGIN {
	FIRST = 1000
	WANT = "5BSD_1.0"
}

# syscalls.master: "NNN AUE_x STD|... {" then the prototype, whose last
# word before "(" is the name.
FILENAME == ARGV[1] {
	if (pending && /\(/) {
		proto = $0
		sub(/\(.*/, "", proto)
		n = split(proto, w, /[ \t*]+/)
		syscall[w[n]] = num
		pending = 0
		next
	}
	if ($1 ~ /^[0-9]+$/ && $1 >= FIRST && $3 ~ /(^|\|)STD(\||$)/) {
		num = $1
		pending = 1
		if ($0 ~ /\(/) {
			proto = $0
			sub(/^[^{]*\{/, "", proto)
			sub(/\(.*/, "", proto)
			n = split(proto, w, /[ \t*]+/)
			syscall[w[n]] = num
			pending = 0
		}
	}
	next
}

# Symbol.sys.map: "VERSION {" ... "};" with one "name;" per line.
{
	line = $0
	sub(/#.*/, "", line)
	gsub(/\/\*.*\*\//, "", line)
	if (line ~ /^[A-Za-z0-9._]+[ \t]*\{/) {
		version = line
		sub(/[ \t]*\{.*/, "", version)
		next
	}
	if (line ~ /^\}/) {
		version = ""
		next
	}
	if (version != "" && line ~ /;/) {
		gsub(/[ \t;]/, "", line)
		if (line != "")
			exported[line] = exported[line] " " version
	}
}

END {
	bad = 0
	found = 0
	for (name in syscall) {
		found = 1
		v = exported[name]
		if (v == "") {
			printf("%s (system call %d) is not exported; add it to " \
			    "version %s in Symbol.sys.map\n", name, syscall[name],
			    WANT) > "/dev/stderr"
			bad = 1
		} else if (v != " " WANT) {
			printf("%s (system call %d) is exported in version(s)%s; " \
			    "a 5BSD system call belongs to %s only\n", name,
			    syscall[name], v, WANT) > "/dev/stderr"
			bad = 1
		}
	}
	if (!found) {
		printf("%s: no 5BSD system call found\n", ARGV[1]) > "/dev/stderr"
		bad = 1
	}
	exit bad
}
