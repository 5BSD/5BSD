# Library Interfaces and Symbol Versions

This is the direction for every new 5BSD library interface. New code follows
it; older code moves to it when it is next changed.

## The rule

- A function FreeBSD does not have is exported at version **`5BSD_1.0`**,
  never at an `FBSD_*` version. The `FBSD_*` versions stay exactly as
  FreeBSD defines them.
- The version is defined once, in `lib/libc/Versions.def`. A library adds
  its 5BSD functions in a `5BSD_1.0 { ... };` block of its own `Symbol.map`.
- Every 5BSD system call (numbers 1000 and up in
  `sys/kern/syscalls.master`) is exported from libsys at `5BSD_1.0`. The
  libsys build checks this (`lib/libsys/check-5bsd-versions.awk`) and stops
  when a call is missing or exported elsewhere.
- Programs call 5BSD system calls through these library functions and their
  headers, never by system call number.

## Why

A program that uses a 5BSD function then records that it needs `5BSD_1.0`.
On FreeBSD, or on an older 5BSD, it fails at start-up with "version
5BSD_1.0 required", not later with a missing symbol. Programs that use only
FreeBSD functions keep running on both systems, and FreeBSD changes merge
without touching 5BSD's entries.

## Where the code is

| Item | Path |
| --- | --- |
| Version definition | `lib/libc/Versions.def` |
| 5BSD system call exports | `lib/libsys/Symbol.sys.map` |
| 5BSD libc exports | `lib/libc/*/Symbol.map` (`5BSD_1.0` blocks) |
| Build check | `lib/libsys/check-5bsd-versions.awk`, `lib/libsys/Makefile` |
