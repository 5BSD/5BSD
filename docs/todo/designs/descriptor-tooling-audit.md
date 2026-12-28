# Descriptor types and their tools: audit and integration plan

Date: 2026-12-26. Tree: /usr/src, branch dev, HEAD 09d91cdfb5. Read-only audit: nothing was built or run.
The only binary inspected was the installed host world, by running `strings` on /usr/lib/libsysdecode.so.5
(5BSD n288907-9307a53fe730, 12-24).

Evidence tags: [V] = I read the file:line. [I] = inferred; the reason is given.
Cell codes: D = done, P = partial, M = missing, na = not applicable.

## 1. Descriptor types in scope

| # | Type | DTYPE (sys/sys/file.h) | KF_TYPE (sys/sys/user.h) | fileops / fill_kinfo | Origin |
|---|---|---|---|---|---|
| 1 | jaildesc | 16 (:75) | 16 (:282) | kern_jaildesc.c:71, :448 | upstream (pre-fork), extended by 5BSD (CAP_JAIL_VNET/SOCKET/IFMOVE) |
| 2 | ntsync | 17 (:76) | 17 (:283) | ntsync.c:515/823/1112; :507/813/1102 | upstream (kib 2026-05-11) |
| 3 | mac_capability | 128 (:78) | 128 (:285) | mac_capability_dev.c:89, :1852 | 5BSD |
| 4 | envfd | 129 (:79) | 129 (:286) | kern_envfd.c:133, :605; created via __specialfd(SPECIALFD_ENVFD) (sys_generic.c:1180) | 5BSD |
| 5 | zfshandle | 130 (:80) | 130 (:287) | zfs_handle.c:518, :3924 | 5BSD |
| 6 | Linux pidfd | 131 (:81) | none; reported as KF_TYPE_PROCDESC (linux_pidfd.c:720) | linux_pidfd.c:131 | 5BSD |
| 7 | Linux signalfd | 132 (:82) | none; KF_TYPE_UNKNOWN, but fills kf_signalfd (linux_signalfd.c:488-490) | linux_signalfd.c:131 | 5BSD |
| 8 | Linux perf | 133 (:83) | none; KF_TYPE_UNKNOWN (linux_perf.c:369) | linux_perf.c:143 | 5BSD |
| 9 | dq served object | 134 (:84) | by design reported as KF_TYPE_VNODE plus the presented path (dq_file.c:1966); exec token and observer are DTYPE_DEV/KF_TYPE_DEV with the names "dq-exec-token"/"dq-observer" (dq_exec.c:266, dq_observer.c:578) | dq_file.c:125/169 | 5BSD |
| 10 | rdom | 135 (:85) | 134 (:291) | kern_rdom.c:289, :695 (kf_path "rdom:N" only) | 5BSD |
| 11 | authissuer | 136 (:86) | 131 (:288) | mac_capability_authority.c:1328, :1315 (type only) | 5BSD |
| 12 | launchgrant | 137 (:87) | 132 (:289) | mac_capability_authority.c:1345, :1324 (type only) | 5BSD |
| 13 | channel | 138 (:88) | 133 (:290) | sys_channel.c:216, :1715 | 5BSD |
| 14 | ifnet | 139 (:89) | 135 (:292) | if_desc.c:161, :637 | 5BSD |
| 15 | vnet | 140 (:90) | 136 (:293) | vnet_desc.c:64, :679 (no kf_path) | 5BSD |
| 16 | cryptodesc / cryptoctl | DTYPE_CRYPTO 6 | KF_TYPE_CRYPTO | cryptodev.c:375/2418, :1740/2412 (kf_path carries metadata) | 5BSD (old type, new objects) |
| 17 | procdesc (5BSD changes: pdself, pdcmp, pdincapmode, pdopentoken; upstream pdopenpid, pddupfd, pdptrace) | 12 | 11 | sys_procdesc.c:123, :787 | mixed |

Other descriptor-like objects found, which reuse existing types and need nothing new: mount_anon (vnode plus KF_FLAG_ANON_ANCHOR, vfs_mount.c:1989; procstat shows anon_anchor, procstat_files.c:625); capimage handle and mac mmap image (DTYPE_DEV, which delegates to the backing file's kinfo, veriexec_capimage.c:349, mac_vfs.c:722); linuxkpi files (DTYPE_DEV).
Two inherited upstream types have the same gaps as the rows above: timerfd and inotify (see section 3, footnote U).

## 2. Descriptor x tool table

Columns:
- KF = fo_fill_kinfo gives a specific KF_TYPE and details.
- LPS = libprocstat kinfo_type2fst mapping (lib/libprocstat/libprocstat.c:747-776).
- PS-f = procstat -f type letter plus useful detail (usr.bin/procstat/procstat_files.c:400-525, :645-693).
- PS-C = procstat -C names for the type's cap_rights_t rights (procstat_files.c cap_desc table, :140-250).
- fstat = usr.bin/fstat/fstat.c:289-361.
- docs = procstat.1 type letters (:403-447) and fstat.1 (:142-149).
- ktr = kdump/truss: syscall arguments, ioctl names, struct decoding.
- kq = kqueue filter, plus procstat -k and sysdecode fflags names.
- sdt = DTrace SDT probes.
- aud = audit (AUE number plus openbsm audit_event entry).
- ddb = ddb "show file" type name (kern_descrip.c:7007-7064).
- lin = Linux compat view (linprocfs fd/fdinfo, fdescfs link).
- man = section 2/4 page plus SEE ALSO to procstat/fstat.
- test = ATF test of the tool output.

| Type | KF | LPS | PS-f | PS-C | fstat | docs | ktr | kq | sdt | aud | ddb | lin | man | test |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| jaildesc | D | M | M | M | M | M | P | P | D | D | D | na | P | M |
| ntsync | D | M | M | na | M | M | P | na | P | na | M | M | P | M |
| mac_capability | D | D | D | na | D | D | M | D | D | P | D | na | P | P |
| envfd | D | D | P | na | P | P | P | P | D | P | D | na | P | P |
| zfshandle | D | D | P | na | D | D | P | na | D | P | D | na | P | P |
| linux pidfd | P | P | P | na | P | M | P | na | D | na | M | M | M | M |
| linux signalfd | P | M | M | na | M | M | P | na | D | na | M | D | M | M |
| linux perf | M | M | M | na | M | M | P | na | M | na | M | M | P | M |
| dq | D | D | P | na | D | P | D | D | D | P | D | D | D | P |
| rdom | D | D | D | M | P | P | P | na | D | D | D | na | P | M |
| authissuer | P | D | P | na | P | P | P | na | D | D | D | na | D | M |
| launchgrant | P | D | P | na | P | P | P | na | D | D | D | na | D | M |
| channel | D | D | P | na | P | P | D | D | D | D | D | na | D | P |
| ifnet | D | D | P | na | D | P | M | D | P | D | M | na | P | P |
| vnet | D | D | P | na | P | M | M | D | M | D | D | na | P | P |
| cryptodesc | D | D | D | na | D | D | P | P | D | P | D | na | P | M |
| procdesc (5BSD) | D | P | P | P | P | D | P | D | D | P | D | na | D | M |

Headline numbers: 238 cells, 38 not applicable, 200 scored.
D 82 (41%), P 72 (36%), M 46 (23%).
- Fully missing columns: jaildesc and ntsync are invisible to procstat and fstat. Linux signalfd and perf show as "?".
- Columns with no D for any 5BSD type: test. No ATF test checks procstat, fstat or kdump output for any new type.
- Best integrated: channel (kdump, truss, sysdecode, DTrace, man pages). Weakest: ntsync, the Linux types, jaildesc.

### 2.1 Evidence per column

**KF.** All rows [V] at the file:line in section 1.
- authissuer and launchgrant set kf_type only: no path and no details (mac_capability_authority.c:1315, :1324).
- Linux pidfd borrows KF_TYPE_PROCDESC, so procstat shows "P", the same as a native procdesc.
- signalfd fills kf_un.kf_signalfd but labels the record KF_TYPE_UNKNOWN, so no consumer can know the mask is valid (linux_signalfd.c:488-490).
- perf is KF_TYPE_UNKNOWN.

**LPS.**
- kinfo_type2fst (libprocstat.c:752-776) has no entry for KF_TYPE_JAILDESC, KF_TYPE_NTSYNC or KF_TYPE_TIMERFD. All three fall to PS_FST_TYPE_UNKNOWN (:782-783) [V].
- libprocstat has no accessor for any type-specific union. The Symbol.map exports only pipe, pts, sem, shm, socket, vnode and kqueue info (lib/libprocstat/Symbol.map:7-53) [V]. So kf_envfd, kf_zfshandle, kf_channel, kf_ifnet, kf_vnet, kf_ntsync, kf_jail and kf_proc reach no tool. The only userland readers are kernel tests: envfd_test.c, zfshandle_rights_test.c, ifdesc_id1_test.c and ns1_vnet_desc_test.c (grep of lib, usr.bin, usr.sbin, bin, sbin, tests) [V].
- ABI note [I]: the PS_FST_TYPE values for the 5BSD types are 17-25 (libprocstat.h:75-83), not 128 and up as in KF/DTYPE (user.h:284). A future upstream PS_FST_TYPE_TIMERFD, JAILDESC or NTSYNC would collide.

**PS-f.**
- The letters are at procstat_files.c:466-514 [V]: M, N, C, Z, A, G, c, R, I, V.
- The detail column for every non-socket type is fs_path or "-" (:688-691) [V]. So:
  - envfd shows "envfd:NAME", but not size, generation or sealed state.
  - zfshandle shows the dataset name, but not its rights, guids or validity.
  - channel shows "-": nothing of kind, peer pid or queue depth.
  - ifnet shows the interface name, but not index, generation or rights.
  - vnet shows "-": not the jid or flags.
  - authissuer and launchgrant show "-".
  - procdesc and Linux pidfd show "-" (the pid in kf_proc is unused).
- dq served files are shown as "v". No flag says "served" [I] (dq_fill_kinfo sets nothing).

**PS-C.** cap_desc in procstat_files.c lacks these rights [V by grep]:
- CAP_PDDUPFD and CAP_PTRACE (upstream);
- CAP_JAIL_ATTACH, CAP_JAIL_REMOVE, CAP_JAIL_SET, CAP_JAIL_VNET, CAP_JAIL_SOCKET and CAP_JAIL_IFMOVE (5BSD);
- CAP_TIMERFD_GETTIME and CAP_TIMERFD_SETTIME, CAP_FCNTL_READAHEAD, CAP_POSIX_FADVISE (5BSD);
- CAP_RDOM_CONFIGURE, CAP_RDOM_OBSERVE, CAP_RDOM_ATTACH and CAP_RDOM_DELETE (5BSD).

print_capability (:310-330) silently skips bits it does not know, so a jail or rdom descriptor's rights display is wrong, not merely terse.
By contrast, sysdecode's caprights table is generated from capsicum.h (lib/libsysdecode/mktables:185), so kdump and truss do name these rights. The installed library has CAP_RDOM_CONFIGURE and CAP_JAIL_VNET ([V] strings).

**fstat.**
- fstat.c:289-361 has cases for mac_capability, crypto, zfshandle and ifnet with paths. It prints envfd, authissuer, launchgrant, channel, rdom and vnet as bare "[type]".
- No case exists for jaildesc, ntsync, timerfd or inotify. The default branch prints nothing, and only `-v` warns (:357-360) [V].
- fstat.1:142-149 documents only [crypto], [mac_capability] and [zfshandle] [V].

**docs.**
- procstat.1:403-447 lists A C G M Z c R I e E N f h i k m P p s t v. Missing: V (vnet, in the code at :512), D (dev, in the code at :452) and the "?" meaning [V].
- procstat.1 SEE ALSO (:end) lists none of channel(4), rdom(4), ifnet(2), vnet_create(2), envfd(2), mac_capability(4), ntsync(4) or auth_issuer(2), although the type list cites some of them inline [V].

**ktr (kdump/truss).**
- Syscall names are generated from syscalls.master, so all new syscalls have names [I] (standard makesyscalls flow).
- ioctl names come from mkioctls, which scans every installed header (lib/libsysdecode/mkioctls:30-35, Makefile:128-144; Bazel BUILD.bazel:52-79 uses the sysroot) [V]. The installed library names NTSYNC_IOC_CREATE_SEM, ENVFD_GETINFO, RDOM_ROOT, ZFD_INFO and CIOCGCRYPTODESC ([V] strings).
- It does not name MAC_CAPABILITY_CONNECT and the other mac_capability ioctls ([V] strings count 0). sys/dev/mac_capability/mac_capability_ioctl.h is not installed: include/Makefile has no entry, while dev/ntsync (:55) and dev/dq (:176-180) are installed [V].
- truss argument tables [V] (usr.bin/truss/syscalls.c):
  - chan_* have typed arguments (:207-219).
  - auth_*, pdself, pdcmp, pdincapmode, cap_process, rdom_join and responsibility_set have entries, but only Int/Ptr.
  - These have no entry: ifnet_open, ifnet_create, ifnet_derive, vnet_create, vnet_open, jail_socket, mount_anon, cap_xfer_get, cap_cloexec_get, cap_clofork_get, cap_xfer_rights_limit, cap_xfer_ioctls_limit, cap_xfer_fcntls_limit, pdopenpid, pddupfd, pdptrace, pdwait, pdrfork, jail_attach_jd, jail_remove_jd and timerfd_*.
- kdump decodes only chan_* (kdump.c:1466-1488) [V].
- No new syscall emits ktrstruct. kdump's known struct names (kdump.c strcmp list) include none of launch_grant_info, chan messages, ifnet or vnet arguments [V].
- __specialfd (envfd creation) is not decoded anywhere: no SPECIALFD reference in truss, kdump or sysdecode [V].

**kq.**
- New filters: EVFILT_ENVFD (-16) and EVFILT_CRYPTODESC (-17) are 5BSD; EVFILT_JAIL and EVFILT_JAILDESC are upstream (sys/sys/event.h:49-52). The notes are at :232-250 [V]. kqueue.2 documents all four (:691, :736, :749, :773) [V].
- procstat -k names filters only up to EMPTY (procstat_kqueue.c:51-66, :193-208). All four print as "invalid" (:227-229) [V].
- sysdecode_kevent_fflags decodes READ, WRITE, VNODE, PROC, PROCDESC, TIMER and USER only (lib/libsysdecode/flags.c:411-450). NOTE_JAIL_*, NOTE_ENVFD_* and NOTE_CRYPTODESC_* print as hex in kdump and truss [V].
- ntsync, rdom, authissuer, launchgrant, perf and cryptoctl use invfo_kqfilter, so they are na.

**sdt.**
- Providers exist for jaildesc (10), ntsync (6), mac_capability (many), envfd (15), trustedzfs (29), linux pidfd (8), linux signalfd (6), dq/dqres, rdom (21), chan (57), opencrypto/cryptodev (56) and procdescriptor (11) [V counts].
- ifdesc has only 3. vnet_desc.c has 0, and linux_perf.c has 0 [V].
- share/dtrace has scripts for channel, envfd, procdesc, mac_capability, trustedzfs and jail. None exists for rdom, ifnet, vnet, ntsync or cryptodesc [V].
- Scripts that print f_type print the raw number (capsicum-xfer:46-62) [V]. No shared dtype-to-name translator exists in cddl/lib/libdtrace [V].

**aud.**
- Every 5BSD syscall in section 1 has an AUE number in sys/bsm/audit_kevents.h and a line in contrib/openbsm/etc/audit_event [V loop].
- Not audited (AUE_NULL): cap_xfer_rights_limit, cap_xfer_ioctls_limit, cap_xfer_fcntls_limit (1003-1005), cap_process (1011) and pddupfd (604) (syscalls.master) [V].
- AUE_PDOPENPID (43274), AUE_PDPTRACE (43275) and AUE_TIMERFD (43270) have no audit_event line, so praudit prints the number (upstream gap) [V].
- Types created only by ioctl (envfd GETINFO, zfshandle, cryptodesc, mac_capability, ntsync) are audited as AUE_IOCTL only [I].

**ddb.** file_type_to_name (kern_descrip.c:7007-7064) lacks DTYPE_INOTIFY, NTSYNC, LINUXPIDFD, LINUXSIGNALFD, LINUXPERF and IFNET. These print "unkn" [V].

**lin.**
- linprocfs fd links name eventfd, timerfd, signalfd, kqueue and inotify (linprocfs.c:2621-2632). pidfd, perf and ntsync print "anon_inode:[unknown]", where Linux prints [pidfd], [perf_event] and ntsync [V].
- fdinfo covers eventfd, timerfd and signalfd only (:2676-2701). There is no pidfd "Pid:" line [V].
- fdescfs names DQ files only (fdesc_vnops.c:890) [V].
- Low priority: RULES.md says 5BSD hosts run without linprocfs.

**man.**
- Pages exist: ntsync.4, mac_capability.4, envfd.2, trustedzfs.3 (no section 2/4 page for the zfshandle descriptor itself), channel.4, rdom.4 plus rdom_join.2, ifnet.2, vnet_create.2, auth_issuer.2, auth_grant.2, dq.4, procdesc.4 and pdfork.2.
- Pages whose SEE ALSO lacks procstat(1) and fstat(1): ntsync, mac_capability, envfd, rdom, ifnet, vnet_create, crypto.4, jail.2 and linux.4.
- crypto.4 never mentions cryptodesc (only libcryptodesc.3 does). linux.4 has no pidfd or signalfd (perf_event_open only at :77) [V].

**test.**
- usr.bin/procstat/tests/procstat_test.sh has one generic file_descriptor case (:155). No fstat, kdump or libprocstat tests directory exists. lib/libsysdecode/tests/sysdecode_test.c has no ioctl, caprights or kevent cases [V].
- Kernel tests check kinfo through F_KINFO or sysctl for envfd, zfshandle, ifnet, vnet, channel and dq (marked P). No test checks tool output.

**Bazel and make.** Every directory touched by the plan has both a Makefile and a BUILD.bazel: libprocstat, procstat (+tests), fstat, kdump, truss (+tests), libsysdecode (+tests), include [V ls]. No gap was found. A new test directory needs both files.

Not in the table:
- sockstat is na: no new type is a socket. jail_socket creates ordinary sockets [I].
- No gdb or lldb pretty-printer covers any file type (sys/tools/gdb/*.py has no f_type or DTYPE) [V]. So the column is na everywhere.
- lsof: section 4.

## 3. Footnote U: inherited upstream gaps the same work fixes
timerfd has the same gaps as jaildesc: no LPS mapping, "?" in procstat, nothing in fstat, CAP_TIMERFD_* missing from -C, AUE_TIMERFD missing from audit_event. inotify has no fstat case and no ddb name. These fixes could be sent upstream to FreeBSD unchanged, which meets the upstream quality bar.

## 4. lsof (sysutils/lsof 4.99.5)
- The port carries patch-Configure and patch-lib_dialects_freebsd_dlsof.h only. The dlsof.h patch is a _KERNEL header build fix for 16 (/usr/ports/sysutils/lsof/files) [V].
- No distfile is on this host, so the dialect source was not read.
- [I] lsof's FreeBSD dialect (4.97 and later) reads kinfo_file through sysctl and switches on kf_type. Types it does not know print as an unknown type with a number. All 5BSD types would therefore show without names, and jaildesc and ntsync too unless 4.99.5 added them upstream. Not checked: extract the distfile in a worker tmp/ and read lib/dialects/freebsd/dproc.c.
- Plan slice L below.

## 5. Plan, in slices (operator and debugging value first)

Sizes are rough added or changed lines.
"Ports machine" = userland in src or the ports tree, which a worker here can write as a patch for the coordinator.
"Kernel machine" = sys/ changes, which belong to the kernel machine through handoff/REQUESTS.md.
The memory notes say src work belongs to the kernel machine unless the owner approves otherwise, so even userland src slices need the owner's approval before a worker here commits them.

### S1. procstat -f / fstat see every type (userland, about 150 lines)
- lib/libprocstat/libprocstat.h: PS_FST_TYPE_JAILDESC, NTSYNC and TIMERFD. Choose the numbering policy first, ideally 5BSD-local types at 128 and up as in KF and DTYPE. Renumbering 17-25 changes the libprocstat ABI, so it is the owner's decision. If the owner says no, append the new values.
- lib/libprocstat/libprocstat.c:752-776: map the three types.
- usr.bin/procstat/procstat_files.c:400-525: letters for jaildesc (J), ntsync (S) and timerfd (T is taken by pts as "t", so use another letter, for example "F"; owner's choice). Add the matching libxo fd_type names.
- usr.bin/fstat/fstat.c:289-361: cases for jaildesc, ntsync, timerfd and inotify. Print paths for envfd and rdom, which the kernel already fills.
- procstat.1:403-447: add V, D, ? and the new letters; extend SEE ALSO. fstat.1:142-149: list every bracketed name.
- libprocstat.3 (:558-590): new constants.
- Tests: new usr.bin/procstat/tests cases (sh, ATF) that open one descriptor of each type the test VM can create and check the letter and libxo fd_type. Use `procstat --libxo json -f` so the output is stable. Add usr.bin/fstat/tests (new; Makefile and BUILD.bazel).
- Where: ports machine (userland). No kernel change.

### S2. procstat -C rights (userland, about 40 lines)
- usr.bin/procstat/procstat_files.c cap_desc: add every right listed under PS-C. Then make print_capability print the leftover unknown bits as hex instead of dropping them (:322-328). This root-cause fix stops the next new right from vanishing silently.
- Better: have procstat use sysdecode_cap_rights (lib/libsysdecode, generated from capsicum.h) for names, or add a build-time check that cap_desc covers every CAPRIGHT in capsicum.h. Either way the table cannot drift again.
- Test: a procstat -C case on a cap_rights_limit'ed jail descriptor and rdom descriptor.
- Where: ports machine.

### S3. Type details in procstat -f (userland plus a small libprocstat API, about 300 lines)
- Add `procstat_get_kinfo_file(fst)` (or per-type getters) to libprocstat with a Symbol.map entry, so tools can read kf_un. Today fs_typedep holds only the kinfo copy for sysctl-mode records [I from libprocstat.c usage at :1055-1648].
- procstat -f: details for channel (kind, peer pid, queued messages), envfd (size, generation, sealed), zfshandle (rights, valid), ifnet (index, generation), vnet (jid, flags), jaildesc (jid), procdesc (pid) and ntsync (kind and counts).
- Test: libxo JSON keys per type.
- Where: ports machine. Option for the kernel machine: authissuer and launchgrant fill nothing, so procstat can show only the letter. A kernel request adds a minimal identity there (for example the issuer id and the grant's expiry) without secrets.

### S4. kdump/truss decoding (userland, about 400 lines)
- usr.bin/truss/syscalls.c: entries with typed arguments for ifnet_open, ifnet_create, ifnet_derive, vnet_create, vnet_open, jail_socket, mount_anon, cap_xfer_get, cap_cloexec_get, cap_clofork_get, cap_xfer_*_limit, pdopenpid, pddupfd, pdptrace, pdwait, pdrfork, jail_attach_jd, jail_remove_jd, timerfd_* and __specialfd (decode SPECIALFD_* and the envfd name).
- usr.bin/kdump/kdump.c: the same syscalls in ktrsyscall, using sysdecode tables.
- lib/libsysdecode/mktables: tables for SPECIALFD_*, IFNET and VNET flags, and auth flags. flags.c: kevent fflags for EVFILT_JAIL, EVFILT_JAILDESC, EVFILT_ENVFD and EVFILT_CRYPTODESC (:411-450), plus a sysdecode_*.3 update.
- usr.bin/procstat/procstat_kqueue.c:51-66, :193-208: filter names and fflags for the four filters.
- include/Makefile and include BUILD.bazel: install dev/mac_capability/mac_capability_ioctl.h, if its contents are meant to be ABI (owner question). mkioctls then names those ioctls automatically.
- Tests: lib/libsysdecode/tests cases for the new tables. truss_test.sh cases for the new syscalls on a VM.
- Where: ports machine. Optional kernel-machine request: ktrstruct for launch_grant_info and channel message headers, so kdump can print them.

### S5. Kernel-side kinfo correctness (kernel machine, about 120 lines)
- Linux signalfd: either a real KF_TYPE (5BSD-local, 137) so the kf_signalfd it already fills is usable, or stop filling it.
- Linux perf: a KF type or at least kf_path "perf_event".
- Linux pidfd: keep PROCDESC but set a kf_flags bit, or give it its own type, so "P" is not ambiguous.
- dq: a kf_flags bit for "served object".
- ddb file_type_to_name (kern_descrip.c:7007-7064): add INOTIFY, NTSYNC, LINUX*, IFNET. Add a CTASSERT or a compile-time table so new DTYPEs cannot be missed.
- linprocfs.c:2621-2632 and :2676: pidfd and perf_event names, pidfd fdinfo "Pid:".
- Then S1/S3 add the userland side.

### S6. Man pages (userland docs, about 200 lines)
- SEE ALSO procstat(1) and fstat(1), plus a short "Observability" paragraph (letter, kqueue filter, DTrace provider, rights), in: ntsync.4, mac_capability.4, envfd.2, rdom.4, ifnet.2, vnet_create.2, jail.2 and procdesc.4.
- crypto.4: describe cryptodesc and cryptoctl and point to libcryptodesc.3.
- linux.4: pidfd, signalfd, perf.
- A section 4 page for the zfshandle descriptor (the type, rights, kqueue, procstat letter), or a section in trustedzfs.3.
- Lint with mandoc -Tlint.
- Where: ports machine.

### S7. DTrace (mostly kernel machine, about 150 lines)
- SDT probes in vnet_desc.c (create, open, hup), more in if_desc.c, and linux_perf.c: kernel machine.
- cddl/lib/libdtrace: a dtype.d inline table mapping f_type to a name. share/dtrace: rdom, ifnet, vnet, ntsync and cryptodesc observers, and switch the scripts that print a raw type= to the names. Ports machine.

### S8. Audit gaps (kernel machine and openbsm, about 40 lines)
- AUE numbers for cap_xfer_rights_limit, cap_xfer_ioctls_limit, cap_xfer_fcntls_limit, cap_process and pddupfd (syscalls.master, audit_kevents.h): kernel machine.
- contrib/openbsm/etc/audit_event lines for AUE_PDOPENPID, AUE_PDPTRACE and AUE_TIMERFD: userland, ports machine.
- OES has no events for the new types except DQ_REPLY. Whether operators need them is an owner question, and the work is the kernel machine's.

### L. lsof port (ports machine, sysutils/lsof)
- Read the 4.99.5 dialect first (in a worker tmp/).
- If it switches on kf_type, add names for every 5BSD KF_TYPE through a files/patch-lib_dialects_freebsd_dproc.c guarded by `#ifdef KF_TYPE_CHANNEL` (and so on), so the patch builds on stock FreeBSD too.
- Send the jaildesc, ntsync and timerfd parts upstream to lsof-org.
- About 80 lines. Test in a guest: `lsof -p` on a process holding each type.

Order: S1, then S2, S4 (kdump/truss), S6, S3, L, S7, S5, S8.
- S1, S2 and S4 are the operator and debugging wins and need no kernel change.
- S5 is the only blocker for complete Linux-type and authissuer/launchgrant output.

Total: about 1,600 lines across 8 slices, plus lsof.
Ports machine: S1, S2, S3, S4, S6, L, and the userland halves of S7 and S8 (about 1,250 lines).
Kernel machine: S5 and the kernel halves of S3, S4, S7 and S8 (about 350 lines).

## 6. Open questions for the owner
1. libprocstat PS_FST_TYPE numbering for 5BSD types: renumber to 128 and up (an ABI change, but before release) or append?
2. procstat letters for jaildesc, ntsync and timerfd.
3. Is mac_capability_ioctl.h meant to be a public, installed header?
4. May userland src slices S1-S4 and S6 be done on the ports machine, as with the earlier abi/5bsd-symbol-version item?

