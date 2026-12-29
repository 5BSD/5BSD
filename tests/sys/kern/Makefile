.include <src.opts.mk>

PACKAGE=	tests

TESTSRC=	${SRCTOP}/contrib/netbsd-tests/kernel
.PATH:		${SRCTOP}/sys/kern

TESTSDIR=	${TESTSBASE}/sys/kern

CFLAGS+=	-I${SRCTOP}/tests

ATF_TESTS_C+=	aslr
# audit_token(3) ids and calls; pid_reuse_check lowers kern.pid_max.
ATF_TESTS_C+=	audit_token_test
TEST_METADATA.audit_token_test+=	is_exclusive="true" timeout="600"
# The responsible process (responsibility_set(2)); the role cases mint grants
# from a test issuer, which is global.
ATF_TESTS_C+=	responsibility_test
TEST_METADATA.responsibility_test+=	is_exclusive="true"
# channel(4) (slice S1): M_CHANNEL counts and DTrace consumers are global.
ATF_TESTS_C+=	channel_test
TEST_METADATA.channel_test+=	is_exclusive="true"
ATF_TESTS_C+=	channel_gc_test
TEST_METADATA.channel_gc_test+=	is_exclusive="true"
# Per-program lines and the system route (slice S4a): the system route
# and the test-kernel line hold are global.
ATF_TESTS_C+=	channel_inject_test
TEST_METADATA.channel_inject_test+=	is_exclusive="true"
ATF_TESTS_C+=	unix_gc_test
TEST_METADATA.unix_gc_test+=	is_exclusive="true"
ATF_TESTS_C+=	unix_gc_listener_test
TEST_METADATA.unix_gc_listener_test+=	is_exclusive="true"
ATF_TESTS_C+=	basic_signal
.if ${MACHINE_ARCH} == "amd64"
# Audit registration is global guest state.
ATF_TESTS_SH+=	linux_vectored2_test
${PACKAGE}FILES+=	linux_vectored2.c
ATF_TESTS_SH+=	linux_pidfd_test
${PACKAGE}FILES+=	linux_pidfd.c
${PACKAGE}FILES+=	linux_pidfd_probes.c
ATF_TESTS_SH+=	linux_madvise_test
${PACKAGE}FILES+=	linux_madvise.c
ATF_TESTS_SH+=	linux_futex2_test
${PACKAGE}FILES+=	linux_futex2.c
ATF_TESTS_SH+=	linux_xattrat_test
${PACKAGE}FILES+=	linux_xattrat.c
ATF_TESTS_SH+=	linux_evsig_test
${PACKAGE}FILES+=	linux_evsig.c
ATF_TESTS_SH+=	linux_pkey_test
${PACKAGE}FILES+=	linux_pkey.c
ATF_TESTS_SH+=	linux_machdep2_test
${PACKAGE}FILES+=	linux_machdep2.c
ATF_TESTS_SH+=	linux_ptrace_seize_test
${PACKAGE}FILES+=	linux_ptrace_seize.c
ATF_TESTS_SH+=	linux_ptrace_interrupt_test
${PACKAGE}FILES+=	linux_ptrace_interrupt.c
ATF_TESTS_SH+=	linux_ptrace_listen_test
${PACKAGE}FILES+=	linux_ptrace_listen.c
# The other ptrace programs of the linuxulator gate
# (tools/test/linuxulator/guest-*.sh); dq_regress/procnet/linux_procctl_test
# builds the Linux ones from these sources and runs them all.
${PACKAGE}FILES+=	linux_ptrace_registers.c linux_ptrace_lifecycle.c
${PACKAGE}FILES+=	linux_ptrace_user.c linux_ptrace_metadata.c
${PACKAGE}FILES+=	linux_ptrace_sigmask.c linux_proc_task.c
${PACKAGE}FILES+=	linux_ptrace_events.c linux_ptrace_xstate.c
${PACKAGE}FILES+=	linux_ptrace_pending.c linux_ptrace_exit_lifecycle.c
${PACKAGE}FILES+=	linux_ptrace_capmode.c
ATF_TESTS_SH+=	linux_adjtime_test
${PACKAGE}FILES+=	linux_adjtime.c
ATF_TESTS_SH+=	linux_fileflags_test
${PACKAGE}FILES+=	linux_fileflags.c
ATF_TESTS_SH+=	linux_misc2_test
${PACKAGE}FILES+=	linux_misc2.c
ATF_TESTS_SH+=	linux_openat2_test
${PACKAGE}FILES+=	linux_openat2.c
ATF_TESTS_SH+=	linux_pty_test
${PACKAGE}FILES+=	linux_pty.c
ATF_TESTS_SH+=	linux_sockopt_test
ATF_TESTS_SH+=	linux_socket_buffers_test
${PACKAGE}FILES+=	linux_socket_buffers.c
${PACKAGE}FILES+=	linux_sockopt.c
ATF_TESTS_SH+=	linux_mmapflags_test
${PACKAGE}FILES+=	linux_mmapflags.c
ATF_TESTS_SH+=	linux_cloneflags_test
${PACKAGE}FILES+=	linux_cloneflags.c
ATF_TESTS_SH+=	linux_fallocate_test
${PACKAGE}FILES+=	linux_fallocate.c
ATF_TESTS_SH+=	linux_personality_test
${PACKAGE}FILES+=	linux_personality.c
ATF_TESTS_SH+=	linux_mlockall_test
${PACKAGE}FILES+=	linux_mlockall.c
ATF_TESTS_SH+=	linux_openflags_test
${PACKAGE}FILES+=	linux_openflags.c
ATF_TESTS_SH+=	linux_small16_test
${PACKAGE}FILES+=	linux_small16.c
ATF_TESTS_SH+=	linux_timerhints_test
${PACKAGE}FILES+=	linux_timerhints.c
ATF_TESTS_SH+=	linux_quickwins_test
${PACKAGE}FILES+=	linux_quickwins.c
ATF_TESTS_SH+=	linux_prctl2_test
${PACKAGE}FILES+=	linux_prctl2.c
ATF_TESTS_SH+=	linux_statx2_test
${PACKAGE}FILES+=	linux_statx2.c
ATF_TESTS_SH+=	rdom_linux_pins_test
${PACKAGE}FILES+=	rdom_linux_forms.c
ATF_TESTS_SH+=	rdom_linux_member_test
TEST_METADATA.rdom_linux_member_test+=	is_exclusive="true"
${PACKAGE}FILES+=	rdom_linux_member.c
ATF_TESTS_SH+=	linux_rlimit_infinity_test
${PACKAGE}FILES+=	linux_rlimit_infinity.c
ATF_TESTS_SH+=	linux_rlimit_setinfinity_test
${PACKAGE}FILES+=	linux_rlimit_setinfinity.c
ATF_TESTS_SH+=	linux_rlimit2_test
${PACKAGE}FILES+=	linux_rlimit2.c
ATF_TESTS_SH+=	linux_rwf_test
${PACKAGE}FILES+=	linux_rwf.c
ATF_TESTS_SH+=	linux_mount_test
${PACKAGE}FILES+=	linux_mount.c
ATF_TESTS_SH+=	linux_peerpidfd_test
${PACKAGE}FILES+=	linux_peerpidfd.c
ATF_TESTS_SH+=	linux_break_futex_test
${PACKAGE}FILES+=	linux_break_futex.c
ATF_TESTS_SH+=	linux_break_pidfd_test
${PACKAGE}FILES+=	linux_break_pidfd.c
ATF_TESTS_SH+=	linux_break_epoll_test
${PACKAGE}FILES+=	linux_break_epoll.c
ATF_TESTS_SH+=	linux_epoll_signal_test
${PACKAGE}FILES+=	linux_epoll_signal.c
ATF_TESTS_SH+=	linux_unshare_test
${PACKAGE}FILES+=	linux_unshare.c linux_unshare_capmode.c
ATF_TESTS_SH+=	linux_break_files_test
${PACKAGE}FILES+=	linux_break_files.c
ATF_TESTS_SH+=	linux_break_sockets_test
${PACKAGE}FILES+=	linux_break_sockets.c
ATF_TESTS_SH+=	linux_break_mmap_test
${PACKAGE}FILES+=	linux_break_mmap.c
ATF_TESTS_SH+=	linux_vsock_test
${PACKAGE}FILES+=	linux_vsock.c
ATF_TESTS_SH+=	linux_splice_test
${PACKAGE}FILES+=	linux_splice.c
ATF_TESTS_SH+=	linux_break_signals_test
${PACKAGE}FILES+=	linux_break_signals.c
ATF_TESTS_SH+=	linux_signalfd_test
${PACKAGE}FILES+=	linux_signalfd.c
ATF_TESTS_SH+=	linux_signalfd_wake_test
${PACKAGE}FILES+=	linux_signalfd_wake.c linux_signalfd_ptrace.c
ATF_TESTS_SH+=	linux_futex_waitv_test
${PACKAGE}FILES+=	linux_futex_waitv.c
ATF_TESTS_SH+=	linux_mseal_test
ATF_TESTS_SH+=	linux_break_mseal_test
${PACKAGE}FILES+=	linux_break_mseal.c
ATF_TESTS_SH+=	linux_break_signalfd_test
${PACKAGE}FILES+=	linux_break_signalfd.c
ATF_TESTS_SH+=	linux_perf_event_test
${PACKAGE}FILES+=	linux_perf_event.c
ATF_TESTS_SH+=	linux_more_options_test
${PACKAGE}FILES+=	linux_more_options.c
${PACKAGE}FILES+=	perf_native_hold.c
ATF_TESTS_SH+=	linux_procfs_test
${PACKAGE}FILES+=	linux_procfs.c
${PACKAGE}FILES+=	linux_procfs_starnix.c
${PACKAGE}FILES+=	procfs_snapshot_teardown.c
ATF_TESTS_SH+=	linux_inotify_starnix_test
${PACKAGE}FILES+=	linux_inotify_starnix.c
ATF_TESTS_SH+=	linux_evdev_starnix_test
ATF_TESTS_SH+=	linux_uinput_starnix_test
${PACKAGE}FILES+=	linux_uinput_starnix.c
${PACKAGE}FILES+=	linux_evdev_starnix.c
${PACKAGE}FILES+=	linux_evdev_fixture.c
ATF_TESTS_SH+=	linux_terminal_starnix_test
${PACKAGE}FILES+=	linux_terminal_starnix.c
${PACKAGE}FILES+=	linux_io_uring_reference.c
${PACKAGE}FILES+=	linux_binder_reference.c
${PACKAGE}FILES+=	linux_fuse_rename.c
ATF_TESTS_SH+=	linux_numa_test
${PACKAGE}FILES+=	linux_numa.c
ATF_TESTS_SH+=	linux_statmount_test
${PACKAGE}FILES+=	linux_statmount.c
ATF_TESTS_SH+=	linux_cachestat_test
${PACKAGE}FILES+=	linux_cachestat.c
ATF_TESTS_SH+=	linux_tee_test
${PACKAGE}FILES+=	linux_tee.c
ATF_TESTS_SH+=	linux_break_procvm_test
${PACKAGE}FILES+=	linux_break_procvm.c
ATF_TESTS_SH+=	linux_trace_test
${PACKAGE}FILES+=	linux_tracee.c
${PACKAGE}FILES+=	linux_mseal.c
ATF_TESTS_SH+=	linux_busybox_test
${PACKAGE}FILES+=	linux_test.h
.endif
.if ${MACHINE_ARCH} == "aarch64"
ATF_TESTS_SH+=	linux_arm64_parity_test
${PACKAGE}FILES+=	linux_arm64_parity.c linux_test.h
.endif
.if ${MACHINE_ARCH} == "riscv64"
ATF_TESTS_SH+=	linux_riscv64_smoke_test
${PACKAGE}FILES+=	linux_riscv64_smoke.c linux_test.h
.endif
ATF_TESTS_C+=	cap_confinement_test
LIBADD.cap_confinement_test+=	pthread
ATF_TESTS_C+=	capmode_interp_test
ATF_TESTS_C+=	cap_xfer_test
ATF_TESTS_C+=	copy_file_range
.if ${MACHINE_ARCH} != "i386" && ${MACHINE_ARCH} != "powerpc"
# No support for atomic_load_64 on i386 or (32-bit) powerpc
ATF_TESTS_C+=	kcov
.endif
ATF_TESTS_C+=	kern_copyin
ATF_TESTS_C+=	kern_descrip_test
# One test modifies the maxfiles limit, which can cause spurious test failures.
TEST_METADATA.kern_descrip_test+= is_exclusive="true"
ATF_TESTS_SH+=	kern_file_lock_order_test
ATF_TESTS_SH+=	kinst_exclusion_test
TEST_METADATA.kinst_exclusion_test+=	is_exclusive="true"
PLAIN_TESTS_C+=	execve_overflow
ATF_TESTS_C+=	exterr_test
ATF_TESTS_C+=	envfd_test
LIBADD.envfd_test+=	pthread
TEST_METADATA.envfd_test+=	is_exclusive="true"
ATF_TESTS_C+=	fdgrowtable_test
ATF_TESTS_C+=	getdirentries_test
ATF_TESTS_C+=	jail_lookup_root
# struct kinfo_proc field offsets of the dev tree (audit_token(3) took spares).
ATF_TESTS_C+=	kinfo_proc_layout_test
ATF_TESTS_C+=	jail_thread
ATF_TESTS_C+=	jail_remove_sync
ATF_TESTS_C+=	jaildesc
ATF_TESTS_C+=	jail_posixipc_test
# Creates jails, a POSIX shm object and a message queue: alone.
TEST_METADATA.jail_posixipc_test+=	is_exclusive="true"
LIBADD.jail_posixipc_test+=	rt
ATF_TESTS_C+=	inotify_test
ATF_TESTS_SH+=	inotify_lifetime_test
${PACKAGE}FILES+=	linux_inotify_lifetime.c
ATF_TESTS_C+=	jaildesc_cap_test
ATF_TESTS_C+=	racct_boot_test
# Resource domains (rdom(4)): creates jails and changes kern.rdom.*: alone.
ATF_TESTS_C+=	rdom_test
TEST_METADATA.rdom_test+=	is_exclusive="true"
# E0b pre-change pins and the explicit-run hang contract (design 9.1).
ATF_TESTS_C+=	rdom_paths_test
TEST_METADATA.rdom_paths_test+=	is_exclusive="true"
ATF_TESTS_C+=	rdom_scremote_test
TEST_METADATA.rdom_scremote_test+=	is_exclusive="true"
ATF_TESTS_C+=	rdom_member_test
TEST_METADATA.rdom_member_test+=	is_exclusive="true"
# The memory counter of resource domains (rdom(4), slice E1): global counters.
ATF_TESTS_C+=	rdom_mem_test
TEST_METADATA.rdom_mem_test+=	is_exclusive="true"
# Memory limits in the VM system (rdom(4), slice E4a): global counters, swap.
ATF_TESTS_C+=	rdom_mem_vm_test
TEST_METADATA.rdom_mem_vm_test+=	is_exclusive="true"
# CPU bandwidth of resource domains (rdom(4), slice E2): CPU-time bounds, alone.
ATF_TESTS_C+=	rdom_cpu_test
TEST_METADATA.rdom_cpu_test+=	is_exclusive="true"
ATF_TESTS_C+=	kill_zombie
# kldload(2)/kldunload(2)/kldunloadf(2) refused in capability mode (GP3); loads
# and unloads the empty module kldcap.ko (sys/modules/kldcap_test), global.
ATF_TESTS_C+=	kld_capmode_test
TEST_METADATA.kld_capmode_test+=	is_exclusive="true"
# LinuxKPI request_firmware_nowait(THIS_MODULE, ...) from a KLD, and the
# firmware(9) /boot/firmware read behind it; loads the test module lkpifw.ko
# (sys/modules/lkpifw_test) and writes /boot/firmware, global.
ATF_TESTS_C+=	lkpi_firmware_test
TEST_METADATA.lkpi_firmware_test+=	is_exclusive="true"
.if ${MK_OPENSSL} != "no"
ATF_TESTS_C+=	ktls_test
ATF_TESTS_C+=	ssl_sendfile
.endif
ATF_TESTS_C+=	ktrace_test
ATF_TESTS_C+=	listener_wakeup
ATF_TESTS_C+=	lookup_dotdot_search_test
ATF_TESTS_C+=	lookup_empty_path_test
ATF_TESTS_C+=	module_test
ATF_TESTS_C+=	pdrfork
ATF_TESTS_C+=	pdwait
ATF_TESTS_C+=	jobdesc_test
LIBADD.jobdesc_test+=	util
CFLAGS.jobdesc_test+= -I${SRCTOP}/sys/dev/mac_capability
# Regression of the real cwd/root/path presentation paths (1c-iii-c);
# sets kern.chroot_allow_open_directories and mounts linprocfs.
ATF_TESTS_C+=	pwd_paths_test
TEST_METADATA.pwd_paths_test+=	is_exclusive="true" timeout="600"
ATF_TESTS_C+=	prace
ATF_TESTS_C+=	procdesc
# Pid hold and release of process descriptors; lowers kern.pid_max.
ATF_TESTS_C+=	procdesc_pid_test
TEST_METADATA.procdesc_pid_test+=	is_exclusive="true" timeout="600"
ATF_TESTS_C+=	ptrace_test
TEST_METADATA.ptrace_test+=		timeout="15"
# ptrace__kill_paths_unattached sets kern.kill_on_debugger_exit.
TEST_METADATA.ptrace_test+=		is_exclusive="true"
# What an interruptible sleep returns after a debugger attached, read or
# wrote, and detached; sets debug.ptrace_attach_transparent.  The
# presleep cases hold the target in a fusefs lookup (fusefs.ko).
ATF_TESTS_C+=	ptrace_sleep_test
TEST_METADATA.ptrace_sleep_test+=	is_exclusive="true" timeout="300"
ATF_TESTS_C+=	reaper
ATF_TESTS_C+=	resolve_beneath_test
ATF_TESTS_C+=	sched_affinity
# Scheduler pins (S0 of the new-scheduler program): what ULE does today, in
# the classes must-keep and may-differ; see sched_pins.h and
# designs/sched-s0-pins.md.  They pin CPUs and start realtime spinners, so
# they run alone, in a disposable guest only.
ATF_TESTS_C+=	sched_pins_lend_test
ATF_TESTS_C+=	sched_pins_order_test
ATF_TESTS_C+=	sched_pins_place_test
ATF_TESTS_C+=	sched_pins_rdom_test
ATF_TESTS_C+=	sched_pins_sysctl_test
ATF_TESTS_SH+=	sched_pins_dtrace_test
PROGS+=		sched_pins_helper
TEST_METADATA.sched_pins_lend_test+=	is_exclusive="true"
TEST_METADATA.sched_pins_order_test+=	is_exclusive="true"
TEST_METADATA.sched_pins_place_test+=	is_exclusive="true"
TEST_METADATA.sched_pins_rdom_test+=	is_exclusive="true"
TEST_METADATA.sched_pins_sysctl_test+=	is_exclusive="true"
TEST_METADATA.sched_pins_dtrace_test+=	is_exclusive="true"
LIBADD.sched_pins_lend_test+=		pthread
CFLAGS.sched_pins_rdom_test+=		-I${SRCTOP}/sys
ATF_TESTS_C+=	shutdown_dgram
ATF_TESTS_C+=	sigaltstack
# SIGKILL to a debugger-held tracee; sets debug.ptrace_attach_transparent
# and kern.kill_on_debugger_exit.
ATF_TESTS_C+=	sigkill_traced_test
TEST_METADATA.sigkill_traced_test+=	is_exclusive="true" timeout="300"
ATF_TESTS_C+=	sigwait
ATF_TESTS_C+=	socket_accept
ATF_TESTS_C+=	socket_accf
ATF_TESTS_C+=	socket_msg_trunc
ATF_TESTS_C+=	socket_msg_waitall
ATF_TESTS_C+=	socket_splice
# The WaspNest VSOCK, device-model, live-guest, and transport harnesses live in
# package-specific subdirectories; see TESTS_SUBDIRS below.

TEST_METADATA.sigwait+=	is_exclusive="true"
.if ${MACHINE_ARCH} != "i386" && ${MACHINE_ARCH:Mpowerpc*} == ""
ATF_TESTS_C+=	subr_physmem_test
.endif
PLAIN_TESTS_C+=	subr_unit_test
ATF_TESTS_C+=	sysctl_kern_proc
ATF_TESTS_C+=	sys_getrandom
ATF_TESTS_C+=	timerfd
LIBADD.timerfd+=	pthread
# One test modifies the system time.
TEST_METADATA.timerfd+=	is_exclusive="true"
ATF_TESTS_C+=	timerfd_cap_test
ATF_TESTS_C+=	fcntl_readahead_cap_test
ATF_TESTS_C+=	posix_fadvise_cap_test
ATF_TESTS_C+=	tty_pts
ATF_TESTS_C+=	unix_connectat
ATF_TESTS_C+=	unix_dgram
ATF_TESTS_C+=	unix_passfd_dgram
TEST_METADATA.unix_passfd_dgram+=	is_exclusive="true"
ATF_TESTS_C+=	unix_passfd_stream
TEST_METADATA.unix_passfd_stream+=	is_exclusive="true"
ATF_TESTS_C+=	unix_seqpacket_test
TEST_METADATA.unix_seqpacket_test+=	timeout="15"
ATF_TESTS_C+=	unix_stream
# In-kernel test of the virtio 9P transport scatter list (ktest_virtio_p9fs.ko).
ATF_TESTS_PYTEST+=	virtio_p9fs_sglist_test.py
# In-kernel test of virtio-iommu identity domains (ktest_virtio_iommu.ko).
ATF_TESTS_PYTEST+=	virtio_iommu_identity_test.py
TEST_METADATA.virtio_iommu_identity_test+=	is_exclusive="true"
ATF_TESTS_C+=	waitpid_nohang
ATF_TESTS_C+=	pdeathsig
ATF_TESTS_C+=	sigsys
TEST_METADATA.sigsys+=	is_exclusive="true"

ATF_TESTS_SH+=	coredump_phnum_test
ATF_TESTS_SH+=	dtrace_catalog_test
ATF_TESTS_SH+=	dtrace_fbt_exclusion_test
TEST_METADATA.dtrace_fbt_exclusion_test+=	is_exclusive="true"
ATF_TESTS_SH+=	dtrace_signal_actions_test
TEST_METADATA.dtrace_signal_actions_test+=	is_exclusive="true"
ATF_TESTS_SH+=	logsigexit_test
ATF_TESTS_SH+=	jailmeta
ATF_TESTS_SH+=	sonewconn_overflow
TEST_METADATA.sonewconn_overflow+=	required_programs="python"
TEST_METADATA.sonewconn_overflow+=	required_user="root"
TEST_METADATA.sonewconn_overflow+=	is_exclusive="true"
ATF_TESTS_SH+=	sendfile_test
ATF_TESTS_SH+=	sysctl_security_jail_children

${PACKAGE}FILES+=	sonewconn_overflow.py
${PACKAGE}FILESMODE_sonewconn_overflow.py=0555

BINDIR=		${TESTSDIR}
PROGS+=		capmode_interp_helper
# The same helper linked two more ways: statically, and with a 256-byte
# placeholder PT_INTERP that capmode_interp_test overwrites in a copy to
# point at an interpreter of its own choosing.
PROGS+=		capmode_interp_static_helper
SRCS.capmode_interp_static_helper=	capmode_interp_helper.c
NO_SHARED.capmode_interp_static_helper=	yes
PROGS+=		capmode_interp_foreign_helper
SRCS.capmode_interp_foreign_helper=	capmode_interp_helper.c
CAPMODE_INTERP_PAD=	/${:U:range=255:@i@p@:ts}
LDFLAGS.capmode_interp_foreign_helper+=	-Wl,--dynamic-linker=${CAPMODE_INTERP_PAD}
PROGS+=		audit_token_helper
# The image a role grant pins: static, as the exec of a pinned image is a
# set-id exec whose loader would take the grant's library directories.
PROGS+=		responsibility_helper
NO_SHARED.responsibility_helper=	yes
PROGS+=		coredump_phnum_helper
PROGS+=		dtrace_signal_actions_helper
PROGS+=		pdeathsig_helper
PROGS+=		pwd_paths_helper
PROGS+=		channel_inject_helper
# channel_inject_test's PID 1 fixture: static, it runs before anything
# else is mounted.
PROGS+=		channel_inject_init
NO_SHARED.channel_inject_init=	yes
.if ${MACHINE_ARCH} == "amd64"
# Native halves of the linuxulator ptrace gate; see above.
PROGS+=		linux_ptrace_kill_native
PROGS+=		linux_ptrace_native
PROGS+=		rdom_linux_native
PROGS+=		linux_ptrace_capmode
# linux_perf_event_test limits a descriptor's ioctls with it.
PROGS+=		linux_perf_ioctl_limit
PROGS+=		ptrace_exit_native
.endif

CFLAGS.aslr+=				-I${SRCTOP}/tests
LIBADD.aslr+=				util
LIBADD.copy_file_range+=		md
LIBADD.jail_lookup_root+=		jail util
LIBADD.jail_thread+=			jail pthread
LIBADD.jail_remove_sync+=		jail
LIBADD.pwd_paths_test+=			jail util
LIBADD.jaildesc+=			kvm pthread
LIBADD.ssl_sendfile+=			pthread crypto ssl
CFLAGS.sys_getrandom+=			-I${SRCTOP}/sys/contrib/zstd/lib
LIBADD.sys_getrandom+=			zstd
LIBADD.sys_getrandom+=			c
LIBADD.sys_getrandom+=			pthread
LIBADD.ptrace_test+=			pthread
LIBADD.ptrace_sleep_test+=		pthread
LIBADD.unix_connectat+=			util
LIBADD.unix_seqpacket_test+=		pthread
LIBADD.inotify_test+=			util
LIBADD.jaildesc_cap_test+=		jail
LIBADD.rdom_test+=			jail pthread util
LIBADD.rdom_paths_test+=		jail pthread
LIBADD.rdom_scremote_test+=		jail pthread
LIBADD.rdom_member_test+=		jail pthread util procstat
LIBADD.rdom_mem_test+=			pthread
CFLAGS.rdom_mem_test+=			-I${SRCTOP}/sys
LIBADD.rdom_mem_vm_test+=		pthread
CFLAGS.rdom_mem_vm_test+=		-I${SRCTOP}/sys
LIBADD.rdom_cpu_test+=			jail pthread
CFLAGS.rdom_cpu_test+=			-I${SRCTOP}/sys
CFLAGS.rdom_paths_test+=		-I${SRCTOP}/sys
LIBADD.audit_token_test+=		bsm
LIBADD.audit_token_helper+=		bsm
LIBADD.responsibility_test+=		bsm
LIBADD.channel_test+=			bsm pthread rt
LIBADD.channel_gc_test+=		pthread
LIBADD.channel_inject_test+=		bsm jail pthread
LIBADD.channel_inject_init+=		bsm
# R13 reaches capprotect through the mac_capability(4) device headers.
CFLAGS.channel_test+=			-I${SRCTOP}/sys
CFLAGS.channel_gc_test+=		-I${SRCTOP}/sys
LIBADD.dtrace_signal_actions_helper+=	pthread
LIBADD.kcov+=				pthread
CFLAGS.ktls_test+=			-DOPENSSL_API_COMPAT=0x10100000L
LIBADD.ktls_test+=			crypto util
LIBADD.listener_wakeup+=		pthread
LIBADD.procdesc+=			kvm pthread
LIBADD.shutdown_dgram+=			pthread
LIBADD.sigkill_traced_test+=		pthread
LIBADD.socket_msg_waitall+=		pthread
LIBADD.socket_splice+=			pthread
LIBADD.fdgrowtable_test+=		util pthread kvm procstat
LIBADD.sigwait+=			rt
LIBADD.ktrace_test+=			sysdecode
LIBADD.unix_passfd_dgram+=		jail
LIBADD.unix_passfd_stream+=		jail
LIBADD.unix_stream+=			pthread

NETBSD_ATF_TESTS_C+=	lockf_test
NETBSD_ATF_TESTS_C+=	mqueue_test
NETBSD_ATF_TESTS_C+=	sysv_test

CFLAGS.mqueue_test+=	-I${SRCTOP}/tests
LIBADD.mqueue_test+=	rt
LIBADD.tty_pts+=	util

ATF_TESTS_C+=	libkern_crc32
SRCS.libkern_crc32+=	libkern_crc32.c
.PATH: ${SRCTOP}/sys/libkern
SRCS.libkern_crc32+=	gsb_crc32.c
CFLAGS.libkern_crc32+=	-DTESTING
.if ${MACHINE_ARCH} == "amd64" || ${MACHINE_ARCH} == "i386"
.PATH: ${SRCTOP}/sys/libkern/x86
SRCS.libkern_crc32+=	crc32_sse42.c
.elif ${MACHINE_CPUARCH} == "aarch64"
.PATH: ${SRCTOP}/sys/libkern/arm64
SRCS.libkern_crc32+=	crc32c_armv8.S
.endif

CFLAGS.subr_physmem.c+=	-D_WANT_FREEBSD_BITSET
SRCS.subr_physmem_test+= subr_physmem_test.c subr_physmem.c

# subr_unit.c contains functions whose prototypes lie in headers that cannot be
# included in userland.  But as far as subr_unit_test goes, they're effectively
# static.  So it's ok to disable -Wmissing-prototypes for this program.
CFLAGS.subr_unit.c+=	-Wno-missing-prototypes
SRCS.subr_unit_test+=	subr_unit.c

CFLAGS.exterr_test+=	-I${SRCTOP}/tests
CFLAGS.pdwait+=		-I${SRCTOP}/tests
CFLAGS.procdesc+=	-I${SRCTOP}/tests
CFLAGS.ptrace_test+=	-I${SRCTOP}/tests
CFLAGS.ptrace_sleep_test+=	-I${SRCTOP}/sys/fs/fuse

WARNS?=	3

TESTS_SUBDIRS+=	acct
TESTS_SUBDIRS+=	execve
TESTS_SUBDIRS+=	pipe
TESTS_SUBDIRS+=	tty
TESTS_SUBDIRS+=	waspnest_core
TESTS_SUBDIRS+=	vsock_device_harness
TESTS_SUBDIRS+=	vsock_e2e
TESTS_SUBDIRS+=	vsock_rx_harness

.include <netbsd-tests.test.mk>

.include <bsd.test.mk>
