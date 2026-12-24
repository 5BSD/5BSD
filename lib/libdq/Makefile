#
# DescriptorQueue controller library (libdq).
#

.include <src.opts.mk>

PACKAGE=	dq
LIB=		dq
SHLIB_MAJOR=	1
SRCS=		libdq.c libdq_serve.c libdq_swapnames.c libdq_tree.c \
		libdq_walk.c \
		libdq_overlay.c libdq_overlay_actor.c libdq_overlay_copy.c \
		libdq_overlay_index.c
SRCS+=		libdq_overlay_interp.h
LIBADD=		capability md pthread

# The Linux brands' PT_INTERP paths, which the overlay refuses to exec
# (confine D16, rev 3.1 R5-L4), generated from the kernel's brandinfo so
# the list follows sys/*/linux.
LINUX_SYSVECS=	${SRCTOP}/sys/amd64/linux/linux_sysvec.c \
		${SRCTOP}/sys/arm64/linux/linux_sysvec.c
CLEANFILES+=	libdq_overlay_interp.h
CFLAGS+=	-I${.OBJDIR}
libdq_overlay_interp.h: ${LINUX_SYSVECS}
	(echo '/* Generated from sys/{amd64,arm64}/linux/linux_sysvec.c: the'; \
	echo '   Linux brands'"'"' interp_path, every architecture. */'; \
	echo 'static const char *const ovl_linux_interps[] = {'; \
	sed -n 's/^[[:space:]]*\.interp_path[[:space:]]*=[[:space:]]*\("[^"]*"\).*/	\1,/p' \
	    ${LINUX_SYSVECS} | sort -u; \
	echo '};') > ${.TARGET}

MAN=		libdq.3
MLINKS+=	libdq.3 dq_open.3 \
		libdq.3 dq_get_stats.3 \
		libdq.3 dq_set_queue_depth.3 \
		libdq.3 dq_queue_set_flags.3 \
		libdq.3 dq_queue_execdecide.3 \
		libdq.3 dq_policy_default.3 \
		libdq.3 dq_ident_from_stat.3 \
		libdq.3 dq_mint_file.3 \
		libdq.3 dq_mint_observer.3 \
		libdq.3 dq_revoke.3 \
		libdq.3 dq_set_ident.3 \
		libdq.3 dq_set_policy.3 \
		libdq.3 dq_read_events.3 \
		libdq.3 dq_event_first.3 \
		libdq.3 dq_event_next.3 \
		libdq.3 dq_event_body.3 \
		libdq.3 dq_reply.3 \
		libdq.3 dq_dispatch.3 \
		libdq.3 dq_observe_connect.3 \
		libdq.3 dq_observe_list_queues.3 \
		libdq.3 dq_observe_list_objects.3 \
		libdq.3 dq_observe_subscribe.3 \
		libdq.3 dq_get_stats2.3 \
		libdq.3 dq_get_stats2_sized.3 \
		libdq.3 dq_mint_file_flags.3 \
		libdq.3 dq_push_vnode_note.3 \
		libdq.3 dq_push_notify_ident.3 \
		libdq.3 dq_push_invalidate.3 \
		libdq.3 dq_attach.3 \
		libdq.3 dq_attach_starts.3 \
		libdq.3 dq_attach_starts_flags.3 \
		libdq.3 dq_jail_bind.3 \
		libdq.3 dq_event_jail.3 \
		libdq.3 dq_event_follow.3 \
		libdq.3 dq_event_resolve_root.3 \
		libdq.3 dq_event_resolve.3 \
		libdq.3 dq_reply_resolve_pass.3 \
		libdq.3 dq_reply_resolve_errno.3 \
		libdq.3 dq_event_read.3 \
		libdq.3 dq_event_write.3 \
		libdq.3 dq_event_setattr.3 \
		libdq.3 dq_event_fsync.3 \
		libdq.3 dq_event_fallocate.3 \
		libdq.3 dq_event_fspacectl.3 \
		libdq.3 dq_event_lock.3 \
		libdq.3 dq_event_unlock_all.3 \
		libdq.3 dq_event_ioctl.3 \
		libdq.3 dq_event_interrupt.3 \
		libdq.3 dq_event_reply_record.3 \
		libdq.3 dq_reply_write.3 \
		libdq.3 dq_reply_postop.3 \
		libdq.3 dq_postop_from_stat.3 \
		libdq.3 dq_reply_fspacectl.3 \
		libdq.3 dq_reply_lock.3 \
		libdq.3 dq_reply_ioctl.3 \
		libdq.3 dq_reply_errno_allowed.3 \
		libdq.3 dq_reply_errno_allowed_fs.3 \
		libdq.3 dq_resolve_errno_allowed.3 \
		libdq.3 dq_serve_state_create.3 \
		libdq.3 dq_serve_state_destroy.3 \
		libdq.3 dq_serve_state_owners.3 \
		libdq.3 dq_serve_file.3 \
		libdq.3 dq_resolve_accepts.3 \
		libdq.3 dq_resolve_errno_allowed_ev.3 \
		libdq.3 dq_resolve_errno_allowed_ev_fs.3 \
		libdq.3 dq_event_resolve_ext.3 \
		libdq.3 dq_event_cred.3 \
		libdq.3 dq_cred_groupmember.3 \
		libdq.3 dq_access.3 \
		libdq.3 dq_reply_resolve_fd.3 \
		libdq.3 dq_reply_resolve_attr.3 \
		libdq.3 dq_reply_resolve_link.3 \
		libdq.3 dq_reply_resolve_ok.3 \
		libdq.3 dq_reply_resolve_swap.3 \
		libdq.3 dq_limits_init.3 \
		libdq.3 dq_limits_rights.3 \
		libdq.3 dq_limits_fcntls.3 \
		libdq.3 dq_limits_ioctls.3 \
		libdq.3 dq_limits_xfer_rights.3 \
		libdq.3 dq_limits_xfer_fcntls.3 \
		libdq.3 dq_limits_xfer_ioctls.3 \
		libdq.3 dq_limits_xfer.3 \
		libdq.3 dq_limits_cloexec.3 \
		libdq.3 dq_limits_clofork.3 \
		libdq.3 dq_reply_resolve_pass_limits.3 \
		libdq.3 dq_reply_resolve_fd_limits.3 \
		libdq.3 dq_reply_resolve_swap_limits.3 \
		libdq.3 dq_swap_names_create.3 \
		libdq.3 dq_swap_names_destroy.3 \
		libdq.3 dq_swap_names_add.3 \
		libdq.3 dq_swap_answer.3 \
		libdq.3 dq_swap_names_resolve.3 \
		libdq.3 dq_swap_names_set_hook.3 \
		libdq.3 dq_reply_resolve_real_limits.3 \
		libdq.3 dq_reply_resolve_realp_limits.3 \
		libdq.3 dq_tree_create.3 \
		libdq.3 dq_tree_destroy.3 \
		libdq.3 dq_tree_objects.3 \
		libdq.3 dq_tree_get_counts.3 \
		libdq.3 dq_serve_tree.3 \
		libdq.3 dq_tree_root.3 \
		libdq.3 dq_policy_default_dir.3 \
		libdq.3 dq_mint_dir.3 \
		libdq.3 dq_ident_from_lstat.3 \
		libdq.3 dq_reply_resolve_fd_symlink.3 \
		libdq.3 dq_reply_resolve_real.3 \
		libdq.3 dq_reply_resolve_realp.3 \
		libdq.3 dq_event_readdir.3 \
		libdq.3 dq_dirent_add.3 \
		libdq.3 dq_reply_readdir.3 \
		libdq.3 dq_event_extattr.3 \
		libdq.3 dq_event_acl.3 \
		libdq.3 dq_reply_extattr.3 \
		libdq.3 dq_reply_acl.3 \
		libdq.3 dq_standing_add.3 \
		libdq.3 dq_standing_add_limits.3 \
		libdq.3 dq_standing_del.3 \
		libdq.3 dq_standing_flush.3 \
		libdq.3 dq_standing_add_defaults.3 \
		libdq.3 dq_execguard_bind.3 \
		libdq.3 dq_execguard_arm.3 \
		libdq.3 dq_execguard_watch.3 \
		libdq.3 dq_exec_attach_token.3 \
		libdq.3 dq_exec_token_info.3 \
		libdq.3 dq_event_exec.3 \
		libdq.3 dq_event_exec_result.3 \
		libdq.3 dq_exec_answer_init.3 \
		libdq.3 dq_reply_exec.3 \
		libdq.3 dq_exec_fd.3 \
		libdq.3 dq_exec_offer_check.3 \
		libdq.3 dq_overlay_create.3 \
		libdq.3 dq_overlay_reconcile.3 \
		libdq.3 dq_overlay_root.3 \
		libdq.3 dq_overlay_set_policy.3 \
		libdq.3 dq_overlay_set_actor.3 \
		libdq.3 dq_overlay_set_mirror.3 \
		libdq.3 dq_overlay_mirror_forget.3 \
		libdq.3 dq_overlay_set_interpreters.3 \
		libdq.3 dq_overlay_set_crashhook.3 \
		libdq.3 dq_overlay_notice.3 \
		libdq.3 dq_serve_overlay.3 \
		libdq.3 dq_overlay_changes.3 \
		libdq.3 dq_overlay_destroy.3 \
		libdq.3 dq_overlay_actor_apply.3 \
		libdq.3 dq_overlay_actor_call.3 \
		libdq.3 dq_overlay_actor_serve.3

# libdq.h installs to /usr/include.  The kernel ABI headers it includes,
# <dev/dq/dq.h> and <dev/dq/dq_observe_proto.h>, are installed under
# /usr/include/dev/dq by include/Makefile (the DQ INCSGROUP, in the
# clibs-dev package), so they are not installed a second time from here.
INCS=		libdq.h

CFLAGS+=	-I${SRCTOP}/sys -I${SRCTOP}/lib/libcapability

WARNS?=		6

HAS_TESTS=
SUBDIR.${MK_TESTS}+=	tests

.include <bsd.lib.mk>
