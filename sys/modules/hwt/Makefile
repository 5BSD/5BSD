.PATH:  ${SRCTOP}/sys/dev/hwt

KMOD	= hwt
EXPORT_SYMS= hwt_backend_register hwt_backend_unregister hwt_cpu_get \
	hwt_record_ctx hwt_record_try_ctx
SRCS	=			\
	hwt.c			\
	hwt_backend.c		\
	hwt_config.c		\
	hwt_context.c		\
	hwt_contexthash.c	\
	hwt_cpu.c		\
	hwt_hook.c		\
	hwt_ioctl.c		\
	hwt_owner.c		\
	hwt_ownerhash.c		\
	hwt_record.c		\
	hwt_thread.c		\
	hwt_vm.c

.include <bsd.kmod.mk>
