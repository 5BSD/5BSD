.include <src.opts.mk>

PACKAGE=	capsule
PROG=		capsule
MAN=		capsule.8 capsule.conf.5
SRCS=		main.c bootstrap.c bootstrap_exec.c protected_storage.c protected_crypto.c mac_capability_setup.c mac_capability_claims.c mac_capability_reload.c \
	mac_capability_status.c mac_capability_mint.c \
	mac_capability_coal.c commands.c config.c config_report.c control.c event.c \
	capsule.c capsule_proto.c capsule_proto_claims.c loss_guard.c proc.c
CONFS=		capsule-daemon.conf
CONFSNAME=	capsule.conf
# Capsule is also the system's PID 1 implementation: run as PID 1 it takes on
# the init personality in capsule.c.  The boot copy is installed as
# /sbin/capsule.  Keep it outside /usr: a fresh installation may have /usr on a
# separate filesystem that has not been mounted when the kernel starts init.
# This is a second installed copy, rather than a hard link, so installation works
# when / and /usr are distinct filesystems.
CAPSULE= capsule
CAPSULEDIR= /sbin
CAPSULEOWN= ${BINOWN}
CAPSULEGRP= ${BINGRP}
CAPSULEMODE= ${BINMODE}
CAPSULEPACKAGE= capsule

# The 5BSD loader defaults select Capsule first.  Keep this package fragment as
# an upgrade-safe declaration for installations whose bootloader defaults have
# not yet been updated; /sbin/init remains a recovery candidate in both places.
CAPSULE_LOADER= capsule-loader.conf
CAPSULE_LOADERNAME= capsule.conf
CAPSULE_LOADERDIR= /boot/loader.conf.d
CAPSULE_LOADEROWN= ${BINOWN}
CAPSULE_LOADERGRP= ${BINGRP}
CAPSULE_LOADERMODE= 444
CAPSULE_LOADERPACKAGE= capsule
FILESGROUPS+= CAPSULE CAPSULE_LOADER

FILESGROUPS+= examples
examples= examples/desktop.conf \
	 examples/server.conf \
	 examples/embedded.conf \
	 examples/broker.conf \
	 examples/dynamic_claims.d
examplesDIR= ${SHAREDIR}/examples/capsule
examplesPACKAGE= capsule

# reroot() writes the static reroot seed into tmpfs: a copy of this
# dynamically linked program would lose its libraries under RB_REROOT.  The
# seed is built in reroot_seed/ from sbin/reroot_seed's source, as init(8)
# embeds it (sbin/init/Makefile).
SRCS+=		reroot_seed.embed.s
REROOT_SEED=	${.OBJDIR}/reroot_seed/reroot_seed
# During a NO_ROOT install, LIBC is rewritten under DESTDIR.  The seed is a
# build input and must track the libc from this object's world, not the
# partially populated staging tree (where a parallel stageworld can make it
# appear missing and trigger an install-time rebuild).
REROOT_SEED_LIBC=	${OBJTOP}/lib/libc/libc.a
ACFLAGS.reroot_seed.embed.s+= -I${.OBJDIR}/reroot_seed

HAS_TESTS=
SUBDIR.${MK_TESTS}+= tests

# OpenZFS's userspace wrappers must precede source kernel headers in its
# translation unit. Other Capsule units retain the ordinary source includes.
.for _source in ${SRCS:M*.c:Nprotected_storage.c}
CFLAGS.${_source}+= -I${SRCTOP}/sys
.endfor
CFLAGS+= -I${SRCTOP}/lib/libcapability
CFLAGS+= -I${SRCTOP}/lib/libchannel
CFLAGS+= -I${SRCTOP}/lib/libcapsulert
CFLAGS+= -I${SRCTOP}/lib/libcapbundle
CFLAGS+= -I${SRCTOP}/lib/libservice
CFLAGS+= -I${SRCTOP}/contrib/libucl/include
CFLAGS.protected_storage.c+= -DIN_BASE -DNEED_SOLARIS_BOOLEAN \
	-I${SRCTOP}/sys/contrib/openzfs/include \
	-I${SRCTOP}/sys/contrib/openzfs/lib/libspl/include \
	-I${SRCTOP}/sys/contrib/openzfs/lib/libspl/include/os/freebsd \
	-I${SRCTOP}/sys -I${SRCTOP}/cddl/compat/opensolaris/include \
	-include ${SRCTOP}/sys/contrib/openzfs/include/os/freebsd/spl/sys/ccompile.h \
	-include ${SRCTOP}/sys/modules/zfs/zfs_config.h
CFLAGS+= -I${SRCTOP}/lib/libtrustedzfs
LIBADD= md bsm capability channel crypt capsulert ucl util service trustedzfs zfs zutil nvpair spl pthread

.if ${MK_DTRACE} != "no"
SRCS+= capsule_provider.d
CFLAGS+= -I${.OBJDIR} -DWITH_DTRACE
.endif

.include <bsd.prog.mk>

# The seed is a separate program in its own object directory; build it
# before the object that embeds it, and again when its source or the static
# libc it links changes (its own Makefile relinks on either, but only when
# this rule runs it).
${REROOT_SEED}: ${SRCTOP}/sbin/reroot_seed/reroot_seed.c ${REROOT_SEED_LIBC}
	${_+_}cd ${.CURDIR}/reroot_seed && \
	    ${MAKE} all DIRPRFX=${DIRPRFX}reroot_seed/
reroot_seed.embed.${OBJ_EXT}: ${REROOT_SEED}
# Clean the seed in its own directory, as its own Makefile does: its object
# directory, or without one the products beside that Makefile, never the
# source directory itself.
clean: clean_reroot_seed
clean_reroot_seed: .PHONY
	${_+_}cd ${.CURDIR}/reroot_seed && ${MAKE} clean
cleandepend: cleandepend_reroot_seed
cleandepend_reroot_seed: .PHONY
	${_+_}cd ${.CURDIR}/reroot_seed && ${MAKE} cleandepend
