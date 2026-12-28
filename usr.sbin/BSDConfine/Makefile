#
# BSDConfine(8): the confine(1) session daemon (confine-and-learning-mode.md
# rev 3.3, slice CF2a).  A SwitchBoard unit of the base system: it ships
# as the Confine.cap capability bundle (org.5bsd.confine, exposing
# org.5bsd.Confine) and SwitchBoard starts it on demand.  It runs as root
# outside capability mode (ambient): it mounts, makes jails and opens dq(4)
# queues for each session.
#
.include <src.opts.mk>

PACKAGE=	confine
PROG=		BSDConfine
MAN=		BSDConfine.8 confine.7 confine.ucl.5
SRCS=		actor.c bsdconfine.c config.c cred.c mirror.c overlay_glue.c \
		pty.c seal.c session.c spawner.c staging.c zfs.c

DIRS+=		CF_CAP CF_CAP_UNITS CF_CAP_UNIT CF_CAP_BIN
CF_CAP=		/Capabilities/System/Confine.cap
CF_CAPPACKAGE=	confine
CF_CAP_UNITS=	${CF_CAP}/Units
CF_CAP_UNITSPACKAGE=	confine
CF_CAP_UNIT=	${CF_CAP_UNITS}/bsdconfine.unit
CF_CAP_UNITPACKAGE=	confine
CF_CAP_BIN=	${CF_CAP_UNIT}/bin
CF_CAP_BINPACKAGE=	confine

BINDIR=		${CF_CAP_BIN}

FILESGROUPS=	CAP_BUNDLE CAP_UNIT REVIEW
# What sessions hide and flag (5.3.7); confine review's classes (CF2c).
REVIEW=		confine-review.ucl
REVIEWDIR=	/etc/defaults
REVIEWMODE=	0444
REVIEWPACKAGE=	confine
CAP_BUNDLE=	capbundle/Bundle.ucl
CAP_BUNDLEDIR=	${CF_CAP}
CAP_BUNDLEMODE=	0444
CAP_BUNDLEPACKAGE=	confine
CAP_UNIT=	capbundle/bsdconfine.ucl
CAP_UNITDIR=	${CF_CAP_UNIT}
CAP_UNITNAME=	Unit.ucl
CAP_UNITMODE=	0444
CAP_UNITPACKAGE=	confine

CAPIMAGE_MANIFEST= ${CAP_UNIT}

CFLAGS+=	-I${SRCTOP}/lib/libconfine -I${FIDLGEN.confine}
# libdq.h and the dq(4) headers, for the controller.
CFLAGS.session.c+=	-I${SRCTOP}/lib/libdq -I${SRCTOP}/sys
CFLAGS.actor.c+=	-I${SRCTOP}/lib/libdq -I${SRCTOP}/sys
CFLAGS.overlay_glue.c+=	-I${SRCTOP}/lib/libdq -I${SRCTOP}/sys
CFLAGS.seal.c+=	-I${SRCTOP}/lib/libdq -I${SRCTOP}/sys
CFLAGS+=	-I${SRCTOP}/lib/libservice -I${SRCTOP}/lib/libchannel
CFLAGS+=	-I${SRCTOP}/contrib/libucl/include
.include "${SRCTOP}/lib/libfidl/runtime-includes.mk"
LIBADD=		confine dq service channel fidl_bsd ucl jail util bsm pthread md
WARNS?=		6
# Full binding at load: no lazy PLT work after the spawner forks.
LDFLAGS+=	-Wl,-z,now

CONFS=		confine.ucl
CONFSPACKAGE=	confine

HAS_TESTS=
SUBDIR.${MK_TESTS}+=	tests

# The generated bsd.confine.v1 C header (types only; libconfine has the
# code).
FIDL_BINDINGS+=	confine
FIDL_SCHEMAS.confine=	lib/libfidl/tests/zx.fidl \
			lib/libconfine/confine.fidl
FIDL_LIBRARY.confine=	bsd.confine.v1
.include "${SRCTOP}/lib/libfidl/fidl-bindings.mk"

.include <bsd.prog.mk>

_proginstall: installdirs-CF_CAP_BIN
