.include <src.opts.mk>

PACKAGE=	bsdnetwork
PROG=	BSDNetwork
MAN=		BSDNetwork.8
SRCS=		networkcmp.c config.c policy.c resolver.c pf_session.c state.c
SRCS+=		session_budget.c fabric_control.c fabric_handoffs.c fabric_worker.c fabric_spawn.c fabric_spawner.c fabric_supervisor.c
SRCS+=		fabric_admission.c fabric_request.c fabric_dispatch.c fabric_broker_identity.c fabric_session.c fabric_sessions.c
SRCS+=		fabric_budget.c fabric_limits.c fabric_keeper.c fabric_keeper_wire.c fabric_keeper_inspect.c fabric_inventory.c fabric_inventory_scan.c fabric_inventory_server.c
SRCS+=		fabric_snapshot.c fabric_snapshot_wire.c fabric_store.c fabric_queue.c fabric_pool.c
CFLAGS+=	-I${SRCTOP}/lib/libmapstate

# Full binding at load (no lazy PLT): everything the linker needs is resolved
# during exec, before the daemon enters capability mode, so no library work
# remains once the sandbox closes.  Pairs with bundle-local libraries resolved
# via switchboard's LD_LIBRARY_PATH_FDS delivery.
LDFLAGS+=	-Wl,-z,now
CFLAGS+=	-I${SRCTOP}/lib/libauditcmp
CFLAGS+=	-I${SRCTOP}/lib/libchannel
CFLAGS+=	-I${SRCTOP}/lib/libnetworkcmp
CFLAGS+=	-I${FIDLGEN.networkcmp}
CFLAGS+=	-I${SRCTOP}/lib/libfidl/include
CFLAGS+=	-I${SRCTOP}/lib/libservice
CFLAGS+=	-I${SRCTOP}/lib/libfilesystemcmp
CFLAGS+=	-I${SRCTOP}/contrib/libucl/include
CFLAGS+=	-I${SRCTOP}/sys
LIBADD=		auditcmp channel fidl_bsd filesystemcmp logcmp networkcmp pthread service ucl
CFLAGS+=	-I${SRCTOP}/lib/libnotify
CFLAGS+=	-I${SRCTOP}/lib/libsysctlcmp
LIBADD+=	notify sysctlcmp mapstate bsm
CFLAGS+=	-I${SRCTOP}/lib/liblogcmp

DIRS+=		NETWORKCMP_CAP NETWORKCMP_CAP_UNITS NETWORKCMP_CAP_UNIT \
		NETWORKCMP_CAP_BIN NETWORKCMP_CAP_CONFIG
NETWORKCMP_CAP=	/Capabilities/System/Network.cap
NETWORKCMP_CAPPACKAGE=	bsdnetwork
NETWORKCMP_CAP_UNITS=	${NETWORKCMP_CAP}/Units
NETWORKCMP_CAP_UNIT=	${NETWORKCMP_CAP_UNITS}/bsdnetwork.unit
NETWORKCMP_CAP_BIN=	${NETWORKCMP_CAP_UNIT}/bin
NETWORKCMP_CAP_BINPACKAGE=	bsdnetwork
NETWORKCMP_CAP_CONFIG=	${NETWORKCMP_CAP_UNIT}/Config
NETWORKCMP_CAP_UNITSPACKAGE=	bsdnetwork
NETWORKCMP_CAP_UNITPACKAGE=	bsdnetwork
NETWORKCMP_CAP_CONFIGPACKAGE=	bsdnetwork

BINDIR=		${NETWORKCMP_CAP_BIN}

FILESGROUPS=	CAP_BUNDLE CAP_UNIT
CAP_BUNDLE=	capbundle/Bundle.ucl
CAP_BUNDLEDIR=	${NETWORKCMP_CAP}
CAP_BUNDLEMODE=	0444
CAP_UNIT=	capbundle/bsdnetwork.ucl
CAP_UNITDIR=	${NETWORKCMP_CAP_UNIT}
CAP_UNITNAME=	Unit.ucl
CAP_UNITMODE=	0444

CONFS=		capbundle/bsdnetwork.conf
CONFSDIR=	${NETWORKCMP_CAP_CONFIG}
CONFSNAME_capbundle/bsdnetwork.conf=	bsdnetwork.conf
CONFSDIRPACKAGE=	bsdnetwork
CONFSPACKAGE=	bsdnetwork

# Bindings generated at build time (fidl-bindings.mk).
FIDL_BINDINGS+=	networkcmp
FIDL_SCHEMAS.networkcmp=	lib/libfidl/tests/zx.fidl \
	lib/libnetworkcmp/networkcmp.fidl
FIDL_LIBRARY.networkcmp=	bsd.network.v1
FIDL_AVAILABLE=	bsd:2
.include "${SRCTOP}/lib/libfidl/fidl-bindings.mk"

HAS_TESTS=
SUBDIR.${MK_TESTS}+=	tests

.if ${MK_DTRACE} != "no"
SRCS+=		bsdnetwork_provider.d
CFLAGS+=	-I${.OBJDIR} -DWITH_DTRACE
.endif

CAPIMAGE_MANIFEST= ${CAP_UNIT}

.include <bsd.prog.mk>

_proginstall: installdirs-NETWORKCMP_CAP_BIN
