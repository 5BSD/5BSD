.include <src.opts.mk>

PACKAGE=switchboard
PROG=	switchboard
BINDIR=	/usr/libexec
MAN=	switchboard.5 switchboard.8
SRCS=	switchboard.c account_nss.c nss_child.c nss_exchange.c nss_protocol.c activation.c anoint.c activation_calendar.c bundle_registry.c bundle_selection.c authority.c authority_policy.c boot_authority.c domain.c mac_capability_direct.c execute.c run_container_cleanup.c \
	lifecycle.c reclaim_publish.c registry_watch.c fd_budget.c management.c manifest_compare.c \
	naming.c on_demand.c capsule_client.c rc_adopt.c responsibility.c \
	rc_ingest.c \
	reload.c sctl.c switchboard_audit.c startup.c svc_proto.c supervisor.c \
	unit_token.c
.PATH: ${.CURDIR}/nss-helper
SUBDIR+= nss-helper
HAS_TESTS=
SUBDIR.${MK_TESTS}+=	tests

DIRS+=	CAPABILITIES CAPABILITIES_SYSTEM
CAPABILITIES=	/Capabilities
CAPABILITIESPACKAGE=	switchboard
CAPABILITIES_SYSTEM=	/Capabilities/System
CAPABILITIES_SYSTEMPACKAGE=	switchboard

DIRS+= CAPABILITIES_CONFIG SWITCHBOARD_CONFIG
CAPABILITIES_CONFIG= /Capabilities/Config
SWITCHBOARD_CONFIG= /Capabilities/Config/switchboard
SWITCHBOARD_CONFIGPACKAGE= switchboard

# The rc.d adoption allow-list is policy, read at boot from this file rather
# than hardcoded in switchboard (rc_adopt.c).
FILESGROUPS+=	ADOPT_CONF
ADOPT_CONF=	rc_adopt.conf boot-authority.ucl service-authority.ucl root-query.ucl \
		root-load.ucl
ADOPT_CONFDIR=	/Capabilities/Config/switchboard
ADOPT_CONFPACKAGE=	switchboard

FILESGROUPS+=	CMP_EXAMPLES
CMP_EXAMPLES=	examples/timer-activation.ucl \
		examples/path-activation.ucl \
		examples/socket-activation.ucl
CMP_EXAMPLESDIR=	${SHAREDIR}/examples/switchboard
CMP_EXAMPLESPACKAGE=	switchboard

CFLAGS+=	-I${SRCTOP}/sys
CFLAGS+=	-I${SRCTOP}/lib/libcapsulert
CFLAGS+=	-I${SRCTOP}/lib/libcapbundle
CFLAGS+=	-I${SRCTOP}/lib/libcapability
CFLAGS+=	-I${SRCTOP}/lib/libchannel
CFLAGS+=	-I${SRCTOP}/lib/libservice
CFLAGS+=	-I${SRCTOP}/contrib/libucl/include
LIBADD=		capability capimage crypto capbundle channel capsulert service ucl util bsm md

# Emit OpenBSM audit records for security-relevant events (control-socket
# privileged commands, service exec under changed credentials, capability
# minting, configuration reload).  See switchboard_audit.c.
CFLAGS+=	-DUSE_BSM_AUDIT

.if ${MK_DTRACE} != "no"
SRCS+=		switchboard_provider.d
CFLAGS+=	-I${.OBJDIR}
CFLAGS+=	-DWITH_DTRACE
.endif

SRCS+= oom_protect.c

.include <bsd.prog.mk>

CFLAGS+= -I${SRCTOP}/lib/libcapimage -iquote${SRCTOP}/sys
