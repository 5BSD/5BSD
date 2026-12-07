# SPDX-License-Identifier: BSD-2-Clause
#
# libmapstate: typed, crash-safe state in a memory-mapped store for base
# system services (mapped-state library, slice L1a).  It is built on the
# private LMDB (lib/liblmdb) and compiles NetBSD's cdb reader and writer
# (contrib/netbsd-cdb) in, unexported, for its frozen tables.

.include <src.opts.mk>

LMDB=		${SRCTOP}/contrib/lmdb
CDB=		${SRCTOP}/contrib/netbsd-cdb

PACKAGE=	mapstate
LIB=		mapstate
SHLIB_MAJOR=	1
SRCS=		mapstate.c \
		mapstate_frozen.c \
		mapstate_meta.c \
		mapstate_txn.c \
		mapstate_util.c \
		mapstate_writer.c
INCS=		mapstate.h
LIBADD=		lmdb md pthread
# Only the mapstate_* interface is exported.
VERSION_MAP=	${.CURDIR}/Version.map

# NetBSD cdb, built as its tool build (cdb/nbtool_config.h).
.PATH:		${CDB}/common/lib/libc/cdb \
		${CDB}/common/lib/libc/stdlib \
		${CDB}/lib/libc/cdb
SRCS+=		cdbr.c cdbw.c mi_vector_hash.c
CFLAGS+=	-I${.CURDIR}/cdb \
		-I${CDB}/include \
		-I${CDB}/sys/sys \
		-I${LMDB} \
		-DHAVE_NBTOOL_CONFIG_H=1

WARNS?=		6
# Upstream cdb code, built with its own warnings (NetBSD's WARNS=5 lint).
.for _s in cdbr.c cdbw.c mi_vector_hash.c
CWARNFLAGS.${_s}+=	-Wno-cast-align -Wno-unused-parameter
.endfor

MAN=		mapstate.3
MLINKS=		mapstate.3 libmapstate.3 \
		mapstate.3 mapstate_open.3 \
		mapstate.3 mapstate_open_anon.3 \
		mapstate.3 mapstate_open_stored.3 \
		mapstate.3 mapstate_stored_verdict.3 \
		mapstate.3 mapstate_close.3 \
		mapstate.3 mapstate_sync.3 \
		mapstate.3 mapstate_errdetail.3 \
		mapstate.3 mapstate_table.3 \
		mapstate.3 mapstate_table_state.3 \
		mapstate.3 mapstate_table_count.3 \
		mapstate.3 mapstate_table_info.3 \
		mapstate.3 mapstate_features.3 \
		mapstate.3 mapstate_source_get.3 \
		mapstate.3 mapstate_source_set.3 \
		mapstate.3 mapstate_view_alloc.3 \
		mapstate.3 mapstate_view_begin.3 \
		mapstate.3 mapstate_view_end.3 \
		mapstate.3 mapstate_view_free.3 \
		mapstate.3 mapstate_view_generation.3 \
		mapstate.3 mapstate_get.3 \
		mapstate.3 mapstate_get_copy.3 \
		mapstate.3 mapstate_get_multi.3 \
		mapstate.3 mapstate_iter.3 \
		mapstate.3 mapstate_prefixes.3 \
		mapstate.3 mapstate_txn_begin.3 \
		mapstate.3 mapstate_put.3 \
		mapstate.3 mapstate_del.3 \
		mapstate.3 mapstate_clear.3 \
		mapstate.3 mapstate_txn_commit.3 \
		mapstate.3 mapstate_txn_abort.3 \
		mapstate.3 mapstate_frozen_begin.3 \
		mapstate.3 mapstate_frozen_add.3 \
		mapstate.3 mapstate_frozen_commit.3 \
		mapstate.3 mapstate_frozen_abort.3 \
		mapstate.3 mapstate_writer_start.3 \
		mapstate.3 mapstate_writer_post.3 \
		mapstate.3 mapstate_writer_drain.3 \
		mapstate.3 mapstate_writer_stop.3 \
		mapstate.3 mapstate_verify.3 \
		mapstate.3 mapstate_stats.3 \
		mapstate.3 mapstate_table_stats.3

HAS_TESTS=
SUBDIR.${MK_TESTS}+= tests

.include <bsd.lib.mk>
