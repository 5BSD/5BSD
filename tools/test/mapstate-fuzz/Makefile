# SPDX-License-Identifier: BSD-2-Clause
#
# mapstate-fuzz: the libFuzzer harness of mapped-state design 13.5 (slice
# L1c), for long campaigns on the soak tier.  It compiles libmapstate,
# LMDB and the NetBSD cdb code from the tree with libFuzzer, ASAN and
# UBSAN, so every lookup and iteration runs under the sanitizers.  Not
# part of the world build: build it with the toolchain of a buildworld
# (make buildenv), and run it only in a guest (tools/build/fuchsia/
# vm-provider.sh, EXTRA_DIR and EXTRA_SCRIPT), never on the build host:
#
#	make -C tools/test/mapstate-fuzz
#	mapstate-fuzz -runs=N CORPUS
#
# Each input is the data file of a store whose last run, on this boot,
# was not orderly, so the open verifies it.  The property is 13.5's: the
# open (verify plus ladder) rejects or rebuilds the store, or every
# operation completes without a fault.  MAPSTATE_FUZZ_SEED=DIR writes a
# good store's data file to DIR/seed, a seed corpus:
#
#	mkdir corpus; MAPSTATE_FUZZ_SEED=corpus mapstate-fuzz -runs=0 corpus
#	mapstate-fuzz -runs=N corpus
#
# At exit the harness prints how many inputs reached the verify.

PROG=		mapstate-fuzz
MAN=
SRCS=		mapstate_fuzz.c
SRCTOP?=	${.CURDIR:H:H:H}
LMS=		${SRCTOP}/lib/libmapstate
LMDB=		${SRCTOP}/contrib/lmdb
CDB=		${SRCTOP}/contrib/netbsd-cdb
.PATH:		${LMS} ${LMDB} ${CDB}/common/lib/libc/cdb \
		${CDB}/common/lib/libc/stdlib ${CDB}/lib/libc/cdb
SRCS+=		mapstate.c mapstate_frozen.c mapstate_meta.c mapstate_txn.c \
		mapstate_util.c mapstate_writer.c mdb.c midl.c \
		cdbr.c cdbw.c mi_vector_hash.c
CFLAGS+=	-I${LMS} -I${LMS}/cdb -I${LMDB} \
		-I${CDB}/include -I${CDB}/sys/sys -DHAVE_NBTOOL_CONFIG_H=1 \
		-DMDB_USE_POSIX_MUTEX=1 -DMDB_USE_ROBUST=1 \
		-fsanitize=fuzzer,address,undefined -fno-sanitize=alignment \
		-fno-sanitize-recover=all -g
# Not alignment: LMDB reads unaligned where the CPU allows (MISALIGNED_OK).
LDFLAGS+=	-fsanitize=fuzzer,address,undefined -fno-sanitize=alignment \
		-Wl,--wrap=mdb_env_verify_fd
LIBADD=		md pthread
WARNS?=		2

.include <bsd.prog.mk>
