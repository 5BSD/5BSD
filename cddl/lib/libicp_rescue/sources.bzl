# SPDX-License-Identifier: BSD-2-Clause
# Explicit amd64 rescue inventory; GCM has a per-source undefinition.
RESCUE_C_PREFIX_SOURCES = [
    "//sys/contrib/openzfs:module/icp/spi/kcf_spi.c",
    "//sys/contrib/openzfs:module/icp/api/kcf_ctxops.c",
    "//sys/contrib/openzfs:module/icp/api/kcf_cipher.c",
    "//sys/contrib/openzfs:module/icp/api/kcf_mac.c",
    "//sys/contrib/openzfs:module/icp/algs/aes/aes_impl_aesni.c",
    "//sys/contrib/openzfs:module/icp/algs/aes/aes_impl_generic.c",
    "//sys/contrib/openzfs:module/icp/algs/aes/aes_impl_x86-64.c",
    "//sys/contrib/openzfs:module/icp/algs/aes/aes_impl.c",
    "//sys/contrib/openzfs:module/icp/algs/aes/aes_modes.c",
    "//sys/contrib/openzfs:module/icp/algs/blake3/blake3.c",
    "//sys/contrib/openzfs:module/icp/algs/blake3/blake3_generic.c",
    "//sys/contrib/openzfs:module/icp/algs/blake3/blake3_impl.c",
    "//sys/contrib/openzfs:module/icp/algs/edonr/edonr.c",
    "//sys/contrib/openzfs:module/icp/algs/modes/modes.c",
    "//sys/contrib/openzfs:module/icp/algs/modes/gcm_generic.c",
    "//sys/contrib/openzfs:module/icp/algs/modes/gcm_pclmulqdq.c",
]
RESCUE_C_SUFFIX_SOURCES = [
    "//sys/contrib/openzfs:module/icp/algs/modes/ccm.c",
    "//sys/contrib/openzfs:module/icp/algs/sha2/sha2_generic.c",
    "//sys/contrib/openzfs:module/icp/algs/sha2/sha256_impl.c",
    "//sys/contrib/openzfs:module/icp/algs/sha2/sha512_impl.c",
    "//sys/contrib/openzfs:module/icp/algs/skein/skein_block.c",
    "//sys/contrib/openzfs:module/icp/illumos-crypto.c",
    "//sys/contrib/openzfs:module/icp/io/aes.c",
    "//sys/contrib/openzfs:module/icp/io/sha2_mod.c",
    "//sys/contrib/openzfs:module/icp/core/kcf_sched.c",
    "//sys/contrib/openzfs:module/icp/core/kcf_prov_lib.c",
    "//sys/contrib/openzfs:module/icp/core/kcf_callprov.c",
    "//sys/contrib/openzfs:module/icp/core/kcf_mech_tabs.c",
    "//sys/contrib/openzfs:module/icp/core/kcf_prov_tabs.c",
    "//sys/contrib/openzfs:module/zfs/zfs_impl.c",
]
RESCUE_AMD64_ASM_C_SOURCES = ["//sys/contrib/openzfs:module/icp/asm-x86_64/aes/aeskey.c"]
RESCUE_AMD64_ASM_SOURCES = [
    "//sys/contrib/openzfs:module/icp/asm-x86_64/aes/aes_amd64.S",
    "//sys/contrib/openzfs:module/icp/asm-x86_64/aes/aes_aesni.S",
    "//sys/contrib/openzfs:module/icp/asm-x86_64/modes/gcm_pclmulqdq.S",
    "//sys/contrib/openzfs:module/icp/asm-x86_64/modes/aesni-gcm-x86_64.S",
    "//sys/contrib/openzfs:module/icp/asm-x86_64/modes/aesni-gcm-avx2-vaes.S",
    "//sys/contrib/openzfs:module/icp/asm-x86_64/sha2/sha256-x86_64.S",
    "//sys/contrib/openzfs:module/icp/asm-x86_64/sha2/sha512-x86_64.S",
    "//sys/contrib/openzfs:module/icp/asm-x86_64/blake3/blake3_avx2.S",
    "//sys/contrib/openzfs:module/icp/asm-x86_64/blake3/blake3_avx512.S",
    "//sys/contrib/openzfs:module/icp/asm-x86_64/blake3/blake3_sse2.S",
    "//sys/contrib/openzfs:module/icp/asm-x86_64/blake3/blake3_sse41.S",
]
RESCUE_AARCH64_ASM_SOURCES = [
    "//sys/contrib/openzfs:module/icp/asm-aarch64/blake3/b3_aarch64_sse2.S",
    "//sys/contrib/openzfs:module/icp/asm-aarch64/blake3/b3_aarch64_sse41.S",
    "//sys/contrib/openzfs:module/icp/asm-aarch64/sha2/sha256-armv8.S",
    "//sys/contrib/openzfs:module/icp/asm-aarch64/sha2/sha512-armv8.S",
]
RESCUE_GCM_SOURCES = [
    "//sys/contrib/openzfs:module/icp/algs/modes/gcm.c",
]
