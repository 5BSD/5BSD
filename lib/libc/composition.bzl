# SPDX-License-Identifier: BSD-2-Clause
"""Source-owned libc object selection; static/shared ABI variants stay separate."""
COMMON_GROUPS = select({
    "@platforms//cpu:aarch64": ["//lib/libc/aarch64/gen:objects_archive_variants"],
    "//conditions:default": ["//lib/libc/amd64/gen:objects_archive_variants"],
}) + [
    "//lib/libc/capability:objects_archive_variants",
    "//lib/libc/compat-43:objects_archive_variants",
    "//lib/libc/csu:objects_archive_variants",
    "//lib/libc/db:db_objects_archive_variants",
    "//lib/libc/gdtoa:gdtoa_objects_archive_variants",
    "//lib/libc/gdtoa:netlib_objects_archive_variants",
    "//lib/libc/gen:directory_objects_archive_variants",
    "//lib/libc/gen:directory_blocks_objects_archive_variants",
    "//lib/libc/gen:process_objects_archive_variants",
    "//lib/libc/gen:random_objects_archive_variants",
    "//lib/libc/gen:system_helper_objects_archive_variants",
    "//lib/libc/gen:support_objects_archive_variants",
    "//lib/libc/gen:loader_import_objects_archive_variants",
    "//lib/libc/gen:account_objects_archive_variants",
    "//lib/libc/gmon:objects_archive_variants",
    "//lib/libc/inet:inet_objects_archive_variants",
    "//lib/libc/isc:isc_objects_archive_variants",
    "//lib/libc/locale:locale_objects_archive_variants",
    "//lib/libc/nameser:nameser_objects_archive_variants",
    "//lib/libc/nls:msgcat_objects_archive_variants",
    "//lib/libc/posix1e:posix1e_objects_archive_variants",
    "//lib/libc/regex:regex_objects_archive_variants",
    "//lib/libc/rpc:rpc_objects_archive_variants",
    "//lib/libc/secure:objects_archive_variants",
    "//lib/libc/secure:format_objects_archive_variants",
    "//lib/libc/secure:stack_protector_objects_archive_variants",
    "//lib/libc/stdbit:objects_archive_variants",
    "//lib/libc/stdio:stdio_objects_archive_variants",
    "//lib/libc/stdlib:stdlib_objects_archive_variants",
    "//lib/libc/stdlib:qsort_objects_archive_variants",
    "//lib/libc/stdlib:division_objects_archive_variants",
    "//lib/libc/stdlib/malloc:sized_free_objects_archive_variants",
    "//lib/libc/stdlib/malloc/jemalloc:jemalloc_objects_archive_variants",
    "//lib/libc/stdtime:time_objects_archive_variants",
    "//lib/libc/stdtime:localtime_objects_archive_variants",
    "//lib/libc/stdtime:time32_objects_archive_variants",
    "//lib/libc/string:string_objects_archive_variants",
    "//lib/libc/string:page_read_objects_archive_variants",
    "//lib/libc/sys:interposed_objects_archive_variants",
    "//lib/libc/sys:pseudo_objects_archive_variants",
    "//lib/libc/sys:common_libsys_objects_archive_variants",
] + select({
    "@platforms//cpu:aarch64": ["//lib/libc/sys:aarch64_vdso_objects_archive_variants"],
    "//conditions:default": ["//lib/libc/sys:x86_objects_archive_variants", "//lib/libc/sys:vdso_gettc_objects_archive_variants"],
}) + ["//lib/libc/uuid:uuid_objects_archive_variants"] + select({
    "@platforms//cpu:aarch64": [],
    "//conditions:default": ["//lib/libc/x86/gen:objects_archive_variants"],
}) + ["//lib/libc/xdr:xdr_objects_archive_variants", "//lib/libc/net:lexer_objects"] + select({
    "//tools/build/bazel/config:iconv_enabled": ["//lib/libc/iconv:iconv_objects_archive_variants"], "//conditions:default": [],
}) + select({
    "//tools/build/bazel/config:nis_enabled": ["//lib/libc/yp:yp_objects_archive_variants"], "//conditions:default": [],
}) + select({
    "//lib/libc/string:amd64_machdep": ["//lib/libc/string:archlevel_objects_archive_variants"], "//conditions:default": [],
})
TRACE_GROUPS = ["//lib/libc/net:net_objects", "//lib/libc/resolv:resolv_objects", "//lib/libc/gen:semaphore_objects"]
STATIC_GROUPS = ["//lib/libc/sys:static_libsys_objects_archive_variants"] + select({
    "@platforms//cpu:aarch64": ["//lib/libc/sys:aarch64_objects_archive_variants"],
    "//conditions:default": ["//lib/libc/sys:amd64_objects_archive_variants"],
}) + ["//lib/libc/sys:syscall_objects_archive_variants"] + select({
    "//tools/build/bazel/config:iconv_enabled": ["//lib/libc/iconv:static_wrapper_objects_archive_variants"], "//conditions:default": [],
})
SHARED_GROUPS = ["//lib/libc/sys:shared_libsys_objects"] + select({
    "@platforms//cpu:aarch64": ["//lib/libc/sys:aarch64_shared_objects"],
    "//conditions:default": ["//lib/libc/sys:amd64_shared_objects"],
}) + ["//lib/libc/sys:shared_syscall_objects"]

# NOSSP derives from Make OBJS with shared compilation flags, without the
# SOBJS-only libc_stubs or STATICOBJS-only implementations/wrappers.
NOSSP_GROUPS = select({
    "@platforms//cpu:aarch64": ["//lib/libc/sys:aarch64_shared_objects"],
    "//conditions:default": ["//lib/libc/sys:amd64_shared_objects"],
}) + ["//lib/libc/sys:shared_syscall_objects"]
