# Intel Xe review on 5BSD

This branch is experimental. The base is 5BSD dev at a64902bf707.
The kernel import in 22c8103d87e started from Lutz Bichler's FreeBSD
work at 397a6c897456. Review the changes in sys/compat/linuxkpi against
that base and check other consumers such as iwlwifi, AMDGPU and i915.

## Companion driver

The separately built driver is based on
[drm-kmod at 0191b71](https://github.com/lutzbichler/drm-kmod/commit/0191b71edf5985cb3e827151032b9e4170d1d8e7).
The adjacent drm-kmod.patch contains the complete local delta to the
driver tree tested on the laptop. Apply it in that external checkout
with `git apply --unidiff-zero` at that exact revision. The resulting
tree must match
`8881123b3ae739aed9cf141d06685fcf9e9307df`.

The Xe package selects dmabuf, drm, ttm and xe. It replaces the legacy
DRM stack in a separate boot environment. Do not mix module sets or
unload Xe after it attaches to physical hardware.

## Evidence and open questions

* The rebuilt kernel including 64b07efbc3e passed two bhyve guest
  runs using a dummy PCI device. The test module exercises bitmap
  boundaries, XArray, work cancellation, mempool, PM guards, PCI
  rollback and I2C failure cleanup. One guest rejected a deliberately
  failing Xe init and reloaded Xe five times. The other loaded 6.12
  i915kms, amdgpu and radeonkms. Neither guest had GPU passthrough.
* Physical testing used the earlier kernel af309d3f6cc with lindebugfs
  from 64130bd34a8. On Lunar Lake 8086:64a0 Mesa verified 64 shader
  pixels repeatedly. eDP was active at 2560 by 1600 and 120 Hz. Xe
  failed to reuse the firmware framebuffer at GGTT offset 0xff000000
  with error -12, then established a working framebuffer. Check the
  mapping between GGTT offsets and the 56 MiB stolen memory allocator.
* A KWin virtual output showed Intel rendering in KWin and Xwayland.
  Plasma reported one desktop and one panel with kactivitymanagerd
  available. The system rebooted unexpectedly after the session ended.
  No panic trace or dump was recovered. The cause is unknown. Separately,
  LinuxKPI kmsg_dump_register returns -EINVAL, so the DRM panic overlay
  cannot register. A Wi-Fi lock order warning also occurs without Xe.
* Physical desktop scanout, the newer kernel fixes, suspend/resume and
  other physical GPUs still need validation. Runtime autosuspend is
  unsupported. Keep automatic loading disabled during investigation.

## Read-only panel and offscreen rendering checks

Build these userspace programs separately from the kernel test module.
Use a test system with the matching Xe stack already loaded.

```sh
cc -o panel-test panel-test.c $(pkg-config --cflags --libs libdrm)
cc -o render-test render-test.c $(pkg-config --cflags --libs egl glesv2 libdrm gbm)
./panel-test /dev/dri/card0
./render-test /dev/dri/renderD128
```

The optional `./desktop.sh --virtual` check starts an isolated Plasma
shell on a KWin virtual output. It requires a video-group user, a writable
test directory, Xe already loaded, Plasma 6 including kactivitymanagerd,
qdbus6, kscreen-doctor, Xwayland and glxinfo. It never loads Xe or
starts SDDM. It checks both renderer strings and leaves private logs
under desktop.*. The tighter startup and cleanup checks added after the
unexpected reboot have only been checked with Xe absent. Do not repeat
on a production host while the reboot remains unexplained.
