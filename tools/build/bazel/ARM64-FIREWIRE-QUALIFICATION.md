# ARM64 FireWire module build qualification

On 2026-12-13, the maintained `build-bsd bazel-test` workflow built these ARM64
module products successfully:

- `//sys/modules/firewire/firewire:arm64_module_product`
- `//sys/modules/firewire/sbp:arm64_module_product`
- `//sys/modules/firewire/sbp_targ:arm64_module_product`

The qualification receipt is
`/usr/obj/usr/src/bazel-qualification/20261213T122346Z-21246/receipt.json`.
It captured each `.ko` and `.ko.debug` output; all six captured files match the
SHA256 values in the artifact manifest. The receipt binds the input JSON and
Bazel support inputs. `source_graph.py` has since changed in a later commit;
its recorded digest matches the parent source revision that was present when
this run completed.

This is compile and artifact evidence for these three selected ARM64 modules.
No tests were executed. It does not establish full module selection, kernel
linking, package composition or parity, repository publication, or runtime
behavior. No installation was performed.
