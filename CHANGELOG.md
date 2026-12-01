# Changelog

Changes in this fork since [Juranec/fh6-pascal-shadows-fix](https://github.com/Juranec/fh6-pascal-shadows-fix) at commit `984f16c`.

## Unreleased

### Added

- Crash workaround (experimental): `InjectBarriers`, `InjectScopes` and `InjectMode` in `[Flight]` (names of the author's `crash-fix-test` branch) add barriers on every resource after draws, dispatches and `ExecuteIndirect`, at pass boundaries or before `Close`, against GPU hangs (`DXGI_ERROR_DEVICE_HUNG`) seen on Pascal. No barrier inside a render pass. The log gives the number of barriers added, per pass, and the `ExecuteIndirect` calls and render passes met.
- `Audit=1`: report of the GPU's capabilities, the optional features each shader needs, the pipelines the driver refused and the game's capability queries, written to `d3d12_proxy_audit.txt`.
- `Dred=1`: crash report in `d3d12_proxy.log` when the GPU is lost, from Device Removed Extended Data (DRED): reason, unfinished GPU operations and game markers, bound pipeline and shader hashes, nearby draws and their buffers, page fault address, submissions, fence signals and waits, tile mappings.
- `DumpShaders=`: saves the shaders with the listed hashes to `d3d12_proxy_dump`, whatever `Dump` and `Dred` are set to.
- Experiments used to rule out causes: `SyncTiles`, `SerializeQueues`, `HideCaps`.
- `InjectScopes=<name>:N`: a barrier after every N-th operation of that pass instead of after each one. The count carries over from one recording of a command list to the next. The log shows each pass's interval.
- `InjectMode=2` or `3`: enhanced global barrier (sync all, UAV access), with a fallback to the UAV barrier when the device lacks enhanced barriers.

### Changed

- `d3d12_proxy.ini` lists every setting. Diagnostic tools are off (`Audit=0`, `Dred=0`, `DumpShaders=` empty, `SyncTiles=0`, `SerializeQueues=0`, `HideCaps=` empty); the crash workaround is on (`InjectBarriers=7`, `InjectScopes=ProceduralUseZPrepass,RenderModelInstances`, `InjectMode=1`).
- `GlobalBarriers`, `BarrierPasses` and `BarrierKinds` are replaced by `InjectBarriers`, `InjectScopes` and `InjectMode` in `[Flight]`; the aliasing barrier is gone. The log warns when an ini still has the old settings.
- The build needs Windows SDK 10.0.20348 or newer (`D3D12_FEATURE_DATA_D3D12_OPTIONS9`, used by the audit).

### Fixed

- Crash at startup with game version 6.498 when barrier injection or `Dred` is on. The game copies command-list vtables after the proxy patches them; on a copy, hooks found no original function, so `Close` and `Reset` failed. They now call the original shared by the patched vtables, and the log reports it once (`OrigMap: copied vtable`).
- No barrier added with game version 6.498: in those copies, the draw, dispatch, pipeline and input-assembler slots point straight into the driver, bypassing the hooks. When a hook is reached through a copy, the copy now gets the hooks too, and the driver functions are kept as its originals (`patched copied vtable` in the log). Originals are kept per vtable in a hash table instead of a 32-entry list.
- Compute command lists were never hooked, so their dispatches took no barrier. Their class is now hooked too, and a copy whose slot already holds a hook calls the original of its own list type, as in the author's `crash-fix-test` branch. As there too, when no original is known, the function the slot holds is called if it is not a hook, instead of dropping the call.
