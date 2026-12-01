# Changelog

Changes in this fork since [Juranec/fh6-pascal-shadows-fix](https://github.com/Juranec/fh6-pascal-shadows-fix) at commit `984f16c`.

## Unreleased

### Added

- Crash workaround (experimental): `GlobalBarriers`, `BarrierPasses` and `BarrierKinds` add UAV and aliasing barriers on every resource, after draws or at pass boundaries, against GPU hangs (`DXGI_ERROR_DEVICE_HUNG`) seen on Pascal. The log gives the number of barriers added and the number per pass.
- `Audit=1`: report of the GPU's capabilities, the optional features each shader needs, the pipelines the driver refused and the game's capability queries, written to `d3d12_proxy_audit.txt`.
- `Dred=1`: crash report in `d3d12_proxy.log` when the GPU is lost, from Device Removed Extended Data (DRED): reason, unfinished GPU operations and game markers, bound pipeline and shader hashes, nearby draws and their buffers, page fault address, submissions, fence signals and waits, tile mappings.
- `DumpShaders=`: saves the shaders with the listed hashes to `d3d12_proxy_dump`, whatever `Dump` and `Dred` are set to.
- Experiments used to rule out causes: `SyncTiles`, `SerializeQueues`, `HideCaps`.
- `BarrierPasses=<name>:N`: a barrier after every N-th draw or dispatch of that pass instead of after each one. The count carries over from one recording of a command list to the next. The log shows each pass's interval.

### Changed

- `d3d12_proxy.ini` lists every setting. Diagnostic tools are off (`Audit=0`, `Dred=0`, `DumpShaders=` empty, `SyncTiles=0`, `SerializeQueues=0`, `HideCaps=` empty); the crash workaround is on (`GlobalBarriers=3`, `BarrierPasses=ProceduralUseZPrepass,RenderModelInstances`, `BarrierKinds=uav`).
- The build needs Windows SDK 10.0.20348 or newer (`D3D12_FEATURE_DATA_D3D12_OPTIONS9`, used by the audit).

### Fixed

- Crash at startup with game version 6.498 when `GlobalBarriers` or `Dred` is on. The game copies command-list vtables after the proxy patches them; on a copy, hooks found no original function, so `Close` and `Reset` failed. They now call the original shared by the patched vtables, and the log reports it once (`OrigMap: copied vtable`).
- No barrier added with game version 6.498: in those copies, the draw, dispatch, pipeline and input-assembler slots point straight into the driver, bypassing the hooks. When a hook is reached through a copy, the copy now gets the hooks too, and the driver functions are kept as its originals (`patched copied vtable` in the log). Originals are kept per vtable in a hash table instead of a 32-entry list.
