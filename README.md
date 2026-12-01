# Forza Horizon 6 shadows fix for Pascal GPUs

A small Windows x64 `d3d12.dll` proxy that fixes a missing-shadows issue seen on NVIDIA Pascal cards, including the GeForce GTX 10 series.

Some game shaders use Variable Rate Shading, which Pascal GPUs do not support. The proxy changes the shading-rate input in matching shaders to the standard 1×1 value. It patches each matching shader the first time the game uses it and saves copies for later launches.

This is a community workaround, not official support. It only targets shaders that use this input, and may not fix every graphics issue.

![Comparison screenshot](screenshot.png)

## About this fork

This fork of [Juranec/fh6-pascal-shadows-fix](https://github.com/Juranec/fh6-pascal-shadows-fix) adds diagnostic tools and an experimental workaround for a second Pascal problem: the game losing the graphics card (`DXGI_ERROR_DEVICE_HUNG`) after a few minutes of play. The shadows fix itself is unchanged. All diagnostic tools are off in the included `d3d12_proxy.ini`; only the crash workaround is on. See [CHANGELOG.md](CHANGELOG.md) for the full list of changes.

## Install

1. Download the latest release.
2. Open the folder containing the game's `ForzaHorizon6.exe` executable.
3. Copy `d3d12.dll` and `d3d12_proxy.ini` into that folder.
4. From the [DirectX Shader Compiler releases page](https://github.com/microsoft/DirectXShaderCompiler/releases), download a release ZIP, open it, and copy `dxcompiler.dll` and `dxil.dll` from `bin/x64` into the game folder. Always use both DLLs from the same package.
5. Start the game. Matching shaders are patched as the game uses them; later launches use the saved copies.

The proxy writes a log and a loaded marker beside itself. It stores patched shaders in `d3d12_proxy_replace`. To uninstall, remove the files you copied and restore your backups.

## Settings

The included `d3d12_proxy.ini` is ready to use. Most players do not need to change it.

### Crash workaround (experimental)

On a GTX 1080 with driver 582.78, the game hangs the GPU on an ordinary draw, most often in the `ProceduralUseZPrepass` pass, then `RenderModelInstances`. Making the GPU finish its work and flush its caches after each draw of these passes is being tested: with `ProceduralUseZPrepass` alone, the game ran 77 minutes, then hung in `RenderModelInstances`, which was not covered. It is a test result on one machine, not an understood fix. The settings use the names of the author's `crash-fix-test` branch, in the `[Flight]` section. The included settings are:

```ini
[Flight]
InjectBarriers=7
InjectScopes=ProceduralUseZPrepass,RenderModelInstances
InjectMode=1
```

- `InjectBarriers` is where barriers go (add the values): 1 after `Dispatch`, 2 after `ExecuteIndirect`, 4 after draws, 8 at the start and end of each scope, 16 before `Close`. 0 turns the workaround off. Unlike the author's branch, 1, 2 and 4 put the barrier after the operation, which is what was tested.
- `InjectScopes` limits barriers to the game's passes (PIX events) whose name contains one of these texts; empty means everywhere. Add `:N` after a name to put a barrier after every N-th operation of that pass instead of after each one, for example `RenderModelInstances:2`. The count carries over from one command list to the next, so short lists still get barriers. `:N` is untested against the crash so far.
- `InjectMode` is the barrier: 1 a UAV barrier on every resource, 2 an enhanced global barrier, 3 both. Without enhanced barrier support, 2 falls back to 1.
- No barrier is put inside a render pass, where D3D12 does not allow one; the log counts the ones skipped.

With these settings (then named `GlobalBarriers=3`, without `ExecuteIndirect`), the same machine had no crash from November 28 until game update 6.498 on December 1. That update made the proxy add no barrier at all, until it was fixed the same day; check that `d3d12_proxy.log` shows `Inject: … barriers added` once you are racing. The log also counts the `ExecuteIndirect` calls and render passes met in the scopes.

The old `GlobalBarriers`, `BarrierPasses` and `BarrierKinds` settings are no longer read. If the game stutters too much, or if you do not have crashes, set `InjectBarriers=0`.

### Diagnostic tools

To collect shader files for troubleshooting, change `Dump=0` to `Dump=1`; dumps are written to `d3d12_proxy_dump` beside the proxy.

To find other features the game uses that the GPU lacks, set `Audit=1`, play for a while, then quit the game normally. The proxy writes `d3d12_proxy_audit.txt` beside itself. The report lists:

- the GPU's capabilities;
- the optional features each shader needs, marked `NO` when this GPU lacks them;
- the pipelines the driver refused, with the shaders and features they need;
- the capability queries the game made.

The report is rewritten as it grows and stays small, tens of kilobytes at most. The main log only gets the capability line and the first 50 refused pipelines. Each new shader is examined once, which can add stutter while shaders compile, so set `Audit=0` again afterwards.

To find out why the game loses the graphics card (a "graphics card crash"), set `Dred=1`. When the GPU is lost, the proxy writes to `d3d12_proxy.log` the reason Windows gives, the GPU operations each unfinished command list had reached with the nearest game marker, the pipeline bound at that point with the hashes of its shaders, the draws around the first unfinished one with their arguments, index and vertex buffers, and, on a page fault, the faulting address and the allocations around it. It also gives, for each unfinished list, when and on which queue the game submitted it, and the game's last calls on its command queues with their time: tile mappings (`UpdateTileMappings`, `CopyTileMappings`, used to stream textures into reserved resources) with the resource and the number of tiles mapped or unmapped, submissions, and fence signals and waits. These lines start with `DRED:`, about 150 at most, once per session. Recording this costs a little GPU performance, so set `Dred=0` again afterwards.

To save particular shaders, for example those of the pipeline a DRED report names, list their hashes after `DumpShaders=`, separated by commas: `DumpShaders=87b584fed3c00a5b0af831eb1536573c,e7176ac95a32f5430127ce821e10f622`. Each one is written once to `d3d12_proxy_dump\<hash>.dxil` when the game creates a pipeline that uses it, whatever its stage, and the log gets a `DumpShaders: saved` line. This works whatever `Dump` and `Dred` are set to.

## If it does not work

- No `d3d12_proxy_loaded.txt`: check that the DLLs are beside the game executable.
- A DXC error in `d3d12_proxy.log`: check that `dxcompiler.dll` and `dxil.dll` are both 64-bit and from the same package.
- `AutoPatch skipped` in the log: the proxy could not patch that shader. It will keep using the original shader.
- The game still has no shadows: keep `d3d12_proxy.log` and include it when reporting the problem.

## Build

See [BUILD.md](BUILD.md) for build instructions.
