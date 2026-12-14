# win7rt: Windows 7's D3D9 runtime over a faked kernel

The purpose is to run the Windows 7 SP1 `d3d9.dll` that affected users of mpc-hc issue 4257 had
(6.1.7601.17514, timestamp 4ce7c5a4) inside a modern Windows 10 process, with no GPU and no Windows 7
kernel. A player's whole D3D9 lifecycle can then be run through the real runtime code, with its heap
work happening in our process where page heap and the watchpoint tools can see it.

The runtime reaches the kernel only through its imported `GDI32!D3DKMT*` thunks (about 60 of them), and
reaches the driver only through the user-mode driver it loads by the name the kernel reports. So:

1. `kmtfake.cpp` patches the runtime's import table. The D3DKMT calls go to a fake kernel: one adapter, one
   display mode, allocations backed by `VirtualAlloc`, a command buffer that is accepted and discarded.
   `KERNEL32!GetProcAddress` is hooked too, for the D3DKMT functions the runtime looks up by name.
2. `nullumd.cpp` is the user-mode driver. Its caps and format list come from this machine's own D3D9, through
   the public API, so nothing is invented. Resources get heap memory, locks return it, and every other device
   function is a stub that logs its first call.
3. `w7host.cpp` loads the runtime, installs the fake kernel and runs a renderer-shaped lifecycle: create the
   device, then per round a dynamic texture, a render target and a sysmem surface, lock, draw, present, and
   release the texture while it is still bound. Then `Reset`, another round, and teardown.

## Setup

The runtime is not in the repo. Copy it out of a Windows 7 SP1 x64 image and fix its one import that Windows
10 lacks (`USER32!SfmDxGetSwapChainStats`, which is renamed to `GetSysColor`, an import d3d9 does not
otherwise have; `kmtfake` points that slot at a stub):

    py -I tools\patch-w7-import.py <win7>\Windows\System32\d3d9.dll drivers\d3d9w7.dll

`third_party\wdk-include` must hold the WDK's `d3dumddi.h`, `d3dkmthk.h` and friends (copied from the
main checkout; ignored by git). Then:

    .\build.ps1 -Target win7rt
    $env:W7RT_LOG = "$PWD\build\w7host.log"
    build\w7host.exe --rounds 3

`w7probe.exe` loads the runtime with no fake kernel at all. On a real Windows 10 kernel it loads the
machine's own driver and dies inside it, which is why the fake kernel exists.

## Things that had to be right

The structures are Windows 7's, which are shorter than the current WDK's. Never write the Windows 8 fields:
`D3DKMT_CREATECONTEXT::CommandBuffer`, `D3DKMT_LOCK::GpuVirtualAddress`, and the `D3DKMT_RENDER` fields after
`QueuedBufferCount`. The driver is built with `D3D_UMD_INTERFACE_VERSION` 0x2003 (Windows 7) so its tables
are the size the runtime expects.

Win7's `IsD3DHALSupported` refuses a HAL whose `PrimitiveMiscCaps` lacks 0x2000 (`D3DPMISCCAPS_FOGINFVF`).
Real drivers report it but the public `GetDeviceCaps` strips it, so `nullumd` adds it back. Without it the
adapter is enumerated with a single display-only format and `GetDeviceCaps` and `CreateDevice` both return
`D3DERR_NOTAVAILABLE`.

Win7 locks a dynamic texture with `DISCARD` through `pfnLockAsync`, not `pfnLock`. A stubbed `LockAsync`
returns success with no memory and a pitch of 0.

## Catching stale writes by the runtime

`--guard` hooks the runtime's own allocators (`HeapAlloc`, `HeapFree`, `HeapDestroy`, `LocalAlloc`,
`LocalFree` and msvcrt `malloc`, `free`, `realloc`) with `guardheap.cpp`. Each block gets pages of its own,
ending on an uncommitted page, and a freed block's pages become `PAGE_NOACCESS` and are never reused. A read or
write through a stale pointer then faults on the instruction that made it, and the exception log names the
block: its size, the offset hit, and the return addresses that allocated and freed it.

Every run starts with a self-test, which writes past the end of a block and after freeing one. Both must
fault, or a clean run proves nothing:

    guardheap: installed on ..., 8 import slots redirected, self-test passed (write after free and past the end both fault)

The two exception lines just before it are the self-test's own faults, and are expected.

First result (`w7host --guard --rounds 3`): 278 allocations, all freed, no access to any of them after its
free, including the texture released while still bound to stage 0. That covers the runtime with a null
driver and this host's call sequence only. It says nothing yet about a real driver's own heap use or about
the player's call sequence.

## Under a real application: w7shim

`build.ps1 -Target win7rt` also builds `build\w7shim\`: a proxy `d3d9.dll` with `d3d9w7.dll` and `nullumd.dll`
beside it. Copy the three next to an exe that loads `d3d9.dll`. The proxy loads the Win7 runtime on the first
`Direct3DCreate9(Ex)`, installs the fake kernel, forwards the runtime's other exports, and logs every
`CreateDevice(Ex)` with its arguments. Every module in the process that asks for `d3d9.dll` by name gets the
proxy, the system's EVR mixer included. Environment:

    W7RT_LOG     log file
    W7RT_GUARD   1 for the guarded heap
    W7RT_STACKS  "10,30": log every thread's stack that many seconds after the first Direct3DCreate9

At `DestroyDevice` the null driver logs how often each stubbed device function was called, by name
(`devfunc_names.h`, generated by `tools\gen-devfunc-names.py`). That count is how to tell a run where frames
went through the runtime from one where only a device was created.

mpc-hc 2.8.6 with EVR-CP, play 12 s, pause, close, with `W7RT_GUARD=1` (driver script:
`C:\dev\mpc-hc-issue4257\w7rt-run\Run-W7Shim.ps1`): exit code 0, three devices (EVR-CP's and two from the EVR
mixer), 283 draws, 287 blits, 870 async unlocks, 1605 runtime heap blocks, all freed, none touched after free.

MPC Video Renderer on D3D9, the renderer in the NVIDIA crash report: its `UseD3D11` lives in HKCU, which other
processes share, so the proxy answers that read inside the process instead (`W7RT_REG_DWORD=UseD3D11=0`; it
patches MPCVR's `RegQueryValueExW` import from a DLL load notification). Same lifecycle, guard on: exit code 0,
580 draws, 972 runtime heap blocks, all freed, none touched after free.

`W7RT_GUARD_MODULES="exe;MpcVideoRenderer;evr;dxva2"` puts more modules on the guarded heap besides the runtime:
the exe from before its CRT starts, modules already loaded from the proxy's load, later ones as they load. Then a
stale access to any of their freed blocks faults too, whoever makes it. That took `HeapReAlloc`, `HeapSize`,
`LocalReAlloc` and `calloc` (a statically linked CRT and MFC use them), the `api-ms-win-core-heap-*` import names
system DLLs use, and `__dllonexit`: a msvcrt DLL's atexit table is our `malloc` block grown by msvcrt's internal
`realloc`, so it is moved back to msvcrt's heap first. Freed blocks are decommitted, not just protected.

mpc-hc with all of those guarded, play 12 s, pause, close (the theme menus are destroyed on that close):

| Renderer | Exit | Draws | Guarded blocks (player / renderer / EVR / DXVA2 / runtime) | Touched after free |
|---|---|---|---|---|
| EVR-CP | 0 | 282 | 30452 / - / 3215 / 307 / 1602 | none |
| MPCVR on D3D9 | 0 | 572 | 29547 / 283 / - / 5 / 968 | none |

Two more things the fake kernel had to get right for this:

- Display modes need `Flags.ValidatedAgainstMonitorCaps`. Win7's `BuildModeTableLH` counts only validated modes,
  and with none `GetAdapterDisplayMode(Ex)` returns `D3DERR_NOTAVAILABLE`. EVR-CP calls it before creating its
  device and reports "DX9AllocatorPresenter failed".
- When the renderer fails like that, the player shows a modal error and later kills itself with 0xDEADBEEF
  (`CMainFrame::ForceCloseProcess`) because the graph cannot close. `W7RT_STACKS` is how that was seen.

## Reading the runtime

Microsoft's public symbols for this build are `d3d9.pdb/6703F2774ABC4684B98E9358FFF7177A2/d3d9.pdb`. Its
addresses need the OMAP remapping Windows 7 system DLLs were built with, so read them through dbghelp
(`symdump.py` in the issue 4257 tools), not straight from the PDB.

`w7host` has two switches for watching the runtime from the inside:

    --bp RVA[,RVA...]   up to four hardware execute breakpoints in the runtime; each hit logs the registers
    --trace             with --bp: single-step from each hit to the function's return, logging taken branches

`--trace --bp 193d0` is how the `FOGINFVF` check was found: the branch out to the failure path showed at
once.
