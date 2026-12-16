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

### Windows' own page heap, without administrator rights

The guard covers only the modules it is installed on, and never ntdll, kernel32, kernelbase or the CRTs (guarding
those recurses). Windows' full page heap covers every heap in the process, but is normally switched on through
Image File Execution Options in HKLM, which needs an administrator and applies to every process of that exe name on
the machine, other sessions' players included. `w7pheap` sets it for one process instead:

    build\w7pheap.exe -- <command line>
    build\w7pheap.exe --test

It starts the child suspended, sets `FLG_HEAP_PAGE_ALLOCS` (0x02000000) in the PEB's `NtGlobalFlag` (+0xBC on x64)
before ntdll initializes, and resumes it. With no IFEO key for the exe ntdll keeps that value and puts every heap on
page heap. It prints `pid N` on stderr and returns the child's exit code. `--test` is the check: it starts itself
that way, frees a block and writes into it, and must report `write after free faulted` with allocations at page
offset 0xfe0. Run it with `W7RT_GUARD=0`: page heap already does the guard's job, and the shim's exception handler
still logs the stack of any fault. `Run-W7Shim.ps1 -PageHeap` uses it.

### User memory the kernel holds (W7RT_SYSMEM=1)

Page heap catches a CPU write in user mode. It cannot catch a kernel driver writing through its own mapping, or a
GPU writing by DMA, into a heap block the process freed and reused. Only memory the process hands the kernel can be
written that way: an allocation's `pSystemMem`, or an address inside an escape's private data. With
`W7RT_SYSMEM=1` the fake kernel logs every such address that is a busy heap block (`sysmem: kernel holds ...`, with
the block's size, its heap, the calling modules, and the block's bytes when it is small), and checks at every
Render, DestroyAllocation and Escape whether one has been freed (`sysmem: FREED WHILE HELD`). Escape data is
scanned qword by qword, so it over-reports: NVIDIA 301.42's `0200000d` escape is 0x234 bytes of which most is
uninitialised stack, and the heap pointers in it are leftovers. Which fields a kernel driver really reads is a
question for the kernel driver.

### On a Windows 7 guest

`w7run` drives one play, pause, close session natively, for a Windows 7 guest whose PowerShell 2 cannot run the
host's runner:

    build\w7run.exe [--pageheap] [--play S] [--pause S] [--wait S] -- <player command line>

It finds the player's `MediaPlayerClassicW` window on its own desktop, posts `ID_PLAY_PAUSE` after `--play`
seconds and `SC_CLOSE` after `--pause` more, and prints the exit code. The shim, the runtime and the fake kernel run
unchanged on Windows 7 SP1, so under it the player has Windows 7's own ntdll, user32, win32k and media stack, and only
the kernel's D3D side is faked. On a Hyper-V guest, `Copy-VMFile` puts the files in (Guest Service Interface), and
the guest's synthetic keyboard (`Msvm_Keyboard.TypeText`) can type into a console. KVP does not carry guest values
back from Integration Services 6.3.9600 on Windows 7, so results come back over TCP on the Default Switch.

## Under a real application: w7shim

`build.ps1 -Target win7rt` also builds `build\w7shim\`: a proxy `d3d9.dll` with `d3d9w7.dll` and `nullumd.dll`
beside it. Copy the three next to an exe that loads `d3d9.dll`. The proxy loads the Win7 runtime on the first
`Direct3DCreate9(Ex)`, installs the fake kernel, forwards the runtime's other exports, and logs every
`CreateDevice(Ex)` with its arguments. Every module in the process that asks for `d3d9.dll` by name gets the
proxy, the system's EVR mixer included. Environment:

    W7RT_LOG     log file
    W7RT_GUARD   1 for the guarded heap (the runtime's, and the user-mode driver's)
    W7RT_STACKS  "10,30": log every thread's stack that many seconds after the first Direct3DCreate9
    W7RT_UMD     full path of a vendor user-mode driver to use instead of nullumd.dll (see "A real vendor driver")

At `DestroyDevice` the null driver logs how often each stubbed device function was called, by name
(`devfunc_names.h`, generated by `tools\gen-devfunc-names.py`). The fake kernel also counts a driver's Present,
draw and Blt entry points, whichever driver it is, and the proxy counts the application's `Present`, `PresentEx`
and swap chain `Present` with their results. Those counts are how to tell a run where frames went through the
runtime from one where only a device was created.

MPC Video Renderer on D3D9, the renderer in the NVIDIA crash report: its `UseD3D11` lives in HKCU, which other
processes share, so the proxy answers that read inside the process instead (`W7RT_REG_DWORD=UseD3D11=0`; it
patches MPCVR's `RegQueryValueExW` import from a DLL load notification).

### Presents need the desktop to look uncomposited

Until 2026-12-14 every windowed `PresentEx` here failed with `E_FAIL`, which the counts above did not show: the
draws reached the driver, the presents never did, and EVR-CP and MPCVR carry on regardless. The Win7 runtime
presents a windowed swap chain into the window's DWM redirection surface. It asks dwmapi for it by ordinal (#100,
`DwmpDxGetWindowSharedSurface`), gets a shared handle this host's real DWM made, and asks the kernel about it with
`D3DKMTQueryResourceInfo`. The fake kernel cannot describe that handle, so the runtime's parse of the empty answer
fails (`d3d9w7+0x146d8`, found by watching the swap chain's status field with `--watch`). The fake kernel now
answers #100 with `DWM_E_COMPOSITIONDISABLED` and #128 with "not composited", as a Windows 7 desktop without
composition would, and the runtime presents through the driver's `Present` and `D3DKMTPresent`. w7host's
`--evrcp` now shows its window and presents with `PresentEx`, which reproduces it: a hidden window returns before
any of this.

So the results below replace the earlier ones, which were taken with no frame presented.

`W7RT_GUARD_MODULES="exe;MpcVideoRenderer;evr;dxva2"` puts more modules on the guarded heap besides the runtime:
the exe from before its CRT starts, modules already loaded from the proxy's load, later ones as they load. Then a
stale access to any of their freed blocks faults too, whoever makes it. That took `HeapReAlloc`, `HeapSize`,
`LocalReAlloc` and `calloc` (a statically linked CRT and MFC use them), the `api-ms-win-core-heap-*` import names
system DLLs use, and `__dllonexit`: a msvcrt DLL's atexit table is our `malloc` block grown by msvcrt's internal
`realloc`, so it is moved back to msvcrt's heap first. Freed blocks are decommitted, not just protected.

`W7RT_GUARD_MODULES="exe;*"` guards every module that loads after the proxy, close to what a page heap does for the
whole process. Left out are the modules the heap functions themselves go through (ntdll, kernel32, kernelbase,
msvcrt, ucrtbase, msvcp_win, vcruntime), since guarding their imports loops back into the guard, and DLLs with no
imports. This needed msvcrt's `operator new` and `operator delete` (scalar and array) hooked as well: a system DLL
mixing them with `malloc` and `free` otherwise frees a guarded block on msvcrt's heap. Under the 2.8.6 player that
is about 100 modules, the Windows ASF reader and WMV and WMA decoders among them.

`W7RT_DLL_DIR=<dir>` runs another Windows' COM media stack in the application. combase loads an in-process server
by the System32 path the registry gives, so its `LoadLibraryExW` is redirected: a DLL whose name is also in `<dir>`
loads from there, its imports searched for in `<dir>` first, and the `LoadLibrary` calls of every module loaded
from `<dir>` are redirected the same way (Windows 7's qasf loads WMVCore itself, which loads WMASF). With Windows
7's quartz, qasf, WMVCore, WMASF, msdmo, mfplat, wmvdecod and WMADMOD there, a WMV played without LAV goes through
Windows 7's DirectShow and ASF stack. All of those import only what Windows 10 has.

mpc-hc 2.8.6 with all of those guarded, play 15 s, pause 3 s, close (the theme menus are destroyed on that close),
driver script `C:\dev\mpc-hc-issue4257\w7rt-run\Run-W7Shim.ps1`:

| Renderer | Driver | Exit | Presents (failed) | Driver draws | Guarded blocks (player / renderer / EVR / DXVA2 / runtime / driver) | Touched after free |
|---|---|---|---|---|---|---|
| EVR-CP | null | 0 | 359 (0) | 358 | 31045 / - / 3975 / 383 / 1471 / 245 | none |
| MPCVR on D3D9 | null | 0 | 363 (0) | 724 | 29903 / 286 / - / 5 / 681 / 151 | none |
| EVR-CP | NVIDIA 301.42 | 0 | 165 (0) | 164 | 30771 / - / 3566 / 19 / 1395 / 6894 | none |
| MPCVR on D3D9 | NVIDIA 301.42 | 0 | 162 (0) | 0 | 29801 / 278 / - / 6 / 764 / 3981 | none |

MPCVR draws nothing through NVIDIA's draw entry points, where it drew 724 times through the null driver; it
presumably takes another path when the driver offers one (DXVA2 video processing, say), which is not counted. The
NVIDIA runs present about half as many frames as the null driver's, which is not looked into either.

### A composited desktop: the stand-in DWM

Most Windows 7 users ran with Aero on, so their windowed presents went into the DWM's redirection surface, the
path the answers above turn off. `w7host --dwm NAME` stands in for the DWM. It is a second process on the same
runtime and driver, which makes a shared A8R8G8B8 render target per window on request. A process started with
`W7RT_DWM=NAME` then sees a composited desktop:

1. #100 asks the stand-in for a surface the size of the whole window, frame included, and hands back its global
   share handle with `DXGI_FORMAT_B8G8R8A8_UNORM`. The runtime blts the client area into it at the client's offset,
   so a client-sized surface is too small.
2. The runtime opens it with `D3DKMTQueryResourceInfo` and `D3DKMTOpenResource`. The fake kernel answers both from
   the records it keeps of every resource created shared (`Flags.CreateShared`): the runtime's private data, the
   driver's resource data and each allocation's driver data. With `W7RT_DWM` set, those records are in a section
   both processes map, `Local\w7rt-dwm-NAME`. Otherwise they are private to the process.
3. The driver's `OpenResource` runs on that data, the runtime blts each frame into the surface with the driver's
   `Blt` (not its `Present`), and #101 reports the update, which the stand-in ignores. #128 says composited.

The surface is made by the driver that will open it, so its driver data is in that driver's own format. On real
Windows 7, the DWM made it with the same vendor's D3D10 driver. Running the stand-in out of process keeps its
objects out of the player's heap, as the real DWM's were. `Run-W7Shim.ps1 -Dwm` starts it.

The null driver gives a shared resource to the kernel through `pfnAllocateCb` with a 16-byte description, and
rebuilds it from that in `OpenResource`. The memory itself is not shared. On it, the composited path runs whole:

| Renderer | Driver | Exit | Presents (failed) | Driver blts | Guarded blocks | Touched after free |
|---|---|---|---|---|---|---|
| EVR-CP | null | 0 | 300+ (0) | 679 | 36623 | none |
| MPCVR on D3D9 | null | 0 | 300+ (0) | 361 | 30975 | none |

NVIDIA's driver does not get through it yet. It creates the shared surface, and the player's runtime opens it.
But its `Blt` into the surface fails with `E_FAIL`, and so does the stand-in's own blt into a surface it made
shared. The runtime still returns `S_OK` from `PresentEx`, then fails the next draw ("User mode driver failed
DrawPrimitive call"). An ordinary `StretchRect` (w7host `--stretchrect`) goes through the same `Blt` and succeeds.

The failure is in the driver's choice of a blit engine (`nvd3dumx+0x6d72b0`, called from its `Blt` at
`+0x7f33fc`). Every candidate refuses. The first one needs the destination's descriptor (`[desc+0x68]`) to have a
dword above 1 at +0x18. The present blt has one, and the shared surface does not. That is probably the memory the
surface was placed in, which for a shared surface may come from the kernel-mode driver. Not worked out yet.

Diagnostics added for this:
- `W7RT_SHARE_DUMP=1` logs every shared record's data.
- `W7RT_ESC_DUMP=<code>` logs one escape's whole request.
- `W7RT_DWM_SELFBLT=1` has the stand-in blt into its own surface.
- A failing driver `Blt` or draw is logged with its arguments, along with the driver's `OpenResource` and the RVAs
  of its entry points.

Two more things the fake kernel had to get right for this:

- Display modes need `Flags.ValidatedAgainstMonitorCaps`. Win7's `BuildModeTableLH` counts only validated modes,
  and with none `GetAdapterDisplayMode(Ex)` returns `D3DERR_NOTAVAILABLE`. EVR-CP calls it before creating its
  device and reports "DX9AllocatorPresenter failed".
- When the renderer fails like that, the player shows a modal error and later kills itself with 0xDEADBEEF
  (`CMainFrame::ForceCloseProcess`) because the graph cannot close. `W7RT_STACKS` is how that was seen.

## A real vendor driver

The fake kernel runs NVIDIA's own `nvd3dumx.dll` 301.42 (the driver in the issue 4257 crash report, a GT 240 on
Windows 7) as the user-mode driver, in w7host and under the player. It reaches the kernel through `D3DKMT*`
functions it looks up with `GetProcAddress` on gdi32, which the fake kernel answers for it as it does for the
runtime, and describes its adapter in two places the fake kernel has to fill in:

- **Its private adapter record**, `QueryAdapterInfo` type `KMTQAITYPE_UMDRIVERPRIVATE`, 8914 bytes (header
  `'NVDA'`, 0x10004, 0x22d2, `'NVDX'`). `W7RT_UMDPRIV` writes fields into it, `off=value` in hex dwords or
  `off=s:text` for a wide string. What each needed field was found to mean:

  | Offset | Value | What it is |
  |---|---|---|
  | 0x4c | 0x400000 | engine class mask, copied (with the next seven dwords) to +0x184 of the device's context by `8b05c0`. `8247a7` gives the context a 2D engine object at +0x3820 only for a bit in 0x40c00000, and others for 0x70000000 and 0x300000. The `Blt` at `6e88d6` uses the +0x3820 one for an exclusive fullscreen flip chain whether it was made or not: with 0 the player in D3D fullscreen writes through null at `+0x9db0ed` on its first frames. Which of the bits a GT 240 has is not known; 0x400000 is one of the three |
  | 0x54 | 0x40 | GPU family mask: 0x7c Tesla, 0x380 Fermi, 0x1c00 Kepler. With none, `OpenAdapter` fails `E_OUTOFMEMORY` |
  | 0x74, 0x78 | 0x2000 | max texture width and height; without them `GetDeviceCaps` fails |
  | 0x84 | 0x800 | copied to the chip info; set with the texture sizes |
  | 0x4b4 | 0x1002 | shader model, as CUDA numbers it (0x1000 sm_10 to 0x1003, 0x2000 sm_20). The GT 240 is 1.2. With 0 none of the driver's 62 built-in shaders match, and the device crashes on a null one |
  | 0xee4 | registry path | its settings key, `\REGISTRY\MACHINE\...`. Without it the driver offers 19 formats, no X8R8G8B8, and the runtime refuses to create a device |

- **Escape replies.** It calls `D3DKMTEscape` with its own header (`'NVDA'`, 0x10002, size, class, function code
  at the fifth dword). The fake kernel logs each one and answers success; `W7RT_ESC_<code>` (eight upper-case hex
  digits) writes reply fields the same way. Only one needed an answer: `W7RT_ESC_0100000F=30=1,34=d,70=2`, the
  list of engines the GPU has (two dwords at +0x30, count at +0x70). Without it `CreateDevice` fails `E_FAIL`.

The working set, for w7host:

    $env:W7RT_UMDPRIV = '4c=400000,54=40,74=2000,78=2000,84=800,4b4=1002,ee4=s:\REGISTRY\MACHINE\SYSTEM\CurrentControlSet\Control\Video\{4257w7rt-0000-0000-0000-000000000000}\0000'
    $env:W7RT_ESC_0100000F = '30=1,34=d,70=2'
    build\w7host.exe --evrcp --guard --rounds 5 drivers\d3d9w7.dll C:\dev\mpc-hc-issue4257\drivers\nvidia-301.42\nvd3dumx.dll

and under the player `Run-W7Shim.ps1 -Umd nvidia301` sets all three. The registry key need not exist: the driver
only uses the path's being set. Its draws and presents are submitted with `D3DKMTRender` and never executed, so
nothing is drawn, but its own code runs: device creation, its 62 internal shaders, allocations, command buffers,
present and teardown.

`W7RT_GUARD` puts the driver's heap on guarded pages from the moment it is mapped, so a stale write by the driver
itself faults too. Its DLL entry point has run by then, so what its CRT allocated at load stays on the process
heap.

`w7host` switches that were added for this, all relative to `--bpmod` when it is given:

    --bpmod DLL         load DLL first and make the --bp RVAs relative to it instead of the runtime
    --watch OFF         at the first hit of the first --bp, put a 4-byte write watch on rdi+OFF; every write
                        to it is logged with the writer and its caller
    --decode            create an H.264 VLD decoder on 20 NV12 surfaces through dxva2.dll before the rounds,
                        as LAV Video does (see "DXVA2 decoding")
    --fullscreen        an exclusive fullscreen Ex device in the current mode; run it under w7desk (see
                        "Fullscreen on a desktop of its own")

`W7RT_ESC_DUMP` takes a comma list of escape codes now, to dump several in one run.

`W7RT_CRASH_PEEK=<rva>:<reg>[/<off>...][,...]` has the exception logger read memory while it unwinds a crash: at
the frame whose return address is module+rva, from that frame's register (one of those an unwind restores), a
pointer at each `/off` but the last, then 8 qwords. `6e92a4:rsi/8/180` is how the null 2D engine above was read.

Each `--bp` hit also logs the vtable at `rcx` and `rdi` and the return addresses on the stack, and `--trace` logs
where `E_FAIL`, a `D3DERR_*` or an NTSTATUS error first appears in eax.

### DXVA2 decoding

The same driver decodes H.264 through DXVA2, in `w7host --decode` and under the player with LAV Video on
DXVA2 native. That needs two more things, neither of them in the set above:

| Where | Value | Why |
|---|---|---|
| record +0x50 | 0x44100 | the video engine's codec classes. `8ac3c0` turns on MPEG-2, VC-1 and H.264 VLD (engine bits 8 to 10) only when +0x50 has a bit in each of 0x1f00, 0x3c000 and 0x1c0000. Without it the driver offers one GUID, `9e5a0dca-...`, a private mode no decoder asks for, and LAV decodes in software |
| engine list | `30=1,34=d,38=7,3c=8,40=9,70=5` | dword n at +0x30 is node n's engine type (`8a89a0` fills the device's map from it). Decoding needs types 7, 8 and 9, the video engines (`8ab400`), each on a context of its own. Without them `CreateDecodeDevice` fails `E_OUTOFMEMORY` |

The table the GUID list comes from is at rva a26fa0: 20 entries of a GUID list, a count and the flag that turns
it on. `GetCaps` types 14 and 15 reach it through the object at +0x548 of the adapter (count at vtable slot 0x10,
list at 0x18); `W7RT_NV_VIDCAPS=1` logs that vtable.

The fake kernel logs the decode device: `kmt: driver CreateDecodeDevice <guid> <w>x<h> format <fourcc> -> hr`,
`DecodeBeginFrame #1` and every 100th, and `DestroyDecodeDevice` with the frames and executes it saw, and logs
the decode GUIDs the driver offers. Escapes 0x01000042 and 0x01000043 around a decoder are start and stop
notices (counted as HD from 1280 wide); 0x0600000a is a poll. None needs an answer.

Under the player, 30 seconds of 720p H.264 runs about 350 frames through the driver's decoder, and EVR-CP or
MPCVR presents its surfaces. As with drawing, the work is submitted and never executed, so the surfaces hold
nothing, but the driver's decode path, its surfaces and the renderer's use of them all run.

## Losing the device

Four ways to take the display or the device from under an application, all staged by driver present number and
none touching the real display.

**A display mode change, windowed** (`W7RT_MODECHANGE=<n>[,<n>...]`). The runtime notices one when GdiEntry13
(DdQueryDisplaySettingsUniqueness) stops returning what it did when the device was made; the fake kernel adds the
number staged so far to the real value. A non-Ex device is then lost, and an Ex device's `PresentEx` returns
`S_PRESENT_MODE_CHANGED` until the application resets. EVR-CP resets and makes a new device after one such present
(`DX9AllocatorPresenter.cpp`, Paint). MPC Video Renderer 0.11.2 in D3D9 mode never resets: every later present
returns `S_PRESENT_MODE_CHANGED` and it carries on.

**The display taken away, fullscreen** (`W7RT_OCCLUDE=<n>:<ms>[:m][,...]`). What Alt+Tab or another program going
fullscreen does to an exclusive device: for ms milliseconds from driver present n, `D3DKMTPresent` and
`D3DKMTCheckOcclusion` answer `STATUS_GRAPHICS_PRESENT_OCCLUDED`, which the runtime's `DdFlipLH` makes
`S_PRESENT_OCCLUDED`. With `:m` the display comes back in another mode: the first `D3DKMTPresent` after answers
`STATUS_GRAPHICS_PRESENT_MODE_CHANGED`. The runtime then sets the fullscreen mode again itself
(`D3D9SetDisplayModeLH`, from `DdFlipLH`) and, when that works, clears the status, so the application sees S_OK
and never resets. Only a driver that calls back into the kernel to present sees any of this: NVIDIA's does, the
null driver does not.

Under the player, EVR-CP in D3D fullscreen on NVIDIA's driver gets about 25 `S_PRESENT_OCCLUDED` over two seconds,
then S_OK again. MPC Video Renderer in exclusive fullscreen gets S_OK throughout, though the kernel answers its
flips occluded too; `DdFlipLH` skips the stored status when bit 0x10 of +0xb0 is set, and what sets it for
MPCVR was not looked into.

**Putting the mode back failing** (`W7RT_MODEFAIL=<k>`, with `W7RT_OCCLUDE`'s `:m`). `D3D9SetDisplayModeLH` goes
through the driver's `pfnSetDisplayMode`, which calls back into `D3DKMTSetDisplayMode`, and the runtime checks the
status that call left at +0x3b8 of the device. With this set, the first k `D3DKMTSetDisplayMode` calls after each
return in another mode answer `STATUS_GRAPHICS_PRESENT_OCCLUDED`, as when another program still holds the display,
and the application gets `S_PRESENT_MODE_CHANGED`. EVR-CP then makes a new exclusive device and destroys the old
one; MPCVR gets the one `S_PRESENT_MODE_CHANGED` and carries on with S_OK.

**The device removed** (`W7RT_REMOVE=<n>[,...]`). What a driver reset (TDR) does: every device that exists at
driver present n is removed. From then on the kernel answers `STATUS_DEVICE_REMOVED` to `D3DKMTPresent`, `Render`,
`Lock`, `CreateAllocation`, `CreateContext` and `D3DKMTSetDisplayMode` from those devices and their contexts, and
`D3DKMTGetDeviceState` reports them `D3DKMT_DEVICEEXECUTION_RESET`. A device made afterwards works. The proxy logs
what the application is told (`TestCooperativeLevel`, `CheckDeviceState`, the first answer of each after a failed
present) and every `Reset` and `ResetEx`.

Neither renderer recovers. The runtime turns the removal into `D3DERR_DEVICELOST` from `PresentEx`; on an Ex device
`TestCooperativeLevel` then answers S_OK, and EVR-CP resets only when it answers `D3DERR_DEVICENOTRESET`
(`DX9AllocatorPresenter.cpp`, Paint), so it stops presenting and the picture stays frozen until the file is
reopened. MPCVR presents on, every present `D3DERR_DEVICELOST`. Both close cleanly, windowed and fullscreen.

### Fullscreen on a desktop of its own

An exclusive fullscreen window covers the monitor, which on a desktop other people are using is not acceptable.
`w7desk` runs a program on a new desktop in the same window station and returns its exit code:

    build\w7desk.exe [--desktop NAME] [--timeout SECONDS] [--dir DIR] -- program [arguments...]

The fake kernel needs no real display, so nothing changes there except that a window can never be the foreground
one. Two things had to be fixed for it:

- On a desktop that is not the input desktop, the system D3D9 reports a HAL with no caps at all, which the null
  driver copied: no shaders, no hardware vertex processing, and the runtime refused
  `D3DCREATE_HARDWARE_VERTEXPROCESSING` (`ValidateCreateDevice`, "Device cannot perform hardware processing"). The
  null driver now takes the copy from a thread attached to the Default desktop when the first one comes back empty.
- dwmapi ordinals 129 and 130 are the runtime's exclusive mode handshake with the DWM (#130 is called by
  `DXReleaseExclusiveModeMutex` when a fullscreen device gives the display back). This host's dwmapi has other
  functions there, and #130 forwarded to it wrote through a wild pointer at fullscreen teardown. The fake kernel
  answers both now, as Windows 7 would: composition off without a stand-in DWM.

`w7host --fullscreen` makes an exclusive device in the current mode, as EVR-CP's D3D fullscreen does. Under the
player, `Run-W7Shim.ps1 -D3DFullscreen` starts it with `/d3dfs /fullscreen` through `w7desk`, and for MPCVR also
answers its `ExclusiveFullscreen` read with 1. A run in exclusive mode shows the runtime taking the display
(`D3DKMTSetVidPnSourceOwner`), EVR-CP's device with `windowed 0` at the monitor's size, and MPCVR's switch through
`ResetEx` (the null driver logs the runtime's `pfnSetDisplayMode`).

## Reading the runtime

Microsoft's public symbols for this build are `d3d9.pdb/6703F2774ABC4684B98E9358FFF7177A2/d3d9.pdb`. Its
addresses need the OMAP remapping Windows 7 system DLLs were built with, so read them through dbghelp
(`symdump.py` in the issue 4257 tools), not straight from the PDB.

`w7host` has two switches for watching the runtime from the inside:

    --bp RVA[,RVA...]   up to four hardware execute breakpoints in the runtime (or --bpmod's DLL); each hit logs
                        the registers
    --trace             with --bp: single-step from each hit to the function's return, logging taken branches

`--trace --bp 193d0` is how the `FOGINFVF` check was found: the branch out to the failure path showed at
once.
