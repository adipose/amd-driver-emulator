// w7host: Windows 7's own D3D9 runtime (drivers\d3d9w7.dll) running in this process over the fake kernel
// (kmtfake.cpp) and the null user-mode driver (nullumd.dll). Runs a device lifecycle shaped like a video renderer's:
// create, textures and a render target, bind, draw, present, release while bound, reset, destroy.
//
//   w7host [--ex] [--evrcp] [--guard] [--decode] [--adapter N] [--rounds N] [--dump-caps] [--dwm NAME]
//          [--bpmod DLL] [--bp RVA[,RVA...] [--trace] [--watch OFF]] [runtime.dll] [umd.dll]
//
// --dwm NAME: be the stand-in for Windows 7's DWM instead of running the lifecycle. Processes with W7RT_DWM=NAME
// then see a composited desktop and present into redirection surfaces made here (kmtfake.cpp, "shared resources").
//
// umd.dll may be a real vendor driver such as NVIDIA's nvd3dumx.dll (README.md, "A real vendor driver").
// --dump-caps and the RVAs in it are for d3d9.dll 6.1.7601.17514 only. See README.md for --bp, --trace, --bpmod
// and --watch.
//
// Set W7RT_LOG to a file path to collect the runtime, kernel and driver log in one place.

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <d3d9.h>
#include <dxva2api.h>
#include <initguid.h>
#include <cstdio>
#include <cstring>
#include <string>

#include "guardheap.h"
#include "kmtfake.h"
#include "w7log.h"
#include "w7veh.h"

// --bp RVA[,RVA...] : up to four hardware execute breakpoints in the runtime, or in --bpmod's DLL. Each hit logs the
// registers, the vtables at rcx and rdi, the return addresses on the stack and the first qwords at [rsp], then
// execution resumes. Armed by raising kArmBp, whose handler loads the debug registers.
static const DWORD kArmBp = 0xE0007B01;
static BYTE* g_rtBase;
static ULONG_PTR g_bp[4];
static int g_nbp;
static int g_bpHits;
static bool g_trace;
static ULONG_PTR g_watchOff; // --watch OFF, see BpVeh
static bool g_evrcpPresent;  // --evrcp: show the window and present with PresentEx, see Round
static bool g_stretchRect;   // --stretchrect: StretchRect the render target onto the back buffer each round

static void ArmBp(CONTEXT* c)
{
    c->Dr7 = 0;
    for (int i = 0; i < g_nbp; i++) {
        (&c->Dr0)[i] = (DWORD64)(g_rtBase + g_bp[i]);
        c->Dr7 |= 1ull << (i * 2); // local enable, execute, length 1
    }
}

static LONG CALLBACK BpVeh(EXCEPTION_POINTERS* ep)
{
    CONTEXT* c = ep->ContextRecord;
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code == kArmBp) {
        ArmBp(c);
        c->ContextFlags |= CONTEXT_DEBUG_REGISTERS;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (code != EXCEPTION_SINGLE_STEP || !g_nbp) return EXCEPTION_CONTINUE_SEARCH;
    ULONG_PTR rva = (ULONG_PTR)((BYTE*)c->Rip - g_rtBase);
    // --trace: a breakpoint hit starts single-stepping. Each step that moved backwards or more than 15 bytes forward
    // (longer than any instruction, so a taken branch) is logged as "from -> to", which shows the branch path through
    // a check function; a short forward jump can go unseen. Stepping stops on the return out
    // of the function the breakpoint was in (rsp above its entry value), or after 200000 steps.
    static ULONG_PTR prev;
    static DWORD64 entryRsp;
    static int steps;
    bool drHit = (c->Dr6 & 0xf) != 0;
    DWORD64 dr6 = c->Dr6;
    c->Dr6 = 0; // the B0-B3 bits are sticky
    // --watch OFF: the first hit of the first breakpoint arms slot 3 as a 4-byte write watch on rdi+OFF (the object
    // that code is working on), which then logs every instruction that writes there. A data watch traps after the
    // write, so the logged address is the instruction after the store.
    // The debug registers in a VEH context are not dependable to read (Dr6 often 0), so hits are told apart by
    // address and the watched address is kept here: a stop that is not at a breakpoint is the watch.
    static DWORD64 watchAddr;
    bool atBp = false;
    for (int i = 0; i < g_nbp; i++) atBp |= rva == g_bp[i];
    (void)dr6;
    if (watchAddr && !atBp && !g_trace) {
        // [rsp] is the caller when the writer is a leaf such as memcpy; rdx is memcpy's source.
        W7Log("WATCH write by %llx (rip rva), value now %08x, [rsp] rva %llx, rdx %llx", (unsigned long long)rva,
              *(DWORD*)watchAddr, (unsigned long long)(*(BYTE**)c->Rsp - g_rtBase), c->Rdx);
        c->EFlags |= 0x10000;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (g_watchOff && rva == g_bp[0] && !watchAddr && g_nbp < 4) {
        watchAddr = c->Rdi + g_watchOff;
        ArmBp(c);
        c->Dr3 = watchAddr;
        c->Dr7 |= (1ull << 6) | (1ull << 28) | (3ull << 30); // L3, RW3 = write, LEN3 = 4 bytes
        c->ContextFlags |= CONTEXT_DEBUG_REGISTERS;
        W7Log("WATCH armed on %llx (rdi+%llx), value %08x", watchAddr, (unsigned long long)g_watchOff,
              *(DWORD*)watchAddr);
    }
    if (g_trace && !drHit && steps > 0) {
        // Outside the runtime (a call into ntdll, the CRT, the fake kernel) steps are taken but not logged; the
        // return into the runtime shows as one jump.
        auto* nt = (IMAGE_NT_HEADERS*)(g_rtBase + ((IMAGE_DOS_HEADER*)g_rtBase)->e_lfanew);
        bool inRt = rva < nt->OptionalHeader.SizeOfImage; // the breakpoint module: the runtime, or --bpmod's
        // Where an error status first appears in eax, inside the module or out: the instruction before this step
        // produced it. Logged for E_FAIL, D3DERR_* (0x8876xxxx) and NTSTATUS errors (0xC000xxxx, graphics 0xC01Exxxx).
        static DWORD lastEax;
        DWORD eax = (DWORD)c->Rax;
        if (eax != lastEax && (eax == 0x80004005 || (eax >> 16) == 0x8876 || (eax >> 16) == 0xC000 ||
                               (eax >> 16) == 0xC01E))
            W7Log("   eax %08lx appears after %llx (now at %llx%s)", eax, (unsigned long long)prev,
                  (unsigned long long)rva, inRt ? "" : ", outside the module");
        lastEax = eax;
        if (inRt) {
            if (rva < prev || rva > prev + 15)
                W7Log("   step %llx -> %llx", (unsigned long long)prev, (unsigned long long)rva);
            prev = rva;
        }
        if (c->Rsp > entryRsp || --steps == 0) {
            steps = 0;
            c->EFlags &= ~0x100ull;
            W7Log("   trace end at %llx", (unsigned long long)rva);
        } else {
            c->EFlags |= 0x100;
        }
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (g_trace && drHit) {
        steps = 200000;
        entryRsp = c->Rsp;
        prev = rva;
        c->EFlags |= 0x100;
    }
    if (g_bpHits++ < 400) {
        W7Log("BP %llx rax=%llx rbx=%llx rcx=%llx rdx=%llx rsi=%llx rdi=%llx rbp=%llx", (unsigned long long)rva,
              c->Rax, c->Rbx, c->Rcx, c->Rdx, c->Rsi, c->Rdi, c->Rbp);
        W7Log("   r8=%llx r9=%llx r10=%llx r11=%llx r12=%llx r13=%llx r14=%llx r15=%llx rsp=%llx", c->R8, c->R9,
              c->R10, c->R11, c->R12, c->R13, c->R14, c->R15, c->Rsp);
        // The first qword at rcx and rdi, as an rva when it points into the breakpoint module: for a C++ object that is
        // its vtable, which names the class whose constructor stores it.
        ULONG_PTR q[2] = {};
        SIZE_T got;
        ReadProcessMemory(GetCurrentProcess(), (void*)c->Rcx, &q[0], 8, &got);
        ReadProcessMemory(GetCurrentProcess(), (void*)c->Rdi, &q[1], 8, &got);
        W7Log("   [rcx] %llx (rva %llx)  [rdi] %llx (rva %llx)  [rsp] rva %llx", (unsigned long long)q[0],
              (unsigned long long)(q[0] - (ULONG_PTR)g_rtBase), (unsigned long long)q[1],
              (unsigned long long)(q[1] - (ULONG_PTR)g_rtBase),
              (unsigned long long)(*(ULONG_PTR*)c->Rsp - (ULONG_PTR)g_rtBase));
        {
            // Return addresses into the breakpoint module among the first 0x200 bytes of stack: the callers, when
            // the breakpoint is in a leaf or behind a thin wrapper.
            auto* nt = (IMAGE_NT_HEADERS*)(g_rtBase + ((IMAGE_DOS_HEADER*)g_rtBase)->e_lfanew);
            ULONG_PTR lo = (ULONG_PTR)g_rtBase, hi = lo + nt->OptionalHeader.SizeOfImage;
            char line[512];
            int len = 0, n = 0;
            for (ULONG_PTR* q2 = (ULONG_PTR*)c->Rsp; q2 < (ULONG_PTR*)(c->Rsp + 0x200) && n < 12; q2++)
                if (*q2 > lo && *q2 < hi) {
                    len += sprintf_s(line + len, sizeof line - len, " %llx", (unsigned long long)(*q2 - lo));
                    n++;
                }
            W7Log("   stack rvas:%s", n ? line : " none");
        }
        DWORD* s = (DWORD*)c->Rsp;
        for (int off = 0x50; off < 0x120; off += 0x20)
            W7Log("   [rsp+%03x] %08x %08x %08x %08x %08x %08x %08x %08x", off, s[off / 4], s[off / 4 + 1],
                  s[off / 4 + 2], s[off / 4 + 3], s[off / 4 + 4], s[off / 4 + 5], s[off / 4 + 6], s[off / 4 + 7]);
    }
    c->EFlags |= 0x10000; // RF: resume without re-hitting the execute breakpoint
    return EXCEPTION_CONTINUE_EXECUTION;
}

static std::wstring Full(const wchar_t* p)
{
    wchar_t buf[MAX_PATH];
    GetFullPathNameW(p, MAX_PATH, buf, nullptr);
    return buf;
}

#define CHECK(what, expr) do { HRESULT _hr = (expr); W7Log("%-34s hr=%08lx", what, (unsigned long)_hr); } while (0)

// --decode: what LAV Video's DXVA2 native decoder does first, through Windows' own dxva2.dll as LAV goes: list the
// decoder GUIDs, make NV12 decode surfaces, and create an H.264 VLD decoder for them.
DEFINE_GUID(kH264VLD, 0x1b81be68, 0xa0c7, 0x11d3, 0xb9, 0x84, 0x00, 0xc0, 0x4f, 0x2e, 0x73, 0xc5);
static void Decode(IDirect3DDevice9* dev)
{
    HMODULE dx = LoadLibraryW(L"dxva2.dll");
    auto create = dx ? (HRESULT(WINAPI*)(IDirect3DDevice9*, REFIID, void**))GetProcAddress(dx, "DXVA2CreateVideoService")
                     : nullptr;
    IDirectXVideoDecoderService* svc = nullptr;
    HRESULT hr = create ? create(dev, __uuidof(IDirectXVideoDecoderService), (void**)&svc) : E_NOINTERFACE;
    W7Log("%-34s hr=%08lx", "DXVA2CreateVideoService", (unsigned long)hr);
    if (!svc) return;
    UINT n = 0;
    GUID* guids = nullptr;
    CHECK("GetDecoderDeviceGuids", svc->GetDecoderDeviceGuids(&n, &guids));
    bool h264 = false;
    for (UINT i = 0; i < n; i++) h264 |= !!IsEqualGUID(guids[i], kH264VLD);
    W7Log("  %u decoder guids, H.264 VLD %s", n, h264 ? "offered" : "not offered");
    CoTaskMemFree(guids);
    const UINT w = 1280, h = 720, surfaces = 20;
    DXVA2_VideoDesc desc = {};
    desc.SampleWidth = w;
    desc.SampleHeight = h;
    desc.Format = (D3DFORMAT)MAKEFOURCC('N', 'V', '1', '2');
    desc.SampleFormat.SampleFormat = DXVA2_SampleProgressiveFrame;
    UINT nc = 0;
    DXVA2_ConfigPictureDecode* configs = nullptr;
    CHECK("GetDecoderConfigurations", svc->GetDecoderConfigurations(kH264VLD, &desc, nullptr, &nc, &configs));
    IDirect3DSurface9* rts[surfaces] = {};
    CHECK("CreateSurface NV12 x20", svc->CreateSurface(w, h, surfaces - 1, desc.Format, D3DPOOL_DEFAULT, 0,
                                                       DXVA2_VideoDecoderRenderTarget, rts, nullptr));
    IDirectXVideoDecoder* dec = nullptr;
    if (nc && rts[0]) {
        for (UINT i = 0; i < nc; i++)
            W7Log("  config %u: bitstream raw %u, ConfigMinRenderTargetBuffCount %u", i, configs[i].ConfigBitstreamRaw,
                  configs[i].ConfigMinRenderTargetBuffCount);
        // LAV prefers ConfigBitstreamRaw 2 (short slice format).
        UINT pick = 0;
        for (UINT i = 0; i < nc; i++) if (configs[i].ConfigBitstreamRaw == 2) pick = i;
        CHECK("CreateVideoDecoder H.264 VLD", svc->CreateVideoDecoder(kH264VLD, &desc, &configs[pick], rts, surfaces,
                                                                      &dec));
    }
    if (dec) dec->Release();
    for (IDirect3DSurface9* s : rts) if (s) s->Release();
    CoTaskMemFree(configs);
    svc->Release();
}

static void Round(IDirect3DDevice9* dev, int r)
{
    IDirect3DTexture9 *video = nullptr, *rt = nullptr;
    IDirect3DSurface9* sysmem = nullptr;
    CHECK("CreateTexture video (A8R8G8B8)", dev->CreateTexture(720, 480, 1, D3DUSAGE_DYNAMIC, D3DFMT_A8R8G8B8,
                                                               D3DPOOL_DEFAULT, &video, nullptr));
    CHECK("CreateTexture rendertarget", dev->CreateTexture(1280, 720, 1, D3DUSAGE_RENDERTARGET, D3DFMT_A8R8G8B8,
                                                           D3DPOOL_DEFAULT, &rt, nullptr));
    CHECK("CreateOffscreenPlainSurface sysmem", dev->CreateOffscreenPlainSurface(720, 480, D3DFMT_A8R8G8B8,
                                                                                D3DPOOL_SYSTEMMEM, &sysmem, nullptr));
    if (video) {
        D3DLOCKED_RECT lr = {};
        HRESULT hr = video->LockRect(0, &lr, nullptr, D3DLOCK_DISCARD);
        if (SUCCEEDED(hr) && lr.pBits) memset(lr.pBits, 0x80, (size_t)lr.Pitch * 480);
        W7Log("%-34s hr=%08lx pitch %d", "LockRect video", (unsigned long)hr, lr.Pitch);
        video->UnlockRect(0);
    }
    struct V { float x, y, z, rhw, u, v; } q[4] = {
        {0, 0, 0.5f, 1, 0, 0}, {640, 0, 0.5f, 1, 1, 0}, {0, 360, 0.5f, 1, 0, 1}, {640, 360, 0.5f, 1, 1, 1}};
    CHECK("BeginScene", dev->BeginScene());
    CHECK("Clear", dev->Clear(0, nullptr, D3DCLEAR_TARGET, 0xff102030, 1, 0));
    CHECK("SetTexture video", dev->SetTexture(0, video));
    CHECK("SetFVF", dev->SetFVF(D3DFVF_XYZRHW | D3DFVF_TEX1));
    CHECK("DrawPrimitiveUP", dev->DrawPrimitiveUP(D3DPT_TRIANGLESTRIP, 2, q, sizeof(V)));
    CHECK("EndScene", dev->EndScene());
    if (g_stretchRect && rt) { // --stretchrect: a driver Blt between two default-pool surfaces, no sharing involved
        IDirect3DSurface9 *from = nullptr, *to = nullptr;
        rt->GetSurfaceLevel(0, &from);
        dev->GetBackBuffer(0, 0, D3DBACKBUFFER_TYPE_MONO, &to);
        RECT half = {0, 0, 320, 180};
        if (from && to) {
            CHECK("StretchRect rt -> backbuffer", dev->StretchRect(from, nullptr, to, nullptr, D3DTEXF_LINEAR));
            CHECK("StretchRect rt -> part, point", dev->StretchRect(from, nullptr, to, &half, D3DTEXF_POINT));
        }
        if (from) from->Release();
        if (to) to->Release();
    }
    IDirect3DDevice9Ex* dx = nullptr;
    if (g_evrcpPresent && SUCCEEDED(dev->QueryInterface(__uuidof(IDirect3DDevice9Ex), (void**)&dx)) && dx) {
        // As EVR-CP presents: PresentEx on a shown window (a hidden one returns before the driver is reached).
        CHECK("PresentEx", dx->PresentEx(nullptr, nullptr, nullptr, nullptr, 0));
        dx->Release();
    } else {
        CHECK("Present", dev->Present(nullptr, nullptr, nullptr, nullptr));
    }
    // Release while still bound to stage 0: the runtime keeps its own reference, so the texture lives on until it
    // is unbound. This is the shape the old MPCVR had.
    if (video) video->Release();
    if (rt) rt->Release();
    if (sysmem) sysmem->Release();
    CHECK("SetTexture null", dev->SetTexture(0, nullptr));
    W7Log("round %d done", r);
}

int wmain(int argc, wchar_t** argv)
{
    bool ex = false, dumpCaps = false, guard = false, evrcp = false, dwm = false, decode = false, fullscreen = false;
    const wchar_t* bpmod = nullptr; // --bpmod DLL: the --bp RVAs are in this module (loaded here first), not the runtime
    UINT adapter = 0;
    int rounds = 3;
    const wchar_t* runtime = L"drivers\\d3d9w7.dll";
    const wchar_t* umd = L"build\\nullumd.dll";
    int pos = 0;
    for (int i = 1; i < argc; i++) {
        if (!wcscmp(argv[i], L"--ex")) ex = true;
        else if (!wcscmp(argv[i], L"--dump-caps")) dumpCaps = true;
        else if (!wcscmp(argv[i], L"--trace")) g_trace = true;
        else if (!wcscmp(argv[i], L"--guard")) guard = true;
        else if (!wcscmp(argv[i], L"--bpmod") && i + 1 < argc) bpmod = argv[++i];
        else if (!wcscmp(argv[i], L"--watch") && i + 1 < argc) g_watchOff = wcstoull(argv[++i], nullptr, 16);
        else if (!wcscmp(argv[i], L"--evrcp")) evrcp = ex = true;
        else if (!wcscmp(argv[i], L"--stretchrect")) g_stretchRect = true;
        else if (!wcscmp(argv[i], L"--decode")) decode = true;
        else if (!wcscmp(argv[i], L"--fullscreen")) fullscreen = ex = true;
        else if (!wcscmp(argv[i], L"--dwm") && i + 1 < argc) {
            dwm = ex = true;
            SetEnvironmentVariableW(L"W7RT_DWM", argv[++i]); // before KmtInstall, which maps the shared records
        }
        else if (!wcscmp(argv[i], L"--adapter") && i + 1 < argc) adapter = _wtoi(argv[++i]);
        else if (!wcscmp(argv[i], L"--rounds") && i + 1 < argc) rounds = _wtoi(argv[++i]);
        else if (!wcscmp(argv[i], L"--bp") && i + 1 < argc) {
            for (wchar_t* p = argv[++i]; *p && g_nbp < 4;) {
                g_bp[g_nbp++] = wcstoull(p, &p, 16);
                if (*p == L',') p++;
            }
        }
        else if (pos == 0) { runtime = argv[i]; pos++; }
        else { umd = argv[i]; pos++; }
    }
    AddVectoredExceptionHandler(1, W7CrashVeh);
    std::wstring rt = Full(runtime), um = Full(umd);
    HMODULE m = LoadLibraryExW(rt.c_str(), nullptr, LOAD_WITH_ALTERED_SEARCH_PATH);
    if (!m) { W7Log("load %ls failed: %lu", rt.c_str(), GetLastError()); return 1; }
    W7Log("runtime %ls at %p", rt.c_str(), (void*)m);
    KmtInstall(m, um.c_str());
    if (guard) {
        GuardHeapInstall(m);
        SetEnvironmentVariableW(L"W7RT_GUARD", L"1"); // the fake kernel guards the user-mode driver too, when mapped
    }
    g_rtBase = (BYTE*)m;
    if (bpmod) {
        // Loaded now so its base is known when the breakpoints are armed; the runtime's own LoadLibrary of the same
        // path later returns this module.
        HMODULE b = LoadLibraryExW(Full(bpmod).c_str(), nullptr, LOAD_WITH_ALTERED_SEARCH_PATH);
        W7Log("breakpoint module %ls at %p", bpmod, (void*)b);
        if (b) g_rtBase = (BYTE*)b;
    }
    if (g_nbp) {
        AddVectoredExceptionHandler(1, BpVeh);
        RaiseException(kArmBp, 0, 0, nullptr);
        W7Log("armed %d hardware breakpoints", g_nbp);
    }

    IDirect3D9* d3d = nullptr;
    IDirect3D9Ex* d3dex = nullptr;
    if (ex) {
        auto create = (HRESULT(WINAPI*)(UINT, IDirect3D9Ex**))GetProcAddress(m, "Direct3DCreate9Ex");
        HRESULT hr = create ? create(D3D_SDK_VERSION, &d3dex) : E_NOINTERFACE;
        W7Log("Direct3DCreate9Ex hr=%08lx", (unsigned long)hr);
        d3d = d3dex;
    } else {
        auto create = (IDirect3D9*(WINAPI*)(UINT))GetProcAddress(m, "Direct3DCreate9");
        d3d = create ? create(D3D_SDK_VERSION) : nullptr;
        W7Log("Direct3DCreate9 -> %p", (void*)d3d);
    }
    if (!d3d) return 1;
    W7Log("adapters: %u", d3d->GetAdapterCount());
    if (dumpCaps) {
        // CEnum::GetAdapterCaps(this, adapter, devtype, &caps) at RVA 0x3c98 in d3d9.dll 6.1.7601.17514 only
        // (from Microsoft's public symbols). GetDeviceCaps refuses unless an entry of the table at caps+0x168
        // (count at +0x160, stride 0x78) has FORMATOP_3DACCELERATION in its dword at +0x60.
        using GetAdapterCapsFn = HRESULT(__fastcall*)(void*, UINT, D3DDEVTYPE, BYTE**);
        auto fn = (GetAdapterCapsFn)((BYTE*)m + 0x3c98);
        BYTE* c = nullptr;
        HRESULT hr = fn(d3d, 0, D3DDEVTYPE_HAL, &c);
        W7Log("GetAdapterCaps hr=%08lx caps=%p", (unsigned long)hr, (void*)c);
        if (c) {
            for (int off = 0x0; off < 0x180; off += 0x10)
                W7Log("  caps+%03x: %08x %08x %08x %08x", off, *(DWORD*)(c + off), *(DWORD*)(c + off + 4),
                      *(DWORD*)(c + off + 8), *(DWORD*)(c + off + 12));
            W7Log("  caps+4c0: %08x", *(DWORD*)(c + 0x4c0));
            UINT n = *(UINT*)(c + 0x160);
            BYTE* t = *(BYTE**)(c + 0x168);
            W7Log("  table: %u entries at %p", n, (void*)t);
            for (UINT i = 0; t && i < n; i++)
                W7Log("    [%2u] +50 %08x +54 %08x +58 %08x +5c %08x +60 %08x", i, *(DWORD*)(t + i * 0x78 + 0x50),
                      *(DWORD*)(t + i * 0x78 + 0x54), *(DWORD*)(t + i * 0x78 + 0x58), *(DWORD*)(t + i * 0x78 + 0x5c),
                      *(DWORD*)(t + i * 0x78 + 0x60));
        }
    }
    D3DADAPTER_IDENTIFIER9 id = {};
    CHECK("GetAdapterIdentifier", d3d->GetAdapterIdentifier(0, 0, &id));
    W7Log("  driver %s desc %s", id.Driver, id.Description);
    D3DCAPS9 caps = {};
    CHECK("GetDeviceCaps", d3d->GetDeviceCaps(0, D3DDEVTYPE_HAL, &caps));
    W7Log("  PS %lx VS %lx MaxTextureWidth %lu", caps.PixelShaderVersion, caps.VertexShaderVersion,
          caps.MaxTextureWidth);

    HWND w = CreateWindowExW(0, L"STATIC", L"w7host", WS_OVERLAPPEDWINDOW, 0, 0, 640, 360, nullptr, nullptr,
                             nullptr, nullptr);
    D3DPRESENT_PARAMETERS pp = {};
    pp.Windowed = TRUE;
    pp.SwapEffect = D3DSWAPEFFECT_DISCARD;
    pp.BackBufferFormat = D3DFMT_X8R8G8B8;
    pp.BackBufferWidth = 640;
    pp.BackBufferHeight = 360;
    pp.hDeviceWindow = w;
    IDirect3DDevice9* dev = nullptr;
    DWORD flags = D3DCREATE_HARDWARE_VERTEXPROCESSING | D3DCREATE_MULTITHREADED | D3DCREATE_FPU_PRESERVE;
    if (evrcp) { // the windowed device EVR-CP asks for (DX9AllocatorPresenter.cpp, CreateDevice)
        D3DDISPLAYMODEEX dm = {sizeof(dm)};
        D3DDISPLAYROTATION rot = D3DDISPLAYROTATION_IDENTITY;
        CHECK("GetAdapterDisplayModeEx", d3dex->GetAdapterDisplayModeEx(adapter, &dm, &rot));
        W7Log("  mode %ux%u %uHz fmt %d scanline %d rotation %d", dm.Width, dm.Height, dm.RefreshRate, (int)dm.Format,
              (int)dm.ScanLineOrdering, (int)rot);
        D3DDISPLAYMODE dm9 = {};
        CHECK("GetAdapterDisplayMode", d3dex->GetAdapterDisplayMode(adapter, &dm9));
        pp.SwapEffect = D3DSWAPEFFECT_COPY;
        pp.Flags = D3DPRESENTFLAG_VIDEO;
        pp.BackBufferCount = 1;
        pp.PresentationInterval = D3DPRESENT_INTERVAL_IMMEDIATE;
        flags |= D3DCREATE_ENABLE_PRESENTSTATS;
        ShowWindow(w, SW_SHOWNOACTIVATE);
        UpdateWindow(w);
        g_evrcpPresent = true;
    }
    D3DDISPLAYMODEEX fsMode = {sizeof(fsMode)};
    if (fullscreen) {
        // --fullscreen: an exclusive fullscreen device in the current mode, as EVR-CP's D3D fullscreen makes one.
        // Run it on a desktop of its own (README.md, "Fullscreen") or its window covers the monitor.
        D3DDISPLAYROTATION rot = D3DDISPLAYROTATION_IDENTITY;
        CHECK("GetAdapterDisplayModeEx", d3dex->GetAdapterDisplayModeEx(adapter, &fsMode, &rot));
        W7Log("  fullscreen mode %ux%u %uHz fmt %d", fsMode.Width, fsMode.Height, fsMode.RefreshRate, (int)fsMode.Format);
        DestroyWindow(w);
        w = CreateWindowExW(0, L"STATIC", L"w7host fullscreen", WS_POPUP | WS_VISIBLE, 0, 0, fsMode.Width,
                            fsMode.Height, nullptr, nullptr, nullptr, nullptr);
        pp.Windowed = FALSE;
        pp.hDeviceWindow = w;
        pp.BackBufferWidth = fsMode.Width;
        pp.BackBufferHeight = fsMode.Height;
        pp.BackBufferFormat = D3DFMT_X8R8G8B8;
        pp.BackBufferCount = 1;
        pp.SwapEffect = D3DSWAPEFFECT_DISCARD;
        pp.FullScreen_RefreshRateInHz = fsMode.RefreshRate;
        pp.PresentationInterval = D3DPRESENT_INTERVAL_ONE;
        g_evrcpPresent = true; // PresentEx
    }
    if (ex) {
        IDirect3DDevice9Ex* dx = nullptr;
        CHECK("CreateDeviceEx", d3dex->CreateDeviceEx(adapter, D3DDEVTYPE_HAL, w, flags, &pp,
                                                      fullscreen ? &fsMode : nullptr, &dx));
        dev = dx;
        if (dx) // for --bp: where the runtime's Present (slot 17) and PresentEx (slot 121) are
            W7Log("  device Present at runtime rva %llx, PresentEx at %llx",
                  (unsigned long long)((BYTE*)(*(void***)dx)[17] - (BYTE*)m),
                  (unsigned long long)((BYTE*)(*(void***)dx)[121] - (BYTE*)m));
    } else {
        CHECK("CreateDevice", d3d->CreateDevice(adapter, D3DDEVTYPE_HAL, w, flags, &pp, &dev));
    }
    if (dev && dwm) return KmtDwmServe((IDirect3DDevice9Ex*)dev); // until the process is ended
    if (dev && decode) Decode(dev);
    if (dev) {
        for (int r = 0; r < rounds; r++) Round(dev, r);
        CHECK("Reset", dev->Reset(&pp));
        Round(dev, rounds);
        ULONG refs = dev->Release();
        W7Log("device released, refs %lu", refs);
    }
    ULONG refs = d3d->Release();
    W7Log("d3d released, refs %lu", refs);
    DestroyWindow(w);
    if (guard) GuardHeapReport();
    W7Log("w7host done");
    return 0;
}
