// w7host: Windows 7's own D3D9 runtime (drivers\d3d9w7.dll) running in this process over the fake kernel
// (kmtfake.cpp) and the null user-mode driver (nullumd.dll). Runs a device lifecycle shaped like a video renderer's:
// create, textures and a render target, bind, draw, present, release while bound, reset, destroy.
//
//   w7host [--ex] [--rounds N] [--dump-caps] [--bp RVA[,RVA...] [--trace]] [runtime.dll] [nullumd.dll]
//
// --dump-caps and the RVAs in it are for d3d9.dll 6.1.7601.17514 only. See README.md for --bp and --trace.
//
// Set W7RT_LOG to a file path to collect the runtime, kernel and driver log in one place.

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <d3d9.h>
#include <cstdio>
#include <cstring>
#include <string>

#include "guardheap.h"
#include "kmtfake.h"
#include "w7log.h"

static void Where(const char* tag, void* a)
{
    HMODULE m = nullptr;
    char name[MAX_PATH] = "?";
    if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                           (LPCSTR)a, &m)) {
        GetModuleFileNameA(m, name, MAX_PATH);
        W7Log("%s %s+0x%llx", tag, strrchr(name, '\\') ? strrchr(name, '\\') + 1 : name,
              (unsigned long long)((char*)a - (char*)m));
    } else {
        W7Log("%s %p", tag, a);
    }
}

// --bp RVA[,RVA...] : up to four hardware execute breakpoints in the runtime. Each hit logs the registers and the
// first qwords at [rsp], then execution resumes. Armed by raising kArmBp, whose handler loads the debug registers.
static const DWORD kArmBp = 0xE0007B01;
static BYTE* g_rtBase;
static ULONG_PTR g_bp[4];
static int g_nbp;
static int g_bpHits;
static bool g_trace;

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
    // a check function; a short forward jump can go unseen. Stepping stops on leaving the runtime, on the return out
    // of the function the breakpoint was in (rsp above its entry value), or after 4000 steps.
    static ULONG_PTR prev;
    static DWORD64 entryRsp;
    static int steps;
    bool drHit = (c->Dr6 & 0xf) != 0;
    c->Dr6 = 0; // the B0-B3 bits are sticky
    if (g_trace && !drHit && steps > 0) {
        if (rva < prev || rva > prev + 15)
            W7Log("   step %llx -> %llx", (unsigned long long)prev, (unsigned long long)rva);
        prev = rva;
        if (c->Rsp > entryRsp || --steps == 0 || rva >= 0x400000) {
            steps = 0;
            c->EFlags &= ~0x100ull;
            W7Log("   trace end at %llx", (unsigned long long)rva);
        } else {
            c->EFlags |= 0x100;
        }
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (g_trace && drHit) {
        steps = 4000;
        entryRsp = c->Rsp;
        prev = rva;
        c->EFlags |= 0x100;
    }
    if (g_bpHits++ < 400) {
        W7Log("BP %llx rax=%llx rbx=%llx rcx=%llx rdx=%llx rsi=%llx rdi=%llx rbp=%llx", (unsigned long long)rva,
              c->Rax, c->Rbx, c->Rcx, c->Rdx, c->Rsi, c->Rdi, c->Rbp);
        W7Log("   r8=%llx r9=%llx r10=%llx r11=%llx r12=%llx r13=%llx r14=%llx r15=%llx rsp=%llx", c->R8, c->R9,
              c->R10, c->R11, c->R12, c->R13, c->R14, c->R15, c->Rsp);
        DWORD* s = (DWORD*)c->Rsp;
        for (int off = 0x50; off < 0x120; off += 0x20)
            W7Log("   [rsp+%03x] %08x %08x %08x %08x %08x %08x %08x %08x", off, s[off / 4], s[off / 4 + 1],
                  s[off / 4 + 2], s[off / 4 + 3], s[off / 4 + 4], s[off / 4 + 5], s[off / 4 + 6], s[off / 4 + 7]);
    }
    c->EFlags |= 0x10000; // RF: resume without re-hitting the execute breakpoint
    return EXCEPTION_CONTINUE_EXECUTION;
}

static LONG CALLBACK Veh(EXCEPTION_POINTERS* ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (c != EXCEPTION_ACCESS_VIOLATION && c != 0xC0000374 && c != EXCEPTION_ILLEGAL_INSTRUCTION &&
        c != EXCEPTION_STACK_OVERFLOW)
        return EXCEPTION_CONTINUE_SEARCH;
    W7Log("EXCEPTION %08lx %s %p", c,
          c == EXCEPTION_ACCESS_VIOLATION ? (ep->ExceptionRecord->ExceptionInformation[0] ? "write" : "read") : "",
          c == EXCEPTION_ACCESS_VIOLATION ? (void*)ep->ExceptionRecord->ExceptionInformation[1] : nullptr);
    Where("  at", ep->ExceptionRecord->ExceptionAddress);
    if (c == EXCEPTION_ACCESS_VIOLATION) GuardHeapDescribe((void*)ep->ExceptionRecord->ExceptionInformation[1]);
    void** sp = (void**)ep->ContextRecord->Rsp;
    for (int i = 0, shown = 0; i < 512 && shown < 14; i++) {
        HMODULE m;
        if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                               (LPCSTR)sp[i], &m) && m != GetModuleHandleA("kernel32.dll")) {
            Where("  stack", sp[i]);
            shown++;
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static std::wstring Full(const wchar_t* p)
{
    wchar_t buf[MAX_PATH];
    GetFullPathNameW(p, MAX_PATH, buf, nullptr);
    return buf;
}

#define CHECK(what, expr) do { HRESULT _hr = (expr); W7Log("%-34s hr=%08lx", what, (unsigned long)_hr); } while (0)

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
    CHECK("Present", dev->Present(nullptr, nullptr, nullptr, nullptr));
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
    bool ex = false, dumpCaps = false, guard = false;
    int rounds = 3;
    const wchar_t* runtime = L"drivers\\d3d9w7.dll";
    const wchar_t* umd = L"build\\nullumd.dll";
    int pos = 0;
    for (int i = 1; i < argc; i++) {
        if (!wcscmp(argv[i], L"--ex")) ex = true;
        else if (!wcscmp(argv[i], L"--dump-caps")) dumpCaps = true;
        else if (!wcscmp(argv[i], L"--trace")) g_trace = true;
        else if (!wcscmp(argv[i], L"--guard")) guard = true;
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
    AddVectoredExceptionHandler(1, Veh);
    std::wstring rt = Full(runtime), um = Full(umd);
    HMODULE m = LoadLibraryExW(rt.c_str(), nullptr, LOAD_WITH_ALTERED_SEARCH_PATH);
    if (!m) { W7Log("load %ls failed: %lu", rt.c_str(), GetLastError()); return 1; }
    W7Log("runtime %ls at %p", rt.c_str(), (void*)m);
    KmtInstall(m, um.c_str());
    if (guard) GuardHeapInstall(m);
    g_rtBase = (BYTE*)m;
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
    if (ex) {
        IDirect3DDevice9Ex* dx = nullptr;
        CHECK("CreateDeviceEx", d3dex->CreateDeviceEx(0, D3DDEVTYPE_HAL, w, flags, &pp, nullptr, &dx));
        dev = dx;
    } else {
        CHECK("CreateDevice", d3d->CreateDevice(0, D3DDEVTYPE_HAL, w, flags, &pp, &dev));
    }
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
