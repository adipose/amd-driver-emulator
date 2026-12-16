// w7shim: a proxy d3d9.dll that puts Windows 7's own D3D9 runtime under a real application. Dropped beside an exe
// together with d3d9w7.dll (the patched Win7 runtime, see tools\patch-w7-import.py) and nullumd.dll, it answers
// Direct3DCreate9 and Direct3DCreate9Ex from the Win7 runtime running over the fake kernel, and forwards the
// runtime's other exports to it (the pragmas below). Every module in the process that asks for "d3d9.dll" gets this one,
// because the loader matches an already loaded module by name.
//
// Environment, all optional:
//   W7RT_LOG    log file (shared with the fake kernel, the null driver and the guard)
//   W7RT_GUARD  1 to put every runtime heap block on guarded pages (guardheap.h), and the user-mode driver's
//   W7RT_UMD    full path of a vendor user-mode driver to use instead of nullumd.dll
//   W7RT_STACKS seconds after the first Direct3DCreate9 call to log every thread's stack, e.g. "10,20"
//   W7RT_GUARD_MODULES  more modules for the guarded heap, e.g. "exe;MpcVideoRenderer", see InGuardList
//   W7RT_REG_DWORD, W7RT_REG_MODULE  registry values to answer for one module, see HookRegQueryValueExW
//
// The runtime is loaded and hooked on the first Direct3DCreate9 call, outside the loader lock. DllMain only
// registers for DLL load notifications, for the registry overrides.

#include <windows.h>
#include <winternl.h>
#include <psapi.h>
#include <d3d9.h>
#include <cwchar>
#include <mutex>

#pragma comment(lib, "advapi32.lib")

#include "guardheap.h"
#include "kmtfake.h"
#include "w7log.h"
#include "w7stacks.h"
#include "w7veh.h"

// The runtime's other exports, forwarded to it at their Win7 ordinals. Here rather than in w7shim.def, where
// link.exe reported every forwarder as an unresolved symbol.
#pragma comment(linker, "/EXPORT:Direct3DShaderValidatorCreate9=d3d9w7.Direct3DShaderValidatorCreate9,@1")
#pragma comment(linker, "/EXPORT:PSGPError=d3d9w7.PSGPError,@2")
#pragma comment(linker, "/EXPORT:PSGPSampleTexture=d3d9w7.PSGPSampleTexture,@3")
#pragma comment(linker, "/EXPORT:D3DPERF_BeginEvent=d3d9w7.D3DPERF_BeginEvent,@4")
#pragma comment(linker, "/EXPORT:D3DPERF_EndEvent=d3d9w7.D3DPERF_EndEvent,@5")
#pragma comment(linker, "/EXPORT:D3DPERF_GetStatus=d3d9w7.D3DPERF_GetStatus,@6")
#pragma comment(linker, "/EXPORT:D3DPERF_QueryRepeatFrame=d3d9w7.D3DPERF_QueryRepeatFrame,@7")
#pragma comment(linker, "/EXPORT:D3DPERF_SetMarker=d3d9w7.D3DPERF_SetMarker,@8")
#pragma comment(linker, "/EXPORT:D3DPERF_SetOptions=d3d9w7.D3DPERF_SetOptions,@9")
#pragma comment(linker, "/EXPORT:D3DPERF_SetRegion=d3d9w7.D3DPERF_SetRegion,@10")
#pragma comment(linker, "/EXPORT:DebugSetLevel=d3d9w7.DebugSetLevel,@11")
#pragma comment(linker, "/EXPORT:DebugSetMute=d3d9w7.DebugSetMute,@12")

static HINSTANCE g_self;
static HMODULE g_rt;
static std::once_flag g_once;
static wchar_t g_guardModules[256]; // W7RT_GUARD_MODULES, see InGuardList
static wchar_t g_dllDir[MAX_PATH];  // W7RT_DLL_DIR, see HookLoadLibraryExW
static void RedirectLoaders(HMODULE mod);

static void Beside(wchar_t* out, const wchar_t* name)
{
    GetModuleFileNameW(g_self, out, MAX_PATH);
    wchar_t* slash = wcsrchr(out, L'\\');
    wcscpy_s(slash ? slash + 1 : out, MAX_PATH - (slash ? slash + 1 - out : 0), name);
}

static void Init()
{
    std::call_once(g_once, [] {
        if (!g_guardModules[0]) AddVectoredExceptionHandler(1, W7CrashVeh); // else added already, at load
        W7StartStackTimer();
        wchar_t rt[MAX_PATH], umd[MAX_PATH], exe[MAX_PATH];
        Beside(rt, L"d3d9w7.dll");
        // W7RT_UMD names a real vendor driver to run instead of the null one, such as NVIDIA's nvd3dumx.dll, which
        // then also needs W7RT_UMDPRIV and W7RT_ESC_* (kmtfake.cpp) to describe the adapter it expects.
        if (!GetEnvironmentVariableW(L"W7RT_UMD", umd, MAX_PATH)) Beside(umd, L"nullumd.dll");
        GetModuleFileNameW(nullptr, exe, MAX_PATH);
        W7Log("w7shim: in %ls (pid %lu)", exe, GetCurrentProcessId());
        g_rt = LoadLibraryExW(rt, nullptr, LOAD_WITH_ALTERED_SEARCH_PATH);
        if (!g_rt) { W7Log("w7shim: load %ls failed: %lu", rt, GetLastError()); return; }
        KmtInstall(g_rt, umd);
        wchar_t guard[8] = L"";
        if (GetEnvironmentVariableW(L"W7RT_GUARD", guard, 8) && guard[0] == L'1') GuardHeapInstall(g_rt);
    });
}

// The runtime's IDirect3D9(Ex) vtable is shared by every object of that kind it hands out, so wrapping two of its
// slots once logs every device the application asks for, with the arguments, whichever thread asks.
static void LogPP(const D3DPRESENT_PARAMETERS* pp)
{
    if (!pp) return;
    W7Log("w7shim:   pp %ux%u fmt %d count %u ms %d swap %d hwnd %p windowed %d autodepth %d flags %08lx rate %u "
          "interval %08x",
          pp->BackBufferWidth, pp->BackBufferHeight, (int)pp->BackBufferFormat, pp->BackBufferCount,
          (int)pp->MultiSampleType, (int)pp->SwapEffect, (void*)pp->hDeviceWindow, pp->Windowed,
          pp->EnableAutoDepthStencil, pp->Flags, pp->FullScreen_RefreshRateInHz, pp->PresentationInterval);
}

using CreateDeviceFn = HRESULT(STDMETHODCALLTYPE*)(IDirect3D9*, UINT, D3DDEVTYPE, HWND, DWORD,
                                                   D3DPRESENT_PARAMETERS*, IDirect3DDevice9**);
using CreateDeviceExFn = HRESULT(STDMETHODCALLTYPE*)(IDirect3D9Ex*, UINT, D3DDEVTYPE, HWND, DWORD,
                                                     D3DPRESENT_PARAMETERS*, D3DDISPLAYMODEEX*,
                                                     IDirect3DDevice9Ex**);
static CreateDeviceFn g_realCreateDevice;
static CreateDeviceExFn g_realCreateDeviceEx;
static void WrapDevice(IDirect3DDevice9* dev, bool ex);

static HRESULT STDMETHODCALLTYPE WrapCreateDevice(IDirect3D9* d, UINT a, D3DDEVTYPE t, HWND focus, DWORD flags,
                                                  D3DPRESENT_PARAMETERS* pp, IDirect3DDevice9** out)
{
    W7Log("w7shim: CreateDevice adapter %u of %u type %d focus %p flags %08lx (thread %lu)", a,
          d->GetAdapterCount(), (int)t, (void*)focus, flags, GetCurrentThreadId());
    LogPP(pp);
    HRESULT hr = g_realCreateDevice(d, a, t, focus, flags, pp, out);
    W7Log("w7shim: CreateDevice hr=%08lx -> %p", (unsigned long)hr, out ? (void*)*out : nullptr);
    if (SUCCEEDED(hr) && out && *out) WrapDevice(*out, false);
    return hr;
}

static HRESULT STDMETHODCALLTYPE WrapCreateDeviceEx(IDirect3D9Ex* d, UINT a, D3DDEVTYPE t, HWND focus, DWORD flags,
                                                    D3DPRESENT_PARAMETERS* pp, D3DDISPLAYMODEEX* mode,
                                                    IDirect3DDevice9Ex** out)
{
    W7Log("w7shim: CreateDeviceEx adapter %u of %u type %d focus %p flags %08lx mode %p (thread %lu)", a,
          d->GetAdapterCount(), (int)t, (void*)focus, flags, (void*)mode, GetCurrentThreadId());
    LogPP(pp);
    if (mode) W7Log("w7shim:   mode %ux%u %uHz fmt %d", mode->Width, mode->Height, mode->RefreshRate, (int)mode->Format);
    HRESULT hr = g_realCreateDeviceEx(d, a, t, focus, flags, pp, mode, out);
    W7Log("w7shim: CreateDeviceEx hr=%08lx -> %p", (unsigned long)hr, out ? (void*)*out : nullptr);
    if (SUCCEEDED(hr) && out && *out) WrapDevice(*out, true);
    return hr;
}

static void PatchSlot(void** slot, void* to, void** real)
{
    if (*slot == to) return; // this vtable is already wrapped
    DWORD old;
    VirtualProtect(slot, sizeof(void*), PAGE_READWRITE, &old);
    if (!*real) *real = *slot;
    *slot = to;
    VirtualProtect(slot, sizeof(void*), old, &old);
}

// The application's presents, by the three ways in: the device's Present and PresentEx, and a swap chain's Present
// (EVR-CP presents through its swap chain). Counted and their results logged, the first and every 100th call and
// the first ten failures, which is how a present that never reaches the driver shows up.
using DevPresentFn = HRESULT(STDMETHODCALLTYPE*)(IDirect3DDevice9*, const RECT*, const RECT*, HWND, const RGNDATA*);
using DevPresentExFn = HRESULT(STDMETHODCALLTYPE*)(IDirect3DDevice9Ex*, const RECT*, const RECT*, HWND,
                                                   const RGNDATA*, DWORD);
using ScPresentFn = HRESULT(STDMETHODCALLTYPE*)(IDirect3DSwapChain9*, const RECT*, const RECT*, HWND, const RGNDATA*,
                                                DWORD);
static DevPresentFn g_realDevPresent;
static DevPresentExFn g_realDevPresentEx;
static ScPresentFn g_realScPresent;
static volatile LONG g_appPresents, g_appPresentFailures, g_appModeChanged, g_appOccluded, g_appLost;

// S_PRESENT_MODE_CHANGED is counted among the presents that were not S_OK, and separately as well: it is what a
// staged display mode change (W7RT_MODECHANGE) is expected to produce until the application resets. So is
// S_PRESENT_OCCLUDED, which a fullscreen device gets while the display is taken away (W7RT_OCCLUDE).
static HRESULT CountPresent(const char* how, HRESULT hr)
{
    LONG n = InterlockedIncrement(&g_appPresents);
    if (hr == S_PRESENT_MODE_CHANGED) InterlockedIncrement(&g_appModeChanged);
    if (hr == S_PRESENT_OCCLUDED) InterlockedIncrement(&g_appOccluded);
    if (FAILED(hr)) g_appLost = 1;
    if (hr != S_OK && InterlockedIncrement(&g_appPresentFailures) <= 10)
        W7Log("w7shim: %s #%ld -> %08lx", how, n, (unsigned long)hr);
    else if (n == 1 || n % 100 == 0)
        W7Log("w7shim: %s #%ld -> %08lx (%ld not S_OK so far, %ld of them S_PRESENT_MODE_CHANGED, %ld S_PRESENT_OCCLUDED)",
              how, n, (unsigned long)hr, g_appPresentFailures, g_appModeChanged, g_appOccluded);
    return hr;
}
static HRESULT STDMETHODCALLTYPE WrapDevPresent(IDirect3DDevice9* d, const RECT* s, const RECT* t, HWND w,
                                                const RGNDATA* r)
{
    return CountPresent("device Present", g_realDevPresent(d, s, t, w, r));
}
static HRESULT STDMETHODCALLTYPE WrapDevPresentEx(IDirect3DDevice9Ex* d, const RECT* s, const RECT* t, HWND w,
                                                  const RGNDATA* r, DWORD f)
{
    return CountPresent("device PresentEx", g_realDevPresentEx(d, s, t, w, r, f));
}
static HRESULT STDMETHODCALLTYPE WrapScPresent(IDirect3DSwapChain9* c, const RECT* s, const RECT* t, HWND w,
                                               const RGNDATA* r, DWORD f)
{
    return CountPresent("swap chain Present", g_realScPresent(c, s, t, w, r, f));
}

// How the application finds out about a lost or removed device and what it does about it: the device state it is
// told (TestCooperativeLevel, CheckDeviceState; the first ten answers that are not S_OK) and every Reset and ResetEx.
using DevTestCoopFn = HRESULT(STDMETHODCALLTYPE*)(IDirect3DDevice9*);
using DevCheckStateFn = HRESULT(STDMETHODCALLTYPE*)(IDirect3DDevice9Ex*, HWND);
using DevResetFn = HRESULT(STDMETHODCALLTYPE*)(IDirect3DDevice9*, D3DPRESENT_PARAMETERS*);
using DevResetExFn = HRESULT(STDMETHODCALLTYPE*)(IDirect3DDevice9Ex*, D3DPRESENT_PARAMETERS*, D3DDISPLAYMODEEX*);
static DevTestCoopFn g_realTestCoop;
static DevCheckStateFn g_realCheckState;
static DevResetFn g_realReset;
static DevResetExFn g_realResetEx;
// Also logged: the first answer after a present failed (g_appLost), so an S_OK there shows up.
static HRESULT StateAnswer(const char* how, volatile LONG& calls, volatile LONG& afterLoss, HRESULT hr)
{
    static volatile LONG notOk;
    LONG n = InterlockedIncrement(&calls);
    if (hr != S_OK && InterlockedIncrement(&notOk) <= 10)
        W7Log("w7shim: %s #%ld -> %08lx", how, n, (unsigned long)hr);
    else if (g_appLost && !InterlockedExchange(&afterLoss, 1))
        W7Log("w7shim: %s #%ld -> %08lx, the first call since a present failed", how, n, (unsigned long)hr);
    return hr;
}
static HRESULT STDMETHODCALLTYPE WrapTestCoop(IDirect3DDevice9* d)
{
    static volatile LONG calls, afterLoss;
    return StateAnswer("TestCooperativeLevel", calls, afterLoss, g_realTestCoop(d));
}
static HRESULT STDMETHODCALLTYPE WrapCheckState(IDirect3DDevice9Ex* d, HWND w)
{
    static volatile LONG calls, afterLoss;
    return StateAnswer("CheckDeviceState", calls, afterLoss, g_realCheckState(d, w));
}
static HRESULT STDMETHODCALLTYPE WrapReset(IDirect3DDevice9* d, D3DPRESENT_PARAMETERS* p)
{
    HRESULT hr = g_realReset(d, p);
    W7Log("w7shim: Reset -> %08lx", (unsigned long)hr);
    return hr;
}
static HRESULT STDMETHODCALLTYPE WrapResetEx(IDirect3DDevice9Ex* d, D3DPRESENT_PARAMETERS* p, D3DDISPLAYMODEEX* m)
{
    HRESULT hr = g_realResetEx(d, p, m);
    W7Log("w7shim: ResetEx -> %08lx", (unsigned long)hr);
    return hr;
}

static void WrapDevice(IDirect3DDevice9* dev, bool ex)
{
    static std::mutex m;
    std::lock_guard<std::mutex> l(m);
    void** vt = *(void***)dev;
    // IDirect3DDevice9: Present is slot 17. IDirect3DDevice9Ex: PresentEx is slot 121. IDirect3DSwapChain9: slot 3.
    PatchSlot(&vt[17], (void*)WrapDevPresent, (void**)&g_realDevPresent);
    if (ex) PatchSlot(&vt[121], (void*)WrapDevPresentEx, (void**)&g_realDevPresentEx);
    // TestCooperativeLevel 3, Reset 16; Ex: CheckDeviceState 128, ResetEx 133.
    PatchSlot(&vt[3], (void*)WrapTestCoop, (void**)&g_realTestCoop);
    PatchSlot(&vt[16], (void*)WrapReset, (void**)&g_realReset);
    if (ex) PatchSlot(&vt[128], (void*)WrapCheckState, (void**)&g_realCheckState);
    if (ex) PatchSlot(&vt[133], (void*)WrapResetEx, (void**)&g_realResetEx);
    IDirect3DSwapChain9* sc = nullptr;
    if (SUCCEEDED(dev->GetSwapChain(0, &sc)) && sc) {
        PatchSlot(&(*(void***)sc)[3], (void*)WrapScPresent, (void**)&g_realScPresent);
        sc->Release();
    }
}

static void WrapVtable(void* obj, bool ex)
{
    static std::mutex m;
    std::lock_guard<std::mutex> l(m);
    void** vt = *(void***)obj;
    // IUnknown (3) + IDirect3D9 puts CreateDevice at slot 16. IDirect3D9Ex adds four: CreateDeviceEx is slot 20.
    PatchSlot(&vt[16], (void*)WrapCreateDevice, (void**)&g_realCreateDevice);
    if (ex) PatchSlot(&vt[20], (void*)WrapCreateDeviceEx, (void**)&g_realCreateDeviceEx);
}

extern "C" IDirect3D9* WINAPI Direct3DCreate9(UINT sdk)
{
    Init();
    auto fn = g_rt ? (IDirect3D9*(WINAPI*)(UINT))GetProcAddress(g_rt, "Direct3DCreate9") : nullptr;
    IDirect3D9* d = fn ? fn(sdk) : nullptr;
    W7Log("w7shim: Direct3DCreate9(%u) -> %p", sdk, (void*)d);
    if (d) WrapVtable(d, false);
    return d;
}

extern "C" HRESULT WINAPI Direct3DCreate9Ex(UINT sdk, IDirect3D9Ex** out)
{
    Init();
    auto fn = g_rt ? (HRESULT(WINAPI*)(UINT, IDirect3D9Ex**))GetProcAddress(g_rt, "Direct3DCreate9Ex") : nullptr;
    HRESULT hr = fn ? fn(sdk, out) : E_NOTIMPL;
    W7Log("w7shim: Direct3DCreate9Ex(%u) hr=%08lx -> %p", sdk, (unsigned long)hr, out ? (void*)*out : nullptr);
    if (SUCCEEDED(hr) && out && *out) WrapVtable(*out, true);
    return hr;
}

// Registry overrides, for settings an application keeps in HKCU that other processes on the machine share, so a
// run can choose them without writing there. W7RT_REG_DWORD="UseD3D11=0;Other=1" answers those value reads, by
// name, made by any module whose file name starts with W7RT_REG_MODULE (default "MpcVideoRenderer", so MPC Video
// Renderer runs on D3D9 and therefore on this runtime). Every other value is read from the registry as usual.
// If the module's key does not exist at all, it is given a read-only handle to HKCU\Software instead, where its
// other values are simply not found and it uses its defaults.
struct RegOverride { wchar_t name[64]; DWORD value; };
static RegOverride g_regOverrides[16];
static int g_regOverrideCount;
static wchar_t g_regModule[64] = L"MpcVideoRenderer";

static LSTATUS APIENTRY HookRegQueryValueExW(HKEY k, LPCWSTR name, LPDWORD reserved, LPDWORD type, LPBYTE data,
                                             LPDWORD cb)
{
    for (int i = 0; name && i < g_regOverrideCount; i++) {
        if (_wcsicmp(name, g_regOverrides[i].name)) continue;
        if (type) *type = REG_DWORD;
        if (data) {
            if (!cb || *cb < sizeof(DWORD)) { if (cb) *cb = sizeof(DWORD); return ERROR_MORE_DATA; }
            memcpy(data, &g_regOverrides[i].value, sizeof(DWORD));
        }
        if (cb) *cb = sizeof(DWORD);
        W7Log("w7shim: registry read of %ls answered with %lu", name, g_regOverrides[i].value);
        return ERROR_SUCCESS;
    }
    return RegQueryValueExW(k, name, reserved, type, data, cb);
}

static LSTATUS APIENTRY HookRegOpenKeyExW(HKEY root, LPCWSTR sub, DWORD opt, REGSAM sam, PHKEY out)
{
    LSTATUS r = RegOpenKeyExW(root, sub, opt, sam, out);
    if (r == ERROR_FILE_NOT_FOUND && root == HKEY_CURRENT_USER && sub && wcsstr(sub, L"MPC Video Renderer")) {
        W7Log("w7shim: %ls does not exist; giving the renderer HKCU\\Software so its overrides still apply", sub);
        r = RegOpenKeyExW(HKEY_CURRENT_USER, L"Software", 0, KEY_READ, out);
    }
    return r;
}

// Points one import of a loaded module at a replacement, by imported DLL and function name.
static bool PatchImport(HMODULE mod, const char* dll, const char* fn, void* to)
{
    auto base = (BYTE*)mod;
    auto nt = (IMAGE_NT_HEADERS*)(base + ((IMAGE_DOS_HEADER*)base)->e_lfanew);
    auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (!dir.VirtualAddress) return false;
    for (auto d = (IMAGE_IMPORT_DESCRIPTOR*)(base + dir.VirtualAddress); d->Name; d++) {
        if (_stricmp((char*)(base + d->Name), dll) || !d->OriginalFirstThunk) continue;
        auto names = (IMAGE_THUNK_DATA*)(base + d->OriginalFirstThunk);
        auto slots = (IMAGE_THUNK_DATA*)(base + d->FirstThunk);
        for (; names->u1.AddressOfData; names++, slots++) {
            if (IMAGE_SNAP_BY_ORDINAL(names->u1.Ordinal)) continue;
            if (strcmp(((IMAGE_IMPORT_BY_NAME*)(base + names->u1.AddressOfData))->Name, fn)) continue;
            DWORD old;
            VirtualProtect(&slots->u1.Function, sizeof(void*), PAGE_READWRITE, &old);
            slots->u1.Function = (ULONG_PTR)to;
            VirtualProtect(&slots->u1.Function, sizeof(void*), old, &old);
            return true;
        }
    }
    return false;
}

// LdrRegisterDllNotification, from ntdll, which has no header for it.
struct LdrDllLoadedData { ULONG Flags; const UNICODE_STRING* FullDllName; const UNICODE_STRING* BaseDllName;
                          PVOID DllBase; ULONG SizeOfImage; };
using LdrNotifyFn = VOID(CALLBACK*)(ULONG reason, const LdrDllLoadedData* data, PVOID ctx);
using LdrRegisterFn = LONG(NTAPI*)(ULONG flags, LdrNotifyFn fn, PVOID ctx, PVOID* cookie);

// W7RT_GUARD_MODULES: more modules to put on the guarded heap besides the runtime, as a ';' list of file name
// prefixes, e.g. "exe;MpcVideoRenderer", or "*" for every module that loads after this one, as a page heap would
// do for them. "exe" is the main executable, guarded from before its CRT starts; the
// others are guarded as they load, before their own DllMain runs. Each module's blocks are then caught being used
// after that module frees them, whoever does the using. (g_guardModules is declared at the top, for Init.)

static bool InGuardList(const wchar_t* name, size_t len)
{
    wchar_t list[256];
    wcscpy_s(list, g_guardModules);
    wchar_t* ctx = nullptr;
    for (wchar_t* t = wcstok_s(list, L";", &ctx); t; t = wcstok_s(nullptr, L";", &ctx)) {
        size_t n = wcslen(t);
        if (n == 1 && t[0] == L'*') {
            // Every module that loads from here on, except those the heap functions themselves go through: the
            // guard calls kernel32's, which forward through their own imports, so guarding them would loop.
            static const wchar_t* const core[] = {L"ntdll.", L"kernel32.", L"kernelbase.", L"msvcrt.", L"ucrtbase.",
                                                  L"msvcp_win.", L"vcruntime"};
            bool isCore = false;
            for (const wchar_t* c : core)
                if (wcslen(c) <= len && !_wcsnicmp(name, c, wcslen(c))) isCore = true;
            if (!isCore) return true;
            continue;
        }
        if (n && n <= len && !_wcsnicmp(name, t, n)) return true;
    }
    return false;
}

// A vendor driver's other channel to its kernel driver: NVIDIA's user-mode driver also opens \\.\NvAdminDevice and
// sends resource-manager requests with DeviceIoControl, which the fake kernel never sees. With W7RT_SYSMEM=1 the
// user-mode driver's CreateFile and DeviceIoControl imports are logged (and passed through: on a machine without
// the device the open fails, as it does here, and the driver skips what it wanted).
static HANDLE WINAPI HookCreateFileA(LPCSTR name, DWORD access, DWORD share, LPSECURITY_ATTRIBUTES sa, DWORD disp,
                                     DWORD flags, HANDLE tmpl)
{
    HANDLE h = CreateFileA(name, access, share, sa, disp, flags, tmpl);
    W7Log("umd: CreateFileA(%s) -> %p (error %lu)", name ? name : "(null)", h, h == INVALID_HANDLE_VALUE ? GetLastError() : 0);
    return h;
}
static HANDLE WINAPI HookCreateFileW(LPCWSTR name, DWORD access, DWORD share, LPSECURITY_ATTRIBUTES sa, DWORD disp,
                                     DWORD flags, HANDLE tmpl)
{
    HANDLE h = CreateFileW(name, access, share, sa, disp, flags, tmpl);
    W7Log("umd: CreateFileW(%ls) -> %p (error %lu)", name ? name : L"(null)", h, h == INVALID_HANDLE_VALUE ? GetLastError() : 0);
    return h;
}
static BOOL WINAPI HookDeviceIoControl(HANDLE h, DWORD code, LPVOID in, DWORD inSize, LPVOID out, DWORD outSize,
                                       LPDWORD got, LPOVERLAPPED ov)
{
    const DWORD* d = (const DWORD*)in;
    W7Log("umd: DeviceIoControl(%p, %08lx, in %lu: %08lx %08lx %08lx %08lx %08lx %08lx, out %lu)", h, code, inSize,
          inSize > 0 ? d[0] : 0, inSize > 4 ? d[1] : 0, inSize > 8 ? d[2] : 0, inSize > 12 ? d[3] : 0,
          inSize > 16 ? d[4] : 0, inSize > 20 ? d[5] : 0, outSize);
    return DeviceIoControl(h, code, in, inSize, out, outSize, got, ov);
}

static void WatchUmdChannels(HMODULE mod, const wchar_t* name, size_t len)
{
    char v[8] = "";
    if (!GetEnvironmentVariableA("W7RT_SYSMEM", v, sizeof v) || v[0] != '1') return;
    wchar_t umd[MAX_PATH] = L"";
    if (!GetEnvironmentVariableW(L"W7RT_UMD", umd, MAX_PATH)) return;
    const wchar_t* base = wcsrchr(umd, L'\\');
    base = base ? base + 1 : umd;
    if (wcslen(base) != len || _wcsnicmp(base, name, len)) return;
    int n = PatchImport(mod, "KERNEL32.dll", "CreateFileA", (void*)HookCreateFileA) +
            PatchImport(mod, "KERNEL32.dll", "CreateFileW", (void*)HookCreateFileW) +
            PatchImport(mod, "KERNEL32.dll", "DeviceIoControl", (void*)HookDeviceIoControl);
    W7Log("umd: %d of CreateFileA, CreateFileW, DeviceIoControl hooked in %.*ls", n, (int)len, name);
}

static VOID CALLBACK OnDllNotification(ULONG reason, const LdrDllLoadedData* d, PVOID)
{
    if (reason != 1 /* LDR_DLL_NOTIFICATION_REASON_LOADED */ || !d->BaseDllName) return;
    WatchUmdChannels((HMODULE)d->DllBase, d->BaseDllName->Buffer, d->BaseDllName->Length / sizeof(wchar_t));
    if (g_guardModules[0] && InGuardList(d->BaseDllName->Buffer, d->BaseDllName->Length / sizeof(wchar_t)))
        GuardHeapInstall((HMODULE)d->DllBase);
    size_t dirLen = wcslen(g_dllDir);
    if (dirLen && d->FullDllName && d->FullDllName->Length / sizeof(wchar_t) > dirLen &&
        !_wcsnicmp(d->FullDllName->Buffer, g_dllDir, dirLen))
        RedirectLoaders((HMODULE)d->DllBase);
    if (!g_regOverrideCount) return;
    size_t n = wcslen(g_regModule);
    if (d->BaseDllName->Length / sizeof(wchar_t) < n || _wcsnicmp(d->BaseDllName->Buffer, g_regModule, n)) return;
    auto mod = (HMODULE)d->DllBase;
    bool q = PatchImport(mod, "ADVAPI32.dll", "RegQueryValueExW", (void*)HookRegQueryValueExW);
    bool o = PatchImport(mod, "ADVAPI32.dll", "RegOpenKeyExW", (void*)HookRegOpenKeyExW);
    W7Log("w7shim: registry overrides on %.*ls: RegQueryValueExW %s, RegOpenKeyExW %s",
          (int)(d->BaseDllName->Length / sizeof(wchar_t)), d->BaseDllName->Buffer, q ? "hooked" : "NOT FOUND",
          o ? "hooked" : "NOT FOUND");
}

// Runs in DllMain, before the exe's CRT has started: reads the environment, guards the exe if asked, and registers
// the load notification, none of which loads a library. The other patching happens in the notification, before
// each module's own DllMain runs.
// W7RT_DLL_DIR=<dir>: COM's in-process servers from another Windows. combase loads a server by the full path the
// registry gives (System32), so its LoadLibraryExW is redirected: a DLL whose file name is also in <dir> is loaded
// from there, with its own imports looked for in <dir> first (one already loaded under that name is used as is). That puts Windows 7's quartz,
// ASF reader and decoder DMOs in the player, which System32 here has in its own versions. Each redirect is logged.
static decltype(&LoadLibraryExW) g_realLoadLibraryExW;
static HMODULE WINAPI HookLoadLibraryExW(LPCWSTR path, HANDLE file, DWORD flags)
{
    const wchar_t* name = path ? wcsrchr(path, L'\\') : nullptr;
    name = name ? name + 1 : path;
    wchar_t alt[MAX_PATH];
    if (name && !(flags & (LOAD_LIBRARY_AS_DATAFILE | LOAD_LIBRARY_AS_DATAFILE_EXCLUSIVE | LOAD_LIBRARY_AS_IMAGE_RESOURCE)) &&
        swprintf_s(alt, L"%s\\%s", g_dllDir, name) > 0 && GetFileAttributesW(alt) != INVALID_FILE_ATTRIBUTES) {
        // Its own imports from its folder first, then the usual places (LOAD_WITH_ALTERED_SEARCH_PATH and the
        // SEARCH_* flags exclude each other, so whatever the caller asked for is replaced).
        DWORD altFlags = (flags & ~(0x1F00u | LOAD_WITH_ALTERED_SEARCH_PATH)) | LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR |
                         LOAD_LIBRARY_SEARCH_DEFAULT_DIRS;
        HMODULE m = g_realLoadLibraryExW(alt, file, altFlags);
        wchar_t got[MAX_PATH] = L"?";
        if (m) GetModuleFileNameW(m, got, MAX_PATH);
        W7Log("w7shim: COM load of %ls redirected to %ls -> %p (%ls)", path, alt, (void*)m, got);
        if (m) return m;
    }
    return g_realLoadLibraryExW(path, file, flags);
}

// The modules loaded from W7RT_DLL_DIR load more themselves (qasf loads WMVCore, which loads WMASF), so their
// LoadLibrary calls are redirected the same way, through whichever import names they use.
static HMODULE WINAPI HookLoadLibraryW(LPCWSTR path) { return HookLoadLibraryExW(path, nullptr, 0); }
static HMODULE WINAPI HookLoadLibraryExA(LPCSTR path, HANDLE file, DWORD flags)
{
    wchar_t w[MAX_PATH];
    if (!path || !MultiByteToWideChar(CP_ACP, 0, path, -1, w, MAX_PATH)) return LoadLibraryExA(path, file, flags);
    return HookLoadLibraryExW(w, file, flags);
}
static HMODULE WINAPI HookLoadLibraryA(LPCSTR path) { return HookLoadLibraryExA(path, nullptr, 0); }
static void RedirectLoaders(HMODULE mod)
{
    static const char* const dlls[] = {"KERNEL32.dll", "api-ms-win-core-libraryloader-l1-1-0.dll",
                                       "api-ms-win-core-libraryloader-l1-1-1.dll", "api-ms-win-core-libraryloader-l1-2-0.dll"};
    int n = 0;
    for (const char* d : dlls) {
        n += PatchImport(mod, d, "LoadLibraryW", (void*)HookLoadLibraryW);
        n += PatchImport(mod, d, "LoadLibraryExW", (void*)HookLoadLibraryExW);
        n += PatchImport(mod, d, "LoadLibraryA", (void*)HookLoadLibraryA);
        n += PatchImport(mod, d, "LoadLibraryExA", (void*)HookLoadLibraryExA);
    }
    wchar_t name[MAX_PATH] = L"?";
    GetModuleFileNameW(mod, name, MAX_PATH);
    W7Log("w7shim: %ls: %d LoadLibrary imports redirected to %ls", name, n, g_dllDir);
}

static void InstallLoadHooks()
{
    if (GetEnvironmentVariableW(L"W7RT_DLL_DIR", g_dllDir, MAX_PATH)) {
        g_realLoadLibraryExW = (decltype(g_realLoadLibraryExW))GetProcAddress(GetModuleHandleW(L"kernelbase.dll"), "LoadLibraryExW");
        HMODULE combase = GetModuleHandleW(L"combase.dll");
        if (!combase) combase = LoadLibraryW(L"combase.dll"); // a KnownDLL, normally loaded long before this
        bool ok = combase && PatchImport(combase, "api-ms-win-core-libraryloader-l1-2-0.dll", "LoadLibraryExW",
                                         (void*)HookLoadLibraryExW);
        W7Log("w7shim: COM servers from %ls: combase LoadLibraryExW %s", g_dllDir, ok ? "hooked" : "NOT FOUND");
    }
    if (GetEnvironmentVariableW(L"W7RT_GUARD_MODULES", g_guardModules, 256)) {
        // A fault in a guarded module can come long before the first Direct3DCreate9, where Init adds this.
        AddVectoredExceptionHandler(1, W7CrashVeh);
        wchar_t padded[260];
        swprintf_s(padded, L";%s;", g_guardModules);
        if (wcsstr(padded, L";exe;")) GuardHeapInstall(GetModuleHandleW(nullptr));
        // Modules loaded before this one (the exe's other static imports, dxva2 among them) get no load
        // notification. Their blocks from before this point stay on the real heap, which the guard passes through.
        HMODULE mods[512];
        DWORD bytes = 0;
        K32EnumProcessModules(GetCurrentProcess(), mods, sizeof mods, &bytes);
        for (DWORD i = 1; i < bytes / sizeof(HMODULE) && i < 512; i++) { // 0 is the exe
            wchar_t name[MAX_PATH];
            if (K32GetModuleBaseNameW(GetCurrentProcess(), mods[i], name, MAX_PATH) && mods[i] != g_self &&
                InGuardList(name, wcslen(name)))
                GuardHeapInstall(mods[i]);
        }
    }
    wchar_t spec[512] = L"";
    GetEnvironmentVariableW(L"W7RT_REG_DWORD", spec, 512);
    GetEnvironmentVariableW(L"W7RT_REG_MODULE", g_regModule, 64);
    wchar_t* ctx = nullptr;
    for (wchar_t* item = wcstok_s(spec, L";", &ctx); item && g_regOverrideCount < 16; item = wcstok_s(nullptr, L";", &ctx)) {
        wchar_t* eq = wcschr(item, L'=');
        if (!eq) continue;
        *eq = 0;
        RegOverride& o = g_regOverrides[g_regOverrideCount++];
        wcsncpy_s(o.name, item, _TRUNCATE);
        o.value = wcstoul(eq + 1, nullptr, 0);
    }
    auto reg = (LdrRegisterFn)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "LdrRegisterDllNotification");
    PVOID cookie;
    if (reg) reg(0, OnDllNotification, nullptr, &cookie);
}

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID)
{
    if (reason == DLL_PROCESS_ATTACH) {
        g_self = h;
        DisableThreadLibraryCalls(h);
        InstallLoadHooks();
    } else if (reason == DLL_PROCESS_DETACH) {
        GuardHeapReport();
        W7Log("w7shim: %ld application presents, %ld not S_OK, %ld of them S_PRESENT_MODE_CHANGED, %ld S_PRESENT_OCCLUDED",
              g_appPresents, g_appPresentFailures, g_appModeChanged, g_appOccluded);
        W7Log("w7shim: process detach");
    }
    return TRUE;
}
