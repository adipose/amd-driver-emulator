// kmtfake: the kernel side of a display adapter, faked in user mode underneath one module's D3DKMT* imports.
//
// The Windows 7 D3D9 runtime reaches the kernel only through GDI32's D3DKMT* thunks (about 60 of them, all
// imported, a few also looked up with GetProcAddress). Redirecting those in the runtime's own import table gives it
// one adapter whose D3D9 user-mode driver is whatever path we name, with the rest of the process untouched.
//
// Struct layouts: the runtime is Windows 7's, so it passes Windows 7 sizes. Only fields that existed in Windows 7
// are written; in particular D3DKMT_CREATECONTEXT::CommandBuffer, D3DKMT_LOCK::GpuVirtualAddress and the
// D3DKMT_RENDER fields after QueuedBufferCount are Windows 8 additions and are left alone.

#define D3D_UMD_INTERFACE_VERSION 0x2003 // D3D_UMD_INTERFACE_VERSION_WIN7
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <winternl.h>
#include <d3dkmthk.h>
#include <d3d9.h>
#include <d3dumddi.h>
#include <cstring>
#include <map>
#include <mutex>
#include <utility>

#include "guardheap.h"
#include "kmtfake.h"
#include "w7log.h"

#ifndef STATUS_NOT_SUPPORTED
#define STATUS_NOT_SUPPORTED ((NTSTATUS)0xC00000BBL)
#endif

static wchar_t g_umd[MAX_PATH];
static const D3DKMT_HANDLE kAdapter = 0x40000100;
static volatile LONG g_next = 0x40001000;
static D3DKMT_HANDLE NewHandle() { return (D3DKMT_HANDLE)InterlockedAdd(&g_next, 4); }

static std::mutex g_lock;
static std::map<D3DKMT_HANDLE, void*> g_allocMem; // allocation -> memory a Lock returns

static void* Pages(size_t n) { return VirtualAlloc(nullptr, n, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE); }

static void FillMode(D3DKMT_DISPLAYMODE* m)
{
    DEVMODEW dm = {};
    dm.dmSize = sizeof(dm);
    EnumDisplaySettingsW(nullptr, ENUM_CURRENT_SETTINGS, &dm);
    m->Width = dm.dmPelsWidth ? dm.dmPelsWidth : 1920;
    m->Height = dm.dmPelsHeight ? dm.dmPelsHeight : 1080;
    m->Format = D3DDDIFMT_X8R8G8B8;
    m->IntegerRefreshRate = dm.dmDisplayFrequency > 1 ? dm.dmDisplayFrequency : 60;
    m->RefreshRate.Numerator = m->IntegerRefreshRate;
    m->RefreshRate.Denominator = 1;
    m->ScanLineOrdering = D3DDDI_VSSLO_PROGRESSIVE;
    m->DisplayOrientation = D3DDDI_ROTATION_IDENTITY;
    m->DisplayFixedOutput = 0;
    m->Flags = {};
    // Win7's BuildModeTableLH counts only modes the kernel says it checked against the monitor. Without this the
    // mode table is empty and GetAdapterDisplayMode(Ex) return D3DERR_NOTAVAILABLE, which is what EVR-CP calls
    // before creating its device.
    m->Flags.ValidatedAgainstMonitorCaps = 1;
}

// ---- the faked thunks ------------------------------------------------------------------------------------------

static NTSTATUS APIENTRY OpenAdapterFromHdc(D3DKMT_OPENADAPTERFROMHDC* a)
{
    a->hAdapter = kAdapter;
    a->AdapterLuid.LowPart = 0x4257;
    a->AdapterLuid.HighPart = 0;
    a->VidPnSourceId = 0;
    W7Log("kmt: OpenAdapterFromHdc -> %x", a->hAdapter);
    return 0;
}

static NTSTATUS APIENTRY OpenAdapterFromDeviceName(D3DKMT_OPENADAPTERFROMDEVICENAME* a)
{
    a->hAdapter = kAdapter;
    a->AdapterLuid.LowPart = 0x4257;
    a->AdapterLuid.HighPart = 0;
    W7Log("kmt: OpenAdapterFromDeviceName %ls -> %x", a->pDeviceName ? a->pDeviceName : L"", a->hAdapter);
    return 0;
}

static NTSTATUS APIENTRY CloseAdapter(D3DKMT_CLOSEADAPTER* a)
{
    W7Log("kmt: CloseAdapter %x", a->hAdapter);
    return 0;
}

// Writes the fields an environment variable names into a driver buffer of n bytes: "off=value,off=value" with hex
// offsets and dwords, or "off=s:text" for a wide string up to the next ','. Returns how many were written, or -1 if
// the variable is not set. This is how a vendor driver's private record and escape replies are filled in while
// their layout is being worked out.
static int WriteFields(const char* var, void* p, UINT n)
{
    char spec[4096];
    if (!GetEnvironmentVariableA(var, spec, sizeof spec)) return -1;
    int count = 0;
    for (char* s = spec; *s;) {
        unsigned long off = strtoul(s, &s, 16);
        if (*s++ != '=') break;
        if (s[0] == 's' && s[1] == ':') {
            s += 2;
            char* e = strchr(s, ',');
            size_t len = e ? (size_t)(e - s) : strlen(s);
            for (size_t i = 0; i <= len && off + 2 * i + 2 <= n; i++)
                ((wchar_t*)((BYTE*)p + off))[i] = i < len ? (wchar_t)(unsigned char)s[i] : 0;
            count++;
            s += len;
            if (*s == ',') s++;
            continue;
        }
        unsigned long v = strtoul(s, &s, 16);
        if (off + 4 <= n) { memcpy((BYTE*)p + off, &v, 4); count++; }
        if (*s == ',') s++;
    }
    return count;
}

static NTSTATUS APIENTRY QueryAdapterInfo(D3DKMT_QUERYADAPTERINFO* a)
{
    void* p = a->pPrivateDriverData;
    UINT n = a->PrivateDriverDataSize;
    W7Log("kmt: QueryAdapterInfo type %d size %u", (int)a->Type, n);
    if (a->Type == KMTQAITYPE_UMDRIVERPRIVATE) {
        // A vendor driver's own adapter record. The driver writes a request header into the buffer first, so it is
        // left as sent, and W7RT_UMDPRIV ("off=value,off=value", hex dwords) writes the fields being worked out.
        const DWORD* d = (const DWORD*)p;
        if (p && n >= 24)
            W7Log("kmt:   private request %08lx %08lx %08lx %08lx %08lx %08lx", d[0], d[1], d[2], d[3], d[4], d[5]);
        if (p) {
            int count = WriteFields("W7RT_UMDPRIV", p, n);
            if (count >= 0) W7Log("kmt:   private record: %d fields written from W7RT_UMDPRIV", count);
        }
        return 0;
    }
    if (p && n) memset(p, 0, n);
    switch (a->Type) {
    case KMTQAITYPE_UMDRIVERNAME: {
        // The memset above cleared the in-field Version too. The D3D9 runtime only asks for DX9, so the DX9 driver
        // name is the answer either way.
        auto* i = (D3DKMT_UMDFILENAMEINFO*)p;
        if (n < sizeof(*i)) return STATUS_NOT_SUPPORTED;
        wcscpy_s(i->UmdFileName, g_umd);
        i->Version = KMTUMDVERSION_DX9;
        return 0;
    }
    case KMTQAITYPE_GETSEGMENTSIZE: {
        auto* i = (D3DKMT_SEGMENTSIZEINFO*)p;
        i->DedicatedVideoMemorySize = 512ull << 20; // a GT 240's 512 MB
        i->DedicatedSystemMemorySize = 0;
        i->SharedSystemMemorySize = 1024ull << 20;
        return 0;
    }
    case KMTQAITYPE_ADAPTERREGISTRYINFO: {
        auto* i = (D3DKMT_ADAPTERREGISTRYINFO*)p;
        wcscpy_s(i->AdapterString, L"win7rt null adapter");
        wcscpy_s(i->BiosString, L"none");
        wcscpy_s(i->DacType, L"Integrated RAMDAC");
        wcscpy_s(i->ChipType, L"nullumd");
        return 0;
    }
    case KMTQAITYPE_CURRENTDISPLAYMODE: {
        auto* i = (D3DKMT_CURRENTDISPLAYMODE*)p;
        i->VidPnSourceId = 0;
        FillMode(&i->DisplayMode);
        return 0;
    }
    case KMTQAITYPE_FLIPQUEUEINFO: {
        auto* i = (D3DKMT_FLIPQUEUEINFO*)p;
        i->MaxHardwareFlipQueueLength = 3;
        i->MaxSoftwareFlipQueueLength = 3;
        return 0;
    }
    case KMTQAITYPE_ADAPTERADDRESS: {
        auto* i = (D3DKMT_ADAPTERADDRESS*)p;
        i->BusNumber = 1;
        return 0;
    }
    case KMTQAITYPE_DRIVERVERSION:
        if (n >= sizeof(D3DKMT_DRIVERVERSION)) *(D3DKMT_DRIVERVERSION*)p = KMT_DRIVERVERSION_WDDM_1_1;
        return 0;
    case KMTQAITYPE_CHECKDRIVERUPDATESTATUS:
    case KMTQAITYPE_UMDRIVERPRIVATE:
    case KMTQAITYPE_ADAPTERGUID:
    default:
        return 0; // zeros
    }
}

static NTSTATUS APIENTRY GetDisplayModeList(D3DKMT_GETDISPLAYMODELIST* a)
{
    if (!a->pModeList) {
        a->ModeCount = 1;
    } else if (a->ModeCount >= 1) {
        FillMode(&a->pModeList[0]);
        a->ModeCount = 1;
    }
    W7Log("kmt: GetDisplayModeList -> %u", a->ModeCount);
    return 0;
}

static NTSTATUS APIENTRY GetMultisampleMethodList(D3DKMT_GETMULTISAMPLEMETHODLIST* a)
{
    a->MethodCount = 0;
    return 0;
}

static NTSTATUS APIENTRY CreateDevice(D3DKMT_CREATEDEVICE* a)
{
    a->hDevice = NewHandle();
    a->pCommandBuffer = Pages(1 << 20);
    a->CommandBufferSize = 1 << 20;
    a->pAllocationList = (D3DDDI_ALLOCATIONLIST*)Pages(4096 * sizeof(D3DDDI_ALLOCATIONLIST));
    a->AllocationListSize = 4096;
    a->pPatchLocationList = (D3DDDI_PATCHLOCATIONLIST*)Pages(4096 * sizeof(D3DDDI_PATCHLOCATIONLIST));
    a->PatchLocationListSize = 4096;
    W7Log("kmt: CreateDevice -> %x", a->hDevice);
    return 0;
}

static volatile LONG g_presents, g_draws, g_blts; // a real driver's entry points, counted in WrapCreateDevice

static NTSTATUS APIENTRY DestroyDevice(D3DKMT_DESTROYDEVICE* a)
{
    W7Log("kmt: DestroyDevice %x (a real driver's totals so far: %ld presents, %ld draws, %ld blts)", a->hDevice,
          g_presents, g_draws, g_blts);
    return 0;
}

static NTSTATUS APIENTRY CreateContext(D3DKMT_CREATECONTEXT* a)
{
    a->hContext = NewHandle();
    a->pCommandBuffer = Pages(1 << 20);
    a->CommandBufferSize = 1 << 20;
    a->pAllocationList = (D3DDDI_ALLOCATIONLIST*)Pages(4096 * sizeof(D3DDDI_ALLOCATIONLIST));
    a->AllocationListSize = 4096;
    a->pPatchLocationList = (D3DDDI_PATCHLOCATIONLIST*)Pages(4096 * sizeof(D3DDDI_PATCHLOCATIONLIST));
    a->PatchLocationListSize = 4096;
    W7Log("kmt: CreateContext -> %x", a->hContext);
    return 0;
}

static NTSTATUS APIENTRY Render(D3DKMT_RENDER* a)
{
    // Counted, so a run shows the driver really submitting work: the first three and every 200th are logged with
    // the command bytes the driver wrote.
    static volatile LONG count;
    LONG n = InterlockedIncrement(&count);
    if (n <= 3 || n % 200 == 0)
        W7Log("kmt: Render #%ld, %u command bytes, %u allocations, present %d", n, a->CommandLength,
              a->AllocationCount, (int)a->Flags.PresentRedirected);
    // Keep handing back the same buffers: nothing is ever executed.
    if (!a->pNewCommandBuffer) a->pNewCommandBuffer = Pages(1 << 20);
    a->NewCommandBufferSize = 1 << 20;
    if (!a->pNewAllocationList) a->pNewAllocationList = (D3DDDI_ALLOCATIONLIST*)Pages(4096 * sizeof(D3DDDI_ALLOCATIONLIST));
    a->NewAllocationListSize = 4096;
    if (!a->pNewPatchLocationList)
        a->pNewPatchLocationList = (D3DDDI_PATCHLOCATIONLIST*)Pages(4096 * sizeof(D3DDDI_PATCHLOCATIONLIST));
    a->NewPatchLocationListSize = 4096;
    return 0;
}

static NTSTATUS APIENTRY CreateAllocation(D3DKMT_CREATEALLOCATION* a)
{
    if (a->Flags.CreateResource) a->hResource = NewHandle();
    std::lock_guard<std::mutex> g(g_lock);
    for (UINT i = 0; i < a->NumAllocations; i++) {
        D3DDDI_ALLOCATIONINFO& ai = a->pAllocationInfo[i];
        ai.hAllocation = NewHandle();
        g_allocMem[ai.hAllocation] = ai.pSystemMem ? (void*)ai.pSystemMem : nullptr;
    }
    W7Log("kmt: CreateAllocation %u allocs, resource %x", a->NumAllocations, a->hResource);
    return 0;
}

static NTSTATUS APIENTRY DestroyAllocation(D3DKMT_DESTROYALLOCATION* a)
{
    std::lock_guard<std::mutex> g(g_lock);
    for (UINT i = 0; i < a->AllocationCount; i++) {
        auto it = g_allocMem.find(a->phAllocationList[i]);
        if (it != g_allocMem.end()) g_allocMem.erase(it); // the pages stay mapped: a late write lands harmlessly
    }
    return 0;
}

static NTSTATUS APIENTRY Lock(D3DKMT_LOCK* a)
{
    std::lock_guard<std::mutex> g(g_lock);
    void*& m = g_allocMem[a->hAllocation];
    if (!m) m = Pages(32 << 20);
    a->pData = m;
    return 0;
}

static NTSTATUS APIENTRY GetDeviceState(D3DKMT_GETDEVICESTATE* a)
{
    if (a->StateType == D3DKMT_DEVICESTATE_EXECUTION) a->ExecutionState = D3DKMT_DEVICEEXECUTION_ACTIVE;
    return 0;
}

static NTSTATUS APIENTRY GetScanLine(D3DKMT_GETSCANLINE* a)
{
    a->InVerticalBlank = FALSE;
    a->ScanLine = (GetTickCount() % 16) * 70;
    return 0;
}

static NTSTATUS APIENTRY WaitForVerticalBlankEvent(D3DKMT_WAITFORVERTICALBLANKEVENT*)
{
    Sleep(16);
    return 0;
}

static NTSTATUS APIENTRY CreateSynchronizationObject(D3DKMT_CREATESYNCHRONIZATIONOBJECT* a)
{
    a->hSyncObject = NewHandle();
    W7Log("kmt: CreateSynchronizationObject -> %x", a->hSyncObject);
    return 0;
}

static NTSTATUS APIENTRY QueryAllocationResidency(D3DKMT_QUERYALLOCATIONRESIDENCY* a)
{
    if (a->pResidencyStatus)
        for (UINT i = 0; i < a->AllocationCount; i++)
            a->pResidencyStatus[i] = D3DKMT_ALLOCATIONRESIDENCYSTATUS_RESIDENTINGPUMEMORY;
    return 0;
}

// A vendor driver's private channel to its kernel driver. Logged with its first bytes, which is how a driver's
// escape protocol is read; answered with success. NVIDIA's escapes carry a function code in the fifth dword, and
// W7RT_ESC_<code> (eight hex digits, upper case, for example W7RT_ESC_0100000F) writes reply fields into that
// escape's buffer the way W7RT_UMDPRIV does for the record.
static NTSTATUS APIENTRY KmtEscape(D3DKMT_ESCAPE* a)
{
    DWORD* d = (DWORD*)a->pPrivateDriverData;
    UINT n = a->PrivateDriverDataSize;
    W7Log("kmt: Escape type %d flags %x size %u: %08lx %08lx %08lx %08lx %08lx %08lx", (int)a->Type, a->Flags.Value, n,
          n > 0 ? d[0] : 0, n > 4 ? d[1] : 0, n > 8 ? d[2] : 0, n > 12 ? d[3] : 0, n > 16 ? d[4] : 0, n > 20 ? d[5] : 0);
    if (d && n >= 20) {
        char var[32];
        sprintf_s(var, "W7RT_ESC_%08lX", d[4]);
        int count = WriteFields(var, d, n);
        if (count >= 0) W7Log("kmt:   escape reply: %d fields written from %s", count, var);
    }
    return 0;
}

// ---- everything else: succeed and log the first call ------------------------------------------------------------

static const char* g_stubName[128];
static volatile LONG g_stubSeen[128];
static int g_stubCount;
template <int N> static NTSTATUS APIENTRY KStub(void*)
{
    if (!InterlockedExchange(&g_stubSeen[N], 1)) W7Log("kmt: %s (default: success, nothing written)", g_stubName[N]);
    return 0;
}
template <int... I> static void StubTable(void** t, std::integer_sequence<int, I...>) { ((t[I] = (void*)&KStub<I>), ...); }
static void* g_stubFn[128];

static void* StubFor(const char* name)
{
    for (int i = 0; i < g_stubCount; i++)
        if (!strcmp(g_stubName[i], name)) return g_stubFn[i];
    if (g_stubCount >= 128) return nullptr;
    g_stubName[g_stubCount] = _strdup(name);
    return g_stubFn[g_stubCount++];
}

struct Fake { const char* name; void* fn; };
static const Fake g_fakes[] = {
    {"D3DKMTOpenAdapterFromHdc", (void*)OpenAdapterFromHdc},
    {"D3DKMTOpenAdapterFromDeviceName", (void*)OpenAdapterFromDeviceName},
    {"D3DKMTCloseAdapter", (void*)CloseAdapter},
    {"D3DKMTQueryAdapterInfo", (void*)QueryAdapterInfo},
    {"D3DKMTGetDisplayModeList", (void*)GetDisplayModeList},
    {"D3DKMTGetMultisampleMethodList", (void*)GetMultisampleMethodList},
    {"D3DKMTCreateDevice", (void*)CreateDevice},
    {"D3DKMTDestroyDevice", (void*)DestroyDevice},
    {"D3DKMTCreateContext", (void*)CreateContext},
    {"D3DKMTRender", (void*)Render},
    {"D3DKMTCreateAllocation", (void*)CreateAllocation},
    {"D3DKMTCreateAllocation2", (void*)CreateAllocation},
    {"D3DKMTDestroyAllocation", (void*)DestroyAllocation},
    {"D3DKMTLock", (void*)Lock},
    {"D3DKMTGetDeviceState", (void*)GetDeviceState},
    {"D3DKMTGetScanLine", (void*)GetScanLine},
    {"D3DKMTWaitForVerticalBlankEvent", (void*)WaitForVerticalBlankEvent},
    {"D3DKMTCreateSynchronizationObject", (void*)CreateSynchronizationObject},
    {"D3DKMTQueryAllocationResidency", (void*)QueryAllocationResidency},
    {"D3DKMTEscape", (void*)KmtEscape},
};

// GDI-only helpers that need no adapter keep their real implementations.
static bool KeepReal(const char* name)
{
    return !strcmp(name, "D3DKMTCreateDCFromMemory") || !strcmp(name, "D3DKMTDestroyDCFromMemory");
}

static void* Replacement(const char* name)
{
    for (const Fake& f : g_fakes)
        if (!strcmp(f.name, name)) return f.fn;
    return StubFor(name);
}

// SfmDxGetSwapChainStats (Windows 7 DWM): report failure, as a system without DWM statistics would.
static BOOL WINAPI SfmDxStub(void*, void*) { return FALSE; }

// The driver's adapter entry points, wrapped to log what it answers: OpenAdapter's status, and each GetCaps type
// with its status and the first dword of what came back. That is the first thing to read when a vendor driver
// will not come up on the fake kernel.
static PFND3DDDI_OPENADAPTER g_realOpenAdapter;
static PFND3DDDI_GETCAPS g_realGetCaps;
static HMODULE g_driver;

static HRESULT APIENTRY WrapGetCaps(HANDLE h, const D3DDDIARG_GETCAPS* c)
{
    HRESULT hr = g_realGetCaps(h, c);
    W7Log("kmt: driver GetCaps type %d size %u -> %08lx, first dword %08lx", (int)c->Type, c->DataSize,
          (unsigned long)hr, c->pData && c->DataSize >= 4 ? *(DWORD*)c->pData : 0);
    if (c->Type == D3DDDICAPS_GETFORMATDATA && c->pData) {
        static bool shown;
        if (!shown) {
            shown = true;
            auto* f = (const FORMATOP*)c->pData;
            for (UINT i = 0; i < c->DataSize / sizeof(FORMATOP); i++)
                W7Log("kmt:   format %3d ops %08lx flipms %08lx bltms %08lx", (int)f[i].Format, f[i].Operations,
                      f[i].FlipMsTypes, f[i].BltMsTypes);
        }
    }
    if (c->Type == D3DDDICAPS_GETD3D9CAPS && c->pData && c->DataSize >= sizeof(D3DCAPS9)) {
        static bool shown;
        if (!shown) {
            shown = true;
            const D3DCAPS9& k = *(const D3DCAPS9*)c->pData;
            W7Log("kmt:   D3D9 caps: Caps %08lx Caps2 %08lx Caps3 %08lx DevCaps %08lx PrimMisc %08lx Raster %08lx "
                  "TexCaps %08lx MaxTex %lux%lu VS %08lx PS %08lx DevCaps2 %08lx", k.Caps, k.Caps2, k.Caps3, k.DevCaps,
                  k.PrimitiveMiscCaps, k.RasterCaps, k.TextureCaps, k.MaxTextureWidth, k.MaxTextureHeight,
                  k.VertexShaderVersion, k.PixelShaderVersion, k.DevCaps2);
        }
    }
    return hr;
}

static PFND3DDDI_CREATEDEVICE g_realCreateDevice;
// A real driver's work, counted at its own entry points: the fake kernel cannot tell a frame from its Render calls,
// which a driver batches as it likes. One set of real pointers serves every device, because they all come from the
// one driver. The first Present and every 100th are logged with the totals so far.
static decltype(D3DDDI_DEVICEFUNCS::pfnPresent) g_realPresent;
static decltype(D3DDDI_DEVICEFUNCS::pfnDrawPrimitive) g_realDraw;
static decltype(D3DDDI_DEVICEFUNCS::pfnDrawIndexedPrimitive) g_realDrawIndexed;
static decltype(D3DDDI_DEVICEFUNCS::pfnDrawPrimitive2) g_realDraw2;
static decltype(D3DDDI_DEVICEFUNCS::pfnDrawIndexedPrimitive2) g_realDrawIndexed2;
static decltype(D3DDDI_DEVICEFUNCS::pfnBlt) g_realBlt;

static HRESULT APIENTRY WrapPresent(HANDLE h, const D3DDDIARG_PRESENT* p)
{
    LONG n = InterlockedIncrement(&g_presents);
    if (n == 1 || n % 100 == 0) W7Log("kmt: driver Present #%ld, %ld draws and %ld blts so far", n, g_draws, g_blts);
    return g_realPresent(h, p);
}
static HRESULT APIENTRY WrapDraw(HANDLE h, const D3DDDIARG_DRAWPRIMITIVE* d, const UINT* f)
{
    InterlockedIncrement(&g_draws);
    return g_realDraw(h, d, f);
}
static HRESULT APIENTRY WrapDrawIndexed(HANDLE h, const D3DDDIARG_DRAWINDEXEDPRIMITIVE* d)
{
    InterlockedIncrement(&g_draws);
    return g_realDrawIndexed(h, d);
}
static HRESULT APIENTRY WrapDraw2(HANDLE h, const D3DDDIARG_DRAWPRIMITIVE2* d)
{
    InterlockedIncrement(&g_draws);
    return g_realDraw2(h, d);
}
static HRESULT APIENTRY WrapDrawIndexed2(HANDLE h, const D3DDDIARG_DRAWINDEXEDPRIMITIVE2* d, UINT s, const void* i,
                                         const UINT* f)
{
    InterlockedIncrement(&g_draws);
    return g_realDrawIndexed2(h, d, s, i, f);
}
static HRESULT APIENTRY WrapBlt(HANDLE h, const D3DDDIARG_BLT* b)
{
    InterlockedIncrement(&g_blts);
    return g_realBlt(h, b);
}

static HRESULT APIENTRY WrapCreateDevice(HANDLE h, D3DDDIARG_CREATEDEVICE* c)
{
    W7Log("kmt: driver CreateDevice interface %u version %u flags %08x", c->Interface, c->Version, c->Flags.Value);
    HRESULT hr = g_realCreateDevice(h, c);
    W7Log("kmt: driver CreateDevice -> %08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && c->pDeviceFuncs) {
        D3DDDI_DEVICEFUNCS* f = c->pDeviceFuncs;
        auto wrap = [](auto& slot, auto& real, auto to) {
            if (!slot || slot == to) return;
            real = slot;
            slot = to;
        };
        wrap(f->pfnPresent, g_realPresent, WrapPresent);
        wrap(f->pfnDrawPrimitive, g_realDraw, WrapDraw);
        wrap(f->pfnDrawIndexedPrimitive, g_realDrawIndexed, WrapDrawIndexed);
        wrap(f->pfnDrawPrimitive2, g_realDraw2, WrapDraw2);
        wrap(f->pfnDrawIndexedPrimitive2, g_realDrawIndexed2, WrapDrawIndexed2);
        wrap(f->pfnBlt, g_realBlt, WrapBlt);
    }
    return hr;
}

static HRESULT APIENTRY WrapOpenAdapter(D3DDDIARG_OPENADAPTER* a)
{
    W7Log("kmt: driver OpenAdapter interface %u version %u", a->Interface, a->Version);
    HRESULT hr = g_realOpenAdapter(a);
    W7Log("kmt: driver OpenAdapter -> %08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && a->pAdapterFuncs && a->pAdapterFuncs->pfnGetCaps != WrapGetCaps) {
        g_realGetCaps = a->pAdapterFuncs->pfnGetCaps;
        a->pAdapterFuncs->pfnGetCaps = WrapGetCaps;
        g_realCreateDevice = a->pAdapterFuncs->pfnCreateDevice;
        a->pAdapterFuncs->pfnCreateDevice = WrapCreateDevice;
    }
    return hr;
}

static HMODULE g_gdi32;
static FARPROC WINAPI HookedGetProcAddress(HMODULE m, LPCSTR name)
{
    if (m && m == g_driver && (ULONG_PTR)name > 0xFFFF && !strcmp(name, "OpenAdapter")) {
        g_realOpenAdapter = (PFND3DDDI_OPENADAPTER)GetProcAddress(m, name);
        return g_realOpenAdapter ? (FARPROC)WrapOpenAdapter : nullptr;
    }
    if (m == g_gdi32 && (ULONG_PTR)name > 0xFFFF && !strncmp(name, "D3DKMT", 6) && !KeepReal(name)) {
        void* r = Replacement(name);
        W7Log("kmt: GetProcAddress(gdi32, %s) -> fake", name);
        if (r) return (FARPROC)r;
    }
    return GetProcAddress(m, name);
}

static int PatchModule(HMODULE target, bool runtime);

// The Win7 runtime presents a windowed swap chain into the window's DWM redirection surface, which it gets from
// dwmapi by ordinal: #100, DwmpDxGetWindowSharedSurface, hands it a shared handle that this host's real DWM created.
// The fake kernel cannot describe that handle (D3DKMTQueryResourceInfo), so every PresentEx failed with E_FAIL before
// the driver was reached. These answers are those of a Windows 7 desktop without composition.
static HRESULT WINAPI DesktopNotComposited(BOOL* composited) // #128, DwmpDxgiIsThreadDesktopComposited
{
    static volatile LONG logged;
    if (!InterlockedExchange(&logged, 1)) W7Log("kmt: dwmapi #128 (desktop composited?) answered FALSE");
    if (composited) *composited = FALSE;
    return S_OK;
}
static HRESULT WINAPI NoSharedSurface(HWND, LUID, HMONITOR, DWORD, DWORD* format, HANDLE* surface, UINT64* update)
{
    static volatile LONG logged;
    if (!InterlockedExchange(&logged, 1)) W7Log("kmt: dwmapi #100 (window shared surface) answered composition off");
    if (format) *format = 0;
    if (surface) *surface = nullptr;
    if (update) *update = 0;
    return 0x80263001; // DWM_E_COMPOSITIONDISABLED
}

// The runtime loads the user-mode driver itself, by the name QueryAdapterInfo gave it. A real vendor driver reaches
// the kernel the same way the runtime does (D3DKMT* imports, or GetProcAddress on gdi32), so it gets the same
// redirection, applied as soon as it is mapped and before the runtime calls its OpenAdapter.
static void PatchIfDriver(HMODULE m)
{
    static HMODULE done;
    wchar_t path[MAX_PATH];
    if (!m || m == done || !GetModuleFileNameW(m, path, MAX_PATH) || _wcsicmp(path, g_umd)) return;
    done = m;
    g_driver = m;
    int n = PatchModule(m, false);
    W7Log("kmt: user-mode driver %ls loaded at %p, %d import slots redirected", path, (void*)m, n);
    // W7RT_GUARD puts the driver on the guarded heap with the runtime. Its DLL entry point has run by now, so what
    // its CRT allocated at load stays on the process heap; everything from OpenAdapter on is guarded.
    char guard[8] = "";
    if (GetEnvironmentVariableA("W7RT_GUARD", guard, sizeof guard) && guard[0] == '1') GuardHeapInstall(m);
}
static HMODULE WINAPI HookLoadLibraryW(LPCWSTR f) { HMODULE m = LoadLibraryW(f); PatchIfDriver(m); return m; }
static HMODULE WINAPI HookLoadLibraryExW(LPCWSTR f, HANDLE h, DWORD fl)
{
    HMODULE m = LoadLibraryExW(f, h, fl);
    PatchIfDriver(m);
    return m;
}
static HMODULE WINAPI HookLoadLibraryA(LPCSTR f) { HMODULE m = LoadLibraryA(f); PatchIfDriver(m); return m; }
static HMODULE WINAPI HookLoadLibraryExA(LPCSTR f, HANDLE h, DWORD fl)
{
    HMODULE m = LoadLibraryExA(f, h, fl);
    PatchIfDriver(m);
    return m;
}

int KmtInstall(HMODULE target, const wchar_t* umdPath)
{
    wcscpy_s(g_umd, umdPath);
    g_gdi32 = GetModuleHandleW(L"gdi32.dll");
    StubTable(g_stubFn, std::make_integer_sequence<int, 128>());
    int changed = PatchModule(target, true);
    W7Log("kmt: installed on %p, %d import slots redirected, UMD %ls", (void*)target, changed, g_umd);
    return changed;
}

// runtime: the patched Win7 d3d9 (also its SfmDx slot and its LoadLibrary calls); otherwise a user-mode driver,
// which gets only the kernel thunks.
static int PatchModule(HMODULE target, bool runtime)
{
    auto* base = (BYTE*)target;
    auto* nt = (IMAGE_NT_HEADERS*)(base + ((IMAGE_DOS_HEADER*)base)->e_lfanew);
    auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    int changed = 0;
    for (auto* d = (IMAGE_IMPORT_DESCRIPTOR*)(base + dir.VirtualAddress); d->Name; d++) {
        const char* dll = (const char*)(base + d->Name);
        bool gdi = !_stricmp(dll, "GDI32.dll"), user = !_stricmp(dll, "USER32.dll"),
             kern = !_stricmp(dll, "KERNEL32.dll"), dwm = !_stricmp(dll, "dwmapi.dll");
        if (!gdi && !user && !kern && !dwm) continue;
        auto* names = (IMAGE_THUNK_DATA*)(base + (d->OriginalFirstThunk ? d->OriginalFirstThunk : d->FirstThunk));
        auto* slots = (IMAGE_THUNK_DATA*)(base + d->FirstThunk);
        for (; names->u1.AddressOfData; names++, slots++) {
            if (IMAGE_SNAP_BY_ORDINAL(names->u1.Ordinal)) {
                // dwmapi's Windows 7 DX redirection calls: see DesktopNotComposited.
                WORD ord = IMAGE_ORDINAL(names->u1.Ordinal);
                void* to = !(runtime && dwm) ? nullptr
                           : ord == 128      ? (void*)DesktopNotComposited
                           : ord == 100      ? (void*)NoSharedSurface
                                             : nullptr;
                if (!to) continue;
                DWORD old;
                VirtualProtect(&slots->u1.Function, sizeof(void*), PAGE_READWRITE, &old);
                slots->u1.Function = (ULONG_PTR)to;
                VirtualProtect(&slots->u1.Function, sizeof(void*), old, &old);
                changed++;
                continue;
            }
            const char* fn = (const char*)((IMAGE_IMPORT_BY_NAME*)(base + names->u1.AddressOfData))->Name;
            void* to = nullptr;
            if (gdi && !strncmp(fn, "D3DKMT", 6) && !KeepReal(fn)) to = Replacement(fn);
            else if (runtime && user && !strcmp(fn, "GetSysColor")) to = (void*)SfmDxStub;
            else if (kern && !strcmp(fn, "GetProcAddress")) to = (void*)HookedGetProcAddress;
            else if (runtime && kern && !strcmp(fn, "LoadLibraryW")) to = (void*)HookLoadLibraryW;
            else if (runtime && kern && !strcmp(fn, "LoadLibraryExW")) to = (void*)HookLoadLibraryExW;
            else if (runtime && kern && !strcmp(fn, "LoadLibraryA")) to = (void*)HookLoadLibraryA;
            else if (runtime && kern && !strcmp(fn, "LoadLibraryExA")) to = (void*)HookLoadLibraryExA;
            if (!to) continue;
            DWORD old;
            VirtualProtect(&slots->u1.Function, sizeof(void*), PAGE_READWRITE, &old);
            slots->u1.Function = (ULONG_PTR)to;
            VirtualProtect(&slots->u1.Function, sizeof(void*), old, &old);
            changed++;
        }
    }
    return changed;
}
