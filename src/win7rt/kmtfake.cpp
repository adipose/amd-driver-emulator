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
#include <cstring>
#include <map>
#include <mutex>
#include <utility>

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

static NTSTATUS APIENTRY QueryAdapterInfo(D3DKMT_QUERYADAPTERINFO* a)
{
    void* p = a->pPrivateDriverData;
    UINT n = a->PrivateDriverDataSize;
    W7Log("kmt: QueryAdapterInfo type %d size %u", (int)a->Type, n);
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

static NTSTATUS APIENTRY DestroyDevice(D3DKMT_DESTROYDEVICE* a)
{
    W7Log("kmt: DestroyDevice %x", a->hDevice);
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

static HMODULE g_gdi32;
static FARPROC WINAPI HookedGetProcAddress(HMODULE m, LPCSTR name)
{
    if (m == g_gdi32 && (ULONG_PTR)name > 0xFFFF && !strncmp(name, "D3DKMT", 6) && !KeepReal(name)) {
        void* r = Replacement(name);
        W7Log("kmt: GetProcAddress(gdi32, %s) -> fake", name);
        if (r) return (FARPROC)r;
    }
    return GetProcAddress(m, name);
}

int KmtInstall(HMODULE target, const wchar_t* umdPath)
{
    wcscpy_s(g_umd, umdPath);
    g_gdi32 = GetModuleHandleW(L"gdi32.dll");
    StubTable(g_stubFn, std::make_integer_sequence<int, 128>());
    auto* base = (BYTE*)target;
    auto* nt = (IMAGE_NT_HEADERS*)(base + ((IMAGE_DOS_HEADER*)base)->e_lfanew);
    auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    int changed = 0;
    for (auto* d = (IMAGE_IMPORT_DESCRIPTOR*)(base + dir.VirtualAddress); d->Name; d++) {
        const char* dll = (const char*)(base + d->Name);
        bool gdi = !_stricmp(dll, "GDI32.dll"), user = !_stricmp(dll, "USER32.dll"),
             kern = !_stricmp(dll, "KERNEL32.dll");
        if (!gdi && !user && !kern) continue;
        auto* names = (IMAGE_THUNK_DATA*)(base + (d->OriginalFirstThunk ? d->OriginalFirstThunk : d->FirstThunk));
        auto* slots = (IMAGE_THUNK_DATA*)(base + d->FirstThunk);
        for (; names->u1.AddressOfData; names++, slots++) {
            if (IMAGE_SNAP_BY_ORDINAL(names->u1.Ordinal)) continue;
            const char* fn = (const char*)((IMAGE_IMPORT_BY_NAME*)(base + names->u1.AddressOfData))->Name;
            void* to = nullptr;
            if (gdi && !strncmp(fn, "D3DKMT", 6) && !KeepReal(fn)) to = Replacement(fn);
            else if (user && !strcmp(fn, "GetSysColor")) to = (void*)SfmDxStub;
            else if (kern && !strcmp(fn, "GetProcAddress")) to = (void*)HookedGetProcAddress;
            if (!to) continue;
            DWORD old;
            VirtualProtect(&slots->u1.Function, sizeof(void*), PAGE_READWRITE, &old);
            slots->u1.Function = (ULONG_PTR)to;
            VirtualProtect(&slots->u1.Function, sizeof(void*), old, &old);
            changed++;
        }
    }
    W7Log("kmt: installed on %p, %d import slots redirected, UMD %ls", (void*)target, changed, g_umd);
    return changed;
}
