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
#include <intrin.h>
#include <cstdio>
#include <cstring>
#include <map>
#include <memory>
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
static std::map<D3DKMT_HANDLE, int> g_lockDepth; // allocation -> Locks not yet matched by an Unlock (see Lock)
static volatile LONG g_locks, g_unlocks;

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

// A device removed, staged as a driver reset (TDR) does it: W7RT_REMOVE=<n>[,...] removes every device that exists at
// driver present n (see WrapPresent). From then on the kernel answers STATUS_DEVICE_REMOVED to anything those devices
// or their contexts submit, and GetDeviceState reports them reset. A device made afterwards works, as after a real
// reset.
static std::mutex g_removeLock;
static std::map<D3DKMT_HANDLE, D3DKMT_HANDLE> g_contextDevice;
static std::map<D3DKMT_HANDLE, bool> g_devices; // live device -> removed
static volatile LONG g_removals, g_removedAnswers;
static const NTSTATUS kDeviceRemoved = (NTSTATUS)0xC00002B6;
static bool Removed(D3DKMT_HANDLE deviceOrContext)
{
    if (!g_removals) return false;
    std::lock_guard<std::mutex> g(g_removeLock);
    auto c = g_contextDevice.find(deviceOrContext);
    auto d = g_devices.find(c != g_contextDevice.end() ? c->second : deviceOrContext);
    return d != g_devices.end() && d->second;
}
static NTSTATUS RemovedAnswer(const char* what, D3DKMT_HANDLE h)
{
    LONG n = InterlockedIncrement(&g_removedAnswers);
    if (n <= 20 || n % 100 == 0) W7Log("kmt: %s %x answered STATUS_DEVICE_REMOVED (%ld so far)", what, h, n);
    return kDeviceRemoved;
}
static void RemoveAt(LONG present)
{
    char spec[256];
    if (!GetEnvironmentVariableA("W7RT_REMOVE", spec, sizeof spec)) return;
    for (char* p = spec; *p;) {
        char* end;
        long n = strtol(p, &end, 10);
        if (end == p) break;
        if (n == present) {
            std::lock_guard<std::mutex> g(g_removeLock);
            int count = 0;
            for (auto& d : g_devices)
                if (!d.second) d.second = true, count++;
            W7Log("kmt: device removal #%ld at driver present #%ld: %d devices removed",
                  InterlockedIncrement(&g_removals), present, count);
        }
        p = *end == ',' ? end + 1 : end;
    }
}

static NTSTATUS APIENTRY CreateDevice(D3DKMT_CREATEDEVICE* a)
{
    a->hDevice = NewHandle();
    {
        std::lock_guard<std::mutex> g(g_removeLock);
        g_devices[a->hDevice] = false;
    }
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
    W7Log("kmt: DestroyDevice %x (a real driver's totals so far: %ld presents, %ld draws, %ld blts, %ld locks, %ld "
          "unlocks)%s", a->hDevice, g_presents, g_draws, g_blts, g_locks, g_unlocks,
          Removed(a->hDevice) ? ", a removed device" : "");
    std::lock_guard<std::mutex> g(g_removeLock);
    g_devices.erase(a->hDevice);
    for (auto c = g_contextDevice.begin(); c != g_contextDevice.end();)
        c = c->second == a->hDevice ? g_contextDevice.erase(c) : std::next(c);
    return 0;
}

static NTSTATUS APIENTRY CreateContext(D3DKMT_CREATECONTEXT* a)
{
    if (Removed(a->hDevice)) return RemovedAnswer("CreateContext on device", a->hDevice);
    a->hContext = NewHandle();
    {
        std::lock_guard<std::mutex> g(g_removeLock);
        g_contextDevice[a->hContext] = a->hDevice;
    }
    a->pCommandBuffer = Pages(1 << 20);
    a->CommandBufferSize = 1 << 20;
    a->pAllocationList = (D3DDDI_ALLOCATIONLIST*)Pages(4096 * sizeof(D3DDDI_ALLOCATIONLIST));
    a->AllocationListSize = 4096;
    a->pPatchLocationList = (D3DDDI_PATCHLOCATIONLIST*)Pages(4096 * sizeof(D3DDDI_PATCHLOCATIONLIST));
    a->PatchLocationListSize = 4096;
    W7Log("kmt: CreateContext -> %x", a->hContext);
    return 0;
}

static bool SysmemOn();                    // see "user memory the kernel holds" below
static std::mutex g_heldLock;
static void CheckHeld(const char* when);

static NTSTATUS APIENTRY Render(D3DKMT_RENDER* a)
{
    // Counted, so a run shows the driver really submitting work: the first three and every 200th are logged with
    // the command bytes the driver wrote.
    static volatile LONG count;
    LONG n = InterlockedIncrement(&count);
    if (n <= 3 || n % 200 == 0)
        W7Log("kmt: Render #%ld, %u command bytes, %u allocations, present %d", n, a->CommandLength,
              a->AllocationCount, (int)a->Flags.PresentRedirected);
    if (SysmemOn()) {
        std::lock_guard<std::mutex> g(g_heldLock);
        CheckHeld("Render");
    }
    // Keep handing back the same buffers: nothing is ever executed.
    if (!a->pNewCommandBuffer) a->pNewCommandBuffer = Pages(1 << 20);
    a->NewCommandBufferSize = 1 << 20;
    if (!a->pNewAllocationList) a->pNewAllocationList = (D3DDDI_ALLOCATIONLIST*)Pages(4096 * sizeof(D3DDDI_ALLOCATIONLIST));
    a->NewAllocationListSize = 4096;
    if (!a->pNewPatchLocationList)
        a->pNewPatchLocationList = (D3DDDI_PATCHLOCATIONLIST*)Pages(4096 * sizeof(D3DDDI_PATCHLOCATIONLIST));
    a->NewPatchLocationListSize = 4096;
    return Removed(a->hContext) ? RemovedAnswer("Render on context", a->hContext) : 0;
}

static void RecordShared(D3DKMT_CREATEALLOCATION* a); // see "shared resources" below
static void ReleaseOwnShare(D3DKMT_HANDLE resource);

// ---- user memory the kernel holds (W7RT_SYSMEM=1) ---------------------------------------------------------------
//
// On real hardware the only user-mode memory a GPU writes by DMA, or a kernel driver writes through its own mapping,
// is memory the process handed to the kernel: an allocation's pSystemMem, or an address inside an escape's private
// data. If that memory is a heap block, and the block is freed while the kernel still holds it, a late write from
// the kernel or the GPU lands in whatever the heap gives that block to next, and no user-mode check sees it. Nothing
// writes here on the fake kernel, so this records instead: which heap blocks are handed over, by which module, how
// big they are, and whether one is freed before the kernel lets it go (checked at every Render, DestroyAllocation
// and Escape).

namespace {
struct Held {
    void* p;
    SIZE_T size;
    HANDLE heap;
    char what[48], who[96];
    bool freed;
};
}
static std::map<void*, Held> g_held;       // heap block -> what handed it over
static std::map<D3DKMT_HANDLE, void*> g_heldAlloc; // allocation -> its pSystemMem heap block
static int g_sysmem = -1;

static bool SysmemOn()
{
    if (g_sysmem < 0) {
        char v[8] = "";
        g_sysmem = GetEnvironmentVariableA("W7RT_SYSMEM", v, sizeof v) && v[0] == '1';
    }
    return g_sysmem == 1;
}

// The process heap whose block starts at p, or null. HeapValidate on a pointer that is not a block start answers
// FALSE; with no lock-free way to ask, the heap is locked for the question.
static HANDLE HeapOfBlock(void* p, SIZE_T* size)
{
    HANDLE heaps[64];
    DWORD n = GetProcessHeaps(64, heaps);
    for (DWORD i = 0; i < n && i < 64; i++) {
        __try {
            if (HeapValidate(heaps[i], 0, p)) {
                *size = HeapSize(heaps[i], 0, p);
                return heaps[i];
            }
        } __except (EXCEPTION_EXECUTE_HANDLER) {
        }
    }
    return nullptr;
}

// Is p inside some process heap's busy block? Used for addresses found inside escape data, which may point into a
// block rather than at its start: walks every heap, so only called for qwords that look like user addresses.
static HANDLE HeapContaining(void* p, void** start, SIZE_T* size)
{
    MEMORY_BASIC_INFORMATION mbi;
    if (!VirtualQuery(p, &mbi, sizeof mbi) || mbi.State != MEM_COMMIT || mbi.Type != MEM_PRIVATE) return nullptr;
    HANDLE heaps[64];
    DWORD n = GetProcessHeaps(64, heaps);
    for (DWORD i = 0; i < n && i < 64; i++) {
        if (!HeapLock(heaps[i])) continue;
        PROCESS_HEAP_ENTRY e = {};
        HANDLE found = nullptr;
        while (HeapWalk(heaps[i], &e)) {
            if (!(e.wFlags & PROCESS_HEAP_ENTRY_BUSY)) continue;
            BYTE* b = (BYTE*)e.lpData;
            if ((BYTE*)p >= b && (BYTE*)p < b + e.cbData) {
                *start = b;
                *size = e.cbData;
                found = heaps[i];
                break;
            }
        }
        HeapUnlock(heaps[i]);
        if (found) return found;
    }
    return nullptr;
}

static void Caller(char* out, size_t n)
{
    void* frames[12];
    USHORT c = CaptureStackBackTrace(2, 12, frames, nullptr);
    out[0] = 0;
    size_t used = 0;
    HMODULE self = nullptr;
    GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                       (LPCWSTR)&Caller, &self);
    for (USHORT i = 0, shown = 0; i < c && shown < 3 && used + 32 < n; i++) {
        HMODULE m = nullptr;
        if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                (LPCWSTR)frames[i], &m) || m == self)
            continue;
        char name[MAX_PATH];
        GetModuleFileNameA(m, name, sizeof name);
        const char* base = strrchr(name, '\\');
        used += sprintf_s(out + used, n - used, "%s%s+%llx", shown ? " < " : "", base ? base + 1 : name,
                          (unsigned long long)((BYTE*)frames[i] - (BYTE*)m));
        shown++;
    }
}

static void Hold(void* p, SIZE_T size, HANDLE heap, const char* what)
{
    Held h = {p, size, heap, "", "", false};
    strcpy_s(h.what, what);
    Caller(h.who, sizeof h.who);
    std::lock_guard<std::mutex> g(g_heldLock);
    auto it = g_held.find(p);
    if (it != g_held.end() && !it->second.freed) return;
    g_held[p] = h;
    W7Log("sysmem: kernel holds heap block %p (%llu bytes, heap %p%s) from %s, by %s", p, (unsigned long long)size,
          heap, heap == GetProcessHeap() ? " = process heap" : "", what, h.who);
    if (size <= 0x200)
        for (SIZE_T o = 0; o < size; o += 32) {
            char line[160];
            int u = sprintf_s(line, "sysmem:   +%03llx:", (unsigned long long)o);
            for (SIZE_T k = o; k < o + 32 && k < size; k += 4)
                u += sprintf_s(line + u, sizeof line - u, " %08lx",
                               k + 4 <= size ? *(DWORD UNALIGNED*)((BYTE*)p + k) : (DWORD)((BYTE*)p)[k]);
            W7Log("%s", line);
        }
}

// Called with g_heldLock held.
static void CheckHeld(const char* when)
{
    for (auto& kv : g_held) {
        Held& h = kv.second;
        if (h.freed) continue;
        SIZE_T size = 0;
        bool live = false;
        __try {
            live = HeapValidate(h.heap, 0, h.p) && (size = HeapSize(h.heap, 0, h.p)) >= h.size;
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            live = false;
        }
        if (!live) {
            h.freed = true;
            W7Log("sysmem: FREED WHILE HELD: heap block %p (%llu bytes) from %s by %s, noticed at %s", h.p,
                  (unsigned long long)h.size, h.what, h.who, when);
        }
    }
}

static void HoldAllocations(D3DKMT_CREATEALLOCATION* a)
{
    for (UINT i = 0; i < a->NumAllocations; i++) {
        void* p = (void*)a->pAllocationInfo[i].pSystemMem;
        if (!p) continue;
        SIZE_T size = 0;
        HANDLE heap = HeapOfBlock(p, &size);
        if (!heap) {
            MEMORY_BASIC_INFORMATION mbi = {};
            VirtualQuery(p, &mbi, sizeof mbi);
            char who[96];
            Caller(who, sizeof who);
            W7Log("sysmem: allocation %x pSystemMem %p is not a heap block (region %p type %lx), by %s",
                  a->pAllocationInfo[i].hAllocation, p, mbi.AllocationBase, mbi.Type, who);
            continue;
        }
        char what[48];
        sprintf_s(what, "allocation %x", a->pAllocationInfo[i].hAllocation);
        Hold(p, size, heap, what);
        std::lock_guard<std::mutex> g(g_heldLock);
        g_heldAlloc[a->pAllocationInfo[i].hAllocation] = p;
    }
}

static void ReleaseAllocations(D3DKMT_DESTROYALLOCATION* a)
{
    std::lock_guard<std::mutex> g(g_heldLock);
    CheckHeld("DestroyAllocation");
    for (UINT i = 0; i < a->AllocationCount; i++) {
        auto it = g_heldAlloc.find(a->phAllocationList[i]);
        if (it == g_heldAlloc.end()) continue;
        auto h = g_held.find(it->second);
        if (h != g_held.end()) {
            W7Log("sysmem: allocation %x destroyed, kernel lets go of %p%s", it->first, it->second,
                  h->second.freed ? " (already freed)" : "");
            g_held.erase(h);
        }
        g_heldAlloc.erase(it);
    }
}

// Every qword in an escape's data that points into a busy heap block. The kernel driver may keep such an address
// past the escape; it is recorded as held for the rest of the run, which over-reports, on purpose.
static void HoldEscapeAddresses(D3DKMT_ESCAPE* a)
{
    BYTE* d = (BYTE*)a->pPrivateDriverData;
    UINT n = a->PrivateDriverDataSize;
    DWORD code = d && n >= 20 ? ((DWORD*)d)[4] : 0;
    for (UINT off = 0; d && off + 8 <= n; off += 4) {
        ULONGLONG v = *(ULONGLONG UNALIGNED*)(d + off);
        if (v < 0x10000 || v >= 0x7FFFFFF0000ull) continue;
        void* start;
        SIZE_T size;
        HANDLE heap = HeapContaining((void*)v, &start, &size);
        if (!heap) continue;
        char what[48];
        sprintf_s(what, "escape %08lx +%x -> +%llx", code, off, (unsigned long long)(v - (ULONGLONG)start));
        Hold(start, size, heap, what);
        // What the field points at, as the kernel would read it: an RM request keeps its parameters behind such a
        // pointer.
        SIZE_T left = size - (SIZE_T)(v - (ULONGLONG)start);
        for (SIZE_T o = 0; o < left && o < 0x80; o += 32) {
            char line[160];
            int u = sprintf_s(line, "sysmem:   at +%x +%02llx:", off, (unsigned long long)o);
            for (SIZE_T k = o; k + 4 <= left && k < o + 32; k += 4)
                u += sprintf_s(line + u, sizeof line - u, " %08lx", *(DWORD UNALIGNED*)((BYTE*)v + k));
            W7Log("%s", line);
        }
    }
}

// ---- fence-sim: a theorized stale write, not a measured one (W7RT_FENCESIM=<ms>) ---------------------------------
//
// Hypothesis under test (kimi-reviewer, 2026-12-17, see README step 11): a GPU-backed allocation's kernel-visible
// tracking record could, on real hardware, still be the target of a GPU completion-fence write after the kernel's
// own bookkeeping has already freed that record -- if the kernel defers unmapping the allocation's physical pages
// until the GPU signals it is done with the last submitted command, and the heap reuses the freed block before
// that fence write lands, the write hits the new occupant instead. This fake kernel has no GPU and no physical-page
// layer, so it cannot reproduce the real mechanism (a DMA write through a kernel MDL); what it tests instead is the
// behavioural shape the theory predicts: for a GPU-backed allocation still locked when DestroyAllocation frees its
// tracking record, free the record immediately (as real kernel bookkeeping would), then from a background thread
// write dword 3 at the record's +0x34 offset some delay later, and log whatever occupies that address by then. The
// tracking record is a 104-byte process-heap block (the damaged menu-item vector's size class), made per
// CreateAllocation for GPU-backed allocations and otherwise unused. W7RT_FENCESIM=<ms> enables this and sets the
// delay; without it nothing here runs.
static std::map<D3DKMT_HANDLE, void*> g_fenceRecord; // allocation -> its tracking record, guarded by g_lock
static int g_fenceSimMs = -2;                        // -2 unread, -1 disabled, else the delay in ms

static int FenceSimMs()
{
    if (g_fenceSimMs == -2) {
        char v[16] = "";
        g_fenceSimMs = GetEnvironmentVariableA("W7RT_FENCESIM", v, sizeof v) ? atoi(v) : -1;
    }
    return g_fenceSimMs;
}

namespace {
struct FenceCtx {
    void* p;
    D3DKMT_HANDLE h;
};
}
static DWORD WINAPI FenceThread(LPVOID param)
{
    std::unique_ptr<FenceCtx> ctx((FenceCtx*)param);
    Sleep((DWORD)FenceSimMs());
    void* p = ctx->p;
    DWORD before = *(DWORD UNALIGNED*)((BYTE*)p + 0x34);
    void* start = nullptr;
    SIZE_T size = 0;
    HANDLE heap = HeapContaining(p, &start, &size);
    if (heap && start == p)
        W7Log("fencesim: alloc %x delayed completion write %d ms after free -- %p is now a LIVE heap block's "
              "START (%llu bytes): the slot was reused before the write landed. Writing dword 3 at +0x34 (was "
              "%08lx)",
              ctx->h, FenceSimMs(), p, (unsigned long long)size, before);
    else if (heap)
        W7Log("fencesim: alloc %x delayed completion write %d ms after free -- %p is inside a live block "
              "starting at %p (%llu bytes), not a fresh allocation's start. Writing anyway (was %08lx)",
              ctx->h, FenceSimMs(), p, start, (unsigned long long)size, before);
    else
        W7Log("fencesim: alloc %x delayed completion write %d ms after free -- %p is still free, write lands "
              "harmlessly (was %08lx)",
              ctx->h, FenceSimMs(), p, before);
    *(DWORD UNALIGNED*)((BYTE*)p + 0x34) = 3;
    return 0;
}

static NTSTATUS APIENTRY CreateAllocation(D3DKMT_CREATEALLOCATION* a)
{
    if (Removed(a->hDevice)) return RemovedAnswer("CreateAllocation on device", a->hDevice);
    if (a->Flags.CreateResource) a->hResource = NewHandle();
    std::lock_guard<std::mutex> g(g_lock);
    for (UINT i = 0; i < a->NumAllocations; i++) {
        D3DDDI_ALLOCATIONINFO& ai = a->pAllocationInfo[i];
        ai.hAllocation = NewHandle();
        g_allocMem[ai.hAllocation] = ai.pSystemMem ? (void*)ai.pSystemMem : nullptr;
        if (FenceSimMs() >= 0 && !ai.pSystemMem) { // GPU-backed only: the theory is about an MDL over GPU memory
            void* rec = HeapAlloc(GetProcessHeap(), 0, 104);
            if (rec) {
                memset(rec, 0, 104);
                g_fenceRecord[ai.hAllocation] = rec;
            }
        }
    }
    W7Log("kmt: CreateAllocation %u allocs, resource %x%s", a->NumAllocations, a->hResource,
          a->Flags.CreateShared ? ", shared" : "");
    if (a->Flags.CreateShared && a->Flags.CreateResource) RecordShared(a);
    if (SysmemOn()) HoldAllocations(a);
    return 0;
}

static NTSTATUS APIENTRY DestroyAllocation(D3DKMT_DESTROYALLOCATION* a)
{
    if (SysmemOn()) ReleaseAllocations(a);
    std::lock_guard<std::mutex> g(g_lock);
    if (a->hResource) ReleaseOwnShare(a->hResource);
    for (UINT i = 0; i < a->AllocationCount; i++) {
        D3DKMT_HANDLE h = a->phAllocationList[i];
        auto it = g_allocMem.find(h);
        if (it != g_allocMem.end()) g_allocMem.erase(it); // the pages stay mapped: a late write lands harmlessly
        auto l = g_lockDepth.find(h);
        bool stillLocked = l != g_lockDepth.end();
        if (stillLocked) {
            W7Log("kmt: DestroyAllocation alloc %x DESTROYED WHILE LOCKED (depth %d)", l->first, l->second);
            g_lockDepth.erase(l);
        }
        auto f = g_fenceRecord.find(h);
        if (f == g_fenceRecord.end()) continue;
        void* rec = f->second;
        g_fenceRecord.erase(f);
        HeapFree(GetProcessHeap(), 0, rec); // the kernel's own bookkeeping lets go of the record right away
        if (stillLocked && FenceSimMs() >= 0) {
            auto* ctx = new FenceCtx{rec, h};
            W7Log("kmt: alloc %x fence-sim: tracking record %p freed now, delayed GPU completion write "
                  "scheduled %d ms later",
                  h, rec, FenceSimMs());
            HANDLE th = CreateThread(nullptr, 0, FenceThread, ctx, 0, nullptr);
            if (th) CloseHandle(th);
            else delete ctx;
        }
    }
    return 0;
}

// Lock and Unlock. On real hardware D3DKMTLock reaches the kernel driver's DxgkDdiLock (nvlddmkm 301.42: the
// function stored at +0x44 of the DDI table, FUN_00d572f4, which maps the allocation's locked pages with
// MmMapLockedPagesSpecifyCache and keeps the mapping in its allocation record until Unlock). Here a Lock only hands
// back memory, so what can be learnt is the call pattern: which allocations are locked, how often, and whether one
// is locked again, unlocked when not locked, or destroyed while still locked. Those three are always logged;
// W7RT_LOCKLOG=1 also logs every call with its caller.
static int g_lockLog = -1;

static bool LockLogOn()
{
    if (g_lockLog < 0) {
        char v[8] = "";
        g_lockLog = GetEnvironmentVariableA("W7RT_LOCKLOG", v, sizeof v) && v[0] == '1';
    }
    return g_lockLog == 1;
}

static NTSTATUS APIENTRY Lock(D3DKMT_LOCK* a)
{
    if (Removed(a->hDevice)) return RemovedAnswer("Lock on device", a->hDevice);
    char who[96];
    Caller(who, sizeof who);
    std::lock_guard<std::mutex> g(g_lock);
    void*& m = g_allocMem[a->hAllocation];
    bool sysmem = m != nullptr;
    if (!m) m = Pages(32 << 20);
    a->pData = m;
    int depth = ++g_lockDepth[a->hAllocation];
    LONG n = InterlockedIncrement(&g_locks);
    if (depth > 1)
        W7Log("kmt: Lock alloc %x AGAIN while locked (depth %d), by %s", a->hAllocation, depth, who);
    else if (LockLogOn())
        W7Log("kmt: Lock #%ld alloc %x -> %p%s flags %x, by %s", n, a->hAllocation, m, sysmem ? " (pSystemMem)" : "",
              a->Flags.Value, who);
    return 0;
}

static NTSTATUS APIENTRY Unlock(D3DKMT_UNLOCK* a)
{
    char who[96];
    Caller(who, sizeof who);
    std::lock_guard<std::mutex> g(g_lock);
    for (UINT i = 0; i < a->NumAllocations; i++) {
        D3DKMT_HANDLE h = a->phAllocations[i];
        LONG n = InterlockedIncrement(&g_unlocks);
        auto it = g_lockDepth.find(h);
        if (it == g_lockDepth.end() || it->second <= 0) {
            W7Log("kmt: Unlock alloc %x that is NOT LOCKED, by %s", h, who);
            continue;
        }
        if (--it->second == 0) g_lockDepth.erase(it);
        if (LockLogOn()) W7Log("kmt: Unlock #%ld alloc %x, by %s", n, h, who);
    }
    return 0;
}

static NTSTATUS APIENTRY GetDeviceState(D3DKMT_GETDEVICESTATE* a)
{
    if (a->StateType == D3DKMT_DEVICESTATE_EXECUTION) {
        bool removed = Removed(a->hDevice);
        a->ExecutionState = removed ? D3DKMT_DEVICEEXECUTION_RESET : D3DKMT_DEVICEEXECUTION_ACTIVE;
        if (removed) {
            static volatile LONG told;
            if (InterlockedIncrement(&told) <= 5) W7Log("kmt: GetDeviceState %x answered RESET", a->hDevice);
        }
    }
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
    // W7RT_ESC_DUMP=<code>[,<code>...]: log every dword of those escapes' requests (as sent) and replies (as
    // answered).
    char dump[2048] = "";
    bool dumpIt = false;
    if (d && n >= 20 && GetEnvironmentVariableA("W7RT_ESC_DUMP", dump, sizeof dump))
        for (char* p = dump; *p && !dumpIt; p += *p == ',') {
            char* end;
            dumpIt = strtoul(p, &end, 16) == d[4];
            if (end == p) break;
            p = end;
        }
    if (dumpIt)
        for (UINT i = 0; i + 16 <= n; i += 16)
            W7Log("kmt:   request +%03x: %08lx %08lx %08lx %08lx", i, d[i / 4], d[i / 4 + 1], d[i / 4 + 2], d[i / 4 + 3]);
    if (SysmemOn()) {
        HoldEscapeAddresses(a);
        std::lock_guard<std::mutex> g(g_heldLock);
        CheckHeld("Escape");
    }
    if (d && n >= 20) {
        char var[32];
        sprintf_s(var, "W7RT_ESC_%08lX", d[4]);
        int count = WriteFields(var, d, n);
        if (count >= 0) W7Log("kmt:   escape reply: %d fields written from %s", count, var);
    }
    return 0;
}

// ---- shared resources, and a stand-in for the Windows 7 DWM ------------------------------------------------------
//
// A shared resource is what the kernel keeps of its creation: the runtime's private data, the driver's resource
// data, and each allocation's driver data, under a global share handle another process can open. Those records live
// in a section, named from W7RT_DWM when it is set so that two processes on the fake kernel can open each other's
// resources, otherwise private to the process.
//
// The composited desktop: Win7's d3d9 presents a windowed swap chain into the window's DWM redirection surface, a
// shared render target the DWM made, which it asks dwmapi for (#100), opens, blts into, and reports updated (#101).
// The DWM's surface was made by the same vendor's driver, so its driver data is in that driver's own format. The
// stand-in is a second process on the same runtime and driver, `w7host --dwm NAME` (KmtDwmServe), which makes a
// shared A8R8G8B8 render target per window on request. Its objects stay in its own heap, as the real DWM's did.

namespace {
constexpr int kRecords = 32;
constexpr UINT kRecordBytes = 64 * 1024;
constexpr int kMaxAllocs = 8;
struct ShareRecord {
    volatile LONG state; // 0 free, 1 being written, 2 ready
    D3DKMT_HANDLE share;
    UINT runtimeSize, resourceSize, numAllocs, allocSize[kMaxAllocs];
    BYTE data[kRecordBytes]; // runtime data, resource driver data, then each allocation's driver data
};
struct ShareSection {
    volatile LONG nextShare;
    volatile LONG serverReady, serverPid;
    // One request at a time, under the -lock mutex: the window and its client size, answered with a share handle.
    ULONGLONG reqHwnd;
    UINT reqWidth, reqHeight;
    D3DKMT_HANDLE replyShare;
    LONG replyHr;
    ShareRecord rec[kRecords];
};
}

static ShareSection* g_share;
static wchar_t g_dwmName[64]; // W7RT_DWM, empty when there is no stand-in DWM
static std::map<D3DKMT_HANDLE, int> g_ownShares; // a resource this process created shared -> its record

static void DwmObjectName(wchar_t* out, size_t n, const wchar_t* suffix)
{
    swprintf_s(out, n, L"Local\\w7rt-dwm-%ls%ls", g_dwmName, suffix);
}

static void MapShareSection()
{
    if (g_share) return;
    GetEnvironmentVariableW(L"W7RT_DWM", g_dwmName, ARRAYSIZE(g_dwmName));
    wchar_t name[128];
    DwmObjectName(name, ARRAYSIZE(name), L"");
    HANDLE m = CreateFileMappingW(INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE, 0, sizeof(ShareSection),
                                  g_dwmName[0] ? name : nullptr);
    g_share = m ? (ShareSection*)MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, sizeof(ShareSection)) : nullptr;
    W7Log("kmt: shared resource records %ls%ls", g_dwmName[0] ? L"in " : L"private to the process",
          g_dwmName[0] ? name : L"");
}

static ShareRecord* FindShare(D3DKMT_HANDLE share)
{
    if (!g_share) return nullptr;
    for (auto& r : g_share->rec)
        if (r.state == 2 && r.share == share) return &r;
    return nullptr;
}

static void RecordShared(D3DKMT_CREATEALLOCATION* a)
{
    MapShareSection();
    if (!g_share) return;
    UINT need = a->PrivateRuntimeDataSize + a->PrivateDriverDataSize;
    for (UINT i = 0; i < a->NumAllocations; i++) need += a->pAllocationInfo[i].PrivateDriverDataSize;
    if (a->NumAllocations > kMaxAllocs || need > kRecordBytes) {
        W7Log("kmt: shared resource too large to record (%u allocations, %u bytes)", a->NumAllocations, need);
        return;
    }
    for (int i = 0; i < kRecords; i++) {
        ShareRecord& r = g_share->rec[i];
        if (InterlockedCompareExchange(&r.state, 1, 0) != 0) continue;
        r.share = 0x7f000000 | ((D3DKMT_HANDLE)InterlockedIncrement(&g_share->nextShare) << 2);
        r.runtimeSize = a->PrivateRuntimeDataSize;
        r.resourceSize = a->PrivateDriverDataSize;
        r.numAllocs = a->NumAllocations;
        BYTE* p = r.data;
        if (r.runtimeSize) memcpy(p, a->pPrivateRuntimeData, r.runtimeSize);
        p += r.runtimeSize;
        if (r.resourceSize) memcpy(p, a->pPrivateDriverData, r.resourceSize);
        p += r.resourceSize;
        for (UINT k = 0; k < r.numAllocs; k++) {
            r.allocSize[k] = a->pAllocationInfo[k].PrivateDriverDataSize;
            if (r.allocSize[k]) memcpy(p, a->pAllocationInfo[k].pPrivateDriverData, r.allocSize[k]);
            p += r.allocSize[k];
        }
        a->hGlobalShare = r.share;
        g_ownShares[a->hResource] = i;
        char dump[4] = "";
        if (GetEnvironmentVariableA("W7RT_SHARE_DUMP", dump, sizeof dump) && dump[0] == '1')
            for (UINT k = 0; k + 16 <= need; k += 16) {
                const DWORD* d = (const DWORD*)(r.data + k);
                W7Log("kmt:   share data +%03x: %08lx %08lx %08lx %08lx", k, d[0], d[1], d[2], d[3]);
            }
        InterlockedExchange(&r.state, 2);
        W7Log("kmt: shared resource %x -> global %x: runtime data %u, resource data %u, %u allocations (%u bytes)",
              a->hResource, r.share, r.runtimeSize, r.resourceSize, r.numAllocs, need - r.runtimeSize - r.resourceSize);
        return;
    }
    W7Log("kmt: no free shared resource record");
}

static void ReleaseOwnShare(D3DKMT_HANDLE resource)
{
    auto own = g_ownShares.find(resource);
    if (own == g_ownShares.end()) return;
    W7Log("kmt: shared resource %x destroyed, global %x released", resource, g_share->rec[own->second].share);
    InterlockedExchange(&g_share->rec[own->second].state, 0);
    g_ownShares.erase(own);
}

static NTSTATUS APIENTRY QueryResourceInfo(D3DKMT_QUERYRESOURCEINFO* a)
{
    std::lock_guard<std::mutex> g(g_lock);
    ShareRecord* r = FindShare(a->hGlobalShare);
    if (!r) {
        W7Log("kmt: QueryResourceInfo %x: not a shared resource on the fake kernel", a->hGlobalShare);
        return (NTSTATUS)0xC000000DL; // STATUS_INVALID_PARAMETER
    }
    if (a->pPrivateRuntimeData && a->PrivateRuntimeDataSize >= r->runtimeSize)
        memcpy(a->pPrivateRuntimeData, r->data, r->runtimeSize);
    a->PrivateRuntimeDataSize = r->runtimeSize;
    a->ResourcePrivateDriverDataSize = r->resourceSize;
    a->NumAllocations = r->numAllocs;
    UINT total = 0;
    for (UINT k = 0; k < r->numAllocs; k++) total += r->allocSize[k];
    a->TotalPrivateDriverDataSize = total;
    W7Log("kmt: QueryResourceInfo %x: runtime data %u, resource data %u, %u allocations, %u bytes", a->hGlobalShare,
          r->runtimeSize, r->resourceSize, r->numAllocs, total);
    return 0;
}

static NTSTATUS APIENTRY OpenResource(D3DKMT_OPENRESOURCE* a)
{
    std::lock_guard<std::mutex> g(g_lock);
    ShareRecord* r = FindShare(a->hGlobalShare);
    UINT total = 0;
    if (r)
        for (UINT k = 0; k < r->numAllocs; k++) total += r->allocSize[k];
    if (!r || a->NumAllocations < r->numAllocs || a->PrivateRuntimeDataSize < r->runtimeSize ||
        a->ResourcePrivateDriverDataSize < r->resourceSize || a->TotalPrivateDriverDataBufferSize < total) {
        W7Log("kmt: OpenResource %x refused: %s", a->hGlobalShare, r ? "a buffer is too small" : "unknown handle");
        return (NTSTATUS)0xC000000DL;
    }
    const BYTE* p = r->data;
    if (a->pPrivateRuntimeData) memcpy(a->pPrivateRuntimeData, p, r->runtimeSize);
    a->PrivateRuntimeDataSize = r->runtimeSize;
    p += r->runtimeSize;
    if (a->pResourcePrivateDriverData) memcpy(a->pResourcePrivateDriverData, p, r->resourceSize);
    a->ResourcePrivateDriverDataSize = r->resourceSize;
    p += r->resourceSize;
    BYTE* out = (BYTE*)a->pTotalPrivateDriverDataBuffer;
    for (UINT k = 0; k < r->numAllocs; k++) {
        D3DDDI_OPENALLOCATIONINFO& o = a->pOpenAllocationInfo[k];
        memcpy(out, p, r->allocSize[k]);
        o.pPrivateDriverData = out;
        o.PrivateDriverDataSize = r->allocSize[k];
        o.hAllocation = NewHandle();
        g_allocMem[o.hAllocation] = nullptr;
        out += r->allocSize[k];
        p += r->allocSize[k];
    }
    a->NumAllocations = r->numAllocs;
    a->hResource = NewHandle();
    W7Log("kmt: OpenResource %x -> resource %x, %u allocations", a->hGlobalShare, a->hResource, r->numAllocs);
    return 0;
}

// The client side of the stand-in DWM: the window's surface for its current client size, made once per size.
static D3DKMT_HANDLE DwmSurfaceFor(HWND w, UINT width, UINT height)
{
    struct Cached { HWND w; UINT width, height; D3DKMT_HANDLE share; };
    static Cached cache[16];
    static int next;
    for (auto& c : cache)
        if (c.w == w && c.width == width && c.height == height) return c.share;
    wchar_t name[128];
    DwmObjectName(name, ARRAYSIZE(name), L"-lock");
    static HANDLE lock = CreateMutexW(nullptr, FALSE, name);
    DwmObjectName(name, ARRAYSIZE(name), L"-req");
    static HANDLE req = CreateEventW(nullptr, FALSE, FALSE, name);
    DwmObjectName(name, ARRAYSIZE(name), L"-ack");
    static HANDLE ack = CreateEventW(nullptr, FALSE, FALSE, name);
    if (WaitForSingleObject(lock, 10000) != WAIT_OBJECT_0) return 0;
    g_share->reqHwnd = (ULONGLONG)(ULONG_PTR)w;
    g_share->reqWidth = width;
    g_share->reqHeight = height;
    g_share->replyShare = 0;
    ResetEvent(ack);
    SetEvent(req);
    bool answered = WaitForSingleObject(ack, 10000) == WAIT_OBJECT_0;
    D3DKMT_HANDLE share = answered && g_share->replyHr >= 0 ? g_share->replyShare : 0;
    W7Log("kmt: stand-in DWM surface for %p %ux%u -> %x (%s, hr %08lx)", (void*)w, width, height, share,
          answered ? "answered" : "no answer in 10 s", (unsigned long)g_share->replyHr);
    ReleaseMutex(lock);
    if (share) cache[next++ % 16] = {w, width, height, share};
    return share;
}

static bool DwmOn() { return g_share && g_dwmName[0] && g_share->serverReady; }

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

static NTSTATUS APIENTRY KmtPresent(void*);        // W7RT_OCCLUDE, see Occluded
static NTSTATUS APIENTRY KmtCheckOcclusion(void*);
static void OccludeAt(LONG present);
static NTSTATUS APIENTRY KmtSetDisplayMode(D3DKMT_SETDISPLAYMODE*); // W7RT_MODEFAIL

struct Fake { const char* name; void* fn; };
static const Fake g_fakes[] = {
    {"D3DKMTSetDisplayMode", (void*)KmtSetDisplayMode},
    {"D3DKMTPresent", (void*)KmtPresent},
    {"D3DKMTCheckOcclusion", (void*)KmtCheckOcclusion},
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
    {"D3DKMTUnlock", (void*)Unlock},
    {"D3DKMTGetDeviceState", (void*)GetDeviceState},
    {"D3DKMTGetScanLine", (void*)GetScanLine},
    {"D3DKMTWaitForVerticalBlankEvent", (void*)WaitForVerticalBlankEvent},
    {"D3DKMTCreateSynchronizationObject", (void*)CreateSynchronizationObject},
    {"D3DKMTQueryAllocationResidency", (void*)QueryAllocationResidency},
    {"D3DKMTEscape", (void*)KmtEscape},
    {"D3DKMTQueryResourceInfo", (void*)QueryResourceInfo},
    {"D3DKMTOpenResource", (void*)OpenResource},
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
    if (c->Type == D3DDDICAPS_GETDECODEGUIDS && GetEnvironmentVariableA("W7RT_NV_VIDCAPS", nullptr, 0)) {
        // NVIDIA 301.42: GetCaps (7ed500) takes its adapter from +0x1718 of the handle, and the decode caps are
        // answered by an object at +0x548 of that adapter's first member; slots 0x10 and 0x18 of its vtable are the
        // GUID count and list.
        auto rva = [](const void* p) { return (unsigned long long)((const BYTE*)p - (const BYTE*)g_driver); };
        const BYTE* adapter = *(const BYTE* const*)((const BYTE*)h + 0x1718);
        const BYTE* inner = *(const BYTE* const*)adapter;
        const BYTE* obj = *(const BYTE* const*)(inner + 0x548);
        void* const* vt = *(void* const* const*)obj;
        W7Log("kmt:   nv video caps object vtable rva %llx, count %llx, list %llx", rva(vt), rva(vt[2]), rva(vt[3]));
    }
    if (c->Type == D3DDDICAPS_GETDECODEGUIDS && c->pData) {
        auto* g = (const GUID*)c->pData;
        for (UINT i = 0; i < c->DataSize / sizeof(GUID); i++)
            W7Log("kmt:   decode guid %08lx-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x", g[i].Data1, g[i].Data2,
                  g[i].Data3, g[i].Data4[0], g[i].Data4[1], g[i].Data4[2], g[i].Data4[3], g[i].Data4[4],
                  g[i].Data4[5], g[i].Data4[6], g[i].Data4[7]);
    }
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

static bool ModeChangeAt(LONG present); // W7RT_MODECHANGE, see DisplayUniqueness
extern volatile LONG g_modeChanges;

static HRESULT APIENTRY WrapPresent(HANDLE h, const D3DDDIARG_PRESENT* p)
{
    LONG n = InterlockedIncrement(&g_presents);
    if (n == 1 || n % 100 == 0) W7Log("kmt: driver Present #%ld, %ld draws and %ld blts so far", n, g_draws, g_blts);
    if (ModeChangeAt(n))
        W7Log("kmt: display mode change #%ld staged at driver present #%ld", InterlockedIncrement(&g_modeChanges), n);
    OccludeAt(n);
    RemoveAt(n);
    return g_realPresent(h, p);
}
// A failing driver call is logged, the first ten of each kind: the runtime only turns it into E_FAIL.
static HRESULT DriverResult(const char* what, HRESULT hr)
{
    static volatile LONG failures;
    if (FAILED(hr) && InterlockedIncrement(&failures) <= 10)
        W7Log("kmt: driver %s -> %08lx (draw %ld, blt %ld, present %ld)", what, (unsigned long)hr, g_draws, g_blts,
              g_presents);
    return hr;
}
static HRESULT APIENTRY WrapDraw(HANDLE h, const D3DDDIARG_DRAWPRIMITIVE* d, const UINT* f)
{
    InterlockedIncrement(&g_draws);
    return DriverResult("DrawPrimitive", g_realDraw(h, d, f));
}
static HRESULT APIENTRY WrapDrawIndexed(HANDLE h, const D3DDDIARG_DRAWINDEXEDPRIMITIVE* d)
{
    InterlockedIncrement(&g_draws);
    return DriverResult("DrawIndexedPrimitive", g_realDrawIndexed(h, d));
}
static HRESULT APIENTRY WrapDraw2(HANDLE h, const D3DDDIARG_DRAWPRIMITIVE2* d)
{
    InterlockedIncrement(&g_draws);
    return DriverResult("DrawPrimitive2", g_realDraw2(h, d));
}
static HRESULT APIENTRY WrapDrawIndexed2(HANDLE h, const D3DDDIARG_DRAWINDEXEDPRIMITIVE2* d, UINT s, const void* i,
                                         const UINT* f)
{
    InterlockedIncrement(&g_draws);
    return DriverResult("DrawIndexedPrimitive2", g_realDrawIndexed2(h, d, s, i, f));
}
static HRESULT APIENTRY WrapBlt(HANDLE h, const D3DDDIARG_BLT* b)
{
    InterlockedIncrement(&g_blts);
    HRESULT hr = DriverResult("Blt", g_realBlt(h, b));
    if (FAILED(hr) && g_blts <= 10)
        W7Log("kmt:   Blt src %p/%u (%ld,%ld)-(%ld,%ld) dst %p/%u (%ld,%ld)-(%ld,%ld) flags %08x", b->hSrcResource,
              b->SrcSubResourceIndex, b->SrcRect.left, b->SrcRect.top, b->SrcRect.right, b->SrcRect.bottom,
              b->hDstResource, b->DstSubResourceIndex, b->DstRect.left, b->DstRect.top, b->DstRect.right,
              b->DstRect.bottom, b->Flags.Value);
    return hr;
}
static decltype(D3DDDI_DEVICEFUNCS::pfnOpenResource) g_realOpenResource;
static HRESULT APIENTRY WrapOpenResource(HANDLE h, D3DDDIARG_OPENRESOURCE* o)
{
    HRESULT hr = g_realOpenResource(h, o);
    W7Log("kmt: driver OpenResource kernel resource %x, %u allocations, %u bytes of resource data, flags %08x -> "
          "%08lx, resource %p", o->hKMResource, o->NumAllocations, o->PrivateDriverDataSize, o->Flags.Value,
          (unsigned long)hr, o->hResource);
    return hr;
}

// DXVA decoding, through the driver's decode device: creation and teardown are logged, frames counted, and the first
// frame and every 100th logged with the number of execute calls so far.
static decltype(D3DDDI_DEVICEFUNCS::pfnCreateDecodeDevice) g_realCreateDecode;
static decltype(D3DDDI_DEVICEFUNCS::pfnDestroyDecodeDevice) g_realDestroyDecode;
static decltype(D3DDDI_DEVICEFUNCS::pfnDecodeBeginFrame) g_realDecodeBegin;
static decltype(D3DDDI_DEVICEFUNCS::pfnDecodeExecute) g_realDecodeExecute;
static decltype(D3DDDI_DEVICEFUNCS::pfnDecodeEndFrame) g_realDecodeEnd;
static volatile LONG g_decodeFrames, g_decodeExecutes;

static HRESULT APIENTRY WrapCreateDecode(HANDLE h, D3DDDIARG_CREATEDECODEDEVICE* d)
{
    HRESULT hr = g_realCreateDecode(h, d);
    const GUID& g = d->pGuid ? *d->pGuid : GUID{};
    W7Log("kmt: driver CreateDecodeDevice %08lx-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x %ux%u format %d -> "
          "%08lx", g.Data1, g.Data2, g.Data3, g.Data4[0], g.Data4[1], g.Data4[2], g.Data4[3], g.Data4[4],
          g.Data4[5], g.Data4[6], g.Data4[7], d->VideoDesc.SampleWidth, d->VideoDesc.SampleHeight,
          (int)d->VideoDesc.Format, (unsigned long)hr);
    if (g_driver)
        W7Log("kmt:   CreateDecodeDevice at rva %llx, config %p",
              (unsigned long long)((const BYTE*)g_realCreateDecode - (const BYTE*)g_driver), d->pConfig);
    return hr;
}
static HRESULT APIENTRY WrapDestroyDecode(HANDLE h, HANDLE dec)
{
    W7Log("kmt: driver DestroyDecodeDevice, %ld frames and %ld executes so far", g_decodeFrames, g_decodeExecutes);
    return DriverResult("DestroyDecodeDevice", g_realDestroyDecode(h, dec));
}
static HRESULT APIENTRY WrapDecodeBegin(HANDLE h, D3DDDIARG_DECODEBEGINFRAME* b)
{
    LONG n = InterlockedIncrement(&g_decodeFrames);
    if (n == 1 || n % 100 == 0) W7Log("kmt: driver DecodeBeginFrame #%ld, %ld executes so far", n, g_decodeExecutes);
    return DriverResult("DecodeBeginFrame", g_realDecodeBegin(h, b));
}
static HRESULT APIENTRY WrapDecodeExecute(HANDLE h, const D3DDDIARG_DECODEEXECUTE* e)
{
    InterlockedIncrement(&g_decodeExecutes);
    return DriverResult("DecodeExecute", g_realDecodeExecute(h, e));
}
static HRESULT APIENTRY WrapDecodeEnd(HANDLE h, D3DDDIARG_DECODEENDFRAME* e)
{
    return DriverResult("DecodeEndFrame", g_realDecodeEnd(h, e));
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
        wrap(f->pfnOpenResource, g_realOpenResource, WrapOpenResource);
        wrap(f->pfnCreateDecodeDevice, g_realCreateDecode, WrapCreateDecode);
        wrap(f->pfnDestroyDecodeDevice, g_realDestroyDecode, WrapDestroyDecode);
        wrap(f->pfnDecodeBeginFrame, g_realDecodeBegin, WrapDecodeBegin);
        wrap(f->pfnDecodeExecute, g_realDecodeExecute, WrapDecodeExecute);
        wrap(f->pfnDecodeEndFrame, g_realDecodeEnd, WrapDecodeEnd);
        // Where they are in the driver, for w7host --bpmod <driver> --bp.
        static volatile LONG shown;
        if (g_driver && !InterlockedExchange(&shown, 1)) {
            auto rva = [](auto p) { return (unsigned long long)((BYTE*)p - (BYTE*)g_driver); };
            W7Log("kmt: driver rvas: Present %llx DrawPrimitive %llx DrawIndexedPrimitive %llx DrawPrimitive2 %llx "
                  "DrawIndexedPrimitive2 %llx Blt %llx OpenResource %llx Lock %llx", rva(g_realPresent), rva(g_realDraw),
                  rva(g_realDrawIndexed), rva(g_realDraw2), rva(g_realDrawIndexed2), rva(g_realBlt),
                  rva(g_realOpenResource), rva(f->pfnLock));
        }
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
        if (g_driver)
            W7Log("kmt: driver GetCaps at rva %llx",
                  (unsigned long long)((const BYTE*)g_realGetCaps - (const BYTE*)g_driver));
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
// With W7RT_DWM naming a running stand-in DWM (w7host --dwm), the desktop is composited instead and #100 hands out
// that process's surface for the window; see "shared resources" above.
static HRESULT WINAPI DesktopComposited(BOOL* composited) // #128, DwmpDxgiIsThreadDesktopComposited
{
    static volatile LONG logged;
    if (!InterlockedExchange(&logged, 1)) W7Log("kmt: dwmapi #128 (desktop composited?) answered %d", (int)DwmOn());
    if (composited) *composited = DwmOn();
    return S_OK;
}
static HRESULT WINAPI WindowSharedSurface(HWND w, LUID, HMONITOR, DWORD flags, DWORD* format, HANDLE* surface,
                                          UINT64* update)
{
    static volatile LONG calls;
    LONG n = InterlockedIncrement(&calls);
    if (format) *format = 0;
    if (surface) *surface = nullptr;
    if (update) *update = 0;
    if (!DwmOn()) {
        if (n == 1) W7Log("kmt: dwmapi #100 (window shared surface) answered composition off");
        return 0x80263001; // DWM_E_COMPOSITIONDISABLED
    }
    // The redirection surface covers the whole window, frame included: the runtime blts the client area into it at
    // the client's offset from the window's corner. A client-sized surface makes that blt run off its edge, and the
    // driver refuses it.
    RECT rc = {};
    GetWindowRect(w, &rc);
    LONG width = rc.right - rc.left, height = rc.bottom - rc.top;
    D3DKMT_HANDLE share = width > 0 && height > 0 ? DwmSurfaceFor(w, width, height) : 0;
    if (n <= 3 || n % 200 == 0)
        W7Log("kmt: dwmapi #100 #%ld for %p flags %lx, window %ldx%ld -> %x", n, (void*)w, flags, width, height, share);
    if (!share) return 0x80263001;
    static volatile LONG64 updates;
    if (format) *format = 87; // DXGI_FORMAT_B8G8R8A8_UNORM, the DWM's; the runtime maps it to A8R8G8B8
    if (surface) *surface = (HANDLE)(ULONG_PTR)share;
    if (update) *update = (UINT64)InterlockedIncrement64(&updates);
    return S_OK;
}
// #101, DwmpDxUpdateWindowSharedSurface: the runtime has drawn into the surface. The stand-in composes nothing.
static HRESULT WINAPI WindowSurfaceUpdated(HWND w, UINT64 update, DWORD flags, void*, RECT*)
{
    static volatile LONG calls;
    LONG n = InterlockedIncrement(&calls);
    if (n <= 3 || n % 200 == 0) W7Log("kmt: dwmapi #101 #%ld (surface updated) for %p update %llu flags %lx", n,
                                      (void*)w, update, flags);
    return S_OK;
}

// #129 and #130: the runtime's exclusive mode handshake with the DWM (#130 is called by DXReleaseExclusiveModeMutex
// when a fullscreen device gives the display back). This host's dwmapi has other functions at those ordinals: #130
// forwarded there wrote through a wild pointer at fullscreen teardown. Answered here instead, as a Windows 7 desktop
// would: composition off without a stand-in DWM, S_OK with one.
template <WORD Ord>
static HRESULT WINAPI DwmExclusive(ULONG_PTR a, ULONG_PTR b, ULONG_PTR c, ULONG_PTR d)
{
    static volatile LONG calls;
    HRESULT hr = DwmOn() ? S_OK : 0x80263001; // DWM_E_COMPOSITIONDISABLED
    if (InterlockedIncrement(&calls) <= 3)
        W7Log("kmt: dwmapi #%u (%p, %p, %p, %p) answered %08lx (exclusive mode), called from %p", Ord, (void*)a,
              (void*)b, (void*)c, (void*)d, (unsigned long)hr, _ReturnAddress());
    return hr;
}

// The runtime's other dwmapi ordinals go on to the host's dwmapi, logged the first few times each, so a run shows
// whether a path calls them.
using AnyFn = ULONG_PTR(WINAPI*)(ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR, ULONG_PTR);
static AnyFn g_dwmReal[4];
static const WORD kDwmLogged[4] = {125, 126, 0, 0}; // 129 and 130 are answered by DwmExclusive
template <int I>
static ULONG_PTR WINAPI DwmLogged(ULONG_PTR a, ULONG_PTR b, ULONG_PTR c, ULONG_PTR d, ULONG_PTR e, ULONG_PTR f,
                                  ULONG_PTR g, ULONG_PTR h)
{
    static volatile LONG calls;
    ULONG_PTR r = g_dwmReal[I](a, b, c, d, e, f, g, h);
    if (InterlockedIncrement(&calls) <= 3)
        W7Log("kmt: dwmapi #%u (%p, %p, %p, %p) -> %llx, called from %p", kDwmLogged[I], (void*)a, (void*)b, (void*)c,
              (void*)d, (unsigned long long)r, _ReturnAddress());
    return r;
}
static void* const kDwmLoggedFn[4] = {(void*)DwmLogged<0>, (void*)DwmLogged<1>, (void*)DwmLogged<2>,
                                      (void*)DwmLogged<3>};

// The stand-in DWM's loop, run by `w7host --dwm NAME` on its own device: a shared render target per window and size,
// the previous one for that window released, until the process is ended.
int KmtDwmServe(IDirect3DDevice9Ex* dev)
{
    MapShareSection();
    if (!g_share || !g_dwmName[0]) return 1;
    wchar_t name[128];
    DwmObjectName(name, ARRAYSIZE(name), L"-req");
    HANDLE req = CreateEventW(nullptr, FALSE, FALSE, name);
    DwmObjectName(name, ARRAYSIZE(name), L"-ack");
    HANDLE ack = CreateEventW(nullptr, FALSE, FALSE, name);
    struct Surface { ULONGLONG w; IDirect3DSurface9* s; };
    Surface held[16] = {};
    g_share->serverPid = (LONG)GetCurrentProcessId();
    InterlockedExchange(&g_share->serverReady, 1);
    W7Log("kmt: stand-in DWM %ls serving", g_dwmName);
    for (LONG served = 0;; ) {
        if (WaitForSingleObject(req, INFINITE) != WAIT_OBJECT_0) break;
        IDirect3DSurface9* s = nullptr;
        HANDLE shared = nullptr;
        HRESULT hr = dev->CreateRenderTarget(g_share->reqWidth, g_share->reqHeight, D3DFMT_A8R8G8B8,
                                             D3DMULTISAMPLE_NONE, 0, FALSE, &s, &shared);
        if (s && GetEnvironmentVariableA("W7RT_DWM_SELFBLT", nullptr, 0)) {
            // A diagnostic: the creator's own blt into the shared surface, against the opener's.
            IDirect3DSurface9* src = nullptr;
            dev->CreateRenderTarget(g_share->reqWidth, g_share->reqHeight, D3DFMT_A8R8G8B8, D3DMULTISAMPLE_NONE, 0,
                                    FALSE, &src, nullptr);
            RECT part = {8, 31, (LONG)g_share->reqWidth - 8, (LONG)g_share->reqHeight - 8};
            HRESULT b1 = src ? dev->StretchRect(src, nullptr, s, nullptr, D3DTEXF_NONE) : E_POINTER;
            HRESULT b2 = src ? dev->StretchRect(src, nullptr, s, &part, D3DTEXF_LINEAR) : E_POINTER;
            W7Log("kmt: stand-in DWM self-blt into its shared surface: whole %08lx, stretched part %08lx",
                  (unsigned long)b1, (unsigned long)b2);
            if (src) src->Release();
        }
        Surface* slot = nullptr;
        for (auto& h : held)
            if (h.w == g_share->reqHwnd || (!slot && !h.s)) slot = &h;
        if (slot && slot->s) slot->s->Release();
        if (slot) *slot = {g_share->reqHwnd, s};
        g_share->replyHr = hr;
        g_share->replyShare = SUCCEEDED(hr) ? (D3DKMT_HANDLE)(ULONG_PTR)shared : 0;
        W7Log("kmt: stand-in DWM #%ld: %ux%u for window %llx -> hr %08lx, global %x", ++served, g_share->reqWidth,
              g_share->reqHeight, g_share->reqHwnd, (unsigned long)hr, g_share->replyShare);
        SetEvent(ack);
    }
    return 0;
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
    MapShareSection();
    int changed = PatchModule(target, true);
    W7Log("kmt: installed on %p, %d import slots redirected, UMD %ls", (void*)target, changed, g_umd);
    return changed;
}

// runtime: the patched Win7 d3d9 (also its SfmDx slot and its LoadLibrary calls); otherwise a user-mode driver,
// which gets only the kernel thunks.
// A display mode change, staged: the runtime notices one when GdiEntry13 (DdQueryDisplaySettingsUniqueness) stops
// returning what it did when the device was made. A non-Ex device is then lost, and an Ex device's PresentEx
// returns S_PRESENT_MODE_CHANGED. W7RT_MODECHANGE=<n>[,<n>...] stages one at each of those driver presents (see
// WrapPresent), by adding the number staged so far to the real value; the real display is never touched.
static ULONG(WINAPI* g_realUniqueness)();
volatile LONG g_modeChanges;
static ULONG WINAPI DisplayUniqueness()
{
    return (g_realUniqueness ? g_realUniqueness() : 0) + (ULONG)g_modeChanges;
}
// The display taken away, staged: a fullscreen device that loses the display (Alt+Tab, another program going
// fullscreen, a secure desktop) is told so by the kernel answering STATUS_GRAPHICS_PRESENT_OCCLUDED from Present and
// CheckOcclusion. The runtime makes that S_PRESENT_OCCLUDED for an Ex device and D3DERR_DEVICELOST for a non-Ex one.
// W7RT_OCCLUDE=<n>:<ms>[:m][,...] starts one at driver present n (see WrapPresent) lasting ms milliseconds, timed
// rather than counted because an occluded program may stop presenting. With :m the display comes back in another
// mode, as after a program that changed it: the first kernel Present after the window answers
// STATUS_GRAPHICS_PRESENT_MODE_CHANGED, which the runtime's DdFlipLH makes S_PRESENT_MODE_CHANGED.
static volatile ULONGLONG g_occludedUntil;
static volatile LONG g_occlusions, g_modeChangeOnReturn;
static volatile LONG g_modeFailsLeft; // W7RT_MODEFAIL, see KmtSetDisplayMode
static bool Occluded() { return GetTickCount64() < g_occludedUntil; }
static void OccludeAt(LONG present)
{
    char spec[256];
    if (!GetEnvironmentVariableA("W7RT_OCCLUDE", spec, sizeof spec)) return;
    for (char* p = spec; *p;) {
        char* end;
        long n = strtol(p, &end, 10);
        if (end == p || *end != ':') break;
        long ms = strtol(end + 1, &end, 10);
        bool modeChange = end[0] == ':' && end[1] == 'm';
        if (modeChange) end += 2;
        if (n == present) {
            g_occludedUntil = GetTickCount64() + ms;
            g_modeChangeOnReturn = modeChange;
            W7Log("kmt: display taken away #%ld at driver present #%ld, for %ld ms%s", InterlockedIncrement(&g_occlusions),
                  present, ms, modeChange ? ", back in another mode" : "");
        }
        p = *end == ',' ? end + 1 : end;
    }
}
static NTSTATUS APIENTRY KmtPresent(void* arg)
{
    static volatile LONG calls, occluded;
    LONG n = InterlockedIncrement(&calls);
    if (n == 1) W7Log("kmt: D3DKMTPresent #1");
    D3DKMT_HANDLE h = ((D3DKMT_PRESENT*)arg)->hDevice; // a union with hContext
    if (Removed(h)) return RemovedAnswer("D3DKMTPresent on", h);
    if (!Occluded()) {
        if (!InterlockedExchange(&g_modeChangeOnReturn, 0)) return 0;
        W7Log("kmt: D3DKMTPresent #%ld answered STATUS_GRAPHICS_PRESENT_MODE_CHANGED (display back)", n);
        char fails[16];
        if (GetEnvironmentVariableA("W7RT_MODEFAIL", fails, sizeof fails)) g_modeFailsLeft = atol(fails);
        return (NTSTATUS)0xC01E0005;
    }
    if (InterlockedIncrement(&occluded) % 50 == 1)
        W7Log("kmt: D3DKMTPresent #%ld answered STATUS_GRAPHICS_PRESENT_OCCLUDED (%ld so far)", n, occluded);
    return (NTSTATUS)0xC01E0006;
}
static NTSTATUS APIENTRY KmtCheckOcclusion(void*)
{
    static volatile LONG calls, occluded;
    LONG n = InterlockedIncrement(&calls);
    if (n == 1) W7Log("kmt: D3DKMTCheckOcclusion #1");
    if (!Occluded()) return 0;
    if (InterlockedIncrement(&occluded) % 50 == 1)
        W7Log("kmt: D3DKMTCheckOcclusion #%ld answered STATUS_GRAPHICS_PRESENT_OCCLUDED (%ld so far)", n, occluded);
    return (NTSTATUS)0xC01E0006;
}

// Restoring the mode failing: when the display comes back in another mode (W7RT_OCCLUDE's :m), the runtime's DdFlipLH
// puts the device's own mode back through the driver's SetDisplayMode, which ends in D3DKMTSetDisplayMode. If that
// fails the runtime keeps S_PRESENT_MODE_CHANGED for the application. W7RT_MODEFAIL=<k> fails the first k
// D3DKMTSetDisplayMode calls after each return in another mode with STATUS_GRAPHICS_PRESENT_OCCLUDED, as when
// another program still holds the display.
static NTSTATUS APIENTRY KmtSetDisplayMode(D3DKMT_SETDISPLAYMODE* a)
{
    static volatile LONG calls;
    LONG n = InterlockedIncrement(&calls);
    if (Removed(a->hDevice)) return RemovedAnswer("D3DKMTSetDisplayMode on device", a->hDevice);
    if (g_modeFailsLeft > 0 && InterlockedDecrement(&g_modeFailsLeft) >= 0) {
        W7Log("kmt: D3DKMTSetDisplayMode #%ld on device %x answered STATUS_GRAPHICS_PRESENT_OCCLUDED", n, a->hDevice);
        return (NTSTATUS)0xC01E0006;
    }
    W7Log("kmt: D3DKMTSetDisplayMode #%ld on device %x", n, a->hDevice);
    return 0;
}

static bool ModeChangeAt(LONG present)
{
    char spec[256];
    if (!GetEnvironmentVariableA("W7RT_MODECHANGE", spec, sizeof spec)) return false;
    for (char* p = spec; *p;) {
        char* end;
        long n = strtol(p, &end, 10);
        if (end == p) break;
        if (n == present) return true;
        p = *end == ',' ? end + 1 : end;
    }
    return false;
}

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
                // dwmapi's Windows 7 DX redirection calls: see WindowSharedSurface.
                WORD ord = IMAGE_ORDINAL(names->u1.Ordinal);
                void* to = !(runtime && dwm) ? nullptr
                           : ord == 128      ? (void*)DesktopComposited
                           : ord == 100      ? (void*)WindowSharedSurface
                           : ord == 101      ? (void*)WindowSurfaceUpdated
                           : ord == 129      ? (void*)DwmExclusive<129>
                           : ord == 130      ? (void*)DwmExclusive<130>
                                             : nullptr;
                for (int k = 0; runtime && dwm && !to && k < 4; k++)
                    if (ord == kDwmLogged[k]) {
                        g_dwmReal[k] = (AnyFn)slots->u1.Function;
                        to = kDwmLoggedFn[k];
                    }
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
            else if (runtime && gdi && !strcmp(fn, "GdiEntry13")) {
                g_realUniqueness = (ULONG(WINAPI*)())slots->u1.Function;
                to = (void*)DisplayUniqueness;
            }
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
