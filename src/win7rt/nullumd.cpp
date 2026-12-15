// nullumd: a D3D9 user-mode display driver that draws nothing. It exists so the Windows 7 D3D9 runtime can be run
// through its whole device lifecycle (adapter open, caps, device, resources, shaders, queries, present, teardown)
// on a machine with no driver that runtime can talk to.
//
// Capabilities are not invented: D3DCAPS9 and the format table are read from this machine's own D3D9 through the
// system d3d9.dll, so the runtime takes the paths a real card of that capability would lead it down. Every other
// device function succeeds and does nothing, apart from the few whose outputs the runtime relies on (resource
// handles, lock pointers, shader and query handles, query data).
//
// Memory the driver keeps comes from a private heap, as the NVIDIA 301.42 driver's does (its VS2010 CRT heap), so
// the process heap is touched only by the runtime and the application, which is what is being measured.
//
// Built with D3D_UMD_INTERFACE_VERSION_WIN7 so the tables it fills match the size the Windows 7 runtime allocated.

#define D3D_UMD_INTERFACE_VERSION 0x2003 // D3D_UMD_INTERFACE_VERSION_WIN7
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <d3d9.h>
#include <d3dumddi.h>
#include <cstdio>
#include <cstring>
#include <algorithm>
#include <utility>
#include <vector>

#include "devfunc_names.h"
#include "w7log.h"

static HANDLE g_heap;

// ---- capabilities, from this machine's D3D9 ---------------------------------------------------------------------

static D3DCAPS9 g_caps;
static std::vector<FORMATOP> g_formats;
static bool g_capsReady;

static void CopySystemCaps();

// On a desktop that is not the input desktop (w7desk's), the system D3D9 reports a HAL with no caps at all: no
// shaders and no hardware vertex processing, so the runtime refuses D3DCREATE_HARDWARE_VERTEXPROCESSING. The copy is
// then made again from a thread attached to the user's desktop. That thread only asks for caps and makes no window.
static DWORD WINAPI CopyCapsOnDefaultDesktop(void* desk)
{
    if (!SetThreadDesktop((HDESK)desk)) {
        W7Log("nullumd: SetThreadDesktop(Default) failed: %lu", GetLastError());
        return 1;
    }
    CopySystemCaps();
    return 0;
}

static void BuildCaps()
{
    if (g_capsReady) return;
    g_capsReady = true;
    CopySystemCaps();
    if (g_caps.VertexShaderVersion) return;
    HDESK desk = OpenDesktopW(L"Default", 0, FALSE, GENERIC_READ | DESKTOP_CREATEWINDOW);
    if (!desk) { W7Log("nullumd: no caps here and OpenDesktop(Default) failed: %lu", GetLastError()); return; }
    W7Log("nullumd: no caps on this desktop, copying them from the Default desktop");
    g_caps = {};
    g_formats.clear();
    HANDLE t = CreateThread(nullptr, 0, CopyCapsOnDefaultDesktop, desk, 0, nullptr);
    if (t) { WaitForSingleObject(t, INFINITE); CloseHandle(t); }
    CloseDesktop(desk);
}

static void CopySystemCaps()
{
    char sys[MAX_PATH];
    GetSystemDirectoryA(sys, MAX_PATH);
    strcat_s(sys, "\\d3d9.dll");
    HMODULE m = LoadLibraryA(sys);
    auto create = m ? (IDirect3D9*(WINAPI*)(UINT))GetProcAddress(m, "Direct3DCreate9") : nullptr;
    IDirect3D9* d3d = create ? create(D3D_SDK_VERSION) : nullptr;
    if (!d3d) { W7Log("nullumd: no system D3D9 to copy caps from"); return; }
    d3d->GetDeviceCaps(0, D3DDEVTYPE_HAL, &g_caps);
    // Bits a real driver reports that the public GetDeviceCaps strips, and that Win7's IsD3DHALSupported requires
    // (found by tracing it with w7host --trace --bp 193d0).
    g_caps.PrimitiveMiscCaps |= 0x2000; // D3DPMISCCAPS_FOGINFVF, internal to the DDK headers
    D3DDISPLAYMODE dm = {};
    d3d->GetAdapterDisplayMode(0, &dm);
    const D3DFORMAT adapterFmt = D3DFMT_X8R8G8B8;

    static const D3DFORMAT list[] = {
        D3DFMT_A8R8G8B8, D3DFMT_X8R8G8B8, D3DFMT_R5G6B5, D3DFMT_X1R5G5B5, D3DFMT_A1R5G5B5, D3DFMT_A4R4G4B4,
        D3DFMT_A2R10G10B10, D3DFMT_A2B10G10R10, D3DFMT_A8B8G8R8, D3DFMT_X8B8G8R8, D3DFMT_A16B16G16R16, D3DFMT_G16R16,
        D3DFMT_A8, D3DFMT_L8, D3DFMT_A8L8, D3DFMT_L16, D3DFMT_V8U8, D3DFMT_Q8W8V8U8, D3DFMT_V16U16,
        D3DFMT_R16F, D3DFMT_G16R16F, D3DFMT_A16B16G16R16F, D3DFMT_R32F, D3DFMT_G32R32F, D3DFMT_A32B32G32R32F,
        D3DFMT_DXT1, D3DFMT_DXT2, D3DFMT_DXT3, D3DFMT_DXT4, D3DFMT_DXT5, D3DFMT_YUY2, D3DFMT_UYVY,
        (D3DFORMAT)MAKEFOURCC('N', 'V', '1', '2'), (D3DFORMAT)MAKEFOURCC('Y', 'V', '1', '2'),
        (D3DFORMAT)MAKEFOURCC('A', 'Y', 'U', 'V'), (D3DFORMAT)MAKEFOURCC('P', '0', '1', '0'),
        D3DFMT_D16, D3DFMT_D24S8, D3DFMT_D24X8, D3DFMT_D32, D3DFMT_D16_LOCKABLE, D3DFMT_D32F_LOCKABLE,
        (D3DFORMAT)MAKEFOURCC('I', 'N', 'T', 'Z'), (D3DFORMAT)MAKEFOURCC('N', 'U', 'L', 'L'),
    };
    for (D3DFORMAT f : list) {
        auto ok = [&](DWORD usage, D3DRESOURCETYPE rt) {
            return SUCCEEDED(d3d->CheckDeviceFormat(0, D3DDEVTYPE_HAL, adapterFmt, usage, rt, f));
        };
        FORMATOP op = {};
        op.Format = (D3DDDIFORMAT)f;
        if (ok(0, D3DRTYPE_TEXTURE)) op.Operations |= FORMATOP_TEXTURE;
        if (ok(0, D3DRTYPE_VOLUMETEXTURE)) op.Operations |= FORMATOP_VOLUMETEXTURE;
        if (ok(0, D3DRTYPE_CUBETEXTURE)) op.Operations |= FORMATOP_CUBETEXTURE;
        if (ok(D3DUSAGE_RENDERTARGET, D3DRTYPE_SURFACE) || ok(D3DUSAGE_RENDERTARGET, D3DRTYPE_TEXTURE))
            op.Operations |= FORMATOP_OFFSCREEN_RENDERTARGET | FORMATOP_SAME_FORMAT_RENDERTARGET;
        if (ok(D3DUSAGE_DEPTHSTENCIL, D3DRTYPE_SURFACE))
            op.Operations |= FORMATOP_ZSTENCIL | FORMATOP_ZSTENCIL_WITH_ARBITRARY_COLOR_DEPTH;
        if (ok(0, D3DRTYPE_SURFACE)) op.Operations |= FORMATOP_OFFSCREENPLAIN;
        if (ok(D3DUSAGE_QUERY_SRGBREAD, D3DRTYPE_TEXTURE)) op.Operations |= FORMATOP_SRGBREAD;
        if (ok(D3DUSAGE_QUERY_SRGBWRITE, D3DRTYPE_TEXTURE)) op.Operations |= FORMATOP_SRGBWRITE;
        if (ok(D3DUSAGE_AUTOGENMIPMAP, D3DRTYPE_TEXTURE)) op.Operations |= FORMATOP_AUTOGENMIPMAP;
        if (ok(D3DUSAGE_QUERY_VERTEXTEXTURE, D3DRTYPE_TEXTURE)) op.Operations |= FORMATOP_VERTEXTEXTURE;
        if ((op.Operations & FORMATOP_TEXTURE) && !ok(D3DUSAGE_QUERY_FILTER, D3DRTYPE_TEXTURE))
            op.Operations |= FORMATOP_NOFILTER;
        if ((op.Operations & FORMATOP_OFFSCREEN_RENDERTARGET) &&
            !ok(D3DUSAGE_RENDERTARGET | D3DUSAGE_QUERY_POSTPIXELSHADER_BLENDING, D3DRTYPE_TEXTURE))
            op.Operations |= FORMATOP_NOALPHABLEND;
        if (f == D3DFMT_X8R8G8B8 || f == D3DFMT_R5G6B5 || f == D3DFMT_A2R10G10B10)
            op.Operations |= FORMATOP_DISPLAYMODE | FORMATOP_3DACCELERATION;
        if (f == D3DFMT_A8R8G8B8 || f == D3DFMT_X8R8G8B8 || f == D3DFMT_A2R10G10B10 || f == D3DFMT_R5G6B5 ||
            f == D3DFMT_X1R5G5B5 || f == D3DFMT_A1R5G5B5)
            op.Operations |= FORMATOP_MEMBEROFGROUP_ARGB;
        if (SUCCEEDED(d3d->CheckDeviceFormatConversion(0, D3DDEVTYPE_HAL, f, D3DFMT_X8R8G8B8)) && f != D3DFMT_X8R8G8B8)
            op.Operations |= FORMATOP_CONVERT_TO_ARGB;
        if (op.Operations) g_formats.push_back(op);
    }
    W7Log("nullumd: caps from system D3D9: PS %lx VS %lx, %zu formats", g_caps.PixelShaderVersion,
          g_caps.VertexShaderVersion, g_formats.size());
    d3d->Release();
}

static HRESULT APIENTRY GetCaps(HANDLE, const D3DDDIARG_GETCAPS* a)
{
    BuildCaps();
    W7Log("nullumd: GetCaps type %d size %u", (int)a->Type, a->DataSize);
    if (a->pData && a->DataSize) memset(a->pData, 0, a->DataSize);
    switch (a->Type) {
    case D3DDDICAPS_GETFORMATCOUNT:
        *(UINT*)a->pData = (UINT)g_formats.size();
        break;
    case D3DDDICAPS_GETFORMATDATA:
        memcpy(a->pData, g_formats.data(), std::min((size_t)a->DataSize, g_formats.size() * sizeof(FORMATOP)));
        break;
    case D3DDDICAPS_GETD3D9CAPS:
    case D3DDDICAPS_GETD3D8CAPS:
        memcpy(a->pData, &g_caps, std::min((size_t)a->DataSize, sizeof(g_caps)));
        break;
    case D3DDDICAPS_GETMULTISAMPLEQUALITYLEVELS: {
        auto* q = (DDIMULTISAMPLEQUALITYLEVELSDATA*)a->pData;
        // memset above cleared the in-fields too; the runtime reads only QualityLevels back.
        q->QualityLevels = 0;
        break;
    }
    case D3DDDICAPS_GETD3DQUERYCOUNT:
        *(UINT*)a->pData = 1;
        break;
    case D3DDDICAPS_GETD3DQUERYDATA:
        *(D3DDDIQUERYTYPE*)a->pData = D3DDDIQUERYTYPE_EVENT;
        break;
    default:
        break; // zeros: no decode, no video processing, no overlays, no extensions
    }
    return S_OK;
}

// GETMULTISAMPLEQUALITYLEVELS passes its in-fields in pInfo on some runtimes and in pData on others; the memset
// above would clear them in the pData case, which is harmless because QualityLevels is the only output.

// ---- device ----------------------------------------------------------------------------------------------------

struct Resource {
    D3DDDIFORMAT format;
    D3DDDI_POOL pool;
    std::vector<void*> mem;
    std::vector<UINT> pitch, slice;
};

static UINT BytesPerPixelX16(D3DDDIFORMAT f) // bytes per pixel times 16, so block formats fit
{
    switch ((DWORD)f) {
    case D3DDDIFMT_A8: case D3DDDIFMT_L8: case D3DDDIFMT_P8: return 16;
    case D3DDDIFMT_R5G6B5: case D3DDDIFMT_X1R5G5B5: case D3DDDIFMT_A1R5G5B5: case D3DDDIFMT_A4R4G4B4:
    case D3DDDIFMT_A8L8: case D3DDDIFMT_L16: case D3DDDIFMT_V8U8: case D3DDDIFMT_D16: case D3DDDIFMT_D16_LOCKABLE:
    case D3DDDIFMT_R16F: case D3DDDIFMT_YUY2: case D3DDDIFMT_UYVY: case D3DDDIFMT_INDEX16: return 32;
    case D3DDDIFMT_A16B16G16R16: case D3DDDIFMT_A16B16G16R16F: case D3DDDIFMT_G32R32F: return 128;
    case D3DDDIFMT_A32B32G32R32F: return 256;
    case D3DDDIFMT_DXT1: return 8;
    case D3DDDIFMT_DXT2: case D3DDDIFMT_DXT3: case D3DDDIFMT_DXT4: case D3DDDIFMT_DXT5: return 16;
    case MAKEFOURCC('N', 'V', '1', '2'): case MAKEFOURCC('Y', 'V', '1', '2'): return 24; // 1.5 per pixel overall
    case MAKEFOURCC('P', '0', '1', '0'): return 48;
    case D3DDDIFMT_VERTEXDATA: case D3DDDIFMT_INDEX32: return 0; // buffers: Width is bytes
    default: return 64; // 4 bytes, and generous for anything unlisted
    }
}

// The driver's device: the runtime's handle for it and the runtime's callbacks, which a shared resource needs.
struct Device {
    HANDLE runtime;
    D3DDDI_DEVICECALLBACKS callbacks;
};

// What a shared resource tells another process's driver through the kernel: one allocation's private data.
struct SharedDesc {
    DWORD magic; // 'NULS'
    D3DDDIFORMAT format;
    UINT width, height;
};
constexpr DWORD kSharedMagic = 'NULS';

static Resource* NewResource(D3DDDIFORMAT format, D3DDDI_POOL pool, UINT count, const D3DDDI_SURFACEINFO* surfs)
{
    auto* r = new (HeapAlloc(g_heap, HEAP_ZERO_MEMORY, sizeof(Resource))) Resource();
    r->format = format;
    r->pool = pool;
    UINT bpp16 = BytesPerPixelX16(format);
    for (UINT i = 0; i < count; i++) {
        const D3DDDI_SURFACEINFO& s = surfs[i];
        UINT w = s.Width ? s.Width : 1, h = s.Height ? s.Height : 1, d = s.Depth ? s.Depth : 1;
        UINT pitch = bpp16 ? (w * bpp16 + 15) / 16 : w;
        pitch = (pitch + 63) & ~63u;
        UINT slice = pitch * h;
        void* mem;
        if (s.pSysMem) { // system-memory resources live in the application's memory
            mem = (void*)s.pSysMem;
            pitch = s.SysMemPitch ? s.SysMemPitch : pitch;
            slice = s.SysMemSlicePitch ? s.SysMemSlicePitch : pitch * h;
        } else {
            mem = HeapAlloc(g_heap, HEAP_ZERO_MEMORY, (SIZE_T)slice * d + 64);
        }
        r->mem.push_back(mem);
        r->pitch.push_back(pitch);
        r->slice.push_back(slice);
    }
    return r;
}

static HRESULT APIENTRY CreateResource(HANDLE hDevice, D3DDDIARG_CREATERESOURCE* a)
{
    Resource* r = NewResource(a->Format, a->Pool, a->SurfCount, a->pSurfList);
    W7Log("nullumd: CreateResource fmt %d pool %d %ux%u surfs %u flags %08x rt %p -> %p", (int)a->Format,
          (int)a->Pool, a->SurfCount ? a->pSurfList[0].Width : 0, a->SurfCount ? a->pSurfList[0].Height : 0,
          a->SurfCount, a->Flags.Value, a->hResource, (void*)r);
    if (a->Flags.SharedResource && a->SurfCount) {
        // A real driver allocates every video-memory resource through the kernel; this one only does it for shared
        // ones, so that the kernel can hand them to another process. The memory stays on this heap.
        auto* dev = (Device*)hDevice;
        SharedDesc desc = {kSharedMagic, a->Format, a->pSurfList[0].Width, a->pSurfList[0].Height};
        D3DDDI_ALLOCATIONINFO info = {};
        info.pPrivateDriverData = &desc;
        info.PrivateDriverDataSize = sizeof(desc);
        D3DDDICB_ALLOCATE alloc = {};
        alloc.hResource = a->hResource;
        alloc.NumAllocations = 1;
        alloc.pAllocationInfo = &info;
        HRESULT hr = dev->callbacks.pfnAllocateCb(dev->runtime, &alloc);
        W7Log("nullumd:   shared: AllocateCb -> %08lx, kernel resource %x", (unsigned long)hr, alloc.hKMResource);
        if (FAILED(hr)) return hr;
    }
    a->hResource = r;
    return S_OK;
}

// Another process's shared resource, as the kernel describes it: a new resource of the same size and format.
static HRESULT APIENTRY OpenResource(HANDLE, D3DDDIARG_OPENRESOURCE* o)
{
    const auto* desc = o->NumAllocations ? (const SharedDesc*)o->pOpenAllocationInfo[0].pPrivateDriverData : nullptr;
    if (!desc || o->pOpenAllocationInfo[0].PrivateDriverDataSize < sizeof(SharedDesc) || desc->magic != kSharedMagic) {
        W7Log("nullumd: OpenResource: not a resource this driver shared");
        return E_INVALIDARG;
    }
    D3DDDI_SURFACEINFO s = {};
    s.Width = desc->width;
    s.Height = desc->height;
    Resource* r = NewResource(desc->format, D3DDDIPOOL_VIDEOMEMORY, 1, &s);
    W7Log("nullumd: OpenResource fmt %d %ux%u, kernel resource %x -> %p", (int)desc->format, desc->width,
          desc->height, o->hKMResource, (void*)r);
    o->hResource = r;
    return S_OK;
}

static HRESULT APIENTRY DestroyResource(HANDLE, HANDLE h)
{
    auto* r = (Resource*)h;
    W7Log("nullumd: DestroyResource %p", h);
    if (!r) return S_OK;
    for (void* m : r->mem) {
        bool own = HeapValidate(g_heap, 0, m);
        if (own) HeapFree(g_heap, 0, m);
    }
    r->~Resource();
    HeapFree(g_heap, 0, r);
    return S_OK;
}

static HRESULT APIENTRY Lock(HANDLE, D3DDDIARG_LOCK* a)
{
    auto* r = (Resource*)a->hResource;
    UINT i = a->SubResourceIndex;
    if (!r || i >= r->mem.size()) return E_INVALIDARG;
    a->pSurfData = r->mem[i];
    a->Pitch = r->pitch[i];
    a->SlicePitch = r->slice[i];
    W7Log("nullumd: Lock %p sub %u -> %p pitch %u flags %08x", (void*)r, i, a->pSurfData, a->Pitch, a->Flags.Value);
    return S_OK;
}

// Win7's runtime takes this route for dynamic DISCARD/NOOVERWRITE locks instead of pfnLock.
static HRESULT APIENTRY LockAsync(HANDLE, D3DDDIARG_LOCKASYNC* a)
{
    auto* r = (Resource*)a->hResource;
    UINT i = a->SubResourceIndex;
    if (!r || i >= r->mem.size()) return E_INVALIDARG;
    a->pSurfData = r->mem[i];
    a->Pitch = r->pitch[i];
    a->SlicePitch = r->slice[i];
    W7Log("nullumd: LockAsync %p sub %u -> %p pitch %u flags %08x", (void*)r, i, a->pSurfData, a->Pitch,
          a->Flags.Value);
    return S_OK;
}

static ULONG_PTR g_nextHandle = 0x1000;
static HANDLE NewHandle() { return (HANDLE)(g_nextHandle += 0x10); }

static HRESULT APIENTRY CreateVertexShaderDecl(HANDLE, D3DDDIARG_CREATEVERTEXSHADERDECL* a, const D3DDDIVERTEXELEMENT*)
{ a->ShaderHandle = NewHandle(); return S_OK; }
static HRESULT APIENTRY CreateVertexShaderFunc(HANDLE, D3DDDIARG_CREATEVERTEXSHADERFUNC* a, const UINT*)
{ a->ShaderHandle = NewHandle(); return S_OK; }
static HRESULT APIENTRY CreatePixelShader(HANDLE, D3DDDIARG_CREATEPIXELSHADER* a, const UINT*)
{ a->ShaderHandle = NewHandle(); return S_OK; }
static HRESULT APIENTRY CreateQuery(HANDLE, D3DDDIARG_CREATEQUERY* a)
{ a->hQuery = NewHandle(); return S_OK; }
static HRESULT APIENTRY GetQueryData(HANDLE, const D3DDDIARG_GETQUERYDATA* a)
{ if (a->pData) *(BOOL*)a->pData = TRUE; return S_OK; } // only EVENT queries are advertised
static HRESULT APIENTRY ValidateDevice(HANDLE, D3DDDIARG_VALIDATETEXTURESTAGESTATE* a)
{ a->NumPasses = 1; return S_OK; }
static HRESULT APIENTRY GetInfo(HANDLE, UINT id, void* p, UINT size)
{ if (p && size) memset(p, 0, size); W7Log("nullumd: GetInfo %u size %u", id, size); return S_OK; }
// Everything else: succeed, do nothing. The x64 calling convention makes one body valid for every signature; the
// index into the table is kept so the log can name the function the first time it is called, and so DestroyDevice
// can say how often each one was (which shows whether frames really went through the runtime).
static volatile LONG g_seen[256];
static volatile LONG g_calls[256];
constexpr int kFuncCount = sizeof(D3DDDI_DEVICEFUNCS) / sizeof(void*);
static_assert(sizeof(kDeviceFuncNames) / sizeof(kDeviceFuncNames[0]) == kFuncCount,
              "devfunc_names.h is out of step with d3dumddi.h: rerun tools/gen-devfunc-names.py");
template <int N> static HRESULT APIENTRY Stub(HANDLE, void*, void*, void*)
{
    InterlockedIncrement(&g_calls[N]);
    if (!InterlockedExchange(&g_seen[N], 1)) W7Log("nullumd: %s (#%d) first call", kDeviceFuncNames[N], N);
    return S_OK;
}

static HRESULT APIENTRY DestroyDevice(HANDLE h)
{
    W7Log("nullumd: DestroyDevice %p; stub calls so far, all devices:", h);
    char line[512] = "";
    for (int i = 0; i < kFuncCount; i++) {
        if (!g_calls[i]) continue;
        char item[96];
        sprintf_s(item, " %s=%ld", kDeviceFuncNames[i] + 3, g_calls[i]);
        if (strlen(line) + strlen(item) > 140) { W7Log("nullumd:  %s", line); line[0] = 0; }
        strcat_s(line, item);
    }
    if (line[0]) W7Log("nullumd:  %s", line);
    return S_OK;
}
template <int... I> static void FillStubs(void** t, std::integer_sequence<int, I...>)
{
    ((t[I] = (void*)&Stub<I>), ...);
}

static HRESULT APIENTRY CreateDevice(HANDLE hAdapter, D3DDDIARG_CREATEDEVICE* a)
{
    W7Log("nullumd: CreateDevice interface %x version %x runtime handle %p", a->Interface, a->Version, a->hDevice);
    D3DDDI_DEVICEFUNCS* f = a->pDeviceFuncs;
    static_assert(kFuncCount < 256, "table larger than the stub set");
    FillStubs((void**)f, std::make_integer_sequence<int, kFuncCount>());
    f->pfnCreateResource = CreateResource;
    f->pfnOpenResource = OpenResource;
    f->pfnDestroyResource = DestroyResource;
    f->pfnLock = Lock;
    f->pfnLockAsync = LockAsync;
    f->pfnCreateVertexShaderDecl = CreateVertexShaderDecl;
    f->pfnCreateVertexShaderFunc = CreateVertexShaderFunc;
    f->pfnCreatePixelShader = CreatePixelShader;
    f->pfnCreateQuery = CreateQuery;
    f->pfnGetQueryData = GetQueryData;
    f->pfnValidateDevice = ValidateDevice;
    f->pfnGetInfo = GetInfo;
    f->pfnDestroyDevice = DestroyDevice;
    // The driver's device handle, which carries what CreateResource needs to allocate a shared resource.
    auto* dev = (Device*)HeapAlloc(g_heap, HEAP_ZERO_MEMORY, sizeof(Device));
    dev->runtime = a->hDevice;
    if (a->pCallbacks) dev->callbacks = *a->pCallbacks;
    a->hDevice = dev;
    return S_OK;
}

static HRESULT APIENTRY CloseAdapter(HANDLE h)
{
    W7Log("nullumd: CloseAdapter %p", h);
    return S_OK;
}

extern "C" HRESULT APIENTRY OpenAdapter(D3DDDIARG_OPENADAPTER* a)
{
    if (!g_heap) g_heap = HeapCreate(0, 0, 0);
    W7Log("nullumd: OpenAdapter interface %x version %x", a->Interface, a->Version);
    a->pAdapterFuncs->pfnGetCaps = GetCaps;
    a->pAdapterFuncs->pfnCreateDevice = CreateDevice;
    a->pAdapterFuncs->pfnCloseAdapter = CloseAdapter;
    a->DriverVersion = D3D_UMD_INTERFACE_VERSION;
    a->hAdapter = HeapAlloc(g_heap, HEAP_ZERO_MEMORY, 64);
    return S_OK;
}

BOOL WINAPI DllMain(HINSTANCE, DWORD, LPVOID) { return TRUE; }
