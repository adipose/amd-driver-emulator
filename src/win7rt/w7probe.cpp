// w7probe: load a copy of Windows 7's d3d9.dll (drivers\d3d9w7.dll) in this Win10 process and see how far it gets
// on its own, with the real kernel underneath: Direct3DCreate9, adapter identity, caps, a windowed HAL device.
// No hooks. This answers whether the Win7 runtime loads here at all, and which user-mode driver it picks.
//
//   w7probe [path-to-d3d9w7.dll]

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <d3d9.h>
#include <psapi.h>
#include <cstdio>

typedef IDirect3D9*(WINAPI* PFN_Direct3DCreate9)(UINT);

static void ListModules(const char* when)
{
    HMODULE mods[1024];
    DWORD need = 0;
    EnumProcessModules(GetCurrentProcess(), mods, sizeof(mods), &need);
    printf("modules %s:\n", when);
    for (DWORD i = 0; i < need / sizeof(HMODULE); i++) {
        char name[MAX_PATH];
        GetModuleFileNameA(mods[i], name, MAX_PATH);
        if (strstr(name, "\\System32\\") && !strstr(name, "d3d") && !strstr(name, "ati") && !strstr(name, "amd")
            && !strstr(name, "dxgi") && !strstr(name, "nv") && !strstr(name, "igd"))
            continue;
        printf("  %p %s\n", (void*)mods[i], name);
    }
}

static void PrintAddr(const char* tag, void* a)
{
    HMODULE m = nullptr;
    char name[MAX_PATH] = "?";
    if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                           (LPCSTR)a, &m)) {
        GetModuleFileNameA(m, name, MAX_PATH);
        printf("%s %s+0x%llx\n", tag, strrchr(name, '\\') ? strrchr(name, '\\') + 1 : name,
               (unsigned long long)((char*)a - (char*)m));
    } else {
        printf("%s %p\n", tag, a);
    }
}

static LONG CALLBACK Veh(EXCEPTION_POINTERS* ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (c != EXCEPTION_ACCESS_VIOLATION && c != 0xC0000374 && c != EXCEPTION_ILLEGAL_INSTRUCTION) return EXCEPTION_CONTINUE_SEARCH;
    printf("exception %08lx", c);
    if (c == EXCEPTION_ACCESS_VIOLATION)
        printf(" %s %p", ep->ExceptionRecord->ExceptionInformation[0] ? "write" : "read",
               (void*)ep->ExceptionRecord->ExceptionInformation[1]);
    printf("\n");
    PrintAddr("  at", ep->ExceptionRecord->ExceptionAddress);
    // A few return addresses from the stack, resolved, to place the fault.
    void** sp = (void**)ep->ContextRecord->Rsp;
    int shown = 0;
    for (int i = 0; i < 256 && shown < 12; i++) {
        HMODULE m;
        if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                               (LPCSTR)sp[i], &m)) {
            PrintAddr("  stack", sp[i]);
            shown++;
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

int main(int argc, char** argv)
{
    AddVectoredExceptionHandler(1, Veh);
    setvbuf(stdout, nullptr, _IONBF, 0);
    const char* path = argc > 1 ? argv[1] : "drivers\\d3d9w7.dll";
    HMODULE rt = LoadLibraryExA(path, nullptr, LOAD_WITH_ALTERED_SEARCH_PATH);
    if (!rt) { printf("LoadLibrary %s failed: %lu\n", path, GetLastError()); return 1; }
    printf("loaded %s at %p\n", path, (void*)rt);
    auto create = (PFN_Direct3DCreate9)GetProcAddress(rt, "Direct3DCreate9");
    IDirect3D9* d3d = create ? create(D3D_SDK_VERSION) : nullptr;
    printf("Direct3DCreate9 -> %p\n", (void*)d3d);
    if (!d3d) return 1;
    UINT n = d3d->GetAdapterCount();
    printf("adapters: %u\n", n);
    for (UINT a = 0; a < n; a++) {
        D3DADAPTER_IDENTIFIER9 id = {};
        HRESULT hr = d3d->GetAdapterIdentifier(a, 0, &id);
        printf("  %u hr=%08lx driver=%s desc=%s ven=%04lx dev=%04lx ver=%u.%u.%u.%u\n", a, (unsigned long)hr,
               id.Driver, id.Description, id.VendorId, id.DeviceId, HIWORD(id.DriverVersion.HighPart),
               LOWORD(id.DriverVersion.HighPart), HIWORD(id.DriverVersion.LowPart), LOWORD(id.DriverVersion.LowPart));
    }
    D3DCAPS9 caps = {};
    HRESULT hr = d3d->GetDeviceCaps(0, D3DDEVTYPE_HAL, &caps);
    printf("GetDeviceCaps hr=%08lx PS=%lx VS=%lx MaxTex=%lu\n", (unsigned long)hr, caps.PixelShaderVersion,
           caps.VertexShaderVersion, caps.MaxTextureWidth);
    ListModules("after caps");

    HWND w = CreateWindowExA(0, "STATIC", "w7probe", WS_OVERLAPPEDWINDOW, 0, 0, 320, 240, nullptr, nullptr, nullptr,
                             nullptr);
    D3DPRESENT_PARAMETERS pp = {};
    pp.Windowed = TRUE;
    pp.SwapEffect = D3DSWAPEFFECT_DISCARD;
    pp.BackBufferFormat = D3DFMT_UNKNOWN;
    pp.hDeviceWindow = w;
    IDirect3DDevice9* dev = nullptr;
    hr = d3d->CreateDevice(0, D3DDEVTYPE_HAL, w, D3DCREATE_HARDWARE_VERTEXPROCESSING | D3DCREATE_MULTITHREADED, &pp,
                           &dev);
    printf("CreateDevice hr=%08lx dev=%p\n", (unsigned long)hr, (void*)dev);
    if (dev) {
        IDirect3DTexture9* t = nullptr;
        hr = dev->CreateTexture(256, 256, 1, D3DUSAGE_RENDERTARGET, D3DFMT_A8R8G8B8, D3DPOOL_DEFAULT, &t, nullptr);
        printf("CreateTexture hr=%08lx\n", (unsigned long)hr);
        hr = dev->Clear(0, nullptr, D3DCLEAR_TARGET, 0xff336699, 1, 0);
        hr = dev->Present(nullptr, nullptr, nullptr, nullptr);
        printf("Present hr=%08lx\n", (unsigned long)hr);
        if (t) t->Release();
        ULONG r = dev->Release();
        printf("device released, refs=%lu\n", r);
    }
    ListModules("after device");
    d3d->Release();
    DestroyWindow(w);
    ListModules("after release");
    return 0;
}
