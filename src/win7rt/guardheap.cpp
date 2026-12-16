// guardheap: see guardheap.h.
//
// Each block is placed at the end of its own committed pages, 16-byte aligned, with an uncommitted page after it,
// so an overrun past the block's rounded size faults too. Freed blocks are never reused: their pages are set to
// decommitted and stay reserved, so any later access through a stale pointer faults. That costs address space
// (64 KB a block, the reservation granularity), not memory, and a test run uses far less than a process's 128 TB.
#include "guardheap.h"
#include "w7log.h"

#include <intrin.h>
#include <cstring>
#include <map>
#include <mutex>

namespace {

struct Block {
    BYTE* region;     // start of the reservation
    SIZE_T committed; // bytes committed from region; one reserved, uncommitted page follows
    SIZE_T size;      // bytes asked for
    HANDLE heap;      // heap it was asked of, or nullptr for malloc/LocalAlloc
    void* allocBy;    // return address of the allocating call
    void* freedBy;    // return address of the freeing call, or nullptr while alive
};

std::mutex g_lock;
// Keyed by the user pointer, alive and freed. Never destroyed: the runtime frees and destroys heaps from its DLL
// detach, which runs after this module's static destructors.
std::map<BYTE*, Block>& g_blocks = *new std::map<BYTE*, Block>;
SIZE_T g_allocs, g_frees, g_bytes;
const SIZE_T kPage = 0x1000;

void* Alloc(SIZE_T n, HANDLE heap, void* by)
{
    SIZE_T rounded = (n + 15) & ~SIZE_T(15);
    if (!rounded) rounded = 16;
    SIZE_T committed = (rounded + kPage - 1) & ~(kPage - 1);
    auto* region = (BYTE*)VirtualAlloc(nullptr, committed + kPage, MEM_RESERVE, PAGE_NOACCESS);
    if (!region || !VirtualAlloc(region, committed, MEM_COMMIT, PAGE_READWRITE)) return nullptr;
    BYTE* user = region + committed - rounded;
    std::lock_guard<std::mutex> l(g_lock);
    g_blocks[user] = Block{region, committed, n, heap, by, nullptr};
    g_allocs++;
    g_bytes += n;
    return user;
}

// Returns false if p is not a live guarded block (the caller then passes it to the real allocator).
bool Free(void* p, void* by, bool* doubleFree = nullptr)
{
    std::lock_guard<std::mutex> l(g_lock);
    auto it = g_blocks.find((BYTE*)p);
    if (it == g_blocks.end()) return false;
    Block& b = it->second;
    if (b.freedBy) {
        W7Log("guardheap: DOUBLE FREE of %p (size %zu), first freed by %p, again by %p", p, b.size, b.freedBy, by);
        if (doubleFree) *doubleFree = true;
        return true;
    }
    b.freedBy = by;
    VirtualFree(b.region, b.committed, MEM_DECOMMIT);
    g_frees++;
    return true;
}

SIZE_T SizeOf(void* p)
{
    std::lock_guard<std::mutex> l(g_lock);
    auto it = g_blocks.find((BYTE*)p);
    return it == g_blocks.end() || it->second.freedBy ? SIZE_T(-1) : it->second.size;
}

decltype(&HeapAlloc) realHeapAlloc;
decltype(&HeapFree) realHeapFree;
decltype(&HeapDestroy) realHeapDestroy;
decltype(&HeapReAlloc) realHeapReAlloc;
decltype(&HeapSize) realHeapSize;
decltype(&LocalAlloc) realLocalAlloc;
decltype(&LocalFree) realLocalFree;
decltype(&LocalReAlloc) realLocalReAlloc;
void*(__cdecl* realMalloc)(size_t);
void(__cdecl* realFree)(void*);
void*(__cdecl* realRealloc)(void*, size_t);

LPVOID WINAPI GHeapAlloc(HANDLE h, DWORD flags, SIZE_T n)
{
    void* p = Alloc(n, h, _ReturnAddress());
    if (!p && (flags & HEAP_GENERATE_EXCEPTIONS)) RaiseException(STATUS_NO_MEMORY, 0, 0, nullptr);
    return p; // fresh pages are zero, so HEAP_ZERO_MEMORY needs nothing more
}

BOOL WINAPI GHeapFree(HANDLE h, DWORD flags, LPVOID p)
{
    if (!p) return TRUE;
    if (Free(p, _ReturnAddress())) return TRUE;
    return realHeapFree(h, flags, p);
}

// A statically linked CRT's realloc, _msize and _recalloc come here, so a module with its own CRT needs these two
// as well as HeapAlloc and HeapFree.
LPVOID WINAPI GHeapReAlloc(HANDLE h, DWORD flags, LPVOID p, SIZE_T n)
{
    SIZE_T old = SizeOf(p);
    if (old == SIZE_T(-1)) {
        if (GuardHeapDescribe(p)) W7Log("guardheap: HeapReAlloc of a freed block %p, called from %p", p, _ReturnAddress());
        return realHeapReAlloc(h, flags, p, n);
    }
    if (flags & HEAP_REALLOC_IN_PLACE_ONLY) {
        if (n > old) return nullptr; // the block ends at its guard page and cannot grow where it is
        std::lock_guard<std::mutex> l(g_lock);
        g_blocks[(BYTE*)p].size = n;
        return p;
    }
    void* q = Alloc(n, h, _ReturnAddress());
    if (!q) {
        if (flags & HEAP_GENERATE_EXCEPTIONS) RaiseException(STATUS_NO_MEMORY, 0, 0, nullptr);
        return nullptr;
    }
    memcpy(q, p, old < n ? old : n); // the rest of q is fresh zeroed pages, which covers HEAP_ZERO_MEMORY
    Free(p, _ReturnAddress());
    return q;
}

SIZE_T WINAPI GHeapSize(HANDLE h, DWORD flags, LPCVOID p)
{
    SIZE_T n = SizeOf((void*)p);
    if (n != SIZE_T(-1)) return n;
    return realHeapSize(h, flags, p);
}

BOOL WINAPI GHeapDestroy(HANDLE h)
{
    // Blocks still alive in a destroyed heap are freed with it.
    std::lock_guard<std::mutex> l(g_lock);
    int n = 0;
    for (auto& [p, b] : g_blocks) {
        if (b.heap != h || b.freedBy) continue;
        b.freedBy = _ReturnAddress();
        VirtualFree(b.region, b.committed, MEM_DECOMMIT);
        g_frees++;
        n++;
    }
    if (n) W7Log("guardheap: HeapDestroy(%p) released %d blocks still alive in it", h, n);
    return realHeapDestroy(h);
}

HLOCAL WINAPI GLocalAlloc(UINT flags, SIZE_T n)
{
    if (flags & LMEM_MOVEABLE) return realLocalAlloc(flags, n); // a handle, not a pointer: leave those alone
    return (HLOCAL)Alloc(n, nullptr, _ReturnAddress());
}

// As LocalReAlloc does for a fixed block: without LMEM_MOVEABLE it stays where it is, so it can only shrink.
HLOCAL WINAPI GLocalReAlloc(HLOCAL p, SIZE_T n, UINT flags)
{
    SIZE_T old = SizeOf(p);
    if (old == SIZE_T(-1)) return realLocalReAlloc(p, n, flags);
    if (flags & LMEM_MODIFY) return p;
    if (n <= old) {
        std::lock_guard<std::mutex> l(g_lock);
        g_blocks[(BYTE*)p].size = n;
        return p;
    }
    if (!(flags & LMEM_MOVEABLE)) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    void* q = Alloc(n, nullptr, _ReturnAddress());
    if (!q) return nullptr;
    memcpy(q, p, old); // the rest is fresh zeroed pages, which covers LMEM_ZEROINIT
    Free(p, _ReturnAddress());
    return (HLOCAL)q;
}

HLOCAL WINAPI GLocalFree(HLOCAL p)
{
    if (!p || Free(p, _ReturnAddress())) return nullptr;
    return realLocalFree(p);
}

void* __cdecl GMalloc(size_t n) { return Alloc(n, nullptr, _ReturnAddress()); }

// A DLL built against msvcrt allocates its atexit table with malloc, which is ours, and then hands it to msvcrt's
// __dllonexit, which grows it with msvcrt's internal realloc, which is not. So the table is moved back to msvcrt's
// heap before the real call. Only the two raw pointers are touched; what the entries hold is msvcrt's business.
using DllOnExitFn = void*(__cdecl*)(void*, void***, void***);
DllOnExitFn realDllOnExit;

void* __cdecl GDllOnExit(void* fn, void*** begin, void*** end)
{
    SIZE_T size = *begin ? SizeOf(*begin) : SIZE_T(-1);
    if (size != SIZE_T(-1)) {
        void** moved = (void**)realMalloc(size ? size : 16);
        if (!moved) return nullptr;
        memcpy(moved, *begin, size);
        *end = moved + (*end - *begin);
        Free(*begin, _ReturnAddress());
        *begin = moved;
    }
    return realDllOnExit(fn, begin, end);
}

void* __cdecl GCalloc(size_t count, size_t n) // fresh pages are zero
{
    if (n && count > SIZE_T(-1) / n) return nullptr;
    return Alloc(count * n, nullptr, _ReturnAddress());
}

void __cdecl GFree(void* p)
{
    if (p && !Free(p, _ReturnAddress())) realFree(p);
}

void* __cdecl GRealloc(void* p, size_t n)
{
    if (!p) return Alloc(n, nullptr, _ReturnAddress());
    SIZE_T old = SizeOf(p);
    if (old == SIZE_T(-1)) return realRealloc(p, n); // not ours (or already freed: let the CRT complain)
    if (!n) { Free(p, _ReturnAddress()); return nullptr; }
    void* q = Alloc(n, nullptr, _ReturnAddress());
    if (!q) return nullptr;
    memcpy(q, p, old < n ? old : n);
    Free(p, _ReturnAddress());
    return q;
}

// The positive control: a write after free and a write one past the rounded end must both fault, or a clean run
// under the guard proves nothing.
bool Faults(volatile BYTE* p)
{
    __try {
        *p = 0x5a;
    } __except (GetExceptionCode() == EXCEPTION_ACCESS_VIOLATION ? EXCEPTION_EXECUTE_HANDLER
                                                                  : EXCEPTION_CONTINUE_SEARCH) {
        return true;
    }
    return false;
}

bool SelfTest()
{
    auto* a = (BYTE*)Alloc(0x98, nullptr, (void*)&SelfTest);
    bool afterEnd = Faults(a + 0xa0);
    Free(a, (void*)&SelfTest);
    bool afterFree = Faults(a + 0x64);
    std::lock_guard<std::mutex> l(g_lock);
    g_allocs--;
    g_frees--;
    g_bytes -= 0x98;
    return afterEnd && afterFree;
}

const int kMaxModules = 16;
struct GuardedModule { BYTE* base; SIZE_T size; wchar_t name[64]; };
GuardedModule g_modules[kMaxModules];
int g_moduleCount;

struct Hook {
    const char* dll;
    const char* fn;
    void* to;
    void** real;
};

} // namespace

int GuardHeapInstall(HMODULE target)
{
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    realHeapAlloc = (decltype(realHeapAlloc))GetProcAddress(k32, "HeapAlloc");
    realHeapFree = (decltype(realHeapFree))GetProcAddress(k32, "HeapFree");
    realHeapDestroy = (decltype(realHeapDestroy))GetProcAddress(k32, "HeapDestroy");
    realHeapReAlloc = (decltype(realHeapReAlloc))GetProcAddress(k32, "HeapReAlloc");
    realHeapSize = (decltype(realHeapSize))GetProcAddress(k32, "HeapSize");
    realLocalAlloc = (decltype(realLocalAlloc))GetProcAddress(k32, "LocalAlloc");
    realLocalFree = (decltype(realLocalFree))GetProcAddress(k32, "LocalFree");
    realLocalReAlloc = (decltype(realLocalReAlloc))GetProcAddress(k32, "LocalReAlloc");
    // Not LoadLibrary: this can run from a DLL load notification, under the loader lock. A module that imports
    // msvcrt has it loaded already, and one that does not never calls the msvcrt hooks.
    if (HMODULE crt = GetModuleHandleW(L"msvcrt.dll")) {
        realMalloc = (decltype(realMalloc))GetProcAddress(crt, "malloc");
        realFree = (decltype(realFree))GetProcAddress(crt, "free");
        realRealloc = (decltype(realRealloc))GetProcAddress(crt, "realloc");
        realDllOnExit = (DllOnExitFn)GetProcAddress(crt, "__dllonexit");
    }
    const Hook hooks[] = {
        {"KERNEL32.dll", "HeapAlloc", (void*)GHeapAlloc, nullptr},
        {"KERNEL32.dll", "HeapFree", (void*)GHeapFree, nullptr},
        {"KERNEL32.dll", "HeapDestroy", (void*)GHeapDestroy, nullptr},
        {"KERNEL32.dll", "HeapReAlloc", (void*)GHeapReAlloc, nullptr},
        {"KERNEL32.dll", "HeapSize", (void*)GHeapSize, nullptr},
        {"KERNEL32.dll", "LocalAlloc", (void*)GLocalAlloc, nullptr},
        {"KERNEL32.dll", "LocalFree", (void*)GLocalFree, nullptr},
        {"KERNEL32.dll", "LocalReAlloc", (void*)GLocalReAlloc, nullptr},
        {"msvcrt.dll", "malloc", (void*)GMalloc, nullptr},
        {"msvcrt.dll", "free", (void*)GFree, nullptr},
        {"msvcrt.dll", "realloc", (void*)GRealloc, nullptr},
        {"msvcrt.dll", "calloc", (void*)GCalloc, nullptr},
        {"msvcrt.dll", "__dllonexit", (void*)GDllOnExit, nullptr},
        // msvcrt's operator new and delete, scalar and array, are malloc and free inside msvcrt; a module that
        // mixes them with malloc and free has to get both from the guard or neither.
        {"msvcrt.dll", "??2@YAPEAX_K@Z", (void*)GMalloc, nullptr},
        {"msvcrt.dll", "??_U@YAPEAX_K@Z", (void*)GMalloc, nullptr},
        {"msvcrt.dll", "??3@YAXPEAX@Z", (void*)GFree, nullptr},
        {"msvcrt.dll", "??_V@YAXPEAX@Z", (void*)GFree, nullptr},
    };
    auto* base = (BYTE*)target;
    auto* nt = (IMAGE_NT_HEADERS*)(base + ((IMAGE_DOS_HEADER*)base)->e_lfanew);
    auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    int changed = 0;
    // A resource-only DLL (a language or MUI file) has no imports, and could not allocate if it did.
    if (!dir.VirtualAddress || !dir.Size) return 0;
    for (auto* d = (IMAGE_IMPORT_DESCRIPTOR*)(base + dir.VirtualAddress); d->Name; d++) {
        const char* dll = (const char*)(base + d->Name);
        auto* names = (IMAGE_THUNK_DATA*)(base + (d->OriginalFirstThunk ? d->OriginalFirstThunk : d->FirstThunk));
        auto* slots = (IMAGE_THUNK_DATA*)(base + d->FirstThunk);
        for (; names->u1.AddressOfData; names++, slots++) {
            if (IMAGE_SNAP_BY_ORDINAL(names->u1.Ordinal)) continue;
            const char* fn = (const char*)((IMAGE_IMPORT_BY_NAME*)(base + names->u1.AddressOfData))->Name;
            for (const Hook& h : hooks) {
                // System DLLs import the same kernel32 functions through the heap API sets.
                bool sameDll = !_stricmp(dll, h.dll) ||
                               (!_stricmp(h.dll, "KERNEL32.dll") && !_strnicmp(dll, "api-ms-win-core-heap-", 21));
                if (!sameDll || strcmp(fn, h.fn)) continue;
                DWORD old;
                VirtualProtect(&slots->u1.Function, sizeof(void*), PAGE_READWRITE, &old);
                slots->u1.Function = (ULONG_PTR)h.to;
                VirtualProtect(&slots->u1.Function, sizeof(void*), old, &old);
                changed++;
            }
        }
    }
    static bool tested, passed;
    if (!tested) { tested = true; passed = SelfTest(); }
    wchar_t name[MAX_PATH] = L"?";
    GetModuleFileNameW(target, name, MAX_PATH);
    const wchar_t* slash = wcsrchr(name, L'\\');
    W7Log("guardheap: installed on %ls (%p), %d import slots redirected, self-test %s", slash ? slash + 1 : name,
          (void*)target, changed, passed ? "passed (write after free and past the end both fault)" : "FAILED");
    // Kept by value: a module may be unloaded before the report, and its blocks should still be counted as its.
    std::lock_guard<std::mutex> l(g_lock);
    if (g_moduleCount < kMaxModules) {
        GuardedModule& m = g_modules[g_moduleCount++];
        m.base = base;
        m.size = nt->OptionalHeader.SizeOfImage;
        wcsncpy_s(m.name, slash ? slash + 1 : name, _TRUNCATE);
    }
    return changed;
}

bool GuardHeapDescribe(const void* addr)
{
    std::lock_guard<std::mutex> l(g_lock);
    for (auto& [p, b] : g_blocks) {
        if ((const BYTE*)addr < b.region || (const BYTE*)addr >= b.region + b.committed + kPage) continue;
        W7Log("guardheap: %p is offset %lld of a %s block %p (size %zu), allocated by %p, freed by %p", addr,
              (long long)((const BYTE*)addr - p), b.freedBy ? "FREED" : "live", (void*)p, b.size, b.allocBy,
              b.freedBy);
        return true;
    }
    return false;
}

void GuardHeapReport()
{
    std::lock_guard<std::mutex> l(g_lock);
    W7Log("guardheap: %zu allocations (%zu bytes), %zu frees, %zu still alive", g_allocs, g_bytes, g_frees,
          g_allocs - g_frees);
    if (g_moduleCount < 2) return;
    // Per guarded module, by the allocating call's return address.
    SIZE_T allocs[kMaxModules + 1] = {}, alive[kMaxModules + 1] = {};
    for (auto& [p, b] : g_blocks) {
        int m = g_moduleCount;
        for (int i = 0; i < g_moduleCount; i++)
            if ((BYTE*)b.allocBy >= g_modules[i].base && (BYTE*)b.allocBy < g_modules[i].base + g_modules[i].size) m = i;
        allocs[m]++;
        if (!b.freedBy) alive[m]++;
    }
    for (int i = 0; i <= g_moduleCount; i++)
        if (allocs[i])
            W7Log("guardheap:   %ls: %zu allocations, %zu still alive", i < g_moduleCount ? g_modules[i].name : L"other",
                  allocs[i], alive[i]);
}
