// guardheap: every heap block one module allocates gets pages of its own, and a freed block's pages become
// inaccessible. A late read or write by that module through a stale pointer then faults on the instruction that
// made it, instead of landing silently in whatever the process heap gave that memory to next.
#pragma once
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

// Redirect `target`'s HeapAlloc/HeapReAlloc/HeapSize/HeapFree/HeapDestroy, LocalAlloc/LocalFree and msvcrt
// malloc/free/realloc to the guarded allocator. Can be called for several modules, also under the loader lock
// (it loads nothing). Returns the number of import slots changed.
int GuardHeapInstall(HMODULE target);

// If `addr` is inside a guarded block, alive or freed, log what it is: size, offset, and the return addresses of
// the calls that allocated and freed it. Returns false if the address is not one of ours.
bool GuardHeapDescribe(const void* addr);

// Totals so far, for the end of a run.
void GuardHeapReport();
