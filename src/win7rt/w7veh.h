// w7veh: the exception logger shared by w7host and the w7shim proxy. Logs access violations, heap corruption,
// illegal instructions and stack overflows with module+offset and the module addresses found on the stack, names
// the guarded heap block an access violation hit, and lets the exception carry on to whatever handles it.
#pragma once
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstring>

#include "guardheap.h"
#include "w7log.h"

inline void W7Where(const char* tag, void* a)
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

inline LONG CALLBACK W7CrashVeh(EXCEPTION_POINTERS* ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (c != EXCEPTION_ACCESS_VIOLATION && c != 0xC0000374 && c != EXCEPTION_ILLEGAL_INSTRUCTION &&
        c != EXCEPTION_STACK_OVERFLOW)
        return EXCEPTION_CONTINUE_SEARCH;
    W7Log("EXCEPTION %08lx %s %p", c,
          c == EXCEPTION_ACCESS_VIOLATION ? (ep->ExceptionRecord->ExceptionInformation[0] ? "write" : "read") : "",
          c == EXCEPTION_ACCESS_VIOLATION ? (void*)ep->ExceptionRecord->ExceptionInformation[1] : nullptr);
    W7Where("  at", ep->ExceptionRecord->ExceptionAddress);
    if (c == EXCEPTION_ACCESS_VIOLATION) GuardHeapDescribe((void*)ep->ExceptionRecord->ExceptionInformation[1]);
    void** sp = (void**)ep->ContextRecord->Rsp;
    for (int i = 0, shown = 0; i < 512 && shown < 14; i++) {
        HMODULE m;
        if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                               (LPCSTR)sp[i], &m) && m != GetModuleHandleA("kernel32.dll")) {
            W7Where("  stack", sp[i]);
            shown++;
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
