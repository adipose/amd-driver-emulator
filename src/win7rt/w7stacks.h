// w7stacks: log every other thread's call stack, for finding where a process under the Win7 runtime hangs. Each
// thread is suspended, unwound with the x64 unwind data (RtlLookupFunctionEntry/RtlVirtualUnwind, no symbols or
// dbghelp needed) and resumed. Frames print as module+offset.
#pragma once
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <cstdlib>

#include "w7log.h"
#include "w7veh.h"

inline void W7LogThreadStack(DWORD tid)
{
    HANDLE t = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION, FALSE, tid);
    if (!t) return;
    if (SuspendThread(t) == (DWORD)-1) { CloseHandle(t); return; }
    CONTEXT c = {};
    c.ContextFlags = CONTEXT_FULL;
    if (GetThreadContext(t, &c)) {
        W7Log("thread %lu:", tid);
        for (int i = 0; i < 40 && c.Rip; i++) {
            W7Where("   ", (void*)c.Rip);
            DWORD64 base = 0;
            PRUNTIME_FUNCTION f = RtlLookupFunctionEntry(c.Rip, &base, nullptr);
            if (!f) { // a leaf function: the return address is at [rsp]
                c.Rip = *(DWORD64*)c.Rsp;
                c.Rsp += 8;
                continue;
            }
            void* handlerData = nullptr;
            DWORD64 frame = 0;
            RtlVirtualUnwind(UNW_FLAG_NHANDLER, base, c.Rip, f, &c, &handlerData, &frame, nullptr);
        }
    }
    ResumeThread(t);
    CloseHandle(t);
}

inline void W7LogAllStacks(const char* why)
{
    W7Log("=== stacks: %s ===", why);
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) return;
    THREADENTRY32 te = {sizeof(te)};
    DWORD me = GetCurrentThreadId(), pid = GetCurrentProcessId();
    for (BOOL ok = Thread32First(snap, &te); ok; ok = Thread32Next(snap, &te))
        if (te.th32OwnerProcessID == pid && te.th32ThreadID != me) W7LogThreadStack(te.th32ThreadID);
    CloseHandle(snap);
    W7Log("=== end of stacks ===");
}

// W7RT_STACKS="10,20" logs all stacks 10 and 20 seconds after this is called.
inline void W7StartStackTimer()
{
    static char spec[64];
    if (!GetEnvironmentVariableA("W7RT_STACKS", spec, sizeof spec)) return;
    CloseHandle(CreateThread(nullptr, 0, [](LPVOID) -> DWORD {
        ULONGLONG start = GetTickCount64();
        for (char* p = spec; *p;) {
            unsigned long s = strtoul(p, &p, 10);
            ULONGLONG due = start + s * 1000ull;
            while (GetTickCount64() < due) Sleep(100);
            char why[32];
            wsprintfA(why, "%lu s", s);
            W7LogAllStacks(why);
            if (*p == ',') p++;
            else break;
        }
        return 0;
    }, nullptr, 0, nullptr));
}
