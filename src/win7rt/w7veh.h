// w7veh: the exception logger shared by w7host and the w7shim proxy. Logs access violations, heap corruption,
// illegal instructions and stack overflows with module+offset and the module addresses found on the stack, names
// the guarded heap block an access violation hit, and lets the exception carry on to whatever handles it.
#pragma once
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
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

// W7RT_CRASH_PEEK=<rva>:<reg>[/<off>...][,...]: at the unwound frame whose return address is module+<rva>, start
// from the register (rbx, rsi, rdi, rbp, r12 to r15, rsp: the ones an unwind restores), read a pointer at each
// /<off> but the last, and log 8 qwords from the last address. 6e92a4:rsi/8/0 logs [[rsi+8]+0] onwards. All hex.
inline void W7CrashPeek(const CONTEXT& ctx, DWORD64 rva)
{
    char spec[512];
    if (!GetEnvironmentVariableA("W7RT_CRASH_PEEK", spec, sizeof spec)) return;
    for (char* p = spec; *p;) {
        char* end;
        DWORD64 at = _strtoui64(p, &end, 16);
        if (*end != ':') return;
        p = end + 1;
        char reg[4] = {};
        for (int i = 0; i < 3 && *p && *p != '/' && *p != ','; i++) reg[i] = *p++;
        static const struct { const char* n; size_t o; } regs[] = {
            {"rbx", offsetof(CONTEXT, Rbx)}, {"rsi", offsetof(CONTEXT, Rsi)}, {"rdi", offsetof(CONTEXT, Rdi)},
            {"rbp", offsetof(CONTEXT, Rbp)}, {"rsp", offsetof(CONTEXT, Rsp)}, {"r12", offsetof(CONTEXT, R12)},
            {"r13", offsetof(CONTEXT, R13)}, {"r14", offsetof(CONTEXT, R14)}, {"r15", offsetof(CONTEXT, R15)}};
        DWORD64 a = 0;
        bool known = false;
        for (auto& r : regs)
            if (!strcmp(r.n, reg)) { a = *(const DWORD64*)((const char*)&ctx + r.o); known = true; }
        char path[128];
        int n = sprintf_s(path, "%s=%llx", reg, a);
        bool ok = known;
        while (*p == '/') {
            DWORD64 off = _strtoui64(p + 1, &p, 16);
            a += off;
            n += sprintf_s(path + n, sizeof path - n, "/%llx", off);
            if (*p == '/') { // read the pointer there and go on from it
                if (IsBadReadPtr((void*)a, 8)) { ok = false; break; }
                a = *(DWORD64*)a;
                n += sprintf_s(path + n, sizeof path - n, "->%llx", a);
            }
        }
        if (at == rva) {
            if (!ok || IsBadReadPtr((void*)a, 64)) W7Log("  peek %s: unreadable", path);
            else {
                auto q = (const DWORD64*)a;
                W7Log("  peek %s at %llx: %016llx %016llx %016llx %016llx %016llx %016llx %016llx %016llx", path, a,
                      q[0], q[1], q[2], q[3], q[4], q[5], q[6], q[7]);
            }
        }
        while (*p && *p != ',') p++;
        if (*p == ',') p++;
    }
}

inline LONG CALLBACK W7CrashVeh(EXCEPTION_POINTERS* ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    // e06d7363 is a C++ throw: a driver that catches its own exceptions turns them into a plain failure status,
    // and the throw site is the only place the reason is visible.
    if (c != EXCEPTION_ACCESS_VIOLATION && c != 0xC0000374 && c != EXCEPTION_ILLEGAL_INSTRUCTION &&
        c != EXCEPTION_STACK_OVERFLOW && c != 0xE06D7363)
        return EXCEPTION_CONTINUE_SEARCH;
    W7Log("EXCEPTION %08lx %s %p", c,
          c == EXCEPTION_ACCESS_VIOLATION ? (ep->ExceptionRecord->ExceptionInformation[0] ? "write" : "read") : "",
          c == EXCEPTION_ACCESS_VIOLATION ? (void*)ep->ExceptionRecord->ExceptionInformation[1] : nullptr);
    W7Where("  at", ep->ExceptionRecord->ExceptionAddress);
    if (c == EXCEPTION_ACCESS_VIOLATION) GuardHeapDescribe((void*)ep->ExceptionRecord->ExceptionInformation[1]);
    // The call chain, unwound from the faulting context with the modules' unwind data.
    CONTEXT ctx = *ep->ContextRecord;
    for (int i = 0; i < 24 && ctx.Rip; i++) {
        W7Where("  frame", (void*)ctx.Rip);
        DWORD64 base;
        PRUNTIME_FUNCTION f = RtlLookupFunctionEntry(ctx.Rip, &base, nullptr);
        if (f) W7CrashPeek(ctx, ctx.Rip - base);
        if (!f) { ctx.Rip = *(DWORD64*)ctx.Rsp; ctx.Rsp += 8; continue; } // a leaf function
        void* handlerData;
        DWORD64 frame;
        RtlVirtualUnwind(UNW_FLAG_NHANDLER, base, ctx.Rip, f, &ctx, &handlerData, &frame, nullptr);
    }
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
