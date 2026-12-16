// Runs a program under Windows' page heap without Image File Execution Options, which need HKLM and administrator
// rights and would apply to every process of that exe name on the machine.
//
//   w7pheap.exe [--test] -- <command line>
//
// The child starts suspended, FLG_HEAP_PAGE_ALLOCS goes into its PEB's NtGlobalFlag before ntdll initializes, and
// it resumes. With no IFEO key for the exe ntdll keeps the PEB value and turns page heap on for every heap in the
// process, ntdll's, kernelbase's and the CRT's included. Prints "pid N" on stderr and returns the child's exit code.
//
// --test runs the check instead: this exe starts itself under the flag, frees a block, writes into it, and reports
// whether the write faulted.
#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include <string>

#pragma comment(lib, "ntdll.lib")

static const DWORD FLG_HEAP_PAGE_ALLOCS_ = 0x02000000;
static const SIZE_T PEB_NTGLOBALFLAG = 0xBC;   // x64

static int Child()
{
    typedef ULONG (NTAPI *GetFlags)();
    auto get = (GetFlags)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlGetNtGlobalFlags");
    ULONG flags = get ? get() : 0;
    char* p = (char*)HeapAlloc(GetProcessHeap(), 0, 24);
    char* m = (char*)malloc(24);
    fprintf(stderr, "child: NtGlobalFlag=%08lx HeapAlloc=%p (page offset %03llx) malloc=%p (page offset %03llx)\n",
            flags, p, (unsigned long long)((ULONG_PTR)p & 0xfff), m, (unsigned long long)((ULONG_PTR)m & 0xfff));
    fflush(stderr);
    free(m);
    HeapFree(GetProcessHeap(), 0, p);
    __try {
        p[4] = 0x41;
        m[4] = 0x41;
        fprintf(stderr, "child: write after free did NOT fault\n");
        return 1;
    } __except (GetExceptionCode() == EXCEPTION_ACCESS_VIOLATION ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
        fprintf(stderr, "child: write after free faulted\n");
        return 0;
    }
}

int wmain(int argc, wchar_t** argv)
{
    if (argc >= 2 && !wcscmp(argv[1], L"--child")) return Child();
    std::wstring cmd;
    bool test = argc >= 2 && !wcscmp(argv[1], L"--test");
    if (test) {
        wchar_t self[MAX_PATH];
        GetModuleFileNameW(nullptr, self, MAX_PATH);
        cmd = L"\"" + std::wstring(self) + L"\" --child";
    } else {
        // Everything after "--" is the child's command line, taken verbatim from ours.
        const wchar_t* line = GetCommandLineW();
        const wchar_t* sep = wcsstr(line, L" -- ");
        if (!sep) { fprintf(stderr, "usage: w7pheap [--test] -- <command line>\n"); return 2; }
        cmd = sep + 4;
    }
    STARTUPINFOW si = { sizeof si };
    PROCESS_INFORMATION pi = {};
    if (!CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, FALSE, CREATE_SUSPENDED, nullptr, nullptr, &si, &pi)) {
        fprintf(stderr, "CreateProcess failed: %lu\n", GetLastError());
        return 2;
    }
    PROCESS_BASIC_INFORMATION pbi = {};
    ULONG len = 0;
    NTSTATUS st = NtQueryInformationProcess(pi.hProcess, ProcessBasicInformation, &pbi, sizeof pbi, &len);
    DWORD flags = 0;
    SIZE_T n = 0;
    BYTE* at = (BYTE*)pbi.PebBaseAddress + PEB_NTGLOBALFLAG;
    if (st < 0 || !ReadProcessMemory(pi.hProcess, at, &flags, sizeof flags, &n)) {
        fprintf(stderr, "reading the PEB failed\n");
        TerminateProcess(pi.hProcess, 2);
        return 2;
    }
    DWORD set = flags | FLG_HEAP_PAGE_ALLOCS_;
    if (!WriteProcessMemory(pi.hProcess, at, &set, sizeof set, &n)) {
        fprintf(stderr, "writing the PEB failed: %lu\n", GetLastError());
        TerminateProcess(pi.hProcess, 2);
        return 2;
    }
    fprintf(stderr, "pid %lu NtGlobalFlag %08lx -> %08lx\n", pi.dwProcessId, flags, set);
    fflush(stderr);
    ResumeThread(pi.hThread);
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD code = 0;
    GetExitCodeProcess(pi.hProcess, &code);
    fprintf(stderr, "exit %08lx\n", code);
    return (int)code;
}
