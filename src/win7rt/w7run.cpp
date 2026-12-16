// Drives one MPC-HC session the way the #4257 users did: play, pause, close. Native so it runs on a Windows 7 guest,
// whose PowerShell 2 cannot run the host's runner.
//
//   w7run.exe [--pageheap] [--play S] [--pause S] [--wait S] -- <player command line>
//
// --pageheap starts the player with FLG_HEAP_PAGE_ALLOCS in its PEB, as w7pheap does. The player's main window is
// looked for on this thread's desktop, so under w7desk this runs on the player's desktop. Prints what it saw on
// stdout and returns the player's exit code (0xDEAD on a hang, 2 on a usage or start failure).
#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include <string>

#pragma comment(lib, "ntdll.lib")
#pragma comment(lib, "user32.lib")

static DWORD g_pid;
static HWND g_frame;

static BOOL CALLBACK FindFrame(HWND h, LPARAM)
{
    DWORD pid = 0;
    GetWindowThreadProcessId(h, &pid);
    wchar_t cls[64];
    if (pid == g_pid && IsWindowVisible(h) && GetClassNameW(h, cls, 64) && !wcscmp(cls, L"MediaPlayerClassicW")) {
        g_frame = h;
        return FALSE;
    }
    return TRUE;
}

static BOOL CALLBACK ListOthers(HWND h, LPARAM)
{
    DWORD pid = 0;
    GetWindowThreadProcessId(h, &pid);
    wchar_t cls[128], title[256];
    if (pid == g_pid && IsWindowVisible(h) && h != g_frame) {
        GetClassNameW(h, cls, 128);
        GetWindowTextW(h, title, 256);
        printf("window=%ls '%ls'\n", cls, title);
    }
    return TRUE;
}

int wmain(int argc, wchar_t** argv)
{
    bool pageHeap = false;
    int play = 18, pause = 8, wait = 60;
    for (int i = 1; i < argc && wcscmp(argv[i], L"--"); i++) {
        if (!wcscmp(argv[i], L"--pageheap")) pageHeap = true;
        else if (!wcscmp(argv[i], L"--play") && i + 1 < argc) play = _wtoi(argv[++i]);
        else if (!wcscmp(argv[i], L"--pause") && i + 1 < argc) pause = _wtoi(argv[++i]);
        else if (!wcscmp(argv[i], L"--wait") && i + 1 < argc) wait = _wtoi(argv[++i]);
    }
    const wchar_t* sep = wcsstr(GetCommandLineW(), L" -- ");
    if (!sep) { fprintf(stderr, "usage: w7run [--pageheap] [--play S] [--pause S] [--wait S] -- <command line>\n"); return 2; }
    std::wstring cmd = sep + 4;
    STARTUPINFOW si = { sizeof si };
    PROCESS_INFORMATION pi = {};
    if (!CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, FALSE, CREATE_SUSPENDED, nullptr, nullptr, &si, &pi)) {
        printf("CreateProcess failed: %lu\n", GetLastError());
        return 2;
    }
    if (pageHeap) {
        PROCESS_BASIC_INFORMATION pbi = {};
        ULONG len = 0;
        DWORD flags = 0;
        SIZE_T n = 0;
        BYTE* at = nullptr;
        if (NtQueryInformationProcess(pi.hProcess, ProcessBasicInformation, &pbi, sizeof pbi, &len) >= 0) {
            at = (BYTE*)pbi.PebBaseAddress + 0xBC;   // NtGlobalFlag, x64
        }
        if (!at || !ReadProcessMemory(pi.hProcess, at, &flags, sizeof flags, &n)) {
            printf("reading the PEB failed\n");
            TerminateProcess(pi.hProcess, 2);
            return 2;
        }
        flags |= 0x02000000;   // FLG_HEAP_PAGE_ALLOCS
        WriteProcessMemory(pi.hProcess, at, &flags, sizeof flags, &n);
        printf("pageheap NtGlobalFlag=%08lx\n", flags);
    }
    g_pid = pi.dwProcessId;
    printf("pid=%lu\n", g_pid);
    fflush(stdout);
    ResumeThread(pi.hThread);
    for (int i = 0; i < 120 && !g_frame; i++) {
        if (WaitForSingleObject(pi.hProcess, 500) == WAIT_OBJECT_0) break;
        EnumWindows(FindFrame, 0);
    }
    printf("frameFound=%s\n", g_frame ? "True" : "False");
    if (g_frame) {
        if (WaitForSingleObject(pi.hProcess, play * 1000) == WAIT_TIMEOUT) {
            EnumWindows(ListOthers, 0);
            PostMessageW(g_frame, WM_COMMAND, 888, 0);   // ID_PLAY_PAUSE
            if (WaitForSingleObject(pi.hProcess, pause * 1000) == WAIT_TIMEOUT)
                PostMessageW(g_frame, WM_SYSCOMMAND, SC_CLOSE, 0);
        }
    }
    DWORD code = 0xDEAD;
    if (WaitForSingleObject(pi.hProcess, wait * 1000) == WAIT_OBJECT_0) {
        GetExitCodeProcess(pi.hProcess, &code);
        printf("exitCode=%ld (%08lx)\n", (long)code, code);
    } else {
        printf("exitCode=hung\n");
        TerminateProcess(pi.hProcess, 0xDEAD);
    }
    fflush(stdout);
    return (int)code;
}
