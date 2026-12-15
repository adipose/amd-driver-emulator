// w7desk: run a program on a desktop of its own in this window station, wait for it and return its exit code.
//
//   w7desk [--desktop NAME] [--timeout SECONDS] [--dir DIR] -- program [arguments...]
//
// A fullscreen device's window, or the player's own fullscreen window, covers the monitor it is on. On a desktop
// other sessions share, that covers their work. On a desktop of its own, it covers nothing anyone sees. With the
// fake kernel nothing needs a real display, so nothing else changes, except that a window there never becomes the
// foreground window.
//
// The program inherits this process's environment. Exit code 0xE0000001 means w7desk itself failed, 0xE0000002 that
// the program was ended after the timeout.

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstdio>
#include <cwchar>
#include <string>

int wmain(int argc, wchar_t** argv)
{
    std::wstring desktop = L"w7desk-" + std::to_wstring(GetCurrentProcessId());
    DWORD timeout = 300;
    const wchar_t* dir = nullptr;
    int i = 1;
    for (; i < argc; i++) {
        if (!wcscmp(argv[i], L"--")) { i++; break; }
        if (!wcscmp(argv[i], L"--desktop") && i + 1 < argc) desktop = argv[++i];
        else if (!wcscmp(argv[i], L"--timeout") && i + 1 < argc) timeout = wcstoul(argv[++i], nullptr, 10);
        else if (!wcscmp(argv[i], L"--dir") && i + 1 < argc) dir = argv[++i];
        else break;
    }
    if (i >= argc) {
        fwprintf(stderr, L"usage: w7desk [--desktop NAME] [--timeout SECONDS] [--dir DIR] -- program [arguments...]\n");
        return 0xE0000001;
    }
    // The command line from the program on, quoted as it was given.
    std::wstring cmd;
    for (int k = i; k < argc; k++) {
        if (!cmd.empty()) cmd += L' ';
        bool quote = !*argv[k] || wcspbrk(argv[k], L" \t\"");
        if (!quote) { cmd += argv[k]; continue; }
        cmd += L'"';
        for (const wchar_t* p = argv[k]; *p; p++) {
            if (*p == L'"') cmd += L'\\';
            cmd += *p;
        }
        cmd += L'"';
    }

    HDESK desk = CreateDesktopW(desktop.c_str(), nullptr, nullptr, 0, GENERIC_ALL, nullptr);
    if (!desk) {
        fwprintf(stderr, L"w7desk: CreateDesktop %ls failed: %lu\n", desktop.c_str(), GetLastError());
        return 0xE0000001;
    }
    STARTUPINFOW si = {sizeof(si)};
    si.lpDesktop = desktop.data(); // no window station prefix: the desktop is in this process's own
    PROCESS_INFORMATION pi = {};
    if (!CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, FALSE, 0, nullptr, dir, &si, &pi)) {
        fwprintf(stderr, L"w7desk: CreateProcess failed: %lu: %ls\n", GetLastError(), cmd.c_str());
        CloseDesktop(desk);
        return 0xE0000001;
    }
    fwprintf(stderr, L"w7desk: pid %lu on desktop %ls\n", pi.dwProcessId, desktop.c_str());
    CloseHandle(pi.hThread);
    DWORD code = 0;
    if (WaitForSingleObject(pi.hProcess, timeout * 1000) != WAIT_OBJECT_0) {
        TerminateProcess(pi.hProcess, 0xE0000002);
        WaitForSingleObject(pi.hProcess, 10000);
        code = 0xE0000002;
    } else {
        GetExitCodeProcess(pi.hProcess, &code);
    }
    CloseHandle(pi.hProcess);
    CloseDesktop(desk);
    return (int)code;
}
