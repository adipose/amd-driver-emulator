// w7log.h: one log shared by the host, the fake kernel and the null driver, which may live in different modules.
// Each line is appended with its own open, so lines from any module interleave in order and the file can be read
// while the process is still running. The path comes from W7RT_LOG; without it, lines go to stdout.
#pragma once
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstdarg>
#include <cstdio>

static inline void W7Log(const char* fmt, ...)
{
    char line[2048];
    int n = sprintf_s(line, "[%5lu %6lu] ", GetCurrentThreadId(), GetTickCount() % 1000000);
    va_list ap;
    va_start(ap, fmt);
    int m = vsnprintf(line + n, sizeof(line) - n - 2, fmt, ap);
    va_end(ap);
    if (m < 0) m = 0;
    n += (m < (int)sizeof(line) - n - 2) ? m : (int)sizeof(line) - n - 3;
    line[n++] = '\n';
    line[n] = 0;
    char path[MAX_PATH];
    DWORD got = GetEnvironmentVariableA("W7RT_LOG", path, MAX_PATH);
    if (got && got < MAX_PATH) {
        HANDLE f = CreateFileA(path, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_ALWAYS,
                               FILE_ATTRIBUTE_NORMAL, nullptr);
        if (f != INVALID_HANDLE_VALUE) {
            DWORD w;
            WriteFile(f, line, (DWORD)n, &w, nullptr);
            CloseHandle(f);
            return;
        }
    }
    fputs(line, stdout);
    fflush(stdout);
}
