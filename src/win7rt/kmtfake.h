// kmtfake: the kernel side of a display adapter, faked in user mode underneath one module's D3DKMT* imports.
#pragma once
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

// Redirect `target`'s GDI32 D3DKMT* imports (and the ones it looks up with GetProcAddress) to the fake kernel,
// point its renamed USER32!SfmDxGetSwapChainStats slot (GetSysColor, see tools\patch-w7-import.py) at a stub, and
// report `umdPath` as the adapter's D3D9 user-mode driver. Returns the number of import slots changed.
int KmtInstall(HMODULE target, const wchar_t* umdPath);
