// kmtfake: the kernel side of a display adapter, faked in user mode underneath one module's D3DKMT* imports.
#pragma once
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

// Redirect `target`'s GDI32 D3DKMT* imports (and the ones it looks up with GetProcAddress) to the fake kernel,
// point its renamed USER32!SfmDxGetSwapChainStats slot (GetSysColor, see tools\patch-w7-import.py) at a stub, and
// report `umdPath` as the adapter's D3D9 user-mode driver. Returns the number of import slots changed.
int KmtInstall(HMODULE target, const wchar_t* umdPath);

// The stand-in for Windows 7's DWM (w7host --dwm NAME, with W7RT_DWM=NAME): serve shared redirection surfaces made on
// `dev` to every process on the fake kernel whose W7RT_DWM names the same stand-in. Does not return while serving.
struct IDirect3DDevice9Ex;
int KmtDwmServe(IDirect3DDevice9Ex* dev);
