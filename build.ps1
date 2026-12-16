# Builds build\harness.exe with the VS 2022 x64 toolchain.
param(
    [string]$Target = ""
)
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot

# The DDI headers are Microsoft's and are not committed, so a fresh checkout has none. Fetch them here rather
# than making every caller remember to: a clone of this repository should build with one command.
if (-not (Test-Path (Join-Path $root 'third_party\wdk-include\d3d10umddi.h'))) {
    & (Join-Path $root 'tools\Fetch-WdkHeaders.ps1')
}
$vs = & "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe" -version '[17.0,18.0)' -products * -latest -property installationPath
if (-not $vs) { throw 'Visual Studio 2022 not found' }
$out = Join-Path $root 'build'
New-Item -ItemType Directory -Force $out | Out-Null
$cl = "cl /nologo /std:c++20 /EHsc /W3 /Zi /Od /MD /I`"$root\third_party\wdk-include`" /Fo`"$out\\`" /Fd`"$out\\`" /Fe`"$out\harness.exe`" `"$root\src\harness.cpp`" /link /DEBUG gdi32.lib"
$cl9 = "cl /nologo /std:c++20 /EHsc /W3 /Zi /Od /MD /I`"$root\third_party\wdk-include`" /Fo`"$out\e_`" /Fd`"$out\e_`" /Fe`"$out\legacy9.exe`" `"$root\src\amd\legacy9.cpp`" /link /DEBUG gdi32.lib shell32.lib"
# Same probe as a DLL, for running inside another process (see tools\inject.ps1). Static CRT: the DLL has to load
# in a host that knows nothing about it, so it must not depend on the redistributable runtime being findable there.
$cl9dll = "cl /nologo /std:c++20 /EHsc /W3 /Zi /Od /MT /LD /DLEGACY9_DLL /I`"$root\third_party\wdk-include`" /Fo`"$out\d_`" /Fd`"$out\d_`" /Fe`"$out\legacy9hook.dll`" `"$root\src\amd\legacy9.cpp`" /link /DEBUG gdi32.lib shell32.lib"
$clinj = "cl /nologo /std:c++20 /EHsc /W3 /Zi /Od /MT /Fo`"$out\i_`" /Fd`"$out\i_`" /Fe`"$out\inject.exe`" `"$root\src\inject.cpp`" /link /DEBUG"
# The probe as a proxy d3d9.dll: the same fake runtime, but the D3D9 COM entry points of whatever exe it
# sits beside drive the legacy driver directly. Static CRT for the same reason as legacy9hook.dll.
$cl9shim = "cl /nologo /std:c++20 /EHsc /W3 /Zi /Od /MT /LD /guard:cf- /DD3D9SHIM_DLL /I`"$root\third_party\wdk-include`" /Fo`"$out\s_`" /Fd`"$out\s_`" /Fe`"$out\d3d9.dll`" `"$root\src\amd\d3d9shim.cpp`" /link /DEBUG /MAP:`"$out\d3d9.map`" /DEF:`"$root\src\amd\d3d9shim.def`" user32.lib gdi32.lib shell32.lib dxguid.lib version.lib"
$clth = "cl /nologo /std:c++20 /EHsc /W3 /Zi /Od /MD /Fo`"$out\th_`" /Fd`"$out\th_`" /Fe`"$out\test-host.exe`" `"$root\src\test-host\main.cpp`" /link /DEBUG user32.lib d3d9.lib"
# win7rt: Windows 7's own d3d9.dll (drivers\d3d9w7.dll) over a faked kernel. See src\win7rt\README.md.
if ($Target -eq 'win7rt') {
    $w7 = Join-Path $root 'src\win7rt'
    $inc = "/I`"$root\third_party\wdk-include`""
    $clp = "cl /nologo /std:c++20 /EHsc /W3 /Zi /Od /MT /Fo`"$out\w7p_`" /Fd`"$out\w7p_`" /Fe`"$out\w7probe.exe`" `"$w7\w7probe.cpp`" /link /DEBUG user32.lib psapi.lib"
    # The null user-mode driver: a DLL exporting OpenAdapter, loaded by the Win7 runtime by the name the fake
    # kernel reports.
    $clu = "cl /nologo /std:c++20 /EHsc /W3 /Zi /Od /MT /LD $inc /Fo`"$out\nu_`" /Fd`"$out\nu_`" /Fe`"$out\nullumd.dll`" `"$w7\nullumd.cpp`" /link /DEBUG /EXPORT:OpenAdapter user32.lib"
    # The host: loads the Win7 runtime, hooks its kernel thunks to the fake kernel, runs a device lifecycle.
    $clh = "cl /nologo /std:c++20 /EHsc /W3 /Zi /Od /MT $inc /Fo`"$out\w7h\\`" /Fd`"$out\w7h\\`" /Fe`"$out\w7host.exe`" `"$w7\w7host.cpp`" `"$w7\kmtfake.cpp`" `"$w7\guardheap.cpp`" /link /DEBUG user32.lib gdi32.lib psapi.lib ole32.lib"
    # The proxy d3d9.dll for a real application: build\w7shim\ holds it with d3d9w7.dll and nullumd.dll beside it,
    # ready to copy next to the exe.
    $cls = "cl /nologo /std:c++20 /EHsc /W3 /Zi /Od /MT /LD $inc /Fo`"$out\w7s\\`" /Fd`"$out\w7s\\`" /Fe`"$out\w7shim\d3d9.dll`" `"$w7\w7shim.cpp`" `"$w7\kmtfake.cpp`" `"$w7\guardheap.cpp`" /link /DEBUG /DEF:`"$w7\w7shim.def`" user32.lib gdi32.lib psapi.lib"
    # Runs a program on a desktop of its own, for fullscreen runs that would otherwise cover the shared desktop.
    $cld = "cl /nologo /std:c++20 /EHsc /W3 /Zi /Od /MT /Fo`"$out\w7d_`" /Fd`"$out\w7d_`" /Fe`"$out\w7desk.exe`" `"$w7\w7desk.cpp`" /link /DEBUG user32.lib"
    # Runs a program with page heap on through its PEB, without IFEO (no administrator rights needed).
    $clph = "cl /nologo /std:c++20 /EHsc /W3 /Zi /Od /MT /Fo`"$out\w7ph_`" /Fd`"$out\w7ph_`" /Fe`"$out\w7pheap.exe`" `"$w7\w7pheap.cpp`" /link /DEBUG"
    # Drives a play, pause, close session natively, for a Windows 7 guest whose PowerShell 2 cannot run the runner.
    $clr = "cl /nologo /std:c++20 /EHsc /W3 /Zi /Od /MT /Fo`"$out\w7r_`" /Fd`"$out\w7r_`" /Fe`"$out\w7run.exe`" `"$w7\w7run.cpp`" /link /DEBUG"
    foreach ($d in 'w7h', 'w7s', 'w7shim') { if (-not (Test-Path "$out\$d")) { New-Item -ItemType Directory "$out\$d" | Out-Null } }
    cmd /c "`"$vs\VC\Auxiliary\Build\vcvars64.bat`" >nul && $clp && $clu && $clh && $cls && $cld && $clph && $clr"
    if ($LASTEXITCODE) { throw "build failed ($LASTEXITCODE)" }
    Copy-Item "$out\nullumd.dll" "$out\w7shim\" -Force
    Copy-Item "$root\drivers\d3d9w7.dll" "$out\w7shim\" -Force
    return
}
if ($Target -eq 'test-host') {
    cmd /c "`"$vs\VC\Auxiliary\Build\vcvars64.bat`" >nul && $clth"
    if ($LASTEXITCODE) { throw "build failed ($LASTEXITCODE)" }
    return
}
if ($Target -eq "d3d9shim") {
    cmd /c "`"$vs\VC\Auxiliary\Build\vcvars64.bat`" >nul && $cl9shim"
    if ($LASTEXITCODE) { throw "build failed ($LASTEXITCODE)" }
    # The proxy has to sit beside the exe whose d3d9.dll it replaces: the quarantine player.
    cmd /c copy /y """$(Join-Path $out 'd3d9.dll')""" 'C:\dev\mpc-hc\bin\mpc-hc_x64_Debug\d3d9.dll'
    Write-Host "copied d3d9.dll -> C:\dev\mpc-hc\bin\mpc-hc_x64_Debug\d3d9.dll"
    return
}
if ($Target -eq 'legacy9') {
    cmd /c "`"$vs\VC\Auxiliary\Build\vcvars64.bat`" >nul && $cl9 && $cl9dll"
} else {
    cmd /c "`"$vs\VC\Auxiliary\Build\vcvars64.bat`" >nul && $cl && $cl9 && $cl9dll && $clinj"
}
if ($LASTEXITCODE) { throw "build failed ($LASTEXITCODE)" }
