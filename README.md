# IDMPatch

Internet Download Manager licensing-state patcher.

## Description

Patches `IDMan.exe` to remove the 15/30-day trial expiry and register the software.
Applies three patches derived from static analysis of IDM v6.43b19:

- **Patch A**: Replaces the trial-length computation instruction pair at `sub_44D0A0`
  (`and eax,0Fh / add eax,0Fh`) with `mov eax,7FFFFFFFh / nop`, so the countdown
  can never reach the expiry threshold.

- **Patch B**: Sets the registered flag `dword_7F7D24` from 1 (trial) to 0 (registered)
  in the `.data` section.

- **Patch C**: Sets the trial length initialiser `dword_7F7D28` from 30 to `0x7FFFFFFF`,
  acting as belt-and-braces protection before Patch A runs.

The single anchor is a byte signature that occurs exactly once in the image; the
addresses of both globals are read out of the `mov [abs32], eax` operand that
follows it. A rebuild that moves the code still patches correctly as long as the
signature survives.

## Building

### Prerequisites

- Windows (tested on Windows 10/11)
- MinGW-w64 g++ or MSVC 
* [gcc-g++ Download link](https://sourceforge.net/projects/gcc-win64/)
- C++17 or later

`IDMPatch.rc` embeds `IDMPatch.manifest`, which requests administrator rights.
Build without it and the tool runs unelevated and cannot write into
`Program Files`.

### Using build.bat (MinGW-w64, no CMake needed)

```bat
build.bat
build.bat debug
```

Assumes g++ and windres in `C:\gcc\bin`; edit `GCC` at the top of the script
otherwise. Links the C++ runtime statically, so the exe has no MinGW DLL
dependencies.

### Using MSVC

```bat
rc /fo IDMPatch.res IDMPatch.rc
cl /std:c++17 /EHsc /O2 /W4 /permissive- IDMPatch.cpp IDMPatch.res advapi32.lib /MANIFEST:NO
```

### Using CMake

```bash
cmake -S . -B build -G "MinGW Makefiles"
cmake --build build

cmake -S . -B build -G Ninja
cmake --build build

```

CMake needs a generator that maps to a real build tool: `MinGW Makefiles`
requires `mingw32-make`, `Ninja` requires `ninja`. With MSVC installed, the
default Visual Studio generator works as-is. A bare `cmake ..` with no
generator and no `nmake` on PATH fails with
`CMAKE_CXX_COMPILER not set, after EnableLanguage`.

## Usage

```
IDMPatch status                show patch and trial state
IDMPatch apply                 patch the binary (backup kept)
IDMPatch apply --no-reg        patch A+C only, keep trial branding
IDMPatch apply --force         overwrite an existing backup
IDMPatch restore               restore from .idmbak
IDMPatch reset-trial           clear trial counters in all locations
IDMPatch unregister            clear name/email/serial values
IDMPatch --help                show this message
```

### Command reference

| Command | Description |
|---|---|
| `status` | Show current patch state and registry values |
| `apply` | Apply all three patches (A, B, C) with backup |
| `apply --no-reg` | Patches A and C only; trial branding preserved |
| `apply --force` | Overwrite existing `.idmbak` backup |
| `restore` | Restore the original `IDMan.exe` from backup |
| `reset-trial` | Clear trial counters in the registry |
| `unregister` | Clear name, email, and serial registry values |

## License

This project is provided as-is for educational purposes. Use only on software
you own or have permission to modify.
