# File Inspector

This utility is for educational purposes to learn more about the different file formats in the
registry. It is implemented in a cross-platform way to be able to parse, for example, a Windows
format like Portable Executable on Linux or a Linux format like ELF on Windows.

## Registry of File Formats

- [Executable and Linkable Format (ELF)](./docs/elf.md)
- [Portable Executable (PE) Format](./docs/portable_executable.md)

## Prerequisites

### Linux (GCC)
```shell
sudo apt install build-essential cmake          # Debian / Ubuntu
sudo dnf install gcc cmake                      # Fedora
sudo pacman -S gcc cmake                        # Arch
```

### macOS (Clang)
```shell
xcode-select --install                          # installs clang and make
brew install cmake
```

### Windows (MSVC)
1. Install [Visual Studio 2022](https://visualstudio.microsoft.com/) with the **Desktop development with C++** workload
2. Install [CMake](https://cmake.org/download/) (or use the one bundled with Visual Studio)
3. Run all commands from the **Developer Command Prompt for VS 2022**

---

## Build

```shell
# Linux / macOS configure
cmake -S . -B build/debug   -DCMAKE_BUILD_TYPE=Debug
cmake -S . -B build/release -DCMAKE_BUILD_TYPE=Release

# Linux / macOS build
cmake --build build/debug
cmake --build build/release

# Windows (MSVC) configure
cmake -S . -B build -G "Visual Studio 18 2026"

# Windows (MSVC) build
cmake --build build --config Debug
cmake --build build --config Release
```

> **Note:** MSVC uses a multi-config generator so both Debug and Release share one build
> directory. The output binaries land in `build\Debug\` and `build\Release\` respectively.

---

## Run
```shell
# Linux / macOS (debug)
./build/debug/fileinspect <file>

# Linux / macOS (release)
./build/release/fileinspect <file>

# Windows (debug)
.\build\Debug\fileinspect.exe <file>

# Windows (release)
.\build\Release\fileinspect.exe <file>
```

---

