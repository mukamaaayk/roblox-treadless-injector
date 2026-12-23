#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <iostream>
#include <vector>
#include <string>
#include <cstring>
#include <filesystem>

#pragma comment(lib, "psapi.lib")

#pragma warning(push)
#pragma warning(disable: 6387)
#pragma warning(disable: 6031)

typedef NTSTATUS(NTAPI* pNtCreateSection)(
    PHANDLE SectionHandle, ACCESS_MASK DesiredAccess, PVOID ObjectAttributes,
    PLARGE_INTEGER MaximumSize, ULONG SectionPageProtection,
    ULONG AllocationAttributes, HANDLE FileHandle);

typedef NTSTATUS(NTAPI* pNtMapViewOfSection)(
    HANDLE SectionHandle, HANDLE ProcessHandle, PVOID* BaseAddress,
    ULONG_PTR ZeroBits, SIZE_T CommitSize, PLARGE_INTEGER SectionOffset,
    PSIZE_T ViewSize, ULONG InheritDisposition, ULONG AllocationType,
    ULONG Win32Protect);

typedef NTSTATUS(NTAPI* pNtUnmapViewOfSection)(HANDLE ProcessHandle, PVOID BaseAddress);

static DWORD GetProcId(const wchar_t* procName) {
    DWORD pid = 0;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            if (!_wcsicmp(pe.szExeFile, procName)) { pid = pe.th32ProcessID; break; }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return pid;
}

static std::string GetDllPathNextToExe(const std::string& dllName) {
    wchar_t exePath[MAX_PATH]{};
    GetModuleFileNameW(nullptr, exePath, MAX_PATH);
    std::filesystem::path p(exePath);
    return (p.parent_path() / dllName).string();
}

static SIZE_T PageAlign(SIZE_T size) {
    SYSTEM_INFO si{};
    GetSystemInfo(&si);
    SIZE_T page = si.dwPageSize;
    return (size + page - 1) & ~(page - 1);
}

static bool IsReadable(const void* p, size_t len) {
    if (!p || len == 0) return false;
    const BYTE* cur = (const BYTE*)p;
    const BYTE* end = cur + len;
    while (cur < end) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (!VirtualQuery(cur, &mbi, sizeof(mbi))) return false;
        if (mbi.State != MEM_COMMIT) return false;
        if (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) return false;
        const BYTE* regionEnd = (const BYTE*)mbi.BaseAddress + mbi.RegionSize;
        if (regionEnd <= cur) return false;
        cur = regionEnd;
    }
    return true;
}

static void* FindRemoteModuleBase(HANDLE hProc, const char* dllName) {
    HMODULE mods[1024]{};
    DWORD needed = 0;
    if (!EnumProcessModulesEx(hProc, mods, sizeof(mods), &needed, LIST_MODULES_ALL))
        return nullptr;
    DWORD count = needed / sizeof(HMODULE);
    if (count > 1024) count = 1024;

    for (DWORD i = 0; i < count; ++i) {
        char name[MAX_PATH]{};
        if (!GetModuleBaseNameA(hProc, mods[i], name, MAX_PATH)) continue;
        if (_stricmp(name, dllName) == 0)
            return (void*)mods[i];
    }
    return nullptr;
}

static void* RemoteLoadLibrary(HANDLE hProc, const char* dllPath) {
    SIZE_T len = strlen(dllPath) + 1;
    void* remotePath = VirtualAllocEx(hProc, nullptr, len,
        MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remotePath) return nullptr;
    if (!WriteProcessMemory(hProc, remotePath, dllPath, len, nullptr)) {
        VirtualFreeEx(hProc, remotePath, 0, MEM_RELEASE);
        return nullptr;
    }

    HMODULE hKernel = GetModuleHandleA("kernel32.dll");
    if (!hKernel) { VirtualFreeEx(hProc, remotePath, 0, MEM_RELEASE); return nullptr; }
    void* remoteKernel = FindRemoteModuleBase(hProc, "kernel32.dll");
    FARPROC localLoadLib = GetProcAddress(hKernel, "LoadLibraryA");
    if (!remoteKernel || !localLoadLib) {
        VirtualFreeEx(hProc, remotePath, 0, MEM_RELEASE);
        return nullptr;
    }
    ULONG_PTR rva = (ULONG_PTR)localLoadLib - (ULONG_PTR)hKernel;
    void* remoteLoadLib = (BYTE*)remoteKernel + rva;

    HANDLE hThread = CreateRemoteThread(hProc, nullptr, 0,
        (LPTHREAD_START_ROUTINE)remoteLoadLib, remotePath, 0, nullptr);
    if (!hThread) {
        VirtualFreeEx(hProc, remotePath, 0, MEM_RELEASE);
        return nullptr;
    }
    WaitForSingleObject(hThread, 10000);
    DWORD exitCode = 0;
    GetExitCodeThread(hThread, &exitCode);
    CloseHandle(hThread);
    VirtualFreeEx(hProc, remotePath, 0, MEM_RELEASE);

    return (void*)(uintptr_t)exitCode;
}

static void* RemoteAddressOfLocalFunc(void* localFunc, void* localModBase,
    void* remoteModBase) {
    ULONG_PTR rva = (ULONG_PTR)localFunc - (ULONG_PTR)localModBase;
    return (BYTE*)remoteModBase + rva;
}

static bool FixRelocationsAndImports(BYTE* imageBase,
    BYTE* originalBase,
    BYTE* targetBase,
    HANDLE hProc) {
    auto* dos = (IMAGE_DOS_HEADER*)imageBase;
    std::cout << "[*] FixReloc: localBase=0x" << std::hex << (uintptr_t)imageBase
        << " originalBase=0x" << (uintptr_t)originalBase
        << " targetBase=0x" << (uintptr_t)targetBase
        << " e_magic=0x" << dos->e_magic << "\n";
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;

    auto* nt = (IMAGE_NT_HEADERS*)(imageBase + dos->e_lfanew);
    std::cout << "[*] e_lfanew=0x" << std::hex << dos->e_lfanew
        << " nt.Signature=0x" << nt->Signature << "\n";
    if (nt->Signature != IMAGE_NT_SIGNATURE) return false;

    auto& dir = nt->OptionalHeader.DataDirectory;
    ULONG_PTR delta = (ULONG_PTR)(targetBase - originalBase);
    std::cout << "[*] Relocation delta = 0x" << std::hex << delta << "\n";

    DWORD relocRva = dir[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress;
    if (relocRva) {
        auto* reloc = (IMAGE_BASE_RELOCATION*)(imageBase + relocRva);
        int blocks = 0, entriesApplied = 0;
        while (reloc->SizeOfBlock) {
            DWORD count = (reloc->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);
            WORD* entries = (WORD*)(reloc + 1);
            for (DWORD i = 0; i < count; ++i) {
                WORD type = entries[i] >> 12;
                WORD off = entries[i] & 0x0FFF;
                BYTE* target = imageBase + reloc->VirtualAddress + off;
                if (type == IMAGE_REL_BASED_DIR64) { *(ULONG_PTR*)target += delta; ++entriesApplied; }
                else if (type == IMAGE_REL_BASED_HIGHLOW) { *(DWORD*)target += (DWORD)delta; ++entriesApplied; }
            }
            ++blocks;
            reloc = (IMAGE_BASE_RELOCATION*)((BYTE*)reloc + reloc->SizeOfBlock);
        }
        std::cout << "[*] Applied " << std::dec << entriesApplied
            << " relocations across " << blocks << " blocks\n";
    }

    DWORD importRva = dir[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
    if (!importRva) return true;

    auto* imp = (IMAGE_IMPORT_DESCRIPTOR*)(imageBase + importRva);
    int missing = 0;
    for (; imp->Name; ++imp) {
        const char* modName = (const char*)(imageBase + imp->Name);
        std::cout << "[*] Import module: " << modName << "\n";

        void* remoteModBase = FindRemoteModuleBase(hProc, modName);
        if (!remoteModBase) {
            std::cout << "[*]   not loaded in target — loading remotely...\n";
            remoteModBase = RemoteLoadLibrary(hProc, modName);
            if (!remoteModBase) {
                std::cout << "[-]   remote LoadLibraryA failed for '" << modName << "'\n";
                ++missing;
                continue;
            }
            std::cout << "[*]   remote base=0x" << std::hex << (uintptr_t)remoteModBase << "\n";
        }

        HMODULE hLocalMod = LoadLibraryA(modName);
        if (!hLocalMod) {
            std::cout << "[-]   local LoadLibraryA failed for '" << modName << "'\n";
            ++missing;
            continue;
        }

        auto* origThunk = (IMAGE_THUNK_DATA*)(imageBase + imp->OriginalFirstThunk);
        auto* iatThunk = (IMAGE_THUNK_DATA*)(imageBase + imp->FirstThunk);
        int resolved = 0, failed = 0;
        for (; origThunk->u1.AddressOfData; ++origThunk, ++iatThunk) {
            FARPROC localFn = nullptr;
            const char* fnName = "<ordinal>";
            if (IMAGE_SNAP_BY_ORDINAL(origThunk->u1.Ordinal)) {
                localFn = GetProcAddress(hLocalMod, (LPCSTR)IMAGE_ORDINAL(origThunk->u1.Ordinal));
            }
            else {
                auto* ibn = (IMAGE_IMPORT_BY_NAME*)(imageBase + origThunk->u1.AddressOfData);
                fnName = (const char*)ibn->Name;
                localFn = GetProcAddress(hLocalMod, fnName);
            }
            if (!localFn) {
                std::cout << "[-]   unresolved locally: " << modName << "!" << fnName << "\n";
                ++failed; ++missing;
                continue;
            }
            void* remoteFn = RemoteAddressOfLocalFunc((void*)localFn, (void*)hLocalMod, remoteModBase);
            iatThunk->u1.Function = (ULONG_PTR)remoteFn;
            ++resolved;
        }
        std::cout << "[*]   resolved=" << std::dec << resolved << " failed=" << failed << "\n";
    }
    if (missing) std::cout << "[-] " << std::dec << missing << " imports unresolved\n";
    return true;
}

//   0x00: push rcx
//   0x01: push rdx
//   0x02: push r8
//   0x04: push r9
//   0x06: push r10
//   0x08: push r11
//   0x0A: push rbp
//   0x0B: mov  rbp, rsp              ; 48 89 E5
//   0x0E: and  rsp, -16              ; 48 83 E4 F0
//   0x12: sub  rsp, 0x20             ; 48 83 EC 20  (shadow space)
//   0x16: mov  rax, markerAddr       ; 48 B8 <imm64>   imm @ 0x18
//   0x20: mov  byte [rax], 0xAA      ; C6 00 AA
//   0x23: mov  rcx, dllBase          ; 48 B9 <imm64>   imm @ 0x25
//   0x2D: mov  edx, 1                ; BA 01 00 00 00
//   0x32: xor  r8d, r8d              ; 45 31 C0
//   0x35: mov  rax, dllMain          ; 48 B8 <imm64>   imm @ 0x37
//   0x3F: call rax                   ; FF D0
//   0x41: mov  rsp, rbp              ; 48 89 EC
//   0x44: pop  rbp                   ; 5D
//   0x45: pop  r11                   ; 41 5B
//   0x47: pop  r10                   ; 41 5A
//   0x49: pop  r9                    ; 41 59
//   0x4B: pop  r8                    ; 41 58
//   0x4D: pop  rdx                   ; 5A
//   0x4E: pop  rcx                   ; 59
//   0x4F: mov  rax, originalRip      ; 48 B8 <imm64>   imm @ 0x51
//   0x59: jmp  rax                   ; FF E0
static std::vector<BYTE> BuildDllMainStub(void* remoteDllBase,
    void* localMappedImage,
    void* originalRip,
    void* markerAddr) {
    if (!remoteDllBase || !localMappedImage || !originalRip || !markerAddr) {
        std::cerr << "[!] BuildDllMainStub: null argument\n";
        return {};
    }

    if (!IsReadable(localMappedImage, sizeof(IMAGE_DOS_HEADER))) {
        std::cerr << "[!] BuildDllMainStub: local image not readable\n";
        return {};
    }
    auto* dos = (IMAGE_DOS_HEADER*)localMappedImage;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE ||
        dos->e_lfanew < (LONG)sizeof(IMAGE_DOS_HEADER) ||
        dos->e_lfanew > 0x1000 ||
        !IsReadable((BYTE*)localMappedImage + dos->e_lfanew, sizeof(IMAGE_NT_HEADERS))) {
        std::cerr << "[!] BuildDllMainStub: local image has no valid PE headers\n";
        return {};
    }
    auto* nt = (IMAGE_NT_HEADERS*)((BYTE*)localMappedImage + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) {
        std::cerr << "[!] BuildDllMainStub: bad PE signature in local image\n";
        return {};
    }

    void* dllMain = (BYTE*)remoteDllBase + nt->OptionalHeader.AddressOfEntryPoint;

    const BYTE tmpl[] = {
        0x51,                               // 0x00  push rcx
        0x52,                               // 0x01  push rdx
        0x41, 0x50,                         // 0x02  push r8
        0x41, 0x51,                         // 0x04  push r9
        0x41, 0x52,                         // 0x06  push r10
        0x41, 0x53,                         // 0x08  push r11
        0x55,                               // 0x0A  push rbp
        0x48, 0x89, 0xE5,                   // 0x0B  mov rbp, rsp
        0x48, 0x83, 0xE4, 0xF0,             // 0x0E  and rsp, -16
        0x48, 0x83, 0xEC, 0x20,             // 0x12  sub rsp, 0x20
        0x48, 0xB8, 0,0,0,0,0,0,0,0,        // 0x16  mov rax, markerAddr  (imm @ 0x18)
        0xC6, 0x00, 0xAA,                   // 0x20  mov byte [rax], 0xAA
        0x48, 0xB9, 0,0,0,0,0,0,0,0,        // 0x23  mov rcx, dllBase     (imm @ 0x25)
        0xBA, 0x01, 0x00, 0x00, 0x00,       // 0x2D  mov edx, 1
        0x45, 0x31, 0xC0,                   // 0x32  xor r8d, r8d
        0x48, 0xB8, 0,0,0,0,0,0,0,0,        // 0x35  mov rax, dllMain     (imm @ 0x37)
        0xFF, 0xD0,                         // 0x3F  call rax
        0x48, 0x89, 0xEC,                   // 0x41  mov rsp, rbp
        0x5D,                               // 0x44  pop rbp
        0x41, 0x5B,                         // 0x45  pop r11
        0x41, 0x5A,                         // 0x47  pop r10
        0x41, 0x59,                         // 0x49  pop r9
        0x41, 0x58,                         // 0x4B  pop r8
        0x5A,                               // 0x4D  pop rdx
        0x59,                               // 0x4E  pop rcx
        0x48, 0xB8, 0,0,0,0,0,0,0,0,        // 0x4F  mov rax, originalRip (imm @ 0x51)
        0xFF, 0xE0                          // 0x59  jmp rax
    };
    std::vector<BYTE> v(tmpl, tmpl + sizeof(tmpl));

    constexpr size_t OFF_MARKER = 0x18;
    constexpr size_t OFF_DLLBASE = 0x25;
    constexpr size_t OFF_DLLMAIN = 0x37;
    constexpr size_t OFF_ORIGRIP = 0x51;

    auto expect = [&](size_t off, BYTE b, const char* what) -> bool {
        if (v[off] != b) {
            std::cerr << "[!] Template mismatch at 0x" << std::hex << off
                << " (" << what << "): got 0x" << (int)v[off]
                << ", expected 0x" << (int)b << "\n";
            return false;
        }
        return true;
        };
    if (!expect(OFF_MARKER + 8, 0xC6, "after marker imm") ||
        !expect(OFF_DLLBASE + 8, 0xBA, "after dllBase imm") ||
        !expect(OFF_DLLMAIN + 8, 0xFF, "after dllMain imm") ||
        !expect(OFF_ORIGRIP + 8, 0xFF, "after origRip imm")) {
        return {};
    }

    memcpy(&v[OFF_MARKER], &markerAddr, sizeof(void*));
    memcpy(&v[OFF_DLLBASE], &remoteDllBase, sizeof(void*));
    memcpy(&v[OFF_DLLMAIN], &dllMain, sizeof(void*));
    memcpy(&v[OFF_ORIGRIP], &originalRip, sizeof(void*));

    std::cout << "[*] Stub: remoteBase=0x" << std::hex << (uintptr_t)remoteDllBase
        << " dllMain=0x" << (uintptr_t)dllMain
        << " originalRip=0x" << (uintptr_t)originalRip
        << " marker=0x" << (uintptr_t)markerAddr
        << " size=" << std::dec << v.size() << "\n";

    return v;
}

static bool InjectDll(HANDLE hProc, DWORD pid, const std::string& dllPath) {
    void* testAlloc = VirtualAllocEx(hProc, nullptr, 0x1000,
        MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!testAlloc) {
        std::cout << "[-] VirtualAllocEx test failed: " << GetLastError() << "\n";
        return false;
    }
    VirtualFreeEx(hProc, testAlloc, 0, MEM_RELEASE);
    std::cout << "[+] Handle can allocate in target (not protected)\n";

    HMODULE hLocalDll = LoadLibraryA(dllPath.c_str());
    if (!hLocalDll) { std::cout << "[-] LoadLibraryA failed: " << GetLastError() << "\n"; return false; }

    MODULEINFO mi{};
    if (!GetModuleInformation(GetCurrentProcess(), hLocalDll, &mi, sizeof(mi))) {
        std::cout << "[-] GetModuleInformation failed\n"; return false;
    }
    SIZE_T dllSize = mi.SizeOfImage;
    void* dllBase = mi.lpBaseOfDll;
    SIZE_T sectionSize = PageAlign(dllSize);
    std::cout << "[+] Local DLL base=0x" << std::hex << dllBase
        << " size=0x" << dllSize << " pageAligned=0x" << sectionSize << "\n";

    HMODULE hNtdll = GetModuleHandleA("ntdll.dll");
    if (!hNtdll) { std::cout << "[-] ntdll.dll not loaded\n"; return false; }
    auto NtCreateSection = (pNtCreateSection)GetProcAddress(hNtdll, "NtCreateSection");
    auto NtMapViewOfSection = (pNtMapViewOfSection)GetProcAddress(hNtdll, "NtMapViewOfSection");
    auto NtUnmapViewOfSection = (pNtUnmapViewOfSection)GetProcAddress(hNtdll, "NtUnmapViewOfSection");
    if (!NtCreateSection || !NtMapViewOfSection || !NtUnmapViewOfSection) {
        std::cout << "[-] Failed to resolve NT APIs\n"; return false;
    }

    LARGE_INTEGER maxSize{};
    maxSize.QuadPart = (LONGLONG)sectionSize;

    HANDLE hSection = nullptr;
    NTSTATUS status = NtCreateSection(&hSection, SECTION_ALL_ACCESS, nullptr, &maxSize,
        PAGE_EXECUTE_READWRITE, SEC_COMMIT, nullptr);
    std::cout << "[*] NtCreateSection -> 0x" << std::hex << status
        << " handle=0x" << (uintptr_t)hSection << "\n";
    if (status != 0 || !hSection) return false;

    void* localMap = nullptr;
    SIZE_T localViewSize = sectionSize;
    status = NtMapViewOfSection(hSection, GetCurrentProcess(), &localMap,
        0, 0, nullptr, &localViewSize, 2, 0, PAGE_READWRITE);
    std::cout << "[*] Local NtMapViewOfSection -> 0x" << std::hex << status
        << " base=0x" << (uintptr_t)localMap << " mappedSize=0x" << localViewSize << "\n";
    if (status != 0 || !localMap) { CloseHandle(hSection); return false; }

    memcpy(localMap, dllBase, dllSize);

    void* remoteMap = nullptr;
    SIZE_T remoteViewSize = sectionSize;
    status = NtMapViewOfSection(hSection, hProc, &remoteMap,
        0, 0, nullptr, &remoteViewSize, 2, 0, PAGE_EXECUTE_READWRITE);
    std::cout << "[*] Remote NtMapViewOfSection -> 0x" << std::hex << status
        << " base=0x" << (uintptr_t)remoteMap << " mappedSize=0x" << remoteViewSize << "\n";
    if (status != 0 || !remoteMap) {
        NtUnmapViewOfSection(GetCurrentProcess(), localMap);
        CloseHandle(hSection); return false;
    }

    if (!FixRelocationsAndImports((BYTE*)localMap, (BYTE*)dllBase,
        (BYTE*)remoteMap, hProc)) {
        std::cout << "[-] Relocation/import fixup failed\n"; return false;
    }

    SIZE_T written = 0;
    if (!WriteProcessMemory(hProc, remoteMap, localMap, dllSize, &written) ||
        written != dllSize) {
        std::cout << "[-] WriteProcessMemory image failed: " << GetLastError()
            << " (wrote " << written << "/" << dllSize << ")\n";
        return false;
    }
    std::cout << "[+] Wrote fixed image to target (" << std::dec << written << " bytes)\n";

    BYTE* markerAddr = (BYTE*)remoteMap + 0x200;
    std::cout << "[*] Marker address: 0x" << std::hex << (uintptr_t)markerAddr << "\n";

    HANDLE hSnapT = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (hSnapT == INVALID_HANDLE_VALUE) return false;

    THREADENTRY32 te{};
    te.dwSize = sizeof(te);
    bool ok = false;

    if (Thread32First(hSnapT, &te)) {
        do {
            if (te.th32OwnerProcessID != pid) continue;
            HANDLE hT = OpenThread(THREAD_ALL_ACCESS, FALSE, te.th32ThreadID);
            if (!hT) continue;
            if (SuspendThread(hT) == (DWORD)-1) { CloseHandle(hT); continue; }

            CONTEXT ctx{};
            ctx.ContextFlags = CONTEXT_FULL;
            if (GetThreadContext(hT, &ctx)) {
#ifdef _WIN64
                void* origRip = (void*)ctx.Rip;
#else
                void* origRip = (void*)ctx.Eip;
#endif
                auto stub = BuildDllMainStub(remoteMap, localMap, origRip, markerAddr);
                if (stub.empty()) {
                    std::cout << "[-] BuildDllMainStub returned empty\n";
                    ResumeThread(hT);
                    CloseHandle(hT);
                    continue;
                }
                void* stubAddr = VirtualAllocEx(
                    hProc, nullptr, stub.size(),
                    MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
                if (stubAddr && WriteProcessMemory(
                    hProc, stubAddr, stub.data(), stub.size(), nullptr)) {
#ifdef _WIN64
                    ctx.Rip = (DWORD64)stubAddr;
#else
                    ctx.Eip = (DWORD)stubAddr;
#endif
                    SetThreadContext(hT, &ctx);
                    ok = true;
                    std::cout << "[+] Thread " << te.th32ThreadID
                        << " hijacked -> stub 0x" << std::hex << stubAddr << "\n";
                }
                else {
                    std::cout << "[-] Stub alloc/write failed: " << GetLastError() << "\n";
                }
            }
            ResumeThread(hT);
            CloseHandle(hT);
            if (ok) break;
        } while (Thread32Next(hSnapT, &te));
    }
    CloseHandle(hSnapT);

    if (!ok) { std::cout << "[-] No thread hijacked\n"; return false; }

    Sleep(500);
    BYTE marker = 0;
    SIZE_T bytesRead = 0;
    if (ReadProcessMemory(hProc, markerAddr, &marker, 1, &bytesRead) && bytesRead == 1) {
        std::cout << "[*] Marker byte after hijack: 0x" << std::hex << (int)marker
            << (marker == 0xAA ? "  (stub executed)" : "  (stub did NOT execute)") << "\n";
    }
    else {
        std::cout << "[-] ReadProcessMemory marker failed: " << GetLastError() << "\n";
    }

    return true;
}

#pragma warning(pop)

int main() {
    const wchar_t* targetProc = L"RobloxPlayerBeta.exe";
    const std::string dllName = "module.dll";

    std::string dllPath = GetDllPathNextToExe(dllName);
    std::cout << "[+] DLL path: " << dllPath << "\n";
    if (!std::filesystem::exists(dllPath)) {
        std::cout << "[-] modulle.dll not found next to the injector.\n";
        system("pause"); return 1;
    }

    std::cout << "[+] Searching for Roblox...\n";
    DWORD pid = GetProcId(targetProc);
    if (pid == 0) { std::cout << "[-] Roblox not found!\n"; system("pause"); return 1; }
    std::cout << "[+] Target found (PID: " << pid << ")\n";

    HANDLE hProc = OpenProcess(
        PROCESS_VM_OPERATION | PROCESS_VM_READ | PROCESS_VM_WRITE |
        PROCESS_QUERY_INFORMATION | PROCESS_CREATE_THREAD | PROCESS_SUSPEND_RESUME,
        FALSE, pid);
    if (!hProc) {
        std::cout << "[-] OpenProcess failed: " << GetLastError() << "\n";
        system("pause"); return 1;
    }

    if (InjectDll(hProc, pid, dllPath))
        std::cout << "[+] Injection successful.\n";
    else
        std::cout << "[-] Injection failed.\n";

    CloseHandle(hProc);
    system("pause");
    return 0;
}
