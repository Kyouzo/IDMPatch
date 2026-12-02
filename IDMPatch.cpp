#define _CRT_SECURE_NO_WARNINGS

#include "IDMPatch.h"

#include <windows.h>
#include <tlhelp32.h>

#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <string>
#include <vector>

#if defined(_MSC_VER)
#pragma comment(lib, "advapi32.lib")
#define IDM_VSNPRINTF _vsnwprintf
#define IDM_SNPRINTF _snwprintf
#else
#define IDM_VSNPRINTF vswprintf
#define IDM_SNPRINTF swprintf
#endif

// ---------------------------------------------------------------------------
// output
//
// Everything is emitted as UTF-8 so a redirected pipe and the console both
// agree, and so a box without a full wide-stdio shim still prints.
// ---------------------------------------------------------------------------

namespace
{

    void EmitUtf8(const wchar_t *s, FILE *f)
    {
        const int need = WideCharToMultiByte(CP_UTF8, 0, s, -1, nullptr, 0, nullptr, nullptr);
        if (need <= 1)
            return;
        std::vector<char> buf(static_cast<size_t>(need));
        if (WideCharToMultiByte(CP_UTF8, 0, s, -1, buf.data(), need, nullptr, nullptr) <= 0)
            return;
        std::fputs(buf.data(), f);
        std::fflush(f);
    }

    void EmitV(FILE *f, const wchar_t *fmt, va_list ap)
    {
        wchar_t buf[8192];
        const int n = IDM_VSNPRINTF(buf, 8192, fmt, ap);
        if (n < 0)
            return;
        EmitUtf8(buf, f);
    }

    void Out(const wchar_t *fmt, ...)
    {
        va_list ap;
        va_start(ap, fmt);
        EmitV(stdout, fmt, ap);
        va_end(ap);
    }

    void Err(const wchar_t *fmt, ...)
    {
        va_list ap;
        va_start(ap, fmt);
        EmitV(stderr, fmt, ap);
        va_end(ap);
    }

    // A hit is only accepted when the global it points at holds a value this
    // program expects. That is what makes a four-byte head unambiguous.
    bool TrialLenInitPlausible(uint32_t v)
    {
        return v == IDMPatch::kTrialLenPatched || v == IDMPatch::kTrialLenPristine || v == 0x0Fu;
    }

} // namespace

// ---------------------------------------------------------------------------
// PE32 reader
// ---------------------------------------------------------------------------

bool IDMPatch::ParsePe32(const std::vector<uint8_t> &b, PeInfo &pe)
{
    pe = PeInfo();
    if (b.size() < 0x40 || b[0] != 'M' || b[1] != 'Z')
        return false;

    uint32_t eLfanew = 0;
    std::memcpy(&eLfanew, b.data() + 0x3C, 4);
    if (eLfanew + 0x18 > b.size())
        return false;
    if (std::memcmp(b.data() + eLfanew, "PE\0\0", 4) != 0)
        return false;

    const size_t coff = static_cast<size_t>(eLfanew) + 4; // PE signature is 4 bytes
    uint16_t nSec = 0;
    uint16_t optSize = 0;
    std::memcpy(&pe.machine, b.data() + coff, 2);
    std::memcpy(&nSec, b.data() + coff + 2, 2);
    std::memcpy(&optSize, b.data() + coff + 16, 2);

    const size_t opt = coff + 20;
    if (opt + 32 > b.size())
        return false;

    uint16_t magic = 0;
    std::memcpy(&magic, b.data() + opt, 2);
    if (magic != 0x10B) // PE32 only; the target is 32-bit
        return false;

    std::memcpy(&pe.imageBase, b.data() + opt + 28, 4);

    // Trust SizeOfOptionalHeader from the file; fall back to the PE32 norm.
    const size_t secTable = opt + (optSize >= 224 ? optSize : 224);
    if (secTable + static_cast<size_t>(nSec) * 40 > b.size())
        return false;

    for (uint16_t i = 0; i < nSec; ++i)
    {
        const size_t s = secTable + static_cast<size_t>(i) * 40;
        uint32_t va = 0, rawSize = 0, rawPtr = 0;
        std::memcpy(&va, b.data() + s + 12, 4);
        std::memcpy(&rawSize, b.data() + s + 16, 4);
        std::memcpy(&rawPtr, b.data() + s + 20, 4);
        if (rawSize == 0)
            continue;
        // Section VirtualAddress is an RVA. The moffs32 operand in the anchor
        // is a full virtual address, so lift each section to absolute.
        const uint32_t absVa = pe.imageBase + va;
        pe.sections.push_back({ absVa, rawSize,
            static_cast<int64_t>(rawPtr) - static_cast<int64_t>(absVa) });
    }
    pe.ok = true;
    return true;
}

bool IDMPatch::VaToFileOffset(const PeInfo &pe, uint32_t va, size_t &out)
{
    for (const auto &s : pe.sections)
    {
        if (va < s.absVa || va >= s.absVa + s.span)
            continue;
        const int64_t off = static_cast<int64_t>(va) + s.delta;
        if (off < 0)
            continue;
        out = static_cast<size_t>(off);
        return true;
    }
    return false;
}

// ---------------------------------------------------------------------------
// signature scan
// ---------------------------------------------------------------------------

IDMPatch::AnchorHit IDMPatch::FindAnchor(const std::vector<uint8_t> &b, const PeInfo &pe)
{
    AnchorHit hit;

    // Start at the first section that maps to a file offset so a stray copy of
    // the byte pattern in the header cannot win.
    size_t begin = 0;
    if (!pe.sections.empty())
    {
        size_t s0 = 0;
        if (VaToFileOffset(pe, pe.sections.front().absVa, s0))
            begin = s0;
    }

    // head(4) + tail(6) + opcode(1) + operand(4) = 15 bytes minimum
    constexpr size_t kNeed = 15;
    if (b.size() < begin + kNeed)
        return hit;

    const size_t last = b.size() - kNeed;

    for (size_t i = begin; i <= last; ++i)
    {
        if (b[i] != kAnchorHead[0])
            continue;
        if (std::memcmp(b.data() + i, kAnchorHead, sizeof(kAnchorHead)) != 0)
            continue;
        if (b[i + 10] != kMoffs32)
            continue;

        const uint8_t *tail = b.data() + i + 4;
        bool patched = false;
        if (std::memcmp(tail, kTrialLenNew, sizeof(kTrialLenNew)) == 0)
            patched = true;
        else if (std::memcmp(tail, kTrialLenOld, sizeof(kTrialLenOld)) != 0)
            continue;

        uint32_t operand = 0;
        std::memcpy(&operand, b.data() + i + 11, 4);
        if (operand < pe.imageBase)
            continue;

        size_t off = 0;
        if (!VaToFileOffset(pe, operand, off))
            continue;
        if (off + 4 > b.size())
            continue;

        uint32_t init = 0;
        std::memcpy(&init, b.data() + off, 4);
        if (!TrialLenInitPlausible(init))
            continue;

        if (hit.found)
        {
            ++hit.ambiguous;
            continue;
        }
        hit.found = true;
        hit.offset = i;
        hit.patched = patched;
        hit.trialVa = operand;
    }
    return hit;
}

// ---------------------------------------------------------------------------
// file helpers
// ---------------------------------------------------------------------------

bool IDMPatch::ReadWholeFile(const std::wstring &path, std::vector<uint8_t> &out)
{
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE)
        return false;

    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart <= 0 || sz.QuadPart > (256LL << 20))
    {
        CloseHandle(h);
        return false;
    }
    out.resize(static_cast<size_t>(sz.QuadPart));

    DWORD got = 0;
    const bool ok = ReadFile(h, out.data(), static_cast<DWORD>(out.size()), &got, nullptr) != 0 &&
                    got == out.size();
    CloseHandle(h);
    if (!ok)
        out.clear();
    return ok;
}

bool IDMPatch::WriteWholeFile(const std::wstring &path, const std::vector<uint8_t> &data)
{
    const std::wstring tmp = path + L".tmp";

    HANDLE h = CreateFileW(tmp.c_str(), GENERIC_WRITE, 0, nullptr,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE)
        return false;

    DWORD wrote = 0;
    const bool ok = WriteFile(h, data.data(), static_cast<DWORD>(data.size()), &wrote, nullptr) != 0 &&
                    wrote == data.size();
    FlushFileBuffers(h);
    CloseHandle(h);

    if (!ok)
    {
        DeleteFileW(tmp.c_str());
        return false;
    }
    if (!MoveFileExW(tmp.c_str(), path.c_str(),
                     MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
    {
        DeleteFileW(tmp.c_str());
        return false;
    }
    return true;
}

bool IDMPatch::FileExists(const std::wstring &p)
{
    return GetFileAttributesW(p.c_str()) != INVALID_FILE_ATTRIBUTES;
}

// ---------------------------------------------------------------------------
// registry helpers
// ---------------------------------------------------------------------------

std::wstring IDMPatch::RegReadString(HKEY root, const wchar_t *sub, const wchar_t *name, REGSAM extra)
{
    std::wstring out;
    HKEY k = nullptr;
    if (RegOpenKeyExW(root, sub, 0, KEY_QUERY_VALUE | extra, &k) != ERROR_SUCCESS)
        return out;

    DWORD type = 0, cb = 0;
    if (RegQueryValueExW(k, name, nullptr, &type, nullptr, &cb) == ERROR_SUCCESS &&
        (type == REG_SZ || type == REG_EXPAND_SZ) && cb > sizeof(wchar_t))
    {
        std::vector<wchar_t> buf(cb / sizeof(wchar_t) + 1, 0);
        DWORD cb2 = static_cast<DWORD>(buf.size() * sizeof(wchar_t));
        if (RegQueryValueExW(k, name, nullptr, &type,
                             reinterpret_cast<LPBYTE>(buf.data()), &cb2) == ERROR_SUCCESS)
            out.assign(buf.data());
    }
    RegCloseKey(k);
    return out;
}

// Path of IDMan.exe: registry first, then the two stock locations.
std::wstring IDMPatch::ResolveTarget(const std::wstring &override)
{
    if (!override.empty())
        return override;

    std::wstring p = RegReadString(HKEY_CURRENT_USER, L"Software\\DownloadManager",
                                   L"ExePath", KEY_WOW64_32KEY);
    if (!p.empty() && FileExists(p))
        return p;

    const wchar_t *roots[] = {
        L"C:\\Program Files (x86)\\Internet Download Manager\\IDMan.exe",
        L"C:\\Program Files\\Internet Download Manager\\IDMan.exe",
    };
    for (const wchar_t *r : roots)
    {
        if (FileExists(r))
            return r;
    }
    return std::wstring();
}

bool IDMPatch::DeleteValue(HKEY root, const std::wstring &sub, const wchar_t *name, REGSAM view)
{
    HKEY k = nullptr;
    if (RegOpenKeyExW(root, sub.c_str(), 0, KEY_SET_VALUE | view, &k) != ERROR_SUCCESS)
        return false;

    const LSTATUS st = RegDeleteValueW(k, name);
    RegCloseKey(k);
    return st == ERROR_SUCCESS;
}

// Deletes every REG_SZ value whose content looks like an IDM serial
// (23 chars, dashes at offsets 5/11/17). The serial's registry value name is
// generated at runtime, so the value is matched by shape, not by name.
int IDMPatch::DeleteSerialValues(HKEY root, const std::wstring &sub, REGSAM view)
{
    HKEY k = nullptr;
    if (RegOpenKeyExW(root, sub.c_str(), 0, KEY_QUERY_VALUE | KEY_SET_VALUE | view, &k) != ERROR_SUCCESS)
        return 0;

    std::vector<std::wstring> hit;
    DWORD idx = 0;
    for (;;)
    {
        wchar_t name[512]{};
        DWORD cch = 512;
        const LSTATUS st = RegEnumValueW(k, idx, name, &cch, nullptr, nullptr, nullptr, nullptr);
        if (st == ERROR_NO_MORE_ITEMS)
            break;
        if (st != ERROR_SUCCESS)
        {
            ++idx;
            continue;
        }

        DWORD type = 0, cb = 0;
        if (RegQueryValueExW(k, name, nullptr, &type, nullptr, &cb) == ERROR_SUCCESS &&
            (type == REG_SZ || type == REG_EXPAND_SZ) &&
            cb >= 24 * sizeof(wchar_t) && cb <= 64 * sizeof(wchar_t))
        {
            std::vector<wchar_t> buf(cb / sizeof(wchar_t) + 1, 0);
            DWORD cb2 = static_cast<DWORD>(buf.size() * sizeof(wchar_t));
            if (RegQueryValueExW(k, name, nullptr, &type,
                                 reinterpret_cast<LPBYTE>(buf.data()), &cb2) == ERROR_SUCCESS)
            {
                const size_t len = wcslen(buf.data());
                if (len == 23 && buf[5] == L'-' && buf[11] == L'-' && buf[17] == L'-')
                    hit.emplace_back(name);
            }
        }
        ++idx;
    }

    int n = 0;
    for (const auto &name : hit)
    {
        if (RegDeleteValueW(k, name.c_str()) == ERROR_SUCCESS)
        {
            Out(L"  deleted serial value \"%ls\"\n", name.c_str());
            ++n;
        }
    }
    RegCloseKey(k);
    return n;
}

// ---------------------------------------------------------------------------
// registry dump
// ---------------------------------------------------------------------------

namespace
{

    const wchar_t *TypeName(DWORD t)
    {
        switch (t)
        {
        case REG_SZ:
            return L"REG_SZ";
        case REG_EXPAND_SZ:
            return L"REG_EXPAND_SZ";
        case REG_DWORD:
            return L"REG_DWORD";
        case REG_QWORD:
            return L"REG_QWORD";
        case REG_BINARY:
            return L"REG_BINARY";
        case REG_MULTI_SZ:
            return L"REG_MULTI_SZ";
        default:
            return L"REG_?";
        }
    }

    std::wstring HexByte(uint8_t v)
    {
        wchar_t tmp[8];
        IDM_SNPRINTF(tmp, 8, L"%02X", static_cast<unsigned>(v));
        return tmp;
    }

    std::wstring FormatValue(DWORD type, const std::vector<uint8_t> &data)
    {
        if (type == REG_SZ || type == REG_EXPAND_SZ)
        {
            const size_t chars = data.size() / sizeof(wchar_t);
            if (chars == 0)
                return std::wstring();
            std::wstring s(reinterpret_cast<const wchar_t *>(data.data()), chars);
            while (!s.empty() && s.back() == L'\0')
                s.pop_back();
            return s;
        }
        if (type == REG_DWORD && data.size() >= 4)
        {
            uint32_t v = 0;
            std::memcpy(&v, data.data(), 4);
            wchar_t tmp[64];
            IDM_SNPRINTF(tmp, 64, L"%lu (0x%08lX)",
                         static_cast<unsigned long>(v), static_cast<unsigned long>(v));
            return tmp;
        }
        std::wstring out;
        const size_t n = data.size() < 32 ? data.size() : 32;
        for (size_t i = 0; i < n; ++i)
        {
            if (i)
                out += L" ";
            out += HexByte(data[i]);
        }
        if (data.size() > n)
            out += L" ...";
        return out;
    }

    void DumpKey(const IDMPatch::RegKeyRef &k, const wchar_t *viewLabel)
    {
        HKEY key = nullptr;
        if (RegOpenKeyExW(k.root, k.sub, 0, KEY_QUERY_VALUE | k.view, &key) != ERROR_SUCCESS)
            return;

        Out(L"\n%ls\\%ls  [%ls]\n",
            k.root == HKEY_LOCAL_MACHINE ? L"HKLM" : L"HKCU", k.sub, viewLabel);

        DWORD idx = 0, shown = 0;
        for (;;)
        {
            wchar_t name[512]{};
            DWORD cch = 512, type = 0, cb = 0;
            const LSTATUS st = RegEnumValueW(key, idx, name, &cch, nullptr, &type, nullptr, &cb);
            if (st == ERROR_NO_MORE_ITEMS)
                break;
            if (st != ERROR_SUCCESS)
            {
                ++idx;
                continue;
            }

            std::vector<uint8_t> data;
            if (cb > 0)
            {
                data.assign(static_cast<size_t>(cb) + sizeof(wchar_t), 0);
                DWORD cb2 = cb;
                if (RegQueryValueExW(key, name, nullptr, &type, data.data(), &cb2) != ERROR_SUCCESS)
                {
                    ++idx;
                    continue;
                }
                data.resize(cb2);
            }

            Out(L"  %-20ls %-16ls %ls\n", name, TypeName(type), FormatValue(type, data).c_str());
            ++shown;
            ++idx;
        }

        if (shown == 0)
            Out(L"  (empty)\n");

        RegCloseKey(key);
    }

} // namespace

// ---------------------------------------------------------------------------
// plan
// ---------------------------------------------------------------------------

bool IDMPatch::BuildPlan(const std::vector<uint8_t> &b, PatchPlan &p)
{
    p = PatchPlan();

    PeInfo pe;
    if (!ParsePe32(b, pe))
    {
        Err(L"  not a PE32 image\n");
        return false;
    }
    if (pe.machine != 0x014C)
    {
        Err(L"  unexpected machine 0x%04X (want 0x014C)\n", static_cast<unsigned>(pe.machine));
        return false;
    }

    const AnchorHit hit = FindAnchor(b, pe);
    if (!hit.found)
    {
        Err(L"  signature not found - unsupported build\n");
        return false;
    }
    if (hit.ambiguous > 0)
    {
        Err(L"  signature matched %d times, expected once; refusing\n", hit.ambiguous + 1);
        return false;
    }

    p.anchorFound = true;
    p.anchorOffset = hit.offset;
    p.trialVa = hit.trialVa;
    p.regVa = hit.trialVa - 4; // the flag global is declared immediately before
    p.trialVaOk = true;

    size_t off = 0;
    if (!VaToFileOffset(pe, p.trialVa, off) || off + 4 > b.size())
    {
        Err(L"  cannot map trial VA 0x%08lX to a file offset\n",
            static_cast<unsigned long>(p.trialVa));
        return false;
    }
    p.trialDataOff = off;

    if (VaToFileOffset(pe, p.regVa, off) && off + 4 <= b.size())
    {
        p.regDataOff = off;
        p.regVaOk = true;
    }

    p.trialCodeOff = hit.offset + 4; // tail starts 4 bytes after the anchor head
    if (p.trialCodeOff + sizeof(kTrialLenOld) > b.size())
    {
        Err(L"  patch site out of file bounds\n");
        return false;
    }

    p.codePatched = std::memcmp(b.data() + p.trialCodeOff, kTrialLenNew, sizeof(kTrialLenNew)) == 0;

    uint32_t tv = 0;
    std::memcpy(&tv, b.data() + p.trialDataOff, 4);
    p.trialPatched = (tv == kTrialLenPatched);

    if (p.regVaOk)
    {
        uint32_t rv = 0;
        std::memcpy(&rv, b.data() + p.regDataOff, 4);
        p.regPatched = (rv == 0);
    }
    return true;
}

void IDMPatch::PrintStatus(const PatchPlan &p, const std::wstring &path)
{
    Out(L"target   : %ls\n", path.c_str());
    Out(L"anchor   : file+0x%lX\n", static_cast<unsigned long>(p.anchorOffset));
    Out(L"trialVar : 0x%08lX (file+0x%lX)\n",
        static_cast<unsigned long>(p.trialVa), static_cast<unsigned long>(p.trialDataOff));
    Out(L"flagVar  : 0x%08lX%ls\n", static_cast<unsigned long>(p.regVa),
        p.regVaOk ? L"" : L" (unmapped)");
    Out(L"\n");
    Out(L"patch A (trial length code) : %ls\n", p.codePatched ? L"applied" : L"absent");
    Out(L"patch B (registered flag)   : %ls\n",
        !p.regVaOk ? L"n/a" : (p.regPatched ? L"applied" : L"absent"));
    Out(L"patch C (trial length data) : %ls\n", p.trialPatched ? L"applied" : L"absent");
}

// ---------------------------------------------------------------------------
// process
// ---------------------------------------------------------------------------

void IDMPatch::KillIdm()
{
    const wchar_t *names[] = { L"IDMan.exe", L"IDMIntegrator64.exe" };
    for (const wchar_t *n : names)
    {
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap == INVALID_HANDLE_VALUE)
            continue;

        PROCESSENTRY32W pe{};
        pe.dwSize = sizeof(pe);
        if (Process32FirstW(snap, &pe))
        {
            do
            {
                if (_wcsicmp(pe.szExeFile, n) != 0)
                    continue;
                HANDLE p = OpenProcess(PROCESS_TERMINATE, FALSE, pe.th32ProcessID);
                if (p)
                {
                    TerminateProcess(p, 1);
                    CloseHandle(p);
                    Out(L"  terminated %ls (pid %lu)\n",
                        n, static_cast<unsigned long>(pe.th32ProcessID));
                }
            } while (Process32NextW(snap, &pe));
        }
        CloseHandle(snap);
    }
}

// ---------------------------------------------------------------------------
// registry table
// ---------------------------------------------------------------------------

const IDMPatch::RegKeyRef IDMPatch::kTrialKeys[] = {
    { HKEY_LOCAL_MACHINE, L"SOFTWARE\\Internet Download Manager", KEY_WOW64_32KEY },
    { HKEY_LOCAL_MACHINE, L"SOFTWARE\\Internet Download Manager", KEY_WOW64_64KEY },
    { HKEY_CURRENT_USER, L"SOFTWARE\\Internet Download Manager", KEY_WOW64_32KEY },
    { HKEY_CURRENT_USER, L"SOFTWARE\\Internet Download Manager", KEY_WOW64_64KEY },
    { HKEY_CURRENT_USER, L"Software\\DownloadManager", KEY_WOW64_32KEY },
    { HKEY_CURRENT_USER, L"Software\\Classes\\CLSID\\{E6871B76-C3C8-44DD-B947-ABFFE144860D}", 0 },
    { HKEY_CURRENT_USER, L"Software\\Classes\\CLSID\\{84797876-C678-1780-A556-0CD06786780F}", 0 },
};

const size_t IDMPatch::kTrialKeyCount = sizeof(kTrialKeys) / sizeof(kTrialKeys[0]);

const wchar_t *const IDMPatch::kTrialValues[] = { L"Therad", L"Model", L"MData" };

const size_t IDMPatch::kTrialValueCount = sizeof(kTrialValues) / sizeof(kTrialValues[0]);

void IDMPatch::DumpRegistry()
{
    Out(L"\nregistry state\n");
    Out(L"==============\n");
    for (size_t i = 0; i < kTrialKeyCount; ++i)
    {
        const RegKeyRef &k = kTrialKeys[i];
        const wchar_t *label = L"default";
        if (k.view == KEY_WOW64_32KEY)
            label = L"32-bit view";
        else if (k.view == KEY_WOW64_64KEY)
            label = L"64-bit view";
        DumpKey(k, label);
    }
}

// ---------------------------------------------------------------------------
// commands
// ---------------------------------------------------------------------------

int IDMPatch::CmdStatus(const std::wstring &target)
{
    std::vector<uint8_t> buf;
    if (!ReadWholeFile(target, buf))
    {
        Err(L"cannot read %ls\n", target.c_str());
        return 2;
    }

    PatchPlan p;
    if (!BuildPlan(buf, p))
        return 3;
    PrintStatus(p, target);

    DumpRegistry();
    return 0;
}

int IDMPatch::CmdApply(const std::wstring &target, bool doReg, bool force)
{
    std::vector<uint8_t> buf;
    if (!ReadWholeFile(target, buf))
    {
        Err(L"cannot read %ls\n", target.c_str());
        Err(L"close IDM first, or run with elevated rights\n");
        return 2;
    }

    PatchPlan p;
    if (!BuildPlan(buf, p))
        return 3;

    if (p.codePatched && (!doReg || p.regPatched) && p.trialPatched)
    {
        Out(L"already patched, nothing to do\n");
        PrintStatus(p, target);
        return 0;
    }

    if (!p.codePatched &&
        std::memcmp(buf.data() + p.trialCodeOff, kTrialLenOld, sizeof(kTrialLenOld)) != 0)
    {
        Err(L"patch A site does not hold the expected bytes; aborting\n");
        return 4;
    }
    if (doReg && p.regVaOk)
    {
        uint32_t rv = 0;
        std::memcpy(&rv, buf.data() + p.regDataOff, 4);
        if (rv != 0 && rv != 1)
        {
            Err(L"patch B site holds 0x%08lX, expected 0 or 1; aborting\n",
                static_cast<unsigned long>(rv));
            return 4;
        }
    }

    const std::wstring backup = target + L".idmbak";
    if (FileExists(backup) && !force)
    {
        Out(L"backup already present: %ls (use --force to overwrite)\n", backup.c_str());
    }
    else if (!FileExists(backup) || force)
    {
        if (!CopyFileW(target.c_str(), backup.c_str(), FALSE))
        {
            Err(L"cannot create backup (%lu)\n", static_cast<unsigned long>(GetLastError()));
            return 5;
        }
        Out(L"backup   : %ls\n", backup.c_str());
    }

    std::memcpy(buf.data() + p.trialCodeOff, kTrialLenNew, sizeof(kTrialLenNew));
    Out(L"patch A  : trial length -> 0x7FFFFFFF\n");

    const uint32_t lenValue = kTrialLenPatched;
    std::memcpy(buf.data() + p.trialDataOff, &lenValue, 4);
    Out(L"patch C  : trial length init -> 0x7FFFFFFF\n");

    if (doReg && p.regVaOk)
    {
        const uint32_t zero = 0;
        std::memcpy(buf.data() + p.regDataOff, &zero, 4);
        Out(L"patch B  : registered flag init -> 0 (registered)\n");
    }

    if (!WriteWholeFile(target, buf))
    {
        Err(L"write failed (%lu) - is IDM running?\n", static_cast<unsigned long>(GetLastError()));
        return 6;
    }

    // re-read and verify
    std::vector<uint8_t> check;
    if (!ReadWholeFile(target, check))
        return 7;
    PatchPlan v;
    if (!BuildPlan(check, v))
        return 7;

    const bool allGood = v.codePatched && v.trialPatched && (!doReg || v.regPatched);
    PrintStatus(v, target);
    return allGood ? 0 : 8;
}

int IDMPatch::CmdRestore(const std::wstring &target)
{
    const std::wstring backup = target + L".idmbak";
    if (!FileExists(backup))
    {
        Err(L"no backup at %ls\n", backup.c_str());
        return 2;
    }
    if (!CopyFileW(backup.c_str(), target.c_str(), FALSE))
    {
        Err(L"restore failed (%lu) - is IDM running?\n", static_cast<unsigned long>(GetLastError()));
        return 3;
    }
    Out(L"restored %ls from backup\n", target.c_str());
    return 0;
}

int IDMPatch::CmdResetTrial()
{
    int n = 0;
    for (size_t i = 0; i < kTrialKeyCount; ++i)
    {
        const RegKeyRef &k = kTrialKeys[i];
        for (size_t j = 0; j < kTrialValueCount; ++j)
        {
            if (DeleteValue(k.root, k.sub, kTrialValues[j], k.view))
            {
                Out(L"  cleared %ls\\%ls\n", k.sub, kTrialValues[j]);
                ++n;
            }
        }
    }
    Out(L"%d value(s) cleared\n", n);
    return 0;
}

int IDMPatch::CmdUnregister()
{
    int n = 0;
    const wchar_t *names[] = { L"FName", L"LName", L"Email" };

    for (size_t i = 0; i < kTrialKeyCount; ++i)
    {
        const RegKeyRef &k = kTrialKeys[i];
        for (const wchar_t *v : names)
        {
            if (DeleteValue(k.root, k.sub, v, k.view))
            {
                Out(L"  cleared %ls\\%ls\n", k.sub, v);
                ++n;
            }
        }
        n += DeleteSerialValues(k.root, k.sub, k.view);
    }
    Out(L"%d value(s) cleared\n", n);
    return 0;
}

void IDMPatch::Usage()
{
    Out(
        L"IDMPatch - IDM licensing-state patcher\n"
        L"\n"
        L"  IDMPatch status                show patch and trial state\n"
        L"  IDMPatch apply                 patch A+B+C (backup kept)\n"
        L"  IDMPatch restore               restore from .idmbak\n"
        L"  IDMPatch reset-trial           clear trial counters in all locations\n"
        L"  IDMPatch unregister            clear name/email/serial values\n"
        L"\n"
        L"  --exe <path>    override IDMan.exe location\n"
        L"  --no-reg        patch A+C only, keep trial branding\n"
        L"  --force         overwrite an existing backup\n"
        L"  --kill          terminate IDM before patching\n");
}

// ---------------------------------------------------------------------------
// entry point
// ---------------------------------------------------------------------------

int IDMPatch::Run(int argc, wchar_t **argv)
{
    SetConsoleOutputCP(CP_UTF8);

    if (argc < 2)
    {
        Usage();
        return 1;
    }

    const std::wstring cmd = argv[1];
    if (cmd == L"--help" || cmd == L"-h" || cmd == L"/?" || cmd == L"help")
    {
        Usage();
        return 0;
    }

    std::wstring exeOverride;
    bool noReg = false, force = false, kill = false;

    for (int i = 2; i < argc; ++i)
    {
        const std::wstring a = argv[i];
        if (a == L"--no-reg")
            noReg = true;
        else if (a == L"--force")
            force = true;
        else if (a == L"--kill")
            kill = true;
        else if (a == L"--exe" && i + 1 < argc)
            exeOverride = argv[++i];
        else
        {
            Err(L"unknown argument: %ls\n", a.c_str());
            Usage();
            return 1;
        }
    }

    if (cmd == L"reset-trial")
        return CmdResetTrial();
    if (cmd == L"unregister")
        return CmdUnregister();

    const std::wstring target = ResolveTarget(exeOverride);
    if (target.empty())
    {
        Err(L"IDMan.exe not found; pass --exe <path>\n");
        return 2;
    }

    if (kill)
        KillIdm();

    if (cmd == L"status")
        return CmdStatus(target);
    if (cmd == L"apply")
        return CmdApply(target, !noReg, force);
    if (cmd == L"restore")
        return CmdRestore(target);

    Usage();
    return 1;
}

int wmain(int argc, wchar_t **argv)
{
    return IDMPatch::Run(argc, argv);
}
