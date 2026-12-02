#pragma once

#include <windows.h>

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

// ---------------------------------------------------------------------------
// IDMPatch - IDM licensing-state patcher
// ---------------------------------------------------------------------------
// The single anchor is a byte signature that occurs once in the image:
//
//   off 0 : F7 D8            neg  eax
//   off 2 : 1B C0            sbb  eax, eax
//   off 4 : tail, two forms
//             original  83 E0 0F 83 C0 0F   and eax,0Fh / add eax,0Fh
//             patched   B8 FF FF FF 7F 90   mov eax,7FFFFFFFh / nop
//   off 10: A3               mov [abs32], eax  (operand at offset 11)
//
// The signature survives its own patch because only the tail is rewritten.
// The moffs32 operand names the trial-length global; the registered flag is
// declared immediately before it, so its address is trialVa - 4.
// ---------------------------------------------------------------------------

namespace IDMPatch
{

    // Anchor head bytes (4 bytes invariant)
    constexpr uint8_t kAnchorHead[4] = { 0xF7, 0xD8, 0x1B, 0xC0 };

    // Tail variants at anchor+4 (6 bytes each)
    constexpr uint8_t kTrialLenNew[6] = { 0xB8, 0xFF, 0xFF, 0xFF, 0x7F, 0x90 };
    constexpr uint8_t kTrialLenOld[6] = { 0x83, 0xE0, 0x0F, 0x83, 0xC0, 0x0F };

    // Opcode byte: A3 = mov [abs32], eax
    constexpr uint8_t kMoffs32 = 0xA3;

    // Patched and pristine trial length values
    constexpr uint32_t kTrialLenPatched = 0x7FFFFFFFu;
    constexpr uint32_t kTrialLenPristine = 0x1Eu; // 30 days

    // Result of the anchor scan.
    struct AnchorHit
    {
        bool found = false;
        size_t offset = 0;      // file offset of the anchor pattern
        bool patched = false;   // true if the patched tail is present
        uint32_t trialVa = 0;   // virtual address named by the A3 operand
        int ambiguous = 0;      // count of extra candidates seen
    };

    // PE32 image information.
    struct PeInfo
    {
        bool ok = false;
        uint16_t machine = 0;
        uint32_t imageBase = 0;
        struct Section
        {
            uint32_t absVa;   // imageBase + section RVA
            uint32_t span;    // raw byte span starting at absVa
            int64_t delta;    // file offset = va + delta
        };
        std::vector<Section> sections;
    };

    // Computed patch sites for one image.
    struct PatchPlan
    {
        bool anchorFound = false;
        size_t anchorOffset = 0;
        uint32_t trialVa = 0;       // trial length global
        uint32_t regVa = 0;         // registered flag global
        bool trialVaOk = false;
        bool regVaOk = false;
        size_t trialCodeOff = 0;    // Patch A site (code)
        size_t trialDataOff = 0;    // Patch C site (data)
        size_t regDataOff = 0;      // Patch B site (data)
        bool codePatched = false;
        bool regPatched = false;
        bool trialPatched = false;
    };

    // Registry key under inspection, with its view.
    struct RegKeyRef
    {
        HKEY root;
        const wchar_t *sub;
        REGSAM view;
    };

    extern const RegKeyRef kTrialKeys[];
    extern const size_t kTrialKeyCount;
    extern const wchar_t *const kTrialValues[];
    extern const size_t kTrialValueCount;

    // ----- PE + scan --------------------------------------------------------

    bool ParsePe32(const std::vector<uint8_t> &b, PeInfo &pe);
    bool VaToFileOffset(const PeInfo &pe, uint32_t va, size_t &out);
    AnchorHit FindAnchor(const std::vector<uint8_t> &b, const PeInfo &pe);

    // ----- file helpers -----------------------------------------------------

    bool ReadWholeFile(const std::wstring &path, std::vector<uint8_t> &out);
    bool WriteWholeFile(const std::wstring &path, const std::vector<uint8_t> &data);
    bool FileExists(const std::wstring &p);

    // ----- plan -------------------------------------------------------------

    std::wstring ResolveTarget(const std::wstring &override = L"");
    bool BuildPlan(const std::vector<uint8_t> &b, PatchPlan &p);
    void PrintStatus(const PatchPlan &p, const std::wstring &path);

    // ----- registry ---------------------------------------------------------

    std::wstring RegReadString(HKEY root, const wchar_t *sub, const wchar_t *name, REGSAM extra);
    bool DeleteValue(HKEY root, const std::wstring &sub, const wchar_t *name, REGSAM view);
    int DeleteSerialValues(HKEY root, const std::wstring &sub, REGSAM view);
    void DumpRegistry();

    // ----- process ----------------------------------------------------------

    void KillIdm();

    // ----- commands ---------------------------------------------------------

    int CmdStatus(const std::wstring &target);
    int CmdApply(const std::wstring &target, bool doReg, bool force);
    int CmdRestore(const std::wstring &target);
    int CmdResetTrial();
    int CmdUnregister();
    void Usage();

    // Entry point.
    int Run(int argc, wchar_t **argv);

} // namespace IDMPatch
