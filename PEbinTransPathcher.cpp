#pragma warning(push, 0)
#include <iostream>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>
#include <map>
#include <set>
#include <regex>
#include <cstdint>
#include <cstdlib>
#include <cctype>
#include <algorithm>
#define NOMINMAX
#include <windows.h>
#include <ImageHlp.h>
#include <Zydis/Zydis.h>

#pragma warning(push)
#pragma warning(disable : 26813 26495 6011 26498)
#include <asmjit/asmjit.h>
#pragma warning(pop)
#pragma comment(lib, "ImageHlp.lib")

struct CrashLogEntry {
    std::string moduleName = "";
    DWORD rva = 0;
    std::string instructionSet = "";
    std::string instructionText = "";
    int instructionLength = 0;
};

static DWORD Align(DWORD size, DWORD alignment) {
    if (alignment == 0) return size;
    uint64_t s = size;
    uint64_t a = alignment;
    uint64_t res = (s + a - 1) & ~(a - 1);
    if (res > 0xFFFFFFFFull) return 0xFFFFFFFF;
    return (DWORD)res;
}

class ZydisToAsmJitMapper {
public:
    static asmjit::x86::Gpq mapGpq(uint16_t zydisRegId) {
        static const uint16_t gpqMap[16] = {
            ZYDIS_REGISTER_RAX, ZYDIS_REGISTER_RCX, ZYDIS_REGISTER_RDX, ZYDIS_REGISTER_RBX,
            ZYDIS_REGISTER_RSP, ZYDIS_REGISTER_RBP, ZYDIS_REGISTER_RSI, ZYDIS_REGISTER_RDI,
            ZYDIS_REGISTER_R8, ZYDIS_REGISTER_R9, ZYDIS_REGISTER_R10, ZYDIS_REGISTER_R11,
            ZYDIS_REGISTER_R12, ZYDIS_REGISTER_R13, ZYDIS_REGISTER_R14, ZYDIS_REGISTER_R15
        };
        for (int i = 0; i < 16; ++i) if (zydisRegId == gpqMap[i]) return asmjit::x86::gpq(i);
        return asmjit::x86::Gpq();
    }
    static asmjit::x86::Xmm getXmmReg(uint16_t zydisRegId) {
        for (int i = 0; i < 16; ++i)
            if (zydisRegId == (uint16_t)(ZYDIS_REGISTER_XMM0 + i)) return asmjit::x86::xmm(i);
        return asmjit::x86::Xmm();
    }
    static asmjit::x86::Ymm getYmmReg(uint16_t zydisRegId) {
        for (int i = 0; i < 16; ++i)
            if (zydisRegId == (uint16_t)(ZYDIS_REGISTER_YMM0 + i)) return asmjit::x86::ymm(i);
        return asmjit::x86::Ymm();
    }
    static asmjit::Operand mapOperand(const ZydisDecodedInstruction& inst,
        const ZydisDecodedOperand& zydOp, uint64_t currentRIP) {
        if (zydOp.type == ZYDIS_OPERAND_TYPE_REGISTER) {
            uint16_t reg = zydOp.reg.value;
            if (reg >= ZYDIS_REGISTER_YMM0 && reg <= ZYDIS_REGISTER_YMM15)
                return asmjit::x86::xmm(reg - ZYDIS_REGISTER_YMM0);
            if (reg >= ZYDIS_REGISTER_XMM0 && reg <= ZYDIS_REGISTER_XMM15) return getXmmReg(reg);
            // 64-bit or 32-bit GPR
            int idx = gpArchIndex(reg);
            if (idx >= 0) {
                if (zydOp.size == 32) return asmjit::x86::gpd(idx);
                return asmjit::x86::gpq(idx);
            }
            asmjit::x86::Gpq gp = mapGpq(reg);
            if (gp.isReg()) return gp;
        }
        else if (zydOp.type == ZYDIS_OPERAND_TYPE_MEMORY) {
            asmjit::x86::Mem m;
            if (zydOp.mem.base == ZYDIS_REGISTER_RIP) {
                // Convert RIP-relative to absolute VA so the trampoline
                // (which lives at a different address) still reads the same data.
                // EA = (RIP of next instruction) + disp = currentRIP + inst.length + disp
                int64_t absAddr = static_cast<int64_t>(currentRIP) + inst.length + zydOp.mem.disp.value;
                m = asmjit::x86::ptr(static_cast<uint64_t>(absAddr));
            }
            else {
                if (zydOp.mem.base != ZYDIS_REGISTER_NONE) {
                    asmjit::x86::Gpq base = mapGpq(zydOp.mem.base);
                    if (base.isReg()) m.setBase(base);
                }
                if (zydOp.mem.index != ZYDIS_REGISTER_NONE) {
                    asmjit::x86::Gpq idx = mapGpq(zydOp.mem.index);
                    if (idx.isReg()) m.setIndex(idx);
                    m.setShift(zydOp.mem.scale == 2 ? 1 : zydOp.mem.scale == 4 ? 2 : zydOp.mem.scale == 8 ? 3 : 0);
                }
                m.setOffset(zydOp.mem.disp.value);
            }
            m.setSize(zydOp.size / 8);
            return m;
        }
        else if (zydOp.type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
            return asmjit::Imm(zydOp.imm.value.s);
        }
        return asmjit::Operand();
    }
    static int gpArchIndex(uint16_t zydisRegId) {
        static const uint16_t gpq64[16] = {
            ZYDIS_REGISTER_RAX, ZYDIS_REGISTER_RCX, ZYDIS_REGISTER_RDX, ZYDIS_REGISTER_RBX,
            ZYDIS_REGISTER_RSP, ZYDIS_REGISTER_RBP, ZYDIS_REGISTER_RSI, ZYDIS_REGISTER_RDI,
            ZYDIS_REGISTER_R8, ZYDIS_REGISTER_R9, ZYDIS_REGISTER_R10, ZYDIS_REGISTER_R11,
            ZYDIS_REGISTER_R12, ZYDIS_REGISTER_R13, ZYDIS_REGISTER_R14, ZYDIS_REGISTER_R15
        };
        static const uint16_t gpd32[16] = {
            ZYDIS_REGISTER_EAX, ZYDIS_REGISTER_ECX, ZYDIS_REGISTER_EDX, ZYDIS_REGISTER_EBX,
            ZYDIS_REGISTER_ESP, ZYDIS_REGISTER_EBP, ZYDIS_REGISTER_ESI, ZYDIS_REGISTER_EDI,
            ZYDIS_REGISTER_R8D, ZYDIS_REGISTER_R9D, ZYDIS_REGISTER_R10D, ZYDIS_REGISTER_R11D,
            ZYDIS_REGISTER_R12D, ZYDIS_REGISTER_R13D, ZYDIS_REGISTER_R14D, ZYDIS_REGISTER_R15D
        };
        for (int i = 0; i < 16; ++i)
            if (zydisRegId == gpq64[i] || zydisRegId == gpd32[i]) return i;
        return -1;
    }
    static asmjit::Operand mapBmiOperand(const ZydisDecodedInstruction& inst,
        const ZydisDecodedOperand& zydOp, uint64_t currentRIP) {
        if (zydOp.type == ZYDIS_OPERAND_TYPE_REGISTER) {
            int idx = gpArchIndex(zydOp.reg.value);
            if (idx < 0) return asmjit::Operand();
            return (zydOp.size == 64)
                ? asmjit::Operand(asmjit::x86::gpq(idx))
                : asmjit::Operand(asmjit::x86::gpd(idx));
        }
        return mapOperand(inst, zydOp, currentRIP);
    }
};

class TargetPatcher {
private:
    HANDLE hFile = INVALID_HANDLE_VALUE;
    HANDLE hMapping = NULL;
    uint8_t* pBase = nullptr;
    DWORD fileSize = 0;
    IMAGE_DOS_HEADER* dosHeader = nullptr;
    IMAGE_NT_HEADERS64* ntHeaders = nullptr;
    std::set<std::string> loggedUnsupported;

    // Per-thread emulation block: YMM high-half shadow (16x16=256) + scratch (4x16=64).
    // One block per thread (indexed by thread id) so the game thread and the audio thread
    // never share YMM-high state / scratch slots (shared state corrupted samples -> noise).
    static constexpr DWORD YMM_SHADOW_BYTES = 256;
    static constexpr DWORD EMU_SCRATCH_BYTES = 320; // 20 slots x 16 (0-2: packed ops, 3-10: temps, 12-19: wide scratch)
    static constexpr DWORD EMU_BLOCK_BYTES = YMM_SHADOW_BYTES + EMU_SCRATCH_BYTES; // 576 (multiple of 16)
    static constexpr DWORD EMU_THREAD_SLOTS = 1024; // power of two
    static constexpr DWORD EMU_HELPER_OFF = EMU_BLOCK_BYTES * EMU_THREAD_SLOTS;   // exact-FMA helper blob lives right behind the blocks
    static constexpr DWORD EMU_HELPER_BYTES = 4096;
    static constexpr DWORD EMU_RESERVED = EMU_HELPER_OFF + EMU_HELPER_BYTES;
    uint64_t m_helperVA = 0;                                                      // VA of the helper blob (0 = not installed)
    uint64_t m_imageBase = 0;
    DWORD m_emuRVA = 0;
    DWORD m_emuSectionSize = 0;
    uint64_t m_ymmHighVA = 0; // VA of YMM high shadow[0]
    uint64_t m_scratchVA = 0; // VA of scratch[0..3]

    static void AdjustOperandRsp(asmjit::Operand& op, int delta) {
        if (op.isMem()) {
            auto mem = op.as<asmjit::x86::Mem>();
            if (mem.baseId() == asmjit::x86::Gp::kIdSp) {
                mem.addOffset(delta);
                op = mem;
            }
        }
    }

    // Absolute VA of thread-0 block (only used by the disabled kernel rewrite).
    uint64_t ymmHighAddr(int n) const {
        return m_ymmHighVA + (uint64_t)n * 16;
    }
    uint64_t scratchAddr(int n) const {
        return m_ymmHighVA + YMM_SHADOW_BYTES + (uint64_t)n * 16;
    }
    static int32_t shadowOff(int n) { return (int32_t)(n * 16); }
    static int32_t scratchOff(int n) { return (int32_t)YMM_SHADOW_BYTES + (int32_t)(n * 16); }

    DWORD m_stackShadowBytes = 0;
    DWORD m_stackShadowOff = 0;


    // Exact IEEE-754 FMA (round-to-nearest-even, x86 FMA3 NaN rules), freestanding Win64-ABI machine code
    // generated from an integer-only C implementation (verified bit-exact against native FMA3 on 70M+ cases).
    //   void emu_fma32(uint32_t* io, uint32_t n, uint32_t form, uint32_t neg)   io = A[8] B[8] C[8], result -> A
    //   void emu_fma64(uint64_t* io, uint32_t n, uint32_t form, uint32_t neg)   io = A[4] B[4] C[4], result -> A
    static constexpr uint32_t kFma32Off = 0x6E0, kFma64Off = 0x750;
    static const uint8_t* FmaBlob() {
        static const uint8_t blob[] = {
        0x41,0x56,0x48,0x63,0xC1,0x45,0x8D,0x59,0x01,0x41,0x55,0x41,0x54,0x55,0x57,0x56,
        0x53,0x8B,0x6C,0x24,0x60,0x48,0x8B,0x32,0x48,0x8B,0x7A,0x08,0xBA,0x01,0x00,0x00,
        0x00,0x8D,0x4D,0xFF,0x89,0xD3,0xD3,0xE3,0x42,0x8D,0x4C,0x0D,0x00,0x83,0xEB,0x01,
        0x48,0xD3,0xE0,0x29,0xDA,0x48,0x85,0xFF,0x0F,0x85,0xBA,0x00,0x00,0x00,0x48,0x0F,
        0xBD,0xCE,0x41,0xBA,0x40,0x00,0x00,0x00,0x48,0x83,0xF1,0x3F,0x41,0x29,0xC8,0x41,
        0x29,0xCA,0x41,0x83,0xC0,0x3F,0x44,0x39,0xC2,0x7F,0x65,0x44,0x89,0xD1,0x44,0x29,
        0xD9,0x85,0xC9,0x0F,0x8F,0xAE,0x00,0x00,0x00,0x44,0x89,0xD9,0x45,0x31,0xED,0x44,
        0x29,0xD1,0x48,0xD3,0xE6,0x83,0xE1,0x40,0x49,0x0F,0x45,0xF5,0x49,0x89,0xF2,0x4D,
        0x63,0xC0,0x48,0x63,0xDB,0x44,0x89,0xC9,0x49,0x8D,0x54,0x18,0xFF,0x48,0xD3,0xE2,
        0x89,0xE9,0x49,0x01,0xD2,0xBA,0x01,0x00,0x00,0x00,0xD3,0xE2,0x44,0x89,0xC9,0x83,
        0xEA,0x01,0x48,0x63,0xD2,0x48,0xD3,0xE2,0x49,0x39,0xD2,0x0F,0x83,0x17,0x01,0x00,
        0x00,0x5B,0x4C,0x09,0xD0,0x5E,0x5F,0x5D,0x41,0x5C,0x41,0x5D,0x41,0x5E,0xC3,0x90,
        0x89,0xD1,0x44,0x29,0xC1,0x41,0x29,0xCB,0x44,0x89,0xD1,0x44,0x29,0xD9,0x85,0xC9,
        0x0F,0x8F,0xC6,0x00,0x00,0x00,0x44,0x89,0xD9,0x45,0x31,0xE4,0x44,0x29,0xD1,0x48,
        0xD3,0xE6,0x83,0xE1,0x40,0x49,0x0F,0x45,0xF4,0x49,0x89,0xF2,0x44,0x39,0xC2,0x7F,
        0xC0,0xEB,0x8C,0x0F,0x1F,0x44,0x00,0x00,0x4C,0x0F,0xBD,0xD7,0xB9,0x80,0x00,0x00,
        0x00,0x49,0x83,0xF2,0x3F,0x45,0x29,0xD0,0x44,0x29,0xD1,0x41,0x83,0xC0,0x7F,0x44,
        0x39,0xC2,0x7F,0x7C,0x44,0x29,0xD9,0x49,0x89,0xF2,0x49,0x89,0xFB,0x45,0x31,0xE4,
        0x49,0x0F,0xAD,0xFA,0x49,0xD3,0xEB,0xF6,0xC1,0x40,0x4D,0x0F,0x45,0xD3,0x4D,0x0F,
        0x45,0xDC,0x45,0x31,0xF6,0x4D,0x89,0xD4,0x4D,0x89,0xDD,0x49,0xD3,0xE4,0x4D,0x0F,
        0xA5,0xD5,0xF6,0xC1,0x40,0x4D,0x0F,0x45,0xEC,0x4D,0x0F,0x45,0xE6,0x4C,0x29,0xE6,
        0x4C,0x19,0xEF,0x83,0xE9,0x01,0x45,0x31,0xED,0x45,0x31,0xF6,0xF6,0xC1,0x40,0x41,
        0x0F,0x94,0xC5,0x41,0x0F,0x95,0xC6,0x49,0xD3,0xE6,0x49,0xD3,0xE5,0x49,0x39,0xF5,
        0x4C,0x89,0xF1,0x48,0x19,0xF9,0x73,0x68,0x49,0x83,0xC2,0x01,0x44,0x39,0xC2,0x0F,
        0x8F,0x2C,0xFF,0xFF,0xFF,0xE9,0xF5,0xFE,0xFF,0xFF,0x66,0x0F,0x1F,0x44,0x00,0x00,
        0x41,0x89,0xD2,0x45,0x29,0xC2,0x45,0x29,0xD3,0x44,0x29,0xD9,0x45,0x31,0xD2,0x81,
        0xF9,0x80,0x00,0x00,0x00,0x0F,0x8F,0x06,0xFF,0xFF,0xFF,0x0F,0x85,0x66,0xFF,0xFF,
        0xFF,0x49,0xBE,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x80,0x45,0x31,0xED,0x45,0x31,
        0xD2,0xEB,0xAA,0x0F,0x1F,0x44,0x00,0x00,0x5B,0x48,0x09,0xD0,0x5E,0x5F,0x5D,0x41,
        0x5C,0x41,0x5D,0x41,0x5E,0xC3,0x66,0x2E,0x0F,0x1F,0x84,0x00,0x00,0x00,0x00,0x00,
        0x48,0x89,0xF1,0x48,0x89,0xFE,0x4C,0x31,0xE9,0x4C,0x31,0xF6,0x48,0x09,0xF1,0x0F,
        0x85,0xF7,0xFE,0xFF,0xFF,0x4C,0x89,0xD6,0x31,0xFF,0x83,0xE6,0x01,0x48,0x89,0xF1,
        0x48,0x09,0xF9,0x0F,0x85,0x6F,0xFF,0xFF,0xFF,0xE9,0xDE,0xFE,0xFF,0xFF,0x66,0x90,
        0x41,0x57,0x49,0x89,0xCA,0x44,0x89,0xC9,0x41,0x56,0x41,0x55,0x41,0x54,0x55,0x57,
        0x48,0x89,0xD7,0xBA,0x01,0x00,0x00,0x00,0x56,0x49,0x89,0xD7,0x48,0x89,0xD0,0x49,
        0x89,0xD6,0x53,0x49,0xD3,0xE7,0x4D,0x8D,0x5F,0xFF,0x48,0x81,0xEC,0x98,0x00,0x00,
        0x00,0x0F,0xB6,0x8C,0x24,0x00,0x01,0x00,0x00,0x44,0x8B,0xAC,0x24,0x00,0x01,0x00,
        0x00,0x8B,0x9C,0x24,0x08,0x01,0x00,0x00,0x8B,0xAC,0x24,0x10,0x01,0x00,0x00,0x48,
        0xD3,0xE0,0x45,0x01,0xCD,0x41,0x8D,0x49,0xFF,0x49,0xD3,0xE6,0x48,0x83,0xE8,0x01,
        0x44,0x89,0xE9,0x48,0xD3,0xE2,0x48,0x89,0xC6,0x44,0x89,0xC9,0x48,0xD3,0xE6,0x48,
        0x89,0x54,0x24,0x58,0x4C,0x09,0xF2,0x48,0x89,0x74,0x24,0x38,0x48,0x09,0xF2,0x85,
        0xDB,0x74,0x12,0x4C,0x89,0xD1,0x49,0x89,0xFA,0x48,0x89,0xCF,0x83,0xFB,0x01,0x0F,
        0x84,0xAB,0x02,0x00,0x00,0x4C,0x89,0x54,0x24,0x78,0x44,0x89,0xC9,0x4D,0x89,0xC1,
        0x4C,0x8D,0xA4,0x24,0x90,0x00,0x00,0x00,0x48,0x89,0xBC,0x24,0x88,0x00,0x00,0x00,
        0x48,0x8D,0x5C,0x24,0x78,0x4C,0x89,0x84,0x24,0x80,0x00,0x00,0x00,0x49,0x89,0xD0,
        0x4C,0x89,0xF2,0x4D,0x89,0xE6,0x4C,0x8B,0x23,0x4C,0x89,0xE6,0x48,0xD3,0xEE,0x48,
        0xF7,0xD6,0x48,0x85,0xC6,0x0F,0x84,0x05,0x02,0x00,0x00,0x48,0x83,0xC3,0x08,0x4C,
        0x39,0xF3,0x75,0xE2,0x4C,0x89,0xC2,0x4D,0x89,0xC8,0x4C,0x89,0xD3,0x41,0x89,0xC9,
        0x4C,0x89,0xC6,0x44,0x89,0xE9,0x4D,0x89,0xC4,0x48,0xD3,0xEE,0x48,0xD3,0xEB,0x31,
        0xF3,0x31,0xEB,0xD1,0xFD,0x89,0xDE,0x41,0x89,0xEE,0x48,0x89,0xFD,0x83,0xE6,0x01,
        0x89,0x74,0x24,0x34,0x48,0x89,0xFE,0x48,0xD3,0xEE,0x44,0x89,0xC9,0x49,0xD3,0xEC,
        0x41,0x31,0xF6,0x4C,0x89,0xD6,0x48,0xD3,0xED,0x48,0xD3,0xEE,0x41,0x21,0xC4,0x21,
        0xC5,0x21,0xC6,0x44,0x89,0x64,0x24,0x50,0x85,0xF6,0x89,0x6C,0x24,0x54,0x0F,0x94,
        0xC1,0x4D,0x21,0xDA,0x4C,0x89,0x54,0x24,0x40,0x41,0x0F,0x94,0xC2,0x44,0x21,0xD1,
        0x45,0x85,0xE4,0x41,0x0F,0x94,0xC2,0x4D,0x21,0xD8,0x4C,0x89,0x44,0x24,0x48,0x41,
        0x0F,0x94,0xC0,0x45,0x21,0xD0,0x39,0xC6,0x0F,0x84,0xA2,0x01,0x00,0x00,0x41,0x39,
        0xC4,0x0F,0x84,0x99,0x01,0x00,0x00,0x44,0x89,0xF3,0x83,0xE3,0x01,0x39,0xE8,0x0F,
        0x84,0xEB,0x01,0x00,0x00,0x85,0xED,0x41,0x0F,0x94,0xC2,0x49,0x21,0xFB,0x0F,0x94,
        0xC0,0x41,0x21,0xC2,0x84,0xC9,0x0F,0x85,0xB4,0x01,0x00,0x00,0x45,0x84,0xC0,0x0F,
        0x85,0xAB,0x01,0x00,0x00,0x85,0xF6,0x0F,0x84,0x13,0x02,0x00,0x00,0x4C,0x09,0x7C,
        0x24,0x40,0x8B,0x84,0x24,0x00,0x01,0x00,0x00,0x8D,0x48,0xFF,0xB8,0x01,0x00,0x00,
        0x00,0xD3,0xE0,0x8D,0x48,0xFF,0x29,0xCE,0x44,0x29,0xCE,0x45,0x85,0xE4,0x0F,0x84,
        0xDC,0x01,0x00,0x00,0x4C,0x09,0x7C,0x24,0x48,0x44,0x8B,0x44,0x24,0x50,0x48,0x8B,
        0x44,0x24,0x40,0x48,0xF7,0x64,0x24,0x48,0x41,0x29,0xC8,0x45,0x29,0xC8,0x41,0x01,
        0xF0,0x45,0x84,0xD2,0x0F,0x85,0xD6,0x01,0x00,0x00,0x85,0xED,0x0F,0x84,0x66,0x02,
        0x00,0x00,0x4D,0x09,0xFB,0x8B,0x6C,0x24,0x54,0x4C,0x89,0xDE,0x31,0xFF,0x4C,0x0F,
        0xBD,0xD0,0x29,0xCD,0x44,0x29,0xCD,0x48,0x85,0xD2,0x74,0x08,0x48,0x0F,0xBD,0xCA,
        0x44,0x8D,0x51,0x40,0xB9,0x7E,0x00,0x00,0x00,0x45,0x31,0xED,0x44,0x29,0xD1,0x48,
        0x0F,0xA5,0xC2,0x48,0xD3,0xE0,0xF6,0xC1,0x40,0x48,0x0F,0x45,0xD0,0x49,0x0F,0x45,
        0xC5,0x41,0x29,0xC8,0x4D,0x0F,0xBD,0xDB,0x49,0x83,0xF3,0x3F,0x45,0x31,0xF6,0x41,
        0x8D,0x4B,0x3F,0x48,0x0F,0xA5,0xF7,0x48,0xD3,0xE6,0xF6,0xC1,0x40,0x48,0x0F,0x45,
        0xFE,0x49,0x0F,0x45,0xF6,0x29,0xCD,0x49,0x89,0xF2,0x49,0x89,0xFB,0x41,0x39,0xE8,
        0x0F,0x8F,0x8A,0x01,0x00,0x00,0x75,0x0B,0x48,0x39,0xF0,0x48,0x89,0xD7,0x4C,0x19,
        0xDF,0x73,0x2A,0x89,0xE9,0x44,0x29,0xC1,0x41,0x89,0xE8,0x83,0xF9,0x7F,0x0F,0x8E,
        0xF5,0x01,0x00,0x00,0x8B,0x44,0x24,0x34,0x4C,0x89,0xDA,0x89,0x5C,0x24,0x34,0x89,
        0xC3,0x4C,0x89,0xD0,0x41,0xBA,0x01,0x00,0x00,0x00,0x45,0x31,0xDB,0x39,0x5C,0x24,
        0x34,0x0F,0x84,0xC1,0x01,0x00,0x00,0x4C,0x29,0xD0,0x4C,0x19,0xDA,0x48,0x89,0xC1,
        0x48,0x89,0xD3,0x31,0xD2,0x48,0x09,0xD8,0x74,0x28,0x48,0x89,0x4C,0x24,0x60,0x48,
        0x89,0x5C,0x24,0x68,0xE9,0x01,0x01,0x00,0x00,0x0F,0x1F,0x80,0x00,0x00,0x00,0x00,
        0x4D,0x85,0xDC,0x0F,0x84,0xF2,0xFD,0xFF,0xFF,0x49,0x89,0xD6,0x4C,0x89,0xE2,0x4C,
        0x09,0xF2,0x48,0x81,0xC4,0x98,0x00,0x00,0x00,0x48,0x89,0xD0,0x5B,0x5E,0x5F,0x5D,
        0x41,0x5C,0x41,0x5D,0x41,0x5E,0x41,0x5F,0xC3,0x0F,0x1F,0x80,0x00,0x00,0x00,0x00,
        0x84,0xC9,0x75,0xDE,0x45,0x84,0xC0,0x75,0xD9,0x39,0xC5,0x75,0x08,0x44,0x31,0xF3,
        0x83,0xE3,0x01,0x75,0xCD,0x48,0x63,0x54,0x24,0x34,0x48,0x8B,0x44,0x24,0x38,0x44,
        0x89,0xE9,0x48,0xD3,0xE2,0x48,0x09,0xC2,0xEB,0xB8,0x66,0x0F,0x1F,0x44,0x00,0x00,
        0x4C,0x89,0xC7,0x49,0x89,0xC8,0xE9,0x4A,0xFD,0xFF,0xFF,0x0F,0x1F,0x44,0x00,0x00,
        0x45,0x84,0xD2,0x74,0x3B,0x8B,0x54,0x24,0x34,0x44,0x89,0xE9,0x21,0xDA,0x48,0x63,
        0xD2,0x48,0xD3,0xE2,0xEB,0x8C,0x66,0x2E,0x0F,0x1F,0x84,0x00,0x00,0x00,0x00,0x00,
        0x48,0x8B,0x44,0x24,0x38,0x48,0x63,0xD3,0x44,0x89,0xE9,0x48,0xD3,0xE2,0x48,0x09,
        0xC2,0xE9,0x6C,0xFF,0xFF,0xFF,0x66,0x2E,0x0F,0x1F,0x84,0x00,0x00,0x00,0x00,0x00,
        0x48,0x8B,0x44,0x24,0x58,0x48,0x63,0xD3,0x44,0x89,0xE9,0x48,0xD3,0xE2,0x48,0xF7,
        0xD0,0x48,0x21,0xF8,0x48,0x09,0xC2,0xE9,0x46,0xFF,0xFF,0xFF,0x0F,0x1F,0x40,0x00,
        0xC7,0x44,0x24,0x50,0x01,0x00,0x00,0x00,0xE9,0x1C,0xFE,0xFF,0xFF,0x0F,0x1F,0x00,
        0xBE,0x01,0x00,0x00,0x00,0xE9,0xE8,0xFD,0xFF,0xFF,0x66,0x0F,0x1F,0x44,0x00,0x00,
        0x48,0x89,0x44,0x24,0x60,0x48,0x89,0x54,0x24,0x68,0x8B,0x84,0x24,0x00,0x01,0x00,
        0x00,0x8B,0x4C,0x24,0x34,0x48,0x8D,0x54,0x24,0x60,0x89,0x44,0x24,0x20,0xE8,0xFD,
        0xF9,0xFF,0xFF,0x48,0x89,0xC2,0xE9,0xF7,0xFE,0xFF,0xFF,0x0F,0x1F,0x44,0x00,0x00,
        0x44,0x89,0xC1,0x29,0xE9,0x83,0xF9,0x7F,0x0F,0x8F,0x96,0xFE,0xFF,0xFF,0x48,0xC7,
        0xC6,0xFF,0xFF,0xFF,0xFF,0x31,0xED,0x48,0xC7,0xC7,0xFF,0xFF,0xFF,0xFF,0x48,0xD3,
        0xE6,0xF6,0xC1,0x40,0x48,0x0F,0x45,0xFE,0x48,0x0F,0x45,0xF5,0x45,0x31,0xE4,0x48,
        0xF7,0xD6,0x48,0xF7,0xD7,0x4C,0x21,0xD6,0x4C,0x21,0xDF,0x4D,0x0F,0xAD,0xDA,0x49,
        0xD3,0xEB,0xF6,0xC1,0x40,0x48,0x89,0xF1,0x4D,0x0F,0x45,0xD3,0x4D,0x0F,0x45,0xDC,
        0x48,0x09,0xF9,0x0F,0x84,0x54,0xFE,0xFF,0xFF,0x49,0x83,0xCA,0x01,0xE9,0x4B,0xFE,
        0xFF,0xFF,0x66,0x0F,0x1F,0x44,0x00,0x00,0xC7,0x44,0x24,0x54,0x01,0x00,0x00,0x00,
        0xE9,0x90,0xFD,0xFF,0xFF,0x0F,0x1F,0x00,0x4C,0x89,0xD1,0x4C,0x89,0xDB,0x48,0x01,
        0xC1,0x48,0x11,0xD3,0xE9,0x41,0xFE,0xFF,0xFF,0x85,0xC9,0x74,0x21,0x8B,0x74,0x24,
        0x34,0x48,0x89,0xD7,0x89,0x5C,0x24,0x34,0x4C,0x89,0xDA,0x49,0x89,0xFB,0x89,0xF3,
        0x48,0x89,0xC6,0x4C,0x89,0xD0,0x49,0x89,0xF2,0xE9,0x60,0xFF,0xFF,0xFF,0x8B,0x4C,
        0x24,0x34,0x4C,0x89,0xD6,0x4C,0x89,0xDF,0x89,0x5C,0x24,0x34,0x49,0x89,0xC2,0x49,
        0x89,0xD3,0x48,0x89,0xF0,0x48,0x89,0xFA,0x89,0xCB,0xE9,0xDE,0xFD,0xFF,0xFF,0x90,
        0x85,0xD2,0x74,0x64,0x41,0x54,0x41,0x89,0xD4,0x55,0x44,0x89,0xC5,0x57,0x44,0x89,
        0xCF,0x56,0x48,0x89,0xCE,0x53,0x31,0xDB,0x48,0x83,0xEC,0x40,0x0F,0x1F,0x40,0x00,
        0x8D,0x53,0x08,0x8B,0x0C,0x9E,0x8D,0x43,0x10,0x41,0xB9,0x17,0x00,0x00,0x00,0x8B,
        0x14,0x96,0x89,0x7C,0x24,0x30,0x89,0x6C,0x24,0x28,0xC7,0x44,0x24,0x20,0x08,0x00,
        0x00,0x00,0x44,0x8B,0x04,0x86,0xE8,0xE5,0xFA,0xFF,0xFF,0x89,0x04,0x9E,0x48,0x83,
        0xC3,0x01,0x49,0x39,0xDC,0x75,0xC9,0x48,0x83,0xC4,0x40,0x5B,0x5E,0x5F,0x5D,0x41,
        0x5C,0xC3,0x66,0x0F,0x1F,0x44,0x00,0x00,0xC3,0x0F,0x1F,0x80,0x00,0x00,0x00,0x00,
        0x85,0xD2,0x74,0x64,0x41,0x54,0x41,0x89,0xD4,0x55,0x44,0x89,0xC5,0x57,0x44,0x89,
        0xCF,0x56,0x48,0x89,0xCE,0x53,0x31,0xDB,0x48,0x83,0xEC,0x40,0x0F,0x1F,0x40,0x00,
        0x8D,0x53,0x04,0x48,0x8B,0x0C,0xDE,0x8D,0x43,0x08,0x41,0xB9,0x34,0x00,0x00,0x00,
        0x48,0x8B,0x14,0xD6,0x89,0x7C,0x24,0x30,0x89,0x6C,0x24,0x28,0xC7,0x44,0x24,0x20,
        0x0B,0x00,0x00,0x00,0x4C,0x8B,0x04,0xC6,0xE8,0x73,0xFA,0xFF,0xFF,0x48,0x89,0x04,
        0xDE,0x48,0x83,0xC3,0x01,0x49,0x39,0xDC,0x75,0xC6,0x48,0x83,0xC4,0x40,0x5B,0x5E,
        0x5F,0x5D,0x41,0x5C,0xC3,0x0F,0x1F,0x00,0xC3,0x90,0x90,0x90,0x90,0x90,0x90,0x90,
        };
        return blob;
    }
    static constexpr uint32_t kFmaBlobSize = 1984;

    // ---- per-thread block access ----
    // Two modes:
    //  (a) session (m_sess): EmitInstr opened ONE block for the whole emulated instruction; m_blkId holds the
    //      block pointer and m_tmpId is a spare GPR. Helpers are then plain movups (no push/pop/pushfq).
    //  (b) standalone: every helper opens its own short block (RAX/RDX/FLAGS saved and restored).
    // The block is selected by TEB.ClientId.UniqueThread (gs:[0x48]) so threads never share YMM-high/scratch state.
    bool m_sess = false;
    int  m_blkId = 0, m_tmpId = 2, m_tmp2Id = -1;
    bool m_keepFlagsAtEnd = false;    // handler produced real EFLAGS (ucomiss, vtestps ...): do not restore saved flags
    uint32_t m_extraUsedMask = 0;     // GPRs a handler needs for itself (kept out of the session register pool)
    bool m_forceSession = false;      // set by handlers that need spare GPRs (always run inside a session)
    int  m_blkUses = 0;               // counted by the dry run to decide whether a session pays off

    // blk = block pointer, tmp = spare GPR (also used for the thread-id computation), tmp2 = optional 2nd spare GPR (-1 = none)
    void emitBlockBeginRegs(asmjit::x86::Assembler& a, int blkId, int tmpId, int tmp2Id = -1) {
        asmjit::x86::Gp blk = asmjit::x86::gpq(blkId);
        asmjit::x86::Gp tmp64 = asmjit::x86::gpq(tmpId);
        asmjit::x86::Gp tmp32 = asmjit::x86::gpd(tmpId);
        a.pushfq();
        a.push(blk);
        a.push(tmp64);
        if (tmp2Id >= 0) a.push(asmjit::x86::gpq(tmp2Id));
        // mov tmp32, gs:[0x48]
        a.db(0x65);
        if (tmpId >= 8) a.db(0x44);
        a.db(0x8B);
        a.db((uint8_t)(0x04 | ((tmpId & 7) << 3)));
        a.db(0x25); a.db(0x48); a.db(0x00); a.db(0x00); a.db(0x00);
        a.shr(tmp32, asmjit::Imm(2));
        a.and_(tmp32, asmjit::Imm((int64_t)(EMU_THREAD_SLOTS - 1)));
        a.imul(tmp32, tmp32, asmjit::Imm((int64_t)EMU_BLOCK_BYTES));
        a.lea(blk, asmjit::x86::ptr(m_ymmHighVA));                // RIP-relative to block 0
        a.add(blk, tmp64);
    }
    void emitBlockEndRegs(asmjit::x86::Assembler& a, int blkId, int tmpId, int tmp2Id, bool keepFlags) {
        if (tmp2Id >= 0) a.pop(asmjit::x86::gpq(tmp2Id));
        a.pop(asmjit::x86::gpq(tmpId));
        a.pop(asmjit::x86::gpq(blkId));
        if (keepFlags) a.lea(asmjit::x86::rsp, asmjit::x86::ptr(asmjit::x86::rsp, 8));   // drop saved flags, keep current ones
        else a.popfq();
    }
    void emitBlockBegin(asmjit::x86::Assembler& a) { emitBlockBeginRegs(a, 0, 2, -1); }   // rax = block, rdx = tmp
    void emitBlockEnd(asmjit::x86::Assembler& a) { emitBlockEndRegs(a, 0, 2, -1, false); }
    void emitBlockEnter(asmjit::x86::Assembler& a) { ++m_blkUses; if (!m_sess) emitBlockBegin(a); }
    void emitBlockLeave(asmjit::x86::Assembler& a) { if (!m_sess) emitBlockEnd(a); }
    asmjit::x86::Mem blockMem(int32_t off) const {
        return asmjit::x86::ptr(m_sess ? asmjit::x86::gpq(m_blkId) : asmjit::x86::rax, off);
    }
    // 32-bit GPR usable as a constant carrier (in a session it is already saved; standalone it must be saved by the user)
    asmjit::x86::Gp constTmp() const {
        return m_sess ? asmjit::x86::gpd(m_tmpId) : asmjit::x86::eax;
    }

    void emitSaveXmmToScratch(asmjit::x86::Assembler& a, asmjit::x86::Xmm x, int slot) {
        emitBlockEnter(a);
        a.movups(blockMem(scratchOff(slot)), x);
        emitBlockLeave(a);
    }
    void emitLoadXmmFromScratch(asmjit::x86::Assembler& a, asmjit::x86::Xmm x, int slot) {
        emitBlockEnter(a);
        a.movups(x, blockMem(scratchOff(slot)));
        emitBlockLeave(a);
    }
    void emitLoadYmmHigh(asmjit::x86::Assembler& a, int n, asmjit::x86::Xmm scratch) {
        emitBlockEnter(a);
        a.movups(scratch, blockMem(shadowOff(n)));
        emitBlockLeave(a);
    }
    void emitStoreYmmHigh(asmjit::x86::Assembler& a, int n, asmjit::x86::Xmm src) {
        emitBlockEnter(a);
        a.movups(blockMem(shadowOff(n)), src);
        emitBlockLeave(a);
    }

    static int ymmIndexFromOperand(const ZydisDecodedOperand& op) {
        if (op.type != ZYDIS_OPERAND_TYPE_REGISTER) return -1;
        uint16_t r = op.reg.value;
        if (r >= ZYDIS_REGISTER_YMM0 && r <= ZYDIS_REGISTER_YMM15)
            return (int)(r - ZYDIS_REGISTER_YMM0);
        if (r >= ZYDIS_REGISTER_XMM0 && r <= ZYDIS_REGISTER_XMM15)
            return (int)(r - ZYDIS_REGISTER_XMM0);
        return -1;
    }

    static bool isYmmOp(const ZydisDecodedOperand& op) {
        return op.type == ZYDIS_OPERAND_TYPE_REGISTER &&
            op.reg.value >= ZYDIS_REGISTER_YMM0 && op.reg.value <= ZYDIS_REGISTER_YMM15;
    }
    static bool is256BitOp(const ZydisDecodedOperand& op) {
        if (isYmmOp(op)) return true;
        if (op.type == ZYDIS_OPERAND_TYPE_MEMORY && (op.size == 256 || op.size == 32)) return true;
        if (op.size == 256 || op.size == 32) return true; // bits or bytes depending on Zydis
        return false;
    }



public:
    TargetPatcher() = default;
    ~TargetPatcher() { Unload(); }

    bool LoadExe(const std::string& path) {
        hFile = CreateFileA(path.c_str(), GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hFile == INVALID_HANDLE_VALUE) return false;
        fileSize = GetFileSize(hFile, nullptr);
        hMapping = CreateFileMappingA(hFile, nullptr, PAGE_READWRITE, 0, 0, nullptr);
        if (!hMapping) { CloseHandle(hFile); hFile = INVALID_HANDLE_VALUE; return false; }
        pBase = reinterpret_cast<uint8_t*>(MapViewOfFile(hMapping, FILE_MAP_ALL_ACCESS, 0, 0, 0));
        if (!pBase) { Unload(); return false; }
        dosHeader = reinterpret_cast<IMAGE_DOS_HEADER*>(pBase);
        if (dosHeader->e_magic != IMAGE_DOS_SIGNATURE) { Unload(); return false; }
        ntHeaders = reinterpret_cast<IMAGE_NT_HEADERS64*>(pBase + dosHeader->e_lfanew);
        if (ntHeaders->Signature != IMAGE_NT_SIGNATURE) { Unload(); return false; }
        return true;
    }

    void Unload() {
        if (pBase) { FlushViewOfFile(pBase, fileSize); UnmapViewOfFile(pBase); pBase = nullptr; }
        if (hMapping) { CloseHandle(hMapping); hMapping = NULL; }
        if (hFile != INVALID_HANDLE_VALUE) { CloseHandle(hFile); hFile = INVALID_HANDLE_VALUE; }
    }

    DWORD RvaToOffset(DWORD rva) {
        auto* sh = IMAGE_FIRST_SECTION(ntHeaders);
        for (int i = 0; i < ntHeaders->FileHeader.NumberOfSections; ++i) {
            DWORD secSize = sh[i].Misc.VirtualSize;
            if (secSize == 0) secSize = sh[i].SizeOfRawData;
            if (rva >= sh[i].VirtualAddress && rva < sh[i].VirtualAddress + secSize) {
                DWORD offset = rva - sh[i].VirtualAddress;
                if (offset < sh[i].SizeOfRawData) {
                    return sh[i].PointerToRawData + offset;
                }
                return 0;
            }
        }
        return 0;
    }

    bool IsExecutableSection(DWORD rva) {
        auto* sh = IMAGE_FIRST_SECTION(ntHeaders);
        for (int i = 0; i < ntHeaders->FileHeader.NumberOfSections; ++i) {
            DWORD secSize = sh[i].Misc.VirtualSize;
            if (secSize == 0) secSize = sh[i].SizeOfRawData;
            if (rva >= sh[i].VirtualAddress && rva < sh[i].VirtualAddress + secSize)
                return (sh[i].Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
        }
        return false;
    }

    bool GrowHeaders(DWORD requiredHeaderSize) {
        DWORD oldHeadersSize = ntHeaders->OptionalHeader.SizeOfHeaders;
        if (requiredHeaderSize <= oldHeadersSize) return true;

        DWORD shift = Align(requiredHeaderSize - oldHeadersSize, ntHeaders->OptionalHeader.FileAlignment);
        if (shift == 0) return true;

        std::cout << "[*] Расширение заголовков: сдвиг данных на " << shift << " байт...\n";

        // 1. Отмапливаем текущий вид
        if (pBase) { FlushViewOfFile(pBase, fileSize); UnmapViewOfFile(pBase); pBase = nullptr; }
        if (hMapping) { CloseHandle(hMapping); hMapping = NULL; }

        // 2. Читаем весь файл в память
        std::vector<uint8_t> fileData(fileSize);
        DWORD read = 0;
        SetFilePointer(hFile, 0, nullptr, FILE_BEGIN);
        if (!ReadFile(hFile, fileData.data(), fileSize, &read, nullptr) || read != fileSize) {
            std::cerr << "[-] Ошибка чтения файла для расширения заголовков\n";
            return false;
        }

        // 3. Сдвигаем данные
        fileData.resize(fileSize + shift);
        std::move_backward(fileData.begin() + oldHeadersSize, fileData.begin() + fileSize, fileData.begin() + fileSize + shift);
        std::fill(fileData.begin() + oldHeadersSize, fileData.begin() + oldHeadersSize + shift, 0);

        // 4. Обновляем PE-структуры в буфере
        auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(fileData.data());
        auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(fileData.data() + dos->e_lfanew);
        nt->OptionalHeader.SizeOfHeaders += shift;

        auto* sec = IMAGE_FIRST_SECTION(nt);
        for (int i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
            sec[i].PointerToRawData += shift;
        }

        // 5. Записываем обратно в файл
        SetFilePointer(hFile, 0, nullptr, FILE_BEGIN);
        DWORD written = 0;
        if (!WriteFile(hFile, fileData.data(), (DWORD)fileData.size(), &written, nullptr) || written != fileData.size()) {
            std::cerr << "[-] Ошибка записи файла после расширения заголовков\n";
            return false;
        }
        SetEndOfFile(hFile);
        fileSize += shift;

        // 6. Пересоздаём маппинг
        hMapping = CreateFileMappingA(hFile, nullptr, PAGE_READWRITE, 0, 0, nullptr);
        if (!hMapping) {
            std::cerr << "[!] CreateFileMappingA failed in GrowHeaders. Error: " << GetLastError() << "\n";
            return false;
        }
        pBase = reinterpret_cast<uint8_t*>(MapViewOfFile(hMapping, FILE_MAP_ALL_ACCESS, 0, 0, 0));
        if (!pBase) {
            std::cerr << "[!] MapViewOfFile failed in GrowHeaders. Error: " << GetLastError() << "\n";
            return false;
        }

        dosHeader = reinterpret_cast<IMAGE_DOS_HEADER*>(pBase);
        ntHeaders = reinterpret_cast<IMAGE_NT_HEADERS64*>(pBase + dosHeader->e_lfanew);

        std::cout << "[+] Заголовки успешно расширены. Новый SizeOfHeaders: 0x" << std::hex << ntHeaders->OptionalHeader.SizeOfHeaders << std::dec << "\n";
        return true;
    }

    DWORD CreateEmuSection(DWORD sizeNeeded) {
        auto* sh = IMAGE_FIRST_SECTION(ntHeaders);
        int numSec = ntHeaders->FileHeader.NumberOfSections;

        DWORD hdrSize = dosHeader->e_lfanew + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) +
            ntHeaders->FileHeader.SizeOfOptionalHeader + ((numSec + 1) * sizeof(IMAGE_SECTION_HEADER));

        if (hdrSize > ntHeaders->OptionalHeader.SizeOfHeaders) {
            if (!GrowHeaders(hdrSize)) {
                std::cerr << "[!] Не удалось расширить заголовки PE-файла\n";
                return 0;
            }
            sh = IMAGE_FIRST_SECTION(ntHeaders);
            numSec = ntHeaders->FileHeader.NumberOfSections;
        }

        // Ищем максимальный виртуальный адрес и физическое смещение среди ВСЕХ секций
        DWORD maxVA = 0;
        DWORD maxOff = ntHeaders->OptionalHeader.SizeOfHeaders;
        for (int i = 0; i < numSec; ++i) {
            DWORD secVA = sh[i].VirtualAddress + sh[i].Misc.VirtualSize;
            if (secVA > maxVA) maxVA = secVA;
            DWORD secOff = sh[i].PointerToRawData + sh[i].SizeOfRawData;
            if (secOff > maxOff) maxOff = secOff;
        }

        DWORD newRVA = Align(maxVA, ntHeaders->OptionalHeader.SectionAlignment);
        // Прикрепляем секцию в самый конец файла, чтобы не затереть оверлей или подпись
        DWORD newOff = Align(std::max<DWORD>(maxOff, fileSize), ntHeaders->OptionalHeader.FileAlignment);
        DWORD newSize = Align(sizeNeeded, ntHeaders->OptionalHeader.FileAlignment);

        std::cout << "[*] Создание секции: RVA=" << std::hex << newRVA
            << ", Offset=" << newOff << ", Size=" << newSize
            << ", current fileSize=" << fileSize << std::dec << "\n";

        if (newRVA == 0) {
            std::cerr << "[!] newRVA is 0 (ошибка вычисления RVA)\n";
            return 0;
        }

        if (newOff + newSize > fileSize) {
            std::cout << "[*] Расширение файла до " << std::hex << (newOff + newSize) << std::dec << " байт...\n";
            FlushViewOfFile(pBase, fileSize);
            UnmapViewOfFile(pBase); pBase = nullptr;
            CloseHandle(hMapping); hMapping = NULL;

            LARGE_INTEGER li;
            li.QuadPart = newOff + newSize;
            SetFilePointerEx(hFile, li, nullptr, FILE_BEGIN);

            if (!SetEndOfFile(hFile)) {
                std::cerr << "[!] SetEndOfFile failed. Error: " << GetLastError() << "\n";
                return 0;
            }
            fileSize = newOff + newSize;

            hMapping = CreateFileMappingA(hFile, nullptr, PAGE_READWRITE, 0, 0, nullptr);
            if (!hMapping) {
                std::cerr << "[!] CreateFileMappingA failed. Error: " << GetLastError() << "\n";
                return 0;
            }
            pBase = reinterpret_cast<uint8_t*>(MapViewOfFile(hMapping, FILE_MAP_ALL_ACCESS, 0, 0, 0));
            if (!pBase) {
                std::cerr << "[!] MapViewOfFile failed. Error: " << GetLastError() << "\n";
                return 0;
            }
            dosHeader = reinterpret_cast<IMAGE_DOS_HEADER*>(pBase);
            ntHeaders = reinterpret_cast<IMAGE_NT_HEADERS64*>(pBase + dosHeader->e_lfanew);
            sh = IMAGE_FIRST_SECTION(ntHeaders);
        }

        auto& ns = sh[numSec];
        memset(ns.Name, 0, 8);
        memcpy(ns.Name, ".emu", 4);
        ns.Misc.VirtualSize = sizeNeeded;
        ns.VirtualAddress = newRVA;
        ns.SizeOfRawData = newSize;
        ns.PointerToRawData = newOff;
        ns.Characteristics = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE;

        if (newOff + newSize <= fileSize) {
            memset(pBase + newOff, 0x90, newSize);
        }
        else {
            std::cerr << "[!] Ошибка: newOff + newSize выходит за пределы файла!\n";
            return 0;
        }

        ntHeaders->FileHeader.NumberOfSections++;
        ntHeaders->OptionalHeader.SizeOfImage = Align(newRVA + ns.Misc.VirtualSize, ntHeaders->OptionalHeader.SectionAlignment);

        m_emuSectionSize = newSize; // Сохраняем реальный размер для защиты от переполнения
        return newRVA;
    }

    void UpdateCheckSum() {
        DWORD hs = 0, cs = 0;
        CheckSumMappedFile(pBase, fileSize, &hs, &cs);
        ntHeaders->OptionalHeader.CheckSum = cs;
    }

    void LogUnsupported(const std::string& mnemonicText) {
        if (mnemonicText.empty()) return;
        std::string m = mnemonicText;
        std::transform(m.begin(), m.end(), m.begin(), ::tolower);
        if (loggedUnsupported.find(m) != loggedUnsupported.end()) return;
        loggedUnsupported.insert(m);

        std::ofstream out("Unsupported.txt", std::ios::app);
        if (out.is_open()) {
            out << m << "\n";
        }
    }

    // Парсер x64dbg логов (для UD.txt и аналогичных)
    std::vector<CrashLogEntry> ParseX64DbgLogFile(const std::string& logFilePath) {
        std::vector<CrashLogEntry> entries;
        std::ifstream file(logFilePath);

        if (!file.is_open()) {
            std::cerr << "[-] Не удалось открыть файл лога x64dbg: " << logFilePath << "\n";
            return entries;
        }

        std::string line;
        // Формат x64dbg: hellraiser-win64-shipping:$7F78683  | C5FA101D 3DD93F02        | vmovss xmm3,...
        // допускаем пробелы вокруг ':'  (shipping :$7F78636)
        // $XXXXXXXX = RVA
        std::regex logPattern(R"(([^\s:]+)\s*:\s*\$([0-9a-fA-F]+)\s*\|\s*([0-9a-fA-F\s]+)\s*\|\s*(.*))");

        while (std::getline(file, line)) {
            // убрать BOM / лишние пробелы
            if (!line.empty() && (unsigned char)line[0] == 0xEF) line = line.substr(3);
            while (!line.empty() && (line.back() == '\r' || line.back() == ' ' || line.back() == '\t'))
                line.pop_back();
            if (line.empty() || line[0] == '#' || line[0] == ';') continue;

            std::smatch match;
            if (std::regex_search(line, match, logPattern)) {
                CrashLogEntry entry;
                entry.moduleName = match[1].str();
                entry.rva = static_cast<DWORD>(std::stoul(match[2].str(), nullptr, 16));
                // instruction text — только мнемоника и операнды, обрезаем хвост
                std::string text = match[4].str();
                size_t end = text.find_first_of("|\r\n");
                if (end != std::string::npos) text = text.substr(0, end);
                while (!text.empty() && (text.back() == ' ' || text.back() == '\t')) text.pop_back();
                entry.instructionText = text;
                entry.instructionLength = 0;
                entries.push_back(entry);
            }
        }

        std::cout << "[+] Загружено инструкций из x64dbg лога (" << logFilePath << "): " << entries.size() << "\n";
        if (!entries.empty()) {
            std::cout << "    Пример: RVA 0x" << std::hex << entries.front().rva << std::dec
                << "  \"" << entries.front().instructionText << "\"\n";
            if (entries.size() > 1)
                std::cout << "    ... и ещё " << (entries.size() - 1) << " шт.\n";
        }
        return entries;
    }

    bool operandUsesXmm(const ZydisDecodedOperand& op, uint16_t xmmId) {
        if (op.type == ZYDIS_OPERAND_TYPE_REGISTER) {
            uint16_t reg = op.reg.value;
            if (reg >= ZYDIS_REGISTER_XMM0 && reg <= ZYDIS_REGISTER_XMM15) return reg == xmmId;
            if (reg >= ZYDIS_REGISTER_YMM0 && reg <= ZYDIS_REGISTER_YMM15)
                return (ZYDIS_REGISTER_XMM0 + (reg - ZYDIS_REGISTER_YMM0)) == xmmId;
        }
        return false;
    }

    asmjit::x86::Xmm FindFreeXmmScratch(const std::vector<ZydisDecodedOperand>& ops) {
        for (int xmmId = ZYDIS_REGISTER_XMM15; xmmId >= ZYDIS_REGISTER_XMM0; --xmmId) {
            bool used = false;
            for (const auto& op : ops) if (operandUsesXmm(op, (uint16_t)xmmId)) { used = true; break; }
            if (!used) return asmjit::x86::xmm(xmmId - ZYDIS_REGISTER_XMM0);
        }
        return asmjit::x86::Xmm();
    }

    void SaveXmmToStack(asmjit::x86::Assembler& a, asmjit::x86::Xmm scratch) {
        a.push(asmjit::x86::rax);
        a.sub(asmjit::x86::rsp, 16);
        a.movups(asmjit::x86::ptr(asmjit::x86::rsp), scratch);
    }

    void RestoreXmmFromStack(asmjit::x86::Assembler& a, asmjit::x86::Xmm scratch) {
        a.movups(scratch, asmjit::x86::ptr(asmjit::x86::rsp));
        a.add(asmjit::x86::rsp, 16);
        a.pop(asmjit::x86::rax);
    }

    bool EmulateXGETBV(asmjit::x86::Assembler& a) {
        a.xor_(asmjit::x86::eax, asmjit::x86::eax);
        a.xor_(asmjit::x86::edx, asmjit::x86::edx);
        return true;
    }
    
    // FIX: the old version used dst as a temp for the high lane AFTER writing the low lane
    // (destroying it) and, for imm=1, overwrote dst before reading src2 when dst==src2.
    bool EmulateVINSERTF128(asmjit::x86::Assembler& a, const std::vector<ZydisDecodedOperand>& ops,
        asmjit::Operand& op0, asmjit::Operand& op1, asmjit::Operand& op2, asmjit::Operand& op3) {
        // vinsertf128 dest, src1, src2, imm8
        if (!op0.isReg() || ops.size() < 3) return false;
        int yd = ymmIndexFromOperand(ops[0]);
        int y1 = ymmIndexFromOperand(ops[1]);
        if (yd < 0 || y1 < 0) return false;

        asmjit::x86::Xmm dst = asmjit::x86::xmm(yd);
        int imm = 0;
        if (op3.isImm()) imm = static_cast<int>(op3.as<asmjit::Imm>().value()) & 1;

        if (imm == 0) {
            // high(dest) = high(src1)  -- done first, dst low is saved/restored around it
            if (y1 != yd) {
                emitSaveXmmToScratch(a, dst, 1);
                emitLoadYmmHigh(a, y1, dst);
                emitStoreYmmHigh(a, yd, dst);
                emitLoadXmmFromScratch(a, dst, 1);
            }
            // low(dest) = src2
            if (op2.isReg()) {
                int s2_id = ymmIndexFromOperand(ops[2]);
                asmjit::x86::Xmm src2 = asmjit::x86::xmm(s2_id >= 0 ? s2_id : op2.as<asmjit::x86::Reg>().id());
                if (dst.id() != src2.id()) a.movaps(dst, src2);
            }
            else if (op2.isMem()) {
                asmjit::x86::Mem m = op2.as<asmjit::x86::Mem>();
                m.setSize(16);
                a.movups(dst, m);
            }
        }
        else {
            // high(dest) = src2  -- done first, while src2 (possibly == dst) is still intact
            if (op2.isReg()) {
                int s2_id = ymmIndexFromOperand(ops[2]);
                asmjit::x86::Xmm src2 = asmjit::x86::xmm(s2_id >= 0 ? s2_id : op2.as<asmjit::x86::Reg>().id());
                emitStoreYmmHigh(a, yd, src2);
            }
            else if (op2.isMem()) {
                asmjit::x86::Mem m = op2.as<asmjit::x86::Mem>();
                m.setSize(16);
                emitSaveXmmToScratch(a, dst, 1);
                a.movups(dst, m);
                emitStoreYmmHigh(a, yd, dst);
                emitLoadXmmFromScratch(a, dst, 1);
            }
            // low(dest) = low(src1)
            if (y1 != yd) a.movaps(dst, asmjit::x86::xmm(y1));
        }
        return true;
    }

    bool EmulateVZEROUPPER(asmjit::x86::Assembler& a) {
        a.nop();
        return true;
    }

    bool EmulateVMOVUPS(asmjit::x86::Assembler& a, const ZydisDecodedInstruction&,
        const std::vector<ZydisDecodedOperand>&, asmjit::Operand& op0, asmjit::Operand& op1) {
        // YMM (32-byte) → operate on low 128 only. On 32-byte store duplicate low to high
        // (matches HellRaiser pattern where both lanes are identical after broadcast+insert).
        if (op0.isReg() && op1.isMem()) {
            asmjit::x86::Mem m = op1.as<asmjit::x86::Mem>();
            m.setSize(16);
            a.movups(asmjit::x86::xmm(op0.as<asmjit::x86::Reg>().id()), m);
            return true;
        }
        else if (op0.isMem() && op1.isReg()) {
            asmjit::x86::Mem m = op0.as<asmjit::x86::Mem>();
            size_t origSize = m.size();
            m.setSize(16);
            a.movups(m, asmjit::x86::xmm(op1.as<asmjit::x86::Reg>().id()));
            if (origSize == 32) {
                asmjit::x86::Mem m2 = m;
                m2.addOffset(16);
                a.movups(m2, asmjit::x86::xmm(op1.as<asmjit::x86::Reg>().id()));
            }
            return true;
        }
        else if (op0.isReg() && op1.isReg()) {
            a.movaps(asmjit::x86::xmm(op0.as<asmjit::x86::Reg>().id()), asmjit::x86::xmm(op1.as<asmjit::x86::Reg>().id()));
            return true;
        }
        return false;
    }

    bool EmulateVMOVAPS(asmjit::x86::Assembler& a, const ZydisDecodedInstruction&,
        const std::vector<ZydisDecodedOperand>&, asmjit::Operand& op0, asmjit::Operand& op1) {
        if (op0.isReg() && op1.isMem()) {
            asmjit::x86::Mem m = op1.as<asmjit::x86::Mem>();
            m.setSize(16);
            a.movaps(asmjit::x86::xmm(op0.as<asmjit::x86::Reg>().id()), m);
            return true;
        }
        else if (op0.isMem() && op1.isReg()) {
            asmjit::x86::Mem m = op0.as<asmjit::x86::Mem>();
            size_t origSize = m.size();
            m.setSize(16);
            a.movaps(m, asmjit::x86::xmm(op1.as<asmjit::x86::Reg>().id()));
            if (origSize == 32) {
                asmjit::x86::Mem m2 = m;
                m2.addOffset(16);
                a.movaps(m2, asmjit::x86::xmm(op1.as<asmjit::x86::Reg>().id()));
            }
            return true;
        }
        else if (op0.isReg() && op1.isReg()) {
            a.movaps(asmjit::x86::xmm(op0.as<asmjit::x86::Reg>().id()), asmjit::x86::xmm(op1.as<asmjit::x86::Reg>().id()));
            return true;
        }
        return false;
    }

    // FIX: vmovsd used to be emulated with movss (32-bit) -> doubles were truncated/corrupted.
    bool EmulateVMOVSS(asmjit::x86::Assembler& a, const ZydisDecodedInstruction& inst,
        const std::vector<ZydisDecodedOperand>& ops, asmjit::Operand& op0, asmjit::Operand& op1, asmjit::Operand& op2) {
        const bool sd = (inst.mnemonic == ZYDIS_MNEMONIC_VMOVSD);
        const asmjit::InstId movId = sd ? asmjit::x86::Inst::kIdMovsd : asmjit::x86::Inst::kIdMovss;
        const uint32_t memSize = sd ? 8 : 4;

        if (op0.isMem() && op1.isReg()) {
            asmjit::x86::Mem m = op0.as<asmjit::x86::Mem>();
            m.setSize(memSize);
            a.emit(movId, m, asmjit::x86::xmm(op1.as<asmjit::x86::Reg>().id()));
            return true;
        }
        if (!op0.isReg()) return false;
        asmjit::x86::Xmm dstXmm = asmjit::x86::xmm(op0.as<asmjit::x86::Reg>().id());

        if (ops.size() >= 3 && op1.isReg() && op2.isReg()) {
            asmjit::x86::Xmm s1 = asmjit::x86::xmm(op1.as<asmjit::x86::Reg>().id());
            asmjit::x86::Xmm s2 = asmjit::x86::xmm(op2.as<asmjit::x86::Reg>().id());
            if (dstXmm.id() == s2.id() && dstXmm.id() != s1.id()) {
                // result = { low(src2), upper(src1) }, but dst already holds src2
                auto scratch = FindFreeXmmScratch(ops);
                if (scratch.isNone()) return false;
                emitSaveXmmToScratch(a, scratch, 3);
                a.movaps(scratch, s1);
                a.emit(movId, scratch, dstXmm);
                a.movaps(dstXmm, scratch);
                emitLoadXmmFromScratch(a, scratch, 3);
                return true;
            }
            if (dstXmm.id() != s1.id()) a.movaps(dstXmm, s1);
            if (dstXmm.id() != s2.id()) a.emit(movId, dstXmm, s2);
            return true;
        }
        if (op1.isReg()) {
            a.emit(movId, dstXmm, asmjit::x86::xmm(op1.as<asmjit::x86::Reg>().id()));
            return true;
        }
        else if (op1.isMem()) {
            // SSE movss/movsd xmm,mem zero the upper bits, exactly like the AVX form
            asmjit::x86::Mem m = op1.as<asmjit::x86::Mem>();
            m.setSize(memSize);
            a.emit(movId, dstXmm, m);
            return true;
        }
        return false;
    }

    bool EmulateVMOVDQU(asmjit::x86::Assembler& a, const ZydisDecodedInstruction&,
        const std::vector<ZydisDecodedOperand>&, asmjit::Operand& op0, asmjit::Operand& op1) {
        // Dual-lane when possible; EmitInstr path is preferred for YMM
        if (op0.isReg() && op1.isMem()) {
            asmjit::x86::Mem m = op1.as<asmjit::x86::Mem>();
            m.setSize(16);
            a.movdqu(asmjit::x86::xmm(op0.as<asmjit::x86::Reg>().id()), m);
            return true;
        }
        else if (op0.isMem() && op1.isReg()) {
            asmjit::x86::Mem m = op0.as<asmjit::x86::Mem>();
            size_t origSize = m.size();
            m.setSize(16);
            a.movdqu(m, asmjit::x86::xmm(op1.as<asmjit::x86::Reg>().id()));
            if (origSize == 32) {
                asmjit::x86::Mem m2 = m;
                m2.addOffset(16);
                a.movdqu(m2, asmjit::x86::xmm(op1.as<asmjit::x86::Reg>().id()));
            }
            return true;
        }
        else if (op0.isReg() && op1.isReg()) {
            a.movdqa(asmjit::x86::xmm(op0.as<asmjit::x86::Reg>().id()), asmjit::x86::xmm(op1.as<asmjit::x86::Reg>().id()));
            return true;
        }
        return false;
    }

    // vcvtsi2ss / vcvtsi2sd (AVX form preserves other lanes from src1 XMM)
    // FIX: 64-bit integer sources were truncated to 32 bit.
    bool EmulateVCVTSI2S(asmjit::x86::Assembler& a, bool dbl, const std::vector<ZydisDecodedOperand>& ops,
        asmjit::Operand& op0, asmjit::Operand& op1, asmjit::Operand& op2) {
        if (!op0.isReg() || ops.size() < 3) return false;
        asmjit::x86::Xmm dst = asmjit::x86::xmm(op0.as<asmjit::x86::Reg>().id());
        if (op1.isReg()) {
            asmjit::x86::Xmm src1 = asmjit::x86::xmm(op1.as<asmjit::x86::Reg>().id());
            if (dst.id() != src1.id()) a.movaps(dst, src1);
        }
        const asmjit::InstId cvtId = dbl ? asmjit::x86::Inst::kIdCvtsi2sd : asmjit::x86::Inst::kIdCvtsi2ss;
        const bool is64 = (ops[2].size == 64);
        if (ops[2].type == ZYDIS_OPERAND_TYPE_REGISTER) {
            int idx = ZydisToAsmJitMapper::gpArchIndex(ops[2].reg.value);
            if (idx < 0) return false;
            if (is64) a.emit(cvtId, dst, asmjit::x86::gpq(idx));
            else      a.emit(cvtId, dst, asmjit::x86::gpd(idx));
            return true;
        }
        if (op2.isMem()) {
            asmjit::x86::Mem m = op2.as<asmjit::x86::Mem>();
            m.setSize(is64 ? 8 : 4);
            a.emit(cvtId, dst, m);
            return true;
        }
        return false;
    }

    // FIX: the temp register is now ALWAYS saved/restored (xmm6-xmm15 are callee-saved:
    // clobbering a "free" xmm corrupted live program state -> garbage in audio).
    bool EmulateAVX_FP_Imm(asmjit::x86::Assembler& a, asmjit::InstId sseInstId,
        const std::vector<ZydisDecodedOperand>& ops, asmjit::Operand& op0, asmjit::Operand& op1, asmjit::Operand& op2, asmjit::Operand& op3) {
        if (!op0.isReg() || op2.isNone()) return false;
        asmjit::x86::Xmm dstXmm = asmjit::x86::xmm(op0.as<asmjit::x86::Reg>().id());
        asmjit::Operand src2 = op2;
        if (src2.isMem()) { asmjit::x86::Mem m = src2.as<asmjit::x86::Mem>(); m.setSize(16); src2 = m; }
        const bool src1IsDst = op1.isReg() && op1.as<asmjit::x86::Reg>().id() == dstXmm.id();
        const bool collide = op2.isReg() && (dstXmm.id() == op2.as<asmjit::x86::Reg>().id()) && !src1IsDst;
        if (collide) {
            auto scratch = FindFreeXmmScratch(ops);
            if (scratch.isNone()) return false;
            emitSaveXmmToScratch(a, scratch, 3);
            if (op1.isReg()) a.movups(scratch, asmjit::x86::xmm(op1.as<asmjit::x86::Reg>().id()));
            else if (op1.isMem()) { asmjit::x86::Mem m = op1.as<asmjit::x86::Mem>(); m.setSize(16); a.movups(scratch, m); }
            if (op3.isImm()) a.emit(sseInstId, scratch, src2, op3);
            else a.emit(sseInstId, scratch, src2);
            a.movups(dstXmm, scratch);
            emitLoadXmmFromScratch(a, scratch, 3);
            return true;
        }
        if (op1.isReg()) {
            asmjit::x86::Xmm src1Xmm = asmjit::x86::xmm(op1.as<asmjit::x86::Reg>().id());
            if (dstXmm.id() != src1Xmm.id()) a.movups(dstXmm, src1Xmm);
        }
        else if (op1.isMem()) {
            asmjit::x86::Mem m = op1.as<asmjit::x86::Mem>(); m.setSize(16);
            a.movups(dstXmm, m);
        }
        if (op3.isImm()) a.emit(sseInstId, dstXmm, src2, op3);
        else a.emit(sseInstId, dstXmm, src2);
        return true;
    }

    bool EmulateAVX_FP(asmjit::x86::Assembler& a, asmjit::InstId sseInstId,
        const std::vector<ZydisDecodedOperand>& ops, asmjit::Operand& op0, asmjit::Operand& op1, asmjit::Operand& op2) {
        if (!op0.isReg() || op2.isNone()) return false;
        asmjit::x86::Xmm dstXmm = asmjit::x86::xmm(op0.as<asmjit::x86::Reg>().id());

        asmjit::Operand src2 = op2;
        if (src2.isMem()) {
            asmjit::x86::Mem m = src2.as<asmjit::x86::Mem>();
            m.setSize(16);
            src2 = m;
        }

        // dst==src1 (incl. dst==src1==src2, e.g. "vxorps x,x,x") needs no temp at all
        const bool src1IsDst = op1.isReg() && op1.as<asmjit::x86::Reg>().id() == dstXmm.id();
        const bool collide = op2.isReg() && (dstXmm.id() == op2.as<asmjit::x86::Reg>().id()) && !src1IsDst;
        if (collide) {
            asmjit::x86::Xmm scratch = FindFreeXmmScratch(ops);
            if (scratch.isNone()) return false;
            emitSaveXmmToScratch(a, scratch, 3);
            if (op1.isReg())
                a.movups(scratch, asmjit::x86::xmm(op1.as<asmjit::x86::Reg>().id()));
            else if (op1.isMem()) {
                asmjit::x86::Mem m = op1.as<asmjit::x86::Mem>();
                m.setSize(16);
                a.movups(scratch, m);
            }
            a.emit(sseInstId, scratch, src2);
            a.movups(dstXmm, scratch);
            emitLoadXmmFromScratch(a, scratch, 3);
            return true;
        }

        if (op1.isReg()) {
            asmjit::x86::Xmm src1Xmm = asmjit::x86::xmm(op1.as<asmjit::x86::Reg>().id());
            if (dstXmm.id() != src1Xmm.id()) a.movups(dstXmm, src1Xmm);
        }
        else if (op1.isMem()) {
            asmjit::x86::Mem m = op1.as<asmjit::x86::Mem>();
            m.setSize(16);
            a.movups(dstXmm, m);
        }

        a.emit(sseInstId, dstXmm, src2);
        return true;
    }

    bool EmulateAVX_FP_Unary(asmjit::x86::Assembler& a, asmjit::InstId sseInstId,
        const std::vector<ZydisDecodedOperand>&, asmjit::Operand& op0, asmjit::Operand& op1) {
        if (!op0.isReg()) return false;
        asmjit::x86::Xmm dstXmm = asmjit::x86::xmm(op0.as<asmjit::x86::Reg>().id());

        if (op1.isReg()) {
            asmjit::x86::Xmm src1Xmm = asmjit::x86::xmm(op1.as<asmjit::x86::Reg>().id());
            a.emit(sseInstId, dstXmm, src1Xmm);
        }
        else if (op1.isMem()) {
            a.emit(sseInstId, dstXmm, op1.as<asmjit::x86::Mem>());
        }
        else return false;

        return true;
    }

    std::string GetFirstWordLower(const std::string& text) {
        std::string word;
        for (char c : text) {
            if (std::isspace((unsigned char)c) || c == '\0') break;
            word += (char)std::tolower((unsigned char)c);
        }
        return word;
    }

    // ===== F16C software emulation cores (SSE2 only, integer + one addps/subps with normal operands) =====
    // Rounding: round-to-nearest-even (MXCSR default). Pure functions: no class state.
    // Load a 32-bit constant replicated into all 4 lanes of xmm C (RAX is saved/restored, flags untouched).
    // CT = 32-bit GPR used as the constant carrier; CS = true -> save/restore it around the load.
    static void h16c_const(asmjit::x86::Assembler& a, asmjit::x86::Xmm c, uint32_t v, asmjit::x86::Gp CT, bool CS) {
        asmjit::x86::Gp CT64 = asmjit::x86::gpq(CT.id());
        if (CS) a.push(CT64);
        a.mov(CT, asmjit::Imm((int64_t)v));
        a.movd(c, CT);
        a.pshufd(c, c, asmjit::Imm(0));
        if (CS) a.pop(CT64);
    }

    // W: four half-floats in the low 64 bits (upper bits ignored)  ->  four floats. T1..T4, C: temps.
    static void emitHalfToFloat4(asmjit::x86::Assembler& a, asmjit::x86::Xmm W,
        asmjit::x86::Xmm T1, asmjit::x86::Xmm T2, asmjit::x86::Xmm T3, asmjit::x86::Xmm T4, asmjit::x86::Xmm C,
        asmjit::x86::Gp CT, bool CS) {
        a.pxor(T1, T1);
        a.punpcklwd(W, T1);                                   // 4 x u32 (h)
        a.movaps(T1, W);
        h16c_const(a, C, 0x8000, CT, CS);     a.pand(T1, C);  a.pslld(T1, 16);   // T1 = sign << 16
        h16c_const(a, C, 0x7FFF, CT, CS);     a.pand(W, C);   a.pslld(W, 13);    // W = (h & 0x7FFF) << 13
        a.movaps(T2, W);
        h16c_const(a, C, 0x0F800000, CT, CS); a.pand(T2, C);                     // T2 = shifted exponent
        // payload-nonzero test (for quieting sNaN): T4 = (W & 0x007FFFFF) == 0  (zero payload mask)
        a.movaps(T4, W);
        h16c_const(a, C, 0x007FFFFF, CT, CS); a.pand(T4, C);
        a.pxor(T3, T3);
        a.pcmpeqd(T4, T3);                                               // T4 = payload==0 mask
        h16c_const(a, C, 0x38000000, CT, CS); a.paddd(W, C);                     // rebias
        // inf/nan lanes: exponent field all ones -> extra rebias
        a.movaps(T3, T2);
        h16c_const(a, C, 0x0F800000, CT, CS); a.pcmpeqd(T3, C);                  // T3 = isInfNan
        a.movaps(C, T3);                                                 // C = isInfNan
        a.pandn(T4, C);                                                  // T4 = isInfNan & payload!=0  (= NaN)
        h16c_const(a, C, 0x00400000, CT, CS); a.pand(T4, C);                     // quiet bit for NaN lanes
        h16c_const(a, C, 0x38000000, CT, CS); a.pand(T3, C); a.paddd(W, T3);
        a.por(W, T4);
        // zero/denormal lanes: add 1<<23 as integer, then subtract 2^-14 as float
        a.pxor(T3, T3); a.pcmpeqd(T2, T3);                               // T2 = isZeroOrDenorm
        a.movaps(T3, W);
        h16c_const(a, C, 0x00800000, CT, CS); a.paddd(T3, C);
        h16c_const(a, C, 0x38800000, CT, CS); a.subps(T3, C);
        a.pand(T3, T2); a.pandn(T2, W); a.por(T3, T2);
        a.movaps(W, T3);
        a.por(W, T1);                                                    // sign
    }

    // S: four floats (preserved). R: receives 4 x u32 halves (each <= 0xFFFF), T1..T4, C: temps.
    static void emitFloatToHalf4(asmjit::x86::Assembler& a, asmjit::x86::Xmm R, asmjit::x86::Xmm S,
        asmjit::x86::Xmm T1, asmjit::x86::Xmm T2, asmjit::x86::Xmm T3, asmjit::x86::Xmm T4, asmjit::x86::Xmm C,
        asmjit::x86::Gp CT, bool CS) {
        a.movaps(T1, S);
        a.movaps(T2, T1);
        h16c_const(a, C, 0x80000000, CT, CS); a.pand(T2, C);                     // T2 = sign
        a.pxor(T1, T2);                                                  // T1 = |f| bits
        // normal range: ((a - 0x38000000) + 0xFFF + ((a>>13)&1)) >> 13
        a.movaps(R, T1); a.psrld(R, 13);
        h16c_const(a, C, 1, CT, CS);          a.pand(R, C);
        a.paddd(R, T1);
        h16c_const(a, C, 0xC8000FFF, CT, CS); a.paddd(R, C);
        a.psrld(R, 13);
        // subnormal half range (|f| < 2^-14): FP add of 0.5 does the rounding, then integer subtract
        a.movaps(T3, T1);
        h16c_const(a, C, 0x3F000000, CT, CS); a.addps(T3, C); a.psubd(T3, C);
        h16c_const(a, C, 0x38800000, CT, CS); a.pcmpgtd(C, T1);                  // C = (2^-14 > |f|)
        a.pand(T3, C); a.pandn(C, R); a.por(T3, C); a.movaps(R, T3);
        // overflow (|f| >= 65520) and +-inf -> 0x7C00
        a.movaps(T4, T1);
        h16c_const(a, C, 0x477FEFFF, CT, CS); a.pcmpgtd(T4, C);
        h16c_const(a, C, 0x7C00, CT, CS);     a.pand(C, T4);
        a.pandn(T4, R); a.por(T4, C); a.movaps(R, T4);
        // NaN -> 0x7E00 | top 9..10 payload bits (quiet)
        a.movaps(T3, T1); a.psrld(T3, 13);
        h16c_const(a, C, 0x3FF, CT, CS);      a.pand(T3, C);
        h16c_const(a, C, 0x7E00, CT, CS);     a.por(T3, C);
        h16c_const(a, C, 0x7F800000, CT, CS); a.pcmpgtd(T1, C);                  // T1 = isNaN
        a.pand(T3, T1); a.pandn(T1, R); a.por(T1, T3); a.movaps(R, T1);
        a.psrld(T2, 16); a.por(R, T2);                                   // sign
    }

    // ---------- temp-register helpers (temps are always saved/restored in the per-thread block) ----------
    bool FindFreeXmms(const std::vector<ZydisDecodedOperand>& ops, int n, asmjit::x86::Xmm* out) {
        int cnt = 0;
        for (int id = 15; id >= 0 && cnt < n; --id) {
            bool used = false;
            for (const auto& op : ops)
                if (operandUsesXmm(op, (uint16_t)(ZYDIS_REGISTER_XMM0 + id))) { used = true; break; }
            if (!used) out[cnt++] = asmjit::x86::xmm(id);
        }
        return cnt == n;
    }
    void saveTemps(asmjit::x86::Assembler& a, const asmjit::x86::Xmm* t, int n, int firstSlot) {
        for (int i = 0; i < n; ++i) emitSaveXmmToScratch(a, t[i], firstSlot + i);
    }
    void restoreTemps(asmjit::x86::Assembler& a, const asmjit::x86::Xmm* t, int n, int firstSlot) {
        for (int i = 0; i < n; ++i) emitLoadXmmFromScratch(a, t[i], firstSlot + i);
    }

    // ---------- F16C: vcvtph2ps ----------
    bool EmulateVCVTPH2PS(asmjit::x86::Assembler& a, const std::vector<ZydisDecodedOperand>& ops,
        asmjit::Operand& op0, asmjit::Operand& op1) {
        if (ops.size() < 2 || !op0.isReg()) return false;
        const int yd = ymmIndexFromOperand(ops[0]);
        if (yd < 0) return false;
        const bool dstY = isYmmOp(ops[0]);
        int ys = -1;
        if (op1.isReg()) { ys = ymmIndexFromOperand(ops[1]); if (ys < 0) return false; }
        else if (!op1.isMem()) return false;

        asmjit::x86::Xmm t[8];                       // 0=S(mem copy) 1=W 2=W2(high) 3..6=T1..T4 7=C
        if (!FindFreeXmms(ops, 8, t)) return false;
        saveTemps(a, t, 8, 3);

        asmjit::x86::Xmm S;
        if (op1.isMem()) {
            S = t[0];
            asmjit::x86::Mem m = op1.as<asmjit::x86::Mem>();
            if (dstY) { m.setSize(16); a.movups(S, m); }
            else { m.setSize(8);  a.movq(S, m); }
        }
        else {
            S = asmjit::x86::xmm(ys);
        }
        a.movaps(t[1], S);
        emitHalfToFloat4(a, t[1], t[3], t[4], t[5], t[6], t[7], constTmp(), !m_sess);
        if (dstY) {
            a.pshufd(t[2], S, asmjit::Imm(0xEE));    // halves 4..7 -> low 64 bits
            emitHalfToFloat4(a, t[2], t[3], t[4], t[5], t[6], t[7], constTmp(), !m_sess);
            emitStoreYmmHigh(a, yd, t[2]);
        }
        else {
            a.pxor(t[2], t[2]);
            emitStoreYmmHigh(a, yd, t[2]);           // VEX.128 zeroes the upper half
        }
        a.movaps(asmjit::x86::xmm(yd), t[1]);        // dst written last (dst may alias src)
        restoreTemps(a, t, 8, 3);
        return true;
    }

    // ---------- F16C: vcvtps2ph (round-to-nearest-even only) ----------
    bool EmulateVCVTPS2PH(asmjit::x86::Assembler& a, const std::vector<ZydisDecodedOperand>& ops,
        asmjit::Operand& op0, asmjit::Operand& op1, asmjit::Operand& op2) {
        if (ops.size() < 3 || !op1.isReg() || !op2.isImm()) return false;
        const uint8_t r = (uint8_t)(op2.as<asmjit::Imm>().value() & 7);
        if (!(r & 4) && (r & 3)) return false;       // directed rounding (down/up/truncate) not emulated
        const int ys = ymmIndexFromOperand(ops[1]);
        if (ys < 0) return false;
        const bool srcY = isYmmOp(ops[1]);
        int yd = -1;
        if (op0.isReg()) { yd = ymmIndexFromOperand(ops[0]); if (yd < 0) return false; }
        else if (!op0.isMem()) return false;

        asmjit::x86::Xmm t[8];                       // 0=H(high src) 1=R 2=R2 3..6=T1..T4 7=C
        if (!FindFreeXmms(ops, 8, t)) return false;
        saveTemps(a, t, 8, 3);

        emitFloatToHalf4(a, t[1], asmjit::x86::xmm(ys), t[3], t[4], t[5], t[6], t[7], constTmp(), !m_sess);
        a.pslld(t[1], asmjit::Imm(16)); a.psrad(t[1], asmjit::Imm(16));   // sign-extend 16->32 for packssdw
        if (srcY) {
            emitLoadYmmHigh(a, ys, t[0]);
            emitFloatToHalf4(a, t[2], t[0], t[3], t[4], t[5], t[6], t[7], constTmp(), !m_sess);
            a.pslld(t[2], asmjit::Imm(16)); a.psrad(t[2], asmjit::Imm(16));
            a.packssdw(t[1], t[2]);                  // 8 halves
        }
        else {
            a.packssdw(t[1], t[1]);
            a.movq(t[1], t[1]);                      // 4 halves, upper 64 bits zero
        }
        if (op0.isMem()) {
            asmjit::x86::Mem m = op0.as<asmjit::x86::Mem>();
            if (srcY) { m.setSize(16); a.movups(m, t[1]); }
            else { m.setSize(8);  a.movq(m, t[1]); }
        }
        else {
            a.movaps(asmjit::x86::xmm(yd), t[1]);
            a.pxor(t[0], t[0]);
            emitStoreYmmHigh(a, yd, t[0]);
        }
        restoreTemps(a, t, 8, 3);
        return true;
    }

    // ---------- vptest (flags: ZF = (a&b)==0, CF = (~a&b)==0; OF/AF/PF/SF = 0) ----------
    bool EmulateVPTEST(asmjit::x86::Assembler& a, const std::vector<ZydisDecodedOperand>& ops,
        asmjit::Operand& op0, asmjit::Operand& op1) {
        if (ops.size() < 2 || !op0.isReg()) return false;
        const int y0 = ymmIndexFromOperand(ops[0]);
        if (y0 < 0) return false;
        int y1 = -1;
        if (op1.isReg()) { y1 = ymmIndexFromOperand(ops[1]); if (y1 < 0) return false; }
        else if (!op1.isMem()) return false;
        const bool is256 = isYmmOp(ops[0]);

        if (!is256) {
            if (y1 >= 0) { a.ptest(asmjit::x86::xmm(y0), asmjit::x86::xmm(y1)); return true; }
            // legacy ptest needs 16-byte aligned memory, VEX form does not -> go through a temp
            asmjit::x86::Xmm t[1];
            if (!FindFreeXmms(ops, 1, t)) return false;
            emitSaveXmmToScratch(a, t[0], 3);
            asmjit::x86::Mem m = op1.as<asmjit::x86::Mem>(); m.setSize(16);
            a.movups(t[0], m);
            a.ptest(asmjit::x86::xmm(y0), t[0]);
            emitLoadXmmFromScratch(a, t[0], 3);      // block helper restores flags (pushfq/popfq)
            return true;
        }

        // 256-bit: ZF = ZF_lo & ZF_hi, CF = CF_lo & CF_hi
        asmjit::x86::Xmm t[3];                       // 0 = high(src1), 1 = high(src2), 2 = low(src2) if memory
        if (!FindFreeXmms(ops, 3, t)) return false;
        saveTemps(a, t, 3, 3);
        emitLoadYmmHigh(a, y0, t[0]);
        asmjit::x86::Xmm lowB;
        if (y1 >= 0) {
            emitLoadYmmHigh(a, y1, t[1]);
            lowB = asmjit::x86::xmm(y1);
        }
        else {
            asmjit::x86::Mem m = op1.as<asmjit::x86::Mem>(); m.setSize(16);
            a.movups(t[2], m);
            m.addOffset(16);
            a.movups(t[1], m);
            lowB = t[2];
        }
        emitPtestFlags256(a, asmjit::x86::xmm(y0), lowB, t[0], t[1]);
        restoreTemps(a, t, 3, 3);                          // flags preserved by the block helpers
        return true;
    }

    // EFLAGS of a 256-bit ptest from its two 128-bit halves (ZF = ZF_lo & ZF_hi, CF = CF_lo & CF_hi, other flags 0)
    void emitPtestFlags256(asmjit::x86::Assembler& a, asmjit::x86::Xmm aLo, asmjit::x86::Xmm bLo,
        asmjit::x86::Xmm aHi, asmjit::x86::Xmm bHi) {
        using namespace asmjit::x86;
        a.push(rax); a.push(rcx); a.push(rdx);
        a.ptest(aLo, bLo);
        a.setz(al); a.setb(cl);
        a.ptest(aHi, bHi);
        a.setz(dl); a.setb(dh);
        a.and_(al, dl); a.and_(cl, dh);
        a.movzx(eax, al); a.shl(eax, asmjit::Imm(6));      // ZF -> bit 6
        a.movzx(ecx, cl); a.or_(eax, ecx);                 // CF -> bit 0
        a.pushfq(); a.pop(rdx);
        a.and_(edx, asmjit::Imm(-2262));                   // clear CF|PF|AF|ZF|SF|OF (~0x8D5)
        a.or_(edx, eax);
        a.push(rdx); a.popfq();
        a.pop(rdx); a.pop(rcx); a.pop(rax);
    }

    // ---------- vpslld/vpsrld/vpsrad/vpsllq/vpsrlq/vpsllw/vpsrlw/vpsraw/vpslldq/vpsrldq ----------
    bool EmulateVShift(asmjit::x86::Assembler& a, asmjit::InstId sseId,
        const std::vector<ZydisDecodedOperand>& ops, asmjit::Operand& op0, asmjit::Operand& op1, asmjit::Operand& op2) {
        if (ops.size() < 3 || !op0.isReg() || !op1.isReg()) return false;
        const int yd = ymmIndexFromOperand(ops[0]);
        const int y1 = ymmIndexFromOperand(ops[1]);
        if (yd < 0 || y1 < 0) return false;
        const bool dstY = isYmmOp(ops[0]);
        int yc = -1;
        if (op2.isReg()) { yc = ymmIndexFromOperand(ops[2]); if (yc < 0) return false; }
        else if (!op2.isImm() && !op2.isMem()) return false;

        const int nT = op2.isMem() ? 2 : 1;
        asmjit::x86::Xmm t[2];
        if (!FindFreeXmms(ops, nT, t)) return false;
        saveTemps(a, t, nT, 3);

        asmjit::Operand countOp;
        if (op2.isImm()) countOp = asmjit::Imm((int64_t)((uint8_t)op2.as<asmjit::Imm>().value()));
        else if (yc >= 0) countOp = asmjit::x86::xmm(yc);
        else {
            asmjit::x86::Mem m = op2.as<asmjit::x86::Mem>(); m.setSize(16);
            a.movups(t[1], m);                       // count in memory: avoid 16-byte alignment requirement
            countOp = t[1];
        }
        if (dstY) {
            emitLoadYmmHigh(a, y1, t[0]);
            a.emit(sseId, t[0], countOp);
            emitStoreYmmHigh(a, yd, t[0]);
        }
        a.movaps(t[0], asmjit::x86::xmm(y1));
        a.emit(sseId, t[0], countOp);
        a.movaps(asmjit::x86::xmm(yd), t[0]);        // dst written last (dst may alias the count register)
        restoreTemps(a, t, nT, 3);
        return true;
    }


    // ======================= extended AVX / AVX2 emulation =======================
    // Every handler below is verified bit-for-bit against the native instruction by a differential test.
    void needGprs() { m_forceSession = true; }     // handler needs spare GPRs -> EmitInstr runs it inside a session
    asmjit::x86::Gp g1q() const { return asmjit::x86::gpq(m_sess ? m_tmpId : 10); }
    asmjit::x86::Gp g1d() const { return asmjit::x86::gpd(m_sess ? m_tmpId : 10); }
    asmjit::x86::Gp g2q() const { return asmjit::x86::gpq((m_sess && m_tmp2Id >= 0) ? m_tmp2Id : 11); }
    asmjit::x86::Gp g2d() const { return asmjit::x86::gpd((m_sess && m_tmp2Id >= 0) ? m_tmp2Id : 11); }
    asmjit::x86::Gp gbq() const { return asmjit::x86::gpq(m_sess ? m_blkId : 9); }        // block pointer
    asmjit::x86::Mem wideMem(int slot, int off = 0) const { return asmjit::x86::ptr(gbq(), scratchOff(slot) + off); }

    // load 128-bit lane `lane` of vector operand (xmm/ymm register or memory) into `out`
    void loadLane(asmjit::x86::Assembler& a, int lane, const ZydisDecodedOperand& zo, const asmjit::Operand& op, asmjit::x86::Xmm out) {
        if (op.isReg()) {
            const int y = ymmIndexFromOperand(zo);
            if (lane == 0) a.movaps(out, asmjit::x86::xmm(y)); else emitLoadYmmHigh(a, y, out);
        }
        else {
            asmjit::x86::Mem m = op.as<asmjit::x86::Mem>(); m.setSize(16);
            if (lane) m.addOffset(16);
            a.movups(out, m);
        }
    }
    void storeLane(asmjit::x86::Assembler& a, int lane, int yd, asmjit::x86::Xmm in) {
        if (lane == 0) a.movaps(asmjit::x86::xmm(yd), in); else emitStoreYmmHigh(a, yd, in);
    }
    void zeroUpper(asmjit::x86::Assembler& a, int yd, asmjit::x86::Xmm tmp) {   // VEX.128 writes clear bits 255:128
        a.pxor(tmp, tmp); emitStoreYmmHigh(a, yd, tmp);
    }

    // --- unary lane-wise (pshufd, sqrtps, movddup, ...): immKind 0 none, 1 imm for both lanes, 2 pd-style (2 bits per lane)
    bool EmulateUnaryLane(asmjit::x86::Assembler& a, const std::vector<ZydisDecodedOperand>& ops,
        asmjit::Operand& op0, asmjit::Operand& op1, asmjit::Operand& op2, asmjit::InstId sseId, int immKind) {
        if (ops.size() < 2 || !op0.isReg()) return false;
        const int yd = ymmIndexFromOperand(ops[0]);
        if (yd < 0) return false;
        if (op1.isReg() && ymmIndexFromOperand(ops[1]) < 0) return false;
        if (!op1.isReg() && !op1.isMem()) return false;
        const bool dstY = isYmmOp(ops[0]);
        uint8_t imm = 0;
        if (immKind) { if (!op2.isImm()) return false; imm = (uint8_t)op2.as<asmjit::Imm>().value(); }
        asmjit::x86::Xmm t[1];
        if (!FindFreeXmms(ops, 1, t)) return false;
        saveTemps(a, t, 1, 3);
        auto doOp = [&](int lane) {
            if (!immKind) { a.emit(sseId, t[0], t[0]); return; }
            uint8_t i = imm;
            if (immKind == 2) i = (uint8_t)(dstY ? ((imm >> (2 * lane)) & 3) : (imm & 3));
            a.emit(sseId, t[0], t[0], asmjit::Imm(i));
            };
        if (dstY) { loadLane(a, 1, ops[1], op1, t[0]); doOp(1); emitStoreYmmHigh(a, yd, t[0]); }
        loadLane(a, 0, ops[1], op1, t[0]); doOp(0);
        a.movaps(asmjit::x86::xmm(yd), t[0]);
        if (!dstY) zeroUpper(a, yd, t[0]);
        restoreTemps(a, t, 1, 3);
        return true;
    }

    // --- widening: pmovzx/pmovsx*, cvtps2pd, cvtdq2pd (source = low part of an xmm / memory) ---
    bool EmulateWiden(asmjit::x86::Assembler& a, const std::vector<ZydisDecodedOperand>& ops,
        asmjit::Operand& op0, asmjit::Operand& op1, asmjit::InstId sseId, int srcElem, int dstElem) {
        if (ops.size() < 2 || !op0.isReg()) return false;
        const int yd = ymmIndexFromOperand(ops[0]);
        if (yd < 0) return false;
        const bool dstY = isYmmOp(ops[0]);
        const int perLane = (16 / dstElem) * srcElem;           // source bytes consumed per destination lane
        int ys = -1;
        if (op1.isReg()) { ys = ymmIndexFromOperand(ops[1]); if (ys < 0) return false; }
        else if (!op1.isMem()) return false;
        const int memBytes = dstY ? 2 * perLane : perLane;
        if (op1.isMem() && memBytes != 4 && memBytes != 8 && memBytes != 16) return false;
        asmjit::x86::Xmm t[2];
        if (!FindFreeXmms(ops, 2, t)) return false;
        saveTemps(a, t, 2, 3);
        asmjit::x86::Xmm S;
        if (op1.isMem()) {
            S = t[0];
            asmjit::x86::Mem m = op1.as<asmjit::x86::Mem>(); m.setSize(memBytes);
            if (memBytes == 4) a.movd(S, m); else if (memBytes == 8) a.movq(S, m); else a.movups(S, m);
        }
        else S = asmjit::x86::xmm(ys);
        if (dstY) {
            a.movaps(t[1], S); a.psrldq(t[1], asmjit::Imm(perLane));
            a.emit(sseId, t[1], t[1]);
            emitStoreYmmHigh(a, yd, t[1]);
        }
        a.emit(sseId, asmjit::x86::xmm(yd), S);
        if (!dstY) zeroUpper(a, yd, t[1]);
        restoreTemps(a, t, 2, 3);
        return true;
    }

    // --- narrowing: cvtpd2ps, cvttpd2dq, cvtpd2dq (xmm or ymm source -> xmm result, upper bits zero) ---
    bool EmulateNarrow(asmjit::x86::Assembler& a, const std::vector<ZydisDecodedOperand>& ops,
        asmjit::Operand& op0, asmjit::Operand& op1, asmjit::InstId sseId) {
        if (ops.size() < 2 || !op0.isReg()) return false;
        const int yd = ymmIndexFromOperand(ops[0]);
        if (yd < 0 || isYmmOp(ops[0])) return false;
        if (op1.isReg() && ymmIndexFromOperand(ops[1]) < 0) return false;
        if (!op1.isReg() && !op1.isMem()) return false;
        const bool srcY = (ops[1].size == 256);
        asmjit::x86::Xmm t[2];
        if (!FindFreeXmms(ops, 2, t)) return false;
        saveTemps(a, t, 2, 3);
        loadLane(a, 0, ops[1], op1, t[0]);
        a.emit(sseId, t[0], t[0]);
        if (srcY) {
            loadLane(a, 1, ops[1], op1, t[1]);
            a.emit(sseId, t[1], t[1]);
            a.movlhps(t[0], t[1]);
        }
        a.movaps(asmjit::x86::xmm(yd), t[0]);
        zeroUpper(a, yd, t[1]);
        restoreTemps(a, t, 2, 3);
        return true;
    }

    // --- vucomiss/sd, vcomiss/sd (real EFLAGS result) ---
    bool EmulateCompareScalar(asmjit::x86::Assembler& a, const std::vector<ZydisDecodedOperand>& ops,
        asmjit::Operand& op0, asmjit::Operand& op1, bool dbl, bool ordered) {
        if (ops.size() < 2 || !op0.isReg()) return false;
        const int y0 = ymmIndexFromOperand(ops[0]);
        if (y0 < 0) return false;
        asmjit::Operand src;
        if (op1.isReg()) { const int y1 = ymmIndexFromOperand(ops[1]); if (y1 < 0) return false; src = asmjit::x86::xmm(y1); }
        else if (op1.isMem()) { asmjit::x86::Mem m = op1.as<asmjit::x86::Mem>(); m.setSize(dbl ? 8 : 4); src = m; }
        else return false;
        const asmjit::InstId id = dbl ? (ordered ? asmjit::x86::Inst::kIdComisd : asmjit::x86::Inst::kIdUcomisd)
                                      : (ordered ? asmjit::x86::Inst::kIdComiss : asmjit::x86::Inst::kIdUcomiss);
        a.emit(id, asmjit::x86::xmm(y0), src);
        m_keepFlagsAtEnd = true;
        return true;
    }

    // --- vextractf128 / vextracti128 ---
    bool EmulateVEXTRACT128(asmjit::x86::Assembler& a, const std::vector<ZydisDecodedOperand>& ops,
        asmjit::Operand& op0, asmjit::Operand& op1, asmjit::Operand& op2) {
        if (ops.size() < 3 || !op1.isReg() || !op2.isImm()) return false;
        const int ys = ymmIndexFromOperand(ops[1]);
        if (ys < 0) return false;
        const int lane = (int)(op2.as<asmjit::Imm>().value() & 1);
        asmjit::x86::Xmm t[1];
        if (!FindFreeXmms(ops, 1, t)) return false;
        int yd = -1;
        if (op0.isReg()) { yd = ymmIndexFromOperand(ops[0]); if (yd < 0) return false; }
        else if (!op0.isMem()) return false;
        saveTemps(a, t, 1, 3);
        if (lane == 0) a.movaps(t[0], asmjit::x86::xmm(ys)); else emitLoadYmmHigh(a, ys, t[0]);
        if (yd >= 0) {
            a.movaps(asmjit::x86::xmm(yd), t[0]);
            zeroUpper(a, yd, t[0]);
        }
        else {
            asmjit::x86::Mem m = op0.as<asmjit::x86::Mem>(); m.setSize(16);
            a.movups(m, t[0]);
        }
        restoreTemps(a, t, 1, 3);
        return true;
    }

    // --- vmovd / vmovq ---
    bool EmulateVMOVDQ(asmjit::x86::Assembler& a, const ZydisDecodedInstruction& inst, const std::vector<ZydisDecodedOperand>& ops,
        asmjit::Operand& op0, asmjit::Operand& op1) {
        if (ops.size() < 2) return false;
        const bool isQ = (inst.mnemonic == ZYDIS_MNEMONIC_VMOVQ);
        auto gp = [&](const ZydisDecodedOperand& zo, bool q) -> asmjit::x86::Gp {
            int i = ZydisToAsmJitMapper::gpArchIndex(zo.reg.value);
            if (i < 0) i = 0;
            if (q) return asmjit::x86::gpq(i);
            return asmjit::x86::gpd(i);
            };
        const bool dstIsXmm = (ymmIndexFromOperand(ops[0]) >= 0);
        if (dstIsXmm) {
            const int yd = ymmIndexFromOperand(ops[0]);
            asmjit::x86::Xmm dst = asmjit::x86::xmm(yd);
            if (ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
                if (ymmIndexFromOperand(ops[1]) >= 0) { if (!isQ) return false; a.movq(dst, asmjit::x86::xmm(ymmIndexFromOperand(ops[1]))); }
                else if (ZydisToAsmJitMapper::gpArchIndex(ops[1].reg.value) >= 0) {
                    if (isQ) a.movq(dst, gp(ops[1], true)); else a.movd(dst, gp(ops[1], false));
                }
                else return false;
            }
            else if (op1.isMem()) {
                asmjit::x86::Mem m = op1.as<asmjit::x86::Mem>(); m.setSize(isQ ? 8 : 4);
                if (isQ) a.movq(dst, m); else a.movd(dst, m);
            }
            else return false;
            asmjit::x86::Xmm t[1];
            if (!FindFreeXmms(ops, 1, t)) return false;
            saveTemps(a, t, 1, 3);
            zeroUpper(a, yd, t[0]);
            restoreTemps(a, t, 1, 3);
            return true;
        }
        // destination = GPR / memory, source = xmm
        const int ys = ymmIndexFromOperand(ops[1]);
        if (ys < 0) return false;
        asmjit::x86::Xmm src = asmjit::x86::xmm(ys);
        if (ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER) {
            if (ZydisToAsmJitMapper::gpArchIndex(ops[0].reg.value) < 0) return false;
            if (isQ) a.movq(gp(ops[0], true), src); else a.movd(gp(ops[0], false), src);
            return true;
        }
        if (op0.isMem()) {
            asmjit::x86::Mem m = op0.as<asmjit::x86::Mem>(); m.setSize(isQ ? 8 : 4);
            if (isQ) a.movq(m, src); else a.movd(m, src);
            return true;
        }
        return false;
    }

    // --- vmovlps / vmovhps / vmovlpd / vmovhpd / vmovlhps / vmovhlps ---
    bool EmulateVMOVLH(asmjit::x86::Assembler& a, const ZydisDecodedInstruction& inst, const std::vector<ZydisDecodedOperand>& ops,
        asmjit::Operand& op0, asmjit::Operand& op1, asmjit::Operand& op2) {
        using namespace asmjit::x86;
        const auto m = inst.mnemonic;
        const bool low = (m == ZYDIS_MNEMONIC_VMOVLPS || m == ZYDIS_MNEMONIC_VMOVLPD);
        const bool pd = (m == ZYDIS_MNEMONIC_VMOVLPD || m == ZYDIS_MNEMONIC_VMOVHPD);
        if (ops.size() == 2 && op0.isMem() && ymmIndexFromOperand(ops[1]) >= 0) {          // store
            asmjit::x86::Mem mm = op0.as<asmjit::x86::Mem>(); mm.setSize(8);
            const asmjit::x86::Xmm src = asmjit::x86::xmm(ymmIndexFromOperand(ops[1]));
            if (low) { if (pd) a.movlpd(mm, src); else a.movlps(mm, src); }
            else { if (pd) a.movhpd(mm, src); else a.movhps(mm, src); }
            return true;
        }
        if (ops.size() < 3 || ymmIndexFromOperand(ops[0]) < 0 || ymmIndexFromOperand(ops[1]) < 0) return false;
        const int yd = ymmIndexFromOperand(ops[0]), y1 = ymmIndexFromOperand(ops[1]);
        asmjit::x86::Xmm dst = asmjit::x86::xmm(yd);
        asmjit::x86::Xmm s1 = asmjit::x86::xmm(y1);
        if (m == ZYDIS_MNEMONIC_VMOVLHPS || m == ZYDIS_MNEMONIC_VMOVHLPS) {
            if (ymmIndexFromOperand(ops[2]) < 0) return false;
            const asmjit::x86::Xmm s2 = asmjit::x86::xmm(ymmIndexFromOperand(ops[2]));
            const bool lh = (m == ZYDIS_MNEMONIC_VMOVLHPS);
            if (yd == ymmIndexFromOperand(ops[2]) && yd != y1) {                 // dst aliases src2: go through a temp
                asmjit::x86::Xmm t[1]; if (!FindFreeXmms(ops, 1, t)) return false;
                saveTemps(a, t, 1, 3);
                a.movaps(t[0], s1); if (lh) a.movlhps(t[0], s2); else a.movhlps(t[0], s2);
                a.movaps(dst, t[0]);
                zeroUpper(a, yd, t[0]); restoreTemps(a, t, 1, 3); return true;
            }
            if (yd != y1) a.movaps(dst, s1);
            if (lh) a.movlhps(dst, s2); else a.movhlps(dst, s2);
        }
        else {
            if (!op2.isMem()) return false;
            asmjit::x86::Mem mm = op2.as<asmjit::x86::Mem>(); mm.setSize(8);
            if (yd != y1) a.movaps(dst, s1);
            if (low) { if (pd) a.movlpd(dst, mm); else a.movlps(dst, mm); }
            else { if (pd) a.movhpd(dst, mm); else a.movhps(dst, mm); }
        }
        asmjit::x86::Xmm t[1]; if (!FindFreeXmms(ops, 1, t)) return false;
        saveTemps(a, t, 1, 3); zeroUpper(a, yd, t[0]); restoreTemps(a, t, 1, 3);
        return true;
    }

    // --- vmovmskps / vmovmskpd / vpmovmskb ---
    bool EmulateMovmsk(asmjit::x86::Assembler& a, const std::vector<ZydisDecodedOperand>& ops,
        asmjit::InstId sseId, int shiftBits) {
        if (ops.size() < 2 || ops[0].type != ZYDIS_OPERAND_TYPE_REGISTER || ZydisToAsmJitMapper::gpArchIndex(ops[0].reg.value) < 0) return false;
        const int ys = ymmIndexFromOperand(ops[1]);
        if (ys < 0) return false;
        const asmjit::x86::Gp dst = asmjit::x86::gpd(ZydisToAsmJitMapper::gpArchIndex(ops[0].reg.value));
        if (!isYmmOp(ops[1])) { a.emit(sseId, dst, asmjit::x86::xmm(ys)); return true; }
        asmjit::x86::Xmm t[1]; if (!FindFreeXmms(ops, 1, t)) return false;
        needGprs();
        saveTemps(a, t, 1, 3);
        a.emit(sseId, g1d(), asmjit::x86::xmm(ys));
        emitLoadYmmHigh(a, ys, t[0]);
        a.emit(sseId, g2d(), t[0]);
        a.shl(g2d(), asmjit::Imm(shiftBits));
        a.or_(g1d(), g2d());
        a.mov(dst, g1d());
        restoreTemps(a, t, 1, 3);
        return true;
    }


    // ---- spill a vector operand (xmm/ymm register or memory) into two wide-scratch slots (lane0 = slot, lane1 = slot+1) ----
    void spillOperand(asmjit::x86::Assembler& a, const ZydisDecodedOperand& zo, const asmjit::Operand& op, int slot, asmjit::x86::Xmm tmp, bool ymm) {
        for (int lane = 0; lane < (ymm ? 2 : 1); ++lane) {
            loadLane(a, lane, zo, op, tmp);
            a.movups(wideMem(slot + lane), tmp);
        }
    }

    // --- vbroadcastss/sd/f128/i128, vpbroadcastb/w/d/q ---
    bool EmulateBroadcast(asmjit::x86::Assembler& a, const std::vector<ZydisDecodedOperand>& ops,
        asmjit::Operand& op0, asmjit::Operand& op1, int elem /*1,2,4,8, 16=128-bit*/) {
        if (ops.size() < 2 || !op0.isReg()) return false;
        const int yd = ymmIndexFromOperand(ops[0]);
        if (yd < 0) return false;
        const bool dstY = isYmmOp(ops[0]);
        int ys = -1;
        if (op1.isReg()) { ys = ymmIndexFromOperand(ops[1]); if (ys < 0) return false; }
        else if (!op1.isMem()) return false;
        if (elem == 16 && (!op1.isMem() || !dstY)) return false;
        asmjit::x86::Xmm t[2];
        if (!FindFreeXmms(ops, 2, t)) return false;
        saveTemps(a, t, 2, 3);
        const asmjit::x86::Xmm T = t[0];
        asmjit::x86::Mem m; if (op1.isMem()) { m = op1.as<asmjit::x86::Mem>(); m.setSize(elem); }
        if (elem == 16) { a.movups(T, m); }
        else if (elem == 1) {
            a.pxor(T, T);
            if (op1.isMem()) a.pinsrb(T, m, asmjit::Imm(0)); else { a.movaps(T, asmjit::x86::xmm(ys)); }
            a.pxor(t[1], t[1]); a.pshufb(T, t[1]);
        }
        else if (elem == 2) {
            a.pxor(T, T);
            if (op1.isMem()) a.pinsrw(T, m, asmjit::Imm(0)); else a.movaps(T, asmjit::x86::xmm(ys));
            a.pshuflw(T, T, asmjit::Imm(0)); a.pshufd(T, T, asmjit::Imm(0));
        }
        else if (elem == 4) {
            if (op1.isMem()) a.movd(T, m); else a.movaps(T, asmjit::x86::xmm(ys));
            a.pshufd(T, T, asmjit::Imm(0));
        }
        else if (elem == 8) {
            if (op1.isMem()) a.movq(T, m); else a.movaps(T, asmjit::x86::xmm(ys));
            a.pshufd(T, T, asmjit::Imm(0x44));
        }
        else { restoreTemps(a, t, 2, 3); return false; }
        if (dstY) emitStoreYmmHigh(a, yd, T);
        a.movaps(asmjit::x86::xmm(yd), T);
        if (!dstY) zeroUpper(a, yd, t[1]);
        restoreTemps(a, t, 2, 3);
        return true;
    }

    // --- vperm2f128 / vperm2i128 ---
    bool EmulateVPERM2128(asmjit::x86::Assembler& a, const std::vector<ZydisDecodedOperand>& ops,
        asmjit::Operand& op0, asmjit::Operand& op1, asmjit::Operand& op2, asmjit::Operand& op3) {
        if (ops.size() < 4 || !op0.isReg() || !op1.isReg() || !op3.isImm()) return false;
        const int yd = ymmIndexFromOperand(ops[0]);
        if (yd < 0 || ymmIndexFromOperand(ops[1]) < 0) return false;
        if (op2.isReg() && ymmIndexFromOperand(ops[2]) < 0) return false;
        const int imm = (int)(op3.as<asmjit::Imm>().value() & 0xFF);
        asmjit::x86::Xmm t[2];
        if (!FindFreeXmms(ops, 2, t)) return false;
        saveTemps(a, t, 2, 3);
        auto pick = [&](int sel, asmjit::x86::Xmm out) {          // 0 = src1.lo 1 = src1.hi 2 = src2.lo 3 = src2.hi
            if (sel < 2) loadLane(a, sel, ops[1], op1, out); else loadLane(a, sel - 2, ops[2], op2, out);
            };
        if (imm & 0x08) a.pxor(t[0], t[0]); else pick(imm & 3, t[0]);
        if (imm & 0x80) a.pxor(t[1], t[1]); else pick((imm >> 4) & 3, t[1]);
        a.movaps(asmjit::x86::xmm(yd), t[0]);
        emitStoreYmmHigh(a, yd, t[1]);
        restoreTemps(a, t, 2, 3);
        return true;
    }

    // --- vpermq / vpermpd (imm8, AVX2) ---
    bool EmulateVPERMQ(asmjit::x86::Assembler& a, const std::vector<ZydisDecodedOperand>& ops,
        asmjit::Operand& op0, asmjit::Operand& op1, asmjit::Operand& op2) {
        if (ops.size() < 3 || !op0.isReg() || !op2.isImm() || !isYmmOp(ops[0])) return false;
        const int yd = ymmIndexFromOperand(ops[0]);
        if (yd < 0) return false;
        if (op1.isReg() && ymmIndexFromOperand(ops[1]) < 0) return false;
        const int imm = (int)(op2.as<asmjit::Imm>().value() & 0xFF);
        asmjit::x86::Xmm t[4];
        if (!FindFreeXmms(ops, 4, t)) return false;
        saveTemps(a, t, 4, 3);
        loadLane(a, 0, ops[1], op1, t[0]);                          // S0 = q0,q1
        loadLane(a, 1, ops[1], op1, t[1]);                          // S1 = q2,q3
        asmjit::x86::Xmm S[2] = { t[0], t[1] };
        const int qa = imm & 3, qb = (imm >> 2) & 3, qc = (imm >> 4) & 3, qd = (imm >> 6) & 3;
        a.movaps(t[2], S[qa >> 1]); a.shufpd(t[2], S[qb >> 1], asmjit::Imm((qa & 1) | ((qb & 1) << 1)));
        a.movaps(t[3], S[qc >> 1]); a.shufpd(t[3], S[qd >> 1], asmjit::Imm((qc & 1) | ((qd & 1) << 1)));
        a.movaps(asmjit::x86::xmm(yd), t[2]);
        emitStoreYmmHigh(a, yd, t[3]);
        restoreTemps(a, t, 4, 3);
        return true;
    }

    // --- variable permutes through memory: vpermd/vpermps (kind 0), vpermilps (1), vpermilpd (2) ---
    bool EmulatePermVar(asmjit::x86::Assembler& a, const std::vector<ZydisDecodedOperand>& ops,
        asmjit::Operand& op0, asmjit::Operand& op1, asmjit::Operand& op2, int kind) {
        if (ops.size() < 3 || !op0.isReg() || !op1.isReg()) return false;
        const int yd = ymmIndexFromOperand(ops[0]);
        if (yd < 0 || ymmIndexFromOperand(ops[1]) < 0) return false;
        if (op2.isReg() && ymmIndexFromOperand(ops[2]) < 0) return false;
        if (!op2.isReg() && !op2.isMem()) return false;
        const bool dstY = isYmmOp(ops[0]);
        if (kind == 0 && !dstY) return false;
        // roles: vpermd/ps: index = op1, data = op2 ; vpermilps/pd: data = op1, control = op2
        const int dataSlot = 12, ctlSlot = 14, outSlot = 16;
        asmjit::x86::Xmm t[1];
        if (!FindFreeXmms(ops, 1, t)) return false;
        needGprs();
        saveTemps(a, t, 1, 3);
        const ZydisDecodedOperand& zData = (kind == 0) ? ops[2] : ops[1];
        const asmjit::Operand&     oData = (kind == 0) ? op2 : op1;
        const ZydisDecodedOperand& zCtl  = (kind == 0) ? ops[1] : ops[2];
        const asmjit::Operand&     oCtl  = (kind == 0) ? op1 : op2;
        spillOperand(a, zData, oData, dataSlot, t[0], dstY);
        spillOperand(a, zCtl, oCtl, ctlSlot, t[0], dstY);
        const int n = (kind == 2) ? (dstY ? 4 : 2) : (dstY ? 8 : 4);
        for (int i = 0; i < n; ++i) {
            if (kind == 2) {
                a.mov(g1q(), wideMem(ctlSlot, 8 * i));
                a.shr(g1q(), asmjit::Imm(1)); a.and_(g1d(), asmjit::Imm(1));
                const int laneBase = (i & ~1) * 8;
                a.mov(g1q(), asmjit::x86::ptr(gbq(), g1q(), 3, scratchOff(dataSlot) + laneBase));
                a.mov(wideMem(outSlot, 8 * i), g1q());
            }
            else {
                a.mov(g1d(), wideMem(ctlSlot, 4 * i));
                if (kind == 0) { a.and_(g1d(), asmjit::Imm(7)); a.mov(g1d(), asmjit::x86::ptr(gbq(), g1q(), 2, scratchOff(dataSlot))); }
                else { a.and_(g1d(), asmjit::Imm(3)); a.mov(g1d(), asmjit::x86::ptr(gbq(), g1q(), 2, scratchOff(dataSlot) + (i & ~3) * 4)); }
                a.mov(wideMem(outSlot, 4 * i), g1d());
            }
        }
        if (dstY) { a.movups(t[0], wideMem(outSlot + 1)); emitStoreYmmHigh(a, yd, t[0]); }
        a.movups(t[0], wideMem(outSlot));
        a.movaps(asmjit::x86::xmm(yd), t[0]);
        if (!dstY) zeroUpper(a, yd, t[0]);
        restoreTemps(a, t, 1, 3);
        return true;
    }

    // --- vblendvps / vblendvpd / vpblendvb (mask = 4th operand) ---
    bool EmulateBlendV(asmjit::x86::Assembler& a, const std::vector<ZydisDecodedOperand>& ops,
        asmjit::Operand& op0, asmjit::Operand& op1, asmjit::Operand& op2, asmjit::Operand& op3, int kind /*0 ps,1 pd,2 b*/) {
        if (ops.size() < 4 || !op0.isReg() || !op1.isReg() || !op3.isReg()) return false;
        const int yd = ymmIndexFromOperand(ops[0]);
        if (yd < 0 || ymmIndexFromOperand(ops[1]) < 0 || ymmIndexFromOperand(ops[3]) < 0) return false;
        if (op2.isReg() && ymmIndexFromOperand(ops[2]) < 0) return false;
        const bool dstY = isYmmOp(ops[0]);
        asmjit::x86::Xmm t[4];
        if (!FindFreeXmms(ops, 4, t)) return false;
        saveTemps(a, t, 4, 3);
        auto lane = [&](int L) {                                  // result lane -> t[0]
            loadLane(a, L, ops[3], op3, t[0]);                    // mask
            if (kind == 0) a.psrad(t[0], asmjit::Imm(31));
            else if (kind == 1) { a.psrad(t[0], asmjit::Imm(31)); a.pshufd(t[0], t[0], asmjit::Imm(0xF5)); }
            else { a.pxor(t[3], t[3]); a.pcmpgtb(t[3], t[0]); a.movaps(t[0], t[3]); }
            loadLane(a, L, ops[1], op1, t[1]);                    // src1
            loadLane(a, L, ops[2], op2, t[2]);                    // src2
            a.pand(t[2], t[0]); a.pandn(t[0], t[1]); a.por(t[0], t[2]);
            };
        if (dstY) { lane(1); emitStoreYmmHigh(a, yd, t[0]); }
        lane(0);
        a.movaps(asmjit::x86::xmm(yd), t[0]);
        if (!dstY) zeroUpper(a, yd, t[1]);
        restoreTemps(a, t, 4, 3);
        return true;
    }

    // --- vpextrb/w/d/q, vextractps ---
    bool EmulatePextr(asmjit::x86::Assembler& a, const std::vector<ZydisDecodedOperand>& ops,
        asmjit::Operand& op0, asmjit::Operand& op1, asmjit::Operand& op2, int elem, bool extractps) {
        if (ops.size() < 3 || !op2.isImm() || !op1.isReg()) return false;
        const int ys = ymmIndexFromOperand(ops[1]);
        if (ys < 0) return false;
        const asmjit::x86::Xmm src = asmjit::x86::xmm(ys);
        const asmjit::Imm imm((int64_t)(op2.as<asmjit::Imm>().value() & 0xFF));
        if (ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER) {
            const int gi = ZydisToAsmJitMapper::gpArchIndex(ops[0].reg.value);
            if (gi < 0) return false;
            const bool q = (ops[0].size == 64);
            const asmjit::x86::Gp g = q ? (asmjit::x86::Gp)asmjit::x86::gpq(gi) : (asmjit::x86::Gp)asmjit::x86::gpd(gi);
            if (extractps) a.extractps(asmjit::x86::gpd(gi), src, imm);
            else if (elem == 1) a.pextrb(asmjit::x86::gpd(gi), src, imm);
            else if (elem == 2) a.pextrw(asmjit::x86::gpd(gi), src, imm);
            else if (elem == 4) a.pextrd(asmjit::x86::gpd(gi), src, imm);
            else a.pextrq(asmjit::x86::gpq(gi), src, imm);
            (void)g;
            return true;
        }
        if (!op0.isMem()) return false;
        asmjit::x86::Mem m = op0.as<asmjit::x86::Mem>(); m.setSize(elem);
        if (extractps) a.extractps(m, src, imm);
        else if (elem == 1) a.pextrb(m, src, imm);
        else if (elem == 2) a.pextrw(m, src, imm);
        else if (elem == 4) a.pextrd(m, src, imm);
        else a.pextrq(m, src, imm);
        return true;
    }

    // --- vpinsrb/w/d/q, vinsertps ---
    bool EmulatePinsr(asmjit::x86::Assembler& a, const std::vector<ZydisDecodedOperand>& ops,
        asmjit::Operand& op0, asmjit::Operand& op1, asmjit::Operand& op2, asmjit::Operand& op3, int elem, bool insertps) {
        if (ops.size() < 4 || !op0.isReg() || !op1.isReg() || !op3.isImm()) return false;
        const int yd = ymmIndexFromOperand(ops[0]), y1 = ymmIndexFromOperand(ops[1]);
        if (yd < 0 || y1 < 0) return false;
        const asmjit::Imm imm((int64_t)(op3.as<asmjit::Imm>().value() & 0xFF));
        asmjit::Operand src2;
        if (op2.isMem()) { asmjit::x86::Mem m = op2.as<asmjit::x86::Mem>(); m.setSize(insertps ? 4 : elem); src2 = m; }
        else if (insertps) { if (ymmIndexFromOperand(ops[2]) < 0) return false; src2 = asmjit::x86::xmm(ymmIndexFromOperand(ops[2])); }
        else {
            const int gi = ZydisToAsmJitMapper::gpArchIndex(ops[2].reg.value);
            if (gi < 0) return false;
            src2 = (elem == 8) ? (asmjit::Operand)asmjit::x86::gpq(gi) : (asmjit::Operand)asmjit::x86::gpd(gi);
        }
        asmjit::x86::Xmm t[1];
        if (!FindFreeXmms(ops, 1, t)) return false;
        const asmjit::x86::Xmm dst = asmjit::x86::xmm(yd);
        // dst aliasing src2 (insertps xmm,xmm,xmm): copy through a temp
        const bool aliasSrc2 = (insertps && op2.isReg() && ymmIndexFromOperand(ops[2]) == yd && yd != y1);
        saveTemps(a, t, 1, 3);
        if (aliasSrc2) {
            a.movaps(t[0], asmjit::x86::xmm(y1));
            a.insertps(t[0], dst, imm);
            a.movaps(dst, t[0]);
        }
        else {
            if (yd != y1) a.movaps(dst, asmjit::x86::xmm(y1));
            if (insertps) a.emit(asmjit::x86::Inst::kIdInsertps, dst, src2, imm);
            else if (elem == 1) a.emit(asmjit::x86::Inst::kIdPinsrb, dst, src2, imm);
            else if (elem == 2) a.emit(asmjit::x86::Inst::kIdPinsrw, dst, src2, imm);
            else if (elem == 4) a.emit(asmjit::x86::Inst::kIdPinsrd, dst, src2, imm);
            else a.emit(asmjit::x86::Inst::kIdPinsrq, dst, src2, imm);
        }
        zeroUpper(a, yd, t[0]);
        restoreTemps(a, t, 1, 3);
        return true;
    }

    // --- vmaskmovps/pd, vpmaskmovd/q (fault-suppressing element-wise loops) ---
    bool EmulateMaskMov(asmjit::x86::Assembler& a, const std::vector<ZydisDecodedOperand>& ops,
        asmjit::Operand& op0, asmjit::Operand& op1, asmjit::Operand& op2, int elem) {
        if (ops.size() < 3) return false;
        const bool isStore = op0.isMem();
        const ZydisDecodedOperand& zMask = isStore ? ops[1] : ops[1];
        if (isStore) { if (!op1.isReg() || !op2.isReg() || ymmIndexFromOperand(ops[1]) < 0 || ymmIndexFromOperand(ops[2]) < 0) return false; }
        else { if (!op0.isReg() || !op1.isReg() || !op2.isMem() || ymmIndexFromOperand(ops[0]) < 0 || ymmIndexFromOperand(ops[1]) < 0) return false; }
        (void)zMask;
        const bool ymm = isStore ? isYmmOp(ops[2]) : isYmmOp(ops[0]);
        const int n = (ymm ? 32 : 16) / elem;
        asmjit::x86::Xmm t[1];
        if (!FindFreeXmms(ops, 1, t)) return false;
        needGprs();
        saveTemps(a, t, 1, 3);
        const int maskSlot = 12, dataSlot = 14, outSlot = 16;
        asmjit::x86::Mem mem = (isStore ? op0 : op2).as<asmjit::x86::Mem>();
        spillOperand(a, ops[1], op1, maskSlot, t[0], ymm);
        if (isStore) {
            spillOperand(a, ops[2], op2, dataSlot, t[0], ymm);
            for (int i = 0; i < n; ++i) {
                asmjit::Label skip = a.newLabel();
                a.test(asmjit::x86::dword_ptr(gbq(), scratchOff(maskSlot) + elem * i + (elem == 8 ? 4 : 0)), asmjit::Imm((int64_t)(int32_t)0x80000000));
                a.jz(skip);
                asmjit::x86::Mem mi = mem; mi.setSize(elem); mi.addOffset(elem * i);
                if (elem == 4) { a.mov(g1d(), wideMem(dataSlot, 4 * i)); a.mov(mi, g1d()); }
                else { a.mov(g1q(), wideMem(dataSlot, 8 * i)); a.mov(mi, g1q()); }
                a.bind(skip);
            }
        }
        else {
            a.pxor(t[0], t[0]); a.movups(wideMem(outSlot), t[0]); a.movups(wideMem(outSlot + 1), t[0]);
            for (int i = 0; i < n; ++i) {
                asmjit::Label skip = a.newLabel();
                a.test(asmjit::x86::dword_ptr(gbq(), scratchOff(maskSlot) + elem * i + (elem == 8 ? 4 : 0)), asmjit::Imm((int64_t)(int32_t)0x80000000));
                a.jz(skip);
                asmjit::x86::Mem mi = mem; mi.setSize(elem); mi.addOffset(elem * i);
                if (elem == 4) { a.mov(g1d(), mi); a.mov(wideMem(outSlot, 4 * i), g1d()); }
                else { a.mov(g1q(), mi); a.mov(wideMem(outSlot, 8 * i), g1q()); }
                a.bind(skip);
            }
            const int yd = ymmIndexFromOperand(ops[0]);
            if (ymm) { a.movups(t[0], wideMem(outSlot + 1)); emitStoreYmmHigh(a, yd, t[0]); }
            a.movups(t[0], wideMem(outSlot)); a.movaps(asmjit::x86::xmm(yd), t[0]);
            if (!ymm) zeroUpper(a, yd, t[0]);
        }
        restoreTemps(a, t, 1, 3);
        return true;
    }

    // --- vtestps / vtestpd ---
    bool EmulateVTESTP(asmjit::x86::Assembler& a, const std::vector<ZydisDecodedOperand>& ops,
        asmjit::Operand& op0, asmjit::Operand& op1, bool pd) {
        if (ops.size() < 2 || !op0.isReg() || ymmIndexFromOperand(ops[0]) < 0) return false;
        if (op1.isReg() && ymmIndexFromOperand(ops[1]) < 0) return false;
        if (!op1.isReg() && !op1.isMem()) return false;
        const bool y = isYmmOp(ops[0]);
        asmjit::x86::Xmm t[4];
        if (!FindFreeXmms(ops, 4, t)) return false;
        saveTemps(a, t, 4, 3);
        auto sgn = [&](asmjit::x86::Xmm x) { a.psrad(x, asmjit::Imm(31)); if (pd) a.pshufd(x, x, asmjit::Imm(0xF5)); };
        loadLane(a, 0, ops[0], op0, t[0]); sgn(t[0]);
        loadLane(a, 0, ops[1], op1, t[1]); sgn(t[1]);
        if (y) {
            loadLane(a, 1, ops[0], op0, t[2]); sgn(t[2]);
            loadLane(a, 1, ops[1], op1, t[3]); sgn(t[3]);
            emitPtestFlags256(a, t[0], t[1], t[2], t[3]);
        }
        else a.ptest(t[0], t[1]);
        restoreTemps(a, t, 4, 3);
        m_keepFlagsAtEnd = true;
        return true;
    }


    // ======================= BMI1/BMI2 on general registers =======================
    asmjit::x86::Gp gpSized(const ZydisDecodedOperand& zo) const {
        int i = ZydisToAsmJitMapper::gpArchIndex(zo.reg.value);
        if (i < 0) i = 0;
        return (zo.size == 64) ? (asmjit::x86::Gp)asmjit::x86::gpq(i) : (asmjit::x86::Gp)asmjit::x86::gpd(i);
    }
    bool isGprOp(const ZydisDecodedOperand& zo) const {
        return zo.type == ZYDIS_OPERAND_TYPE_REGISTER && ZydisToAsmJitMapper::gpArchIndex(zo.reg.value) >= 0;
    }
    // mov g1 <- source operand (register or memory) at operand width
    bool loadGpSrc(asmjit::x86::Assembler& a, const ZydisDecodedOperand& zo, const asmjit::Operand& op, bool q) {
        const asmjit::x86::Gp g = q ? g1q() : g1d();
        if (isGprOp(zo)) { a.mov(g, gpSized(zo)); return true; }
        if (op.isMem()) { asmjit::x86::Mem m = op.as<asmjit::x86::Mem>(); m.setSize(q ? 8 : 4); a.mov(g, m); return true; }
        return false;
    }

    // shlx / shrx / sarx (kind 0/1/2) and rorx (kind 3, immediate count); flags untouched (session restores them)
    bool EmulateBmiShift(asmjit::x86::Assembler& a, const std::vector<ZydisDecodedOperand>& ops,
        asmjit::Operand& op1, asmjit::Operand& op2, int kind) {
        if (ops.size() < 3 || !isGprOp(ops[0])) return false;
        const bool q = (ops[0].size == 64);
        if (kind == 3) { if (!op2.isImm()) return false; }
        else if (!isGprOp(ops[2])) return false;
        if (!isGprOp(ops[1]) && !op1.isMem()) return false;
        needGprs(); m_extraUsedMask |= (1u << 1);                 // rcx is needed for the variable shift count
        const asmjit::x86::Gp g = q ? g1q() : g1d();
        if (!loadGpSrc(a, ops[1], op1, q)) return false;
        if (kind == 3) {
            a.ror(g, asmjit::Imm((int64_t)(op2.as<asmjit::Imm>().value() & (q ? 63 : 31))));
        }
        else {
            a.mov(g2q(), asmjit::x86::rcx);                       // save rcx
            a.mov(asmjit::x86::ecx, asmjit::x86::gpd(ZydisToAsmJitMapper::gpArchIndex(ops[2].reg.value)));
            if (kind == 0) a.shl(g, asmjit::x86::cl); else if (kind == 1) a.shr(g, asmjit::x86::cl); else a.sar(g, asmjit::x86::cl);
            a.mov(asmjit::x86::rcx, g2q());                       // restore rcx (dst may be rcx: written below)
        }
        a.mov(gpSized(ops[0]), g);
        return true;
    }

    // bzhi: dst = src with bits >= idx[7:0] cleared; CF = idx >= width; ZF/SF from result; OF = 0
    bool EmulateBzhi(asmjit::x86::Assembler& a, const std::vector<ZydisDecodedOperand>& ops,
        asmjit::Operand& op1) {
        if (ops.size() < 3 || !isGprOp(ops[0]) || !isGprOp(ops[2])) return false;
        if (!isGprOp(ops[1]) && !op1.isMem()) return false;
        const bool q = (ops[0].size == 64);
        needGprs(); m_extraUsedMask |= (1u << 1);
        const asmjit::x86::Gp g = q ? g1q() : g1d();
        const asmjit::x86::Gp t = q ? g2q() : g2d();
        if (!loadGpSrc(a, ops[1], op1, q)) return false;
        a.push(asmjit::x86::rcx);
        a.mov(asmjit::x86::ecx, asmjit::x86::gpd(ZydisToAsmJitMapper::gpArchIndex(ops[2].reg.value)));
        a.movzx(asmjit::x86::ecx, asmjit::x86::cl);
        asmjit::Label all = a.newLabel(), done = a.newLabel();
        a.cmp(asmjit::x86::ecx, asmjit::Imm(q ? 64 : 32));
        a.jae(all);
        a.mov(t, asmjit::Imm(1)); a.shl(t, asmjit::x86::cl); a.dec(t); a.and_(g, t);
        a.pop(asmjit::x86::rcx);
        a.test(g, g);                                             // CF = OF = 0
        a.jmp(done);
        a.bind(all);
        a.pop(asmjit::x86::rcx);
        a.test(g, g);
        a.stc();                                                  // CF = 1
        a.bind(done);
        a.mov(gpSized(ops[0]), g);                                // mov does not touch flags
        m_keepFlagsAtEnd = true;
        return true;
    }

    // mulx hi, lo, src  (implicit RDX/EDX multiplicand), no flags
    bool EmulateMulx(asmjit::x86::Assembler& a, const std::vector<ZydisDecodedOperand>& ops, asmjit::Operand& op2) {
        if (ops.size() < 3 || !isGprOp(ops[0]) || !isGprOp(ops[1])) return false;
        if (!isGprOp(ops[2]) && !op2.isMem()) return false;
        const bool q = (ops[0].size == 64);
        needGprs();
        const asmjit::x86::Gp g = q ? g1q() : g1d();
        if (!loadGpSrc(a, ops[2], op2, q)) return false;
        a.push(asmjit::x86::rax); a.push(asmjit::x86::rdx);
        if (q) a.mov(asmjit::x86::rax, asmjit::x86::rdx); else a.mov(asmjit::x86::eax, asmjit::x86::edx);
        a.mul(g);                                                 // rdx:rax = rax * g
        if (q) { a.mov(g1q(), asmjit::x86::rdx); a.mov(g2q(), asmjit::x86::rax); }
        else   { a.mov(g1d(), asmjit::x86::edx); a.mov(g2d(), asmjit::x86::eax); }
        a.pop(asmjit::x86::rdx); a.pop(asmjit::x86::rax);
        a.mov(gpSized(ops[1]), q ? g2q() : (asmjit::x86::Gp)g2d());   // lo first,
        a.mov(gpSized(ops[0]), q ? g1q() : (asmjit::x86::Gp)g1d());   // then hi (wins when both are the same register)
        return true;
    }

    // pdep dst, src, mask
    bool EmulatePdep(asmjit::x86::Assembler& a, const std::vector<ZydisDecodedOperand>& ops,
        asmjit::Operand& op1, asmjit::Operand& op2) {
        if (ops.size() < 3 || !isGprOp(ops[0]) || !isGprOp(ops[1])) return false;
        if (!isGprOp(ops[2]) && !op2.isMem()) return false;
        const bool q = (ops[0].size == 64);
        needGprs();
        // g1 = mask first (it may be a memory operand), then source into g2
        if (!loadGpSrc(a, ops[2], op2, q)) return false;
        a.mov(g2q(), asmjit::x86::gpq(ZydisToAsmJitMapper::gpArchIndex(ops[1].reg.value)));
        if (!q) a.mov(g2d(), g2d());                              // zero-extend the 32-bit source
        a.push(asmjit::x86::rax); a.push(asmjit::x86::rdx);
        a.xor_(asmjit::x86::eax, asmjit::x86::eax);               // result
        asmjit::Label loop = a.newLabel(), skip = a.newLabel(), done = a.newLabel();
        a.bind(loop);
        a.test(g1q(), g1q()); a.jz(done);
        a.mov(asmjit::x86::rdx, g1q()); a.neg(asmjit::x86::rdx); a.and_(asmjit::x86::rdx, g1q());   // lowest set bit of mask
        a.test(g2d(), asmjit::Imm(1)); a.jz(skip);
        a.or_(asmjit::x86::rax, asmjit::x86::rdx);
        a.bind(skip);
        a.shr(g2q(), asmjit::Imm(1));
        a.mov(asmjit::x86::rdx, g1q()); a.dec(asmjit::x86::rdx); a.and_(g1q(), asmjit::x86::rdx); // mask &= mask - 1
        a.jmp(loop);
        a.bind(done);
        a.mov(g1q(), asmjit::x86::rax);
        a.pop(asmjit::x86::rdx); a.pop(asmjit::x86::rax);
        a.mov(gpSized(ops[0]), q ? g1q() : (asmjit::x86::Gp)g1d());
        return true;
    }


    // ======================= gathers (VSIB) =======================
    // vgatherdps/qps/dpd/qpd, vpgatherdd/qd/dq/qq. Element loop through the wide scratch area: the destination and
    // the mask are only written after all elements were loaded.
    static int vecRegIndex(ZydisRegister r, bool& is256) {
        if (r >= ZYDIS_REGISTER_XMM0 && r <= ZYDIS_REGISTER_XMM15) { is256 = false; return (int)(r - ZYDIS_REGISTER_XMM0); }
        if (r >= ZYDIS_REGISTER_YMM0 && r <= ZYDIS_REGISTER_YMM15) { is256 = true;  return (int)(r - ZYDIS_REGISTER_YMM0); }
        return -1;
    }
    bool EmulateGather(asmjit::x86::Assembler& a, const std::vector<ZydisDecodedOperand>& ops, int elemB, int idxB) {
        if (ops.size() < 3) return false;
        const int yd = ymmIndexFromOperand(ops[0]), ym = ymmIndexFromOperand(ops[2]);
        if (yd < 0 || ym < 0 || ops[1].type != ZYDIS_OPERAND_TYPE_MEMORY) return false;
        const auto& mem = ops[1].mem;
        bool idxY = false;
        const int yi = vecRegIndex(mem.index, idxY);
        if (yi < 0) return false;
        const bool dstY = isYmmOp(ops[0]);
        int baseIdx = -1;
        if (mem.base != ZYDIS_REGISTER_NONE) { baseIdx = ZydisToAsmJitMapper::gpArchIndex(mem.base); if (baseIdx < 0) return false; }
        const int scale = mem.scale ? (int)mem.scale : 1;
        int shift = 0; while ((1 << shift) < scale) ++shift;
        if ((1 << shift) != scale || shift > 3) return false;
        const int destElems = (dstY ? 32 : 16) / elemB;
        const int idxElems = (idxY ? 32 : 16) / idxB;
        const int n = destElems < idxElems ? destElems : idxElems;
        const int idxSlot = 12, dstSlot = 14, mskSlot = 16;
        asmjit::x86::Xmm t[1];
        if (!FindFreeXmms(ops, 1, t)) return false;
        needGprs();
        saveTemps(a, t, 1, 3);
        // address base -> g1 (an [rsp+x] base is shifted by the bytes the session pushed)
        const int64_t disp = mem.disp.value;
        if (baseIdx >= 0) {
            const int adj = (baseIdx == 4 ? (int)m_stackShadowBytes + (m_sess ? 32 : 0) : 0);
            a.lea(g1q(), asmjit::x86::ptr(asmjit::x86::gpq(baseIdx), (int32_t)(disp + adj)));
        }
        else a.mov(g1q(), asmjit::Imm(disp));
        // spill index / destination / mask
        a.movups(wideMem(idxSlot), asmjit::x86::xmm(yi));
        if (idxY) { emitLoadYmmHigh(a, yi, t[0]); a.movups(wideMem(idxSlot + 1), t[0]); }
        a.movups(wideMem(dstSlot), asmjit::x86::xmm(yd));
        a.movups(wideMem(mskSlot), asmjit::x86::xmm(ym));
        if (dstY) {
            emitLoadYmmHigh(a, yd, t[0]); a.movups(wideMem(dstSlot + 1), t[0]);
            emitLoadYmmHigh(a, ym, t[0]); a.movups(wideMem(mskSlot + 1), t[0]);
        }
        for (int i = 0; i < n; ++i) {
            asmjit::Label skip = a.newLabel();
            a.test(asmjit::x86::dword_ptr(gbq(), scratchOff(mskSlot) + elemB * i + (elemB == 8 ? 4 : 0)), asmjit::Imm((int64_t)(int32_t)0x80000000));
            a.jz(skip);
            if (idxB == 4) a.movsxd(g2q(), wideMem(idxSlot, 4 * i)); else a.mov(g2q(), wideMem(idxSlot, 8 * i));
            a.lea(g2q(), asmjit::x86::ptr(g1q(), g2q(), shift));
            if (elemB == 4) { a.mov(g2d(), asmjit::x86::dword_ptr(g2q())); a.mov(wideMem(dstSlot, 4 * i), g2d()); }
            else { a.mov(g2q(), asmjit::x86::qword_ptr(g2q())); a.mov(wideMem(dstSlot, 8 * i), g2q()); }
            a.bind(skip);
            if (elemB == 4) a.mov(asmjit::x86::dword_ptr(gbq(), scratchOff(mskSlot) + 4 * i), asmjit::Imm(0));
            else a.mov(asmjit::x86::qword_ptr(gbq(), scratchOff(mskSlot) + 8 * i), asmjit::Imm(0));
        }
        for (int i = n; i < destElems; ++i) {                      // elements that were not gathered are zeroed (dest and mask)
            if (elemB == 4) { a.mov(asmjit::x86::dword_ptr(gbq(), scratchOff(dstSlot) + 4 * i), asmjit::Imm(0)); a.mov(asmjit::x86::dword_ptr(gbq(), scratchOff(mskSlot) + 4 * i), asmjit::Imm(0)); }
            else { a.mov(asmjit::x86::qword_ptr(gbq(), scratchOff(dstSlot) + 8 * i), asmjit::Imm(0)); a.mov(asmjit::x86::qword_ptr(gbq(), scratchOff(mskSlot) + 8 * i), asmjit::Imm(0)); }
        }
        if (dstY) {
            a.movups(t[0], wideMem(dstSlot + 1)); emitStoreYmmHigh(a, yd, t[0]);
            a.movups(t[0], wideMem(mskSlot + 1)); emitStoreYmmHigh(a, ym, t[0]);
        }
        a.movups(asmjit::x86::xmm(yd), wideMem(dstSlot));
        a.movups(asmjit::x86::xmm(ym), wideMem(mskSlot));
        if (!dstY) { zeroUpper(a, yd, t[0]); zeroUpper(a, ym, t[0]); }
        restoreTemps(a, t, 1, 3);
        return true;
    }


    // ======================= FMA3 (exact, single rounding) =======================
    // Operands are staged in the wide scratch area and one call into the verified software-FMA helper does all lanes.
    void emitHelperCall(asmjit::x86::Assembler& a, uint32_t fnOff, int slotBase, uint32_t n, uint32_t form, uint32_t neg) {
        using namespace asmjit::x86;
        a.push(rax); a.push(rcx); a.push(rdx); a.push(r8); a.push(r9); a.push(r10); a.push(r11);
        a.push(rbx);
        a.lea(rcx, ptr(gbq(), scratchOff(slotBase)));            // io pointer (computed before rbx/rsp are touched)
        a.mov(rbx, rsp);
        a.and_(rsp, asmjit::Imm(-16));
        a.sub(rsp, asmjit::Imm(32));                              // Win64 shadow space
        a.mov(edx, asmjit::Imm((int64_t)n));
        a.mov(r8d, asmjit::Imm((int64_t)form));
        a.mov(r9d, asmjit::Imm((int64_t)neg));
        a.call(asmjit::Imm((int64_t)(m_helperVA + fnOff)));
        a.mov(rsp, rbx);
        a.pop(rbx);
        a.pop(r11); a.pop(r10); a.pop(r9); a.pop(r8); a.pop(rdx); a.pop(rcx); a.pop(rax);
    }

    // form: 0 = 132, 1 = 213, 2 = 231 ; neg bit0 = negate product (fnmadd/fnmsub), bit1 = negate addend (fmsub/fnmsub)
    bool EmulateFma(asmjit::x86::Assembler& a, const std::vector<ZydisDecodedOperand>& ops,
        asmjit::Operand& op0, asmjit::Operand& op1, asmjit::Operand& op2, int form, int neg, bool dbl, bool scalar) {
        if (m_helperVA == 0 || ops.size() < 3 || !op0.isReg() || !op1.isReg()) return false;
        const int yd = ymmIndexFromOperand(ops[0]);
        if (yd < 0 || ymmIndexFromOperand(ops[1]) < 0) return false;
        if (op2.isReg() && ymmIndexFromOperand(ops[2]) < 0) return false;
        if (!op2.isReg() && !op2.isMem()) return false;
        const bool ymm = !scalar && isYmmOp(ops[0]);
        const int elemB = dbl ? 8 : 4;
        const int n = scalar ? 1 : ((ymm ? 32 : 16) / elemB);
        asmjit::x86::Xmm t[1];
        if (!FindFreeXmms(ops, 1, t)) return false;
        needGprs();
        saveTemps(a, t, 1, 3);
        const int aSlot = 12, bSlot = 14, cSlot = 16;
        spillOperand(a, ops[0], op0, aSlot, t[0], ymm);
        spillOperand(a, ops[1], op1, bSlot, t[0], ymm);
        if (scalar && op2.isMem()) {                              // exact element load: never read past the operand
            asmjit::x86::Mem m = op2.as<asmjit::x86::Mem>(); m.setSize(elemB);
            if (dbl) a.movq(t[0], m); else a.movd(t[0], m);
            a.movups(wideMem(cSlot), t[0]);
        }
        else spillOperand(a, ops[2], op2, cSlot, t[0], ymm);
        emitHelperCall(a, dbl ? kFma64Off : kFma32Off, aSlot, (uint32_t)n, (uint32_t)form, (uint32_t)neg);
        if (ymm) { a.movups(t[0], wideMem(aSlot + 1)); emitStoreYmmHigh(a, yd, t[0]); }
        a.movups(t[0], wideMem(aSlot));
        a.movaps(asmjit::x86::xmm(yd), t[0]);
        if (!ymm) zeroUpper(a, yd, t[0]);
        restoreTemps(a, t, 1, 3);
        return true;
    }

    bool IsTargetInstruction(const ZydisDecodedInstruction& inst) {
        switch (inst.mnemonic) {
        case ZYDIS_MNEMONIC_XGETBV:
        case ZYDIS_MNEMONIC_VZEROUPPER:
        case ZYDIS_MNEMONIC_VZEROALL:
        case ZYDIS_MNEMONIC_VINSERTF128:
        case ZYDIS_MNEMONIC_VEXTRACTF128:
        case ZYDIS_MNEMONIC_VMOVAPS:
        case ZYDIS_MNEMONIC_VMOVUPS:
        case ZYDIS_MNEMONIC_VMOVSS:
        case ZYDIS_MNEMONIC_VMOVSD:
        case ZYDIS_MNEMONIC_VMOVDQU:
        case ZYDIS_MNEMONIC_VSHUFPS:
        case ZYDIS_MNEMONIC_VCVTPS2PH:
        case ZYDIS_MNEMONIC_VCVTPH2PS:
        case ZYDIS_MNEMONIC_VANDNPS:
        case ZYDIS_MNEMONIC_VCMPPS:
        case ZYDIS_MNEMONIC_VORPS:
        case ZYDIS_MNEMONIC_VPTEST:
        case ZYDIS_MNEMONIC_VPSLLD:
        case ZYDIS_MNEMONIC_VRCPPS:
        case ZYDIS_MNEMONIC_VRCPSS:
        case ZYDIS_MNEMONIC_VROUNDPS:
        case ZYDIS_MNEMONIC_VCVTPS2DQ:
        case ZYDIS_MNEMONIC_VXORPS: case ZYDIS_MNEMONIC_VXORPD:
        case ZYDIS_MNEMONIC_VCVTSI2SS: case ZYDIS_MNEMONIC_VCVTSI2SD:
        case ZYDIS_MNEMONIC_VADDPS: case ZYDIS_MNEMONIC_VADDPD:
        case ZYDIS_MNEMONIC_VADDSS: case ZYDIS_MNEMONIC_VADDSD:
        case ZYDIS_MNEMONIC_VSUBPS: case ZYDIS_MNEMONIC_VSUBPD:
        case ZYDIS_MNEMONIC_VSUBSS: case ZYDIS_MNEMONIC_VSUBSD:
        case ZYDIS_MNEMONIC_VMULPS: case ZYDIS_MNEMONIC_VMULPD:
        case ZYDIS_MNEMONIC_VMULSS: case ZYDIS_MNEMONIC_VMULSD:
        case ZYDIS_MNEMONIC_VDIVPS: case ZYDIS_MNEMONIC_VDIVPD:
        case ZYDIS_MNEMONIC_VDIVSS: case ZYDIS_MNEMONIC_VDIVSD:
            return true;
        default: break;
        }
        return (inst.encoding == ZYDIS_INSTRUCTION_ENCODING_VEX ||
            inst.encoding == ZYDIS_INSTRUCTION_ENCODING_EVEX ||
            inst.encoding == ZYDIS_INSTRUCTION_ENCODING_XOP);
    }

    std::vector<CrashLogEntry> ScanAllExecutableSections() {
        std::vector<CrashLogEntry> scannedTargets;
        ZydisDecoder decoder;
        ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);

        auto* sh = IMAGE_FIRST_SECTION(ntHeaders);
        for (int i = 0; i < ntHeaders->FileHeader.NumberOfSections; ++i) {
            if (sh[i].Characteristics & IMAGE_SCN_MEM_EXECUTE) {
                DWORD secOffset = sh[i].PointerToRawData;
                DWORD secSize = sh[i].SizeOfRawData;
                DWORD secRVA = sh[i].VirtualAddress;

                DWORD currentOff = 0;
                while (currentOff < secSize) {
                    ZydisDecodedInstruction inst;
                    ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT];
                    if (ZYAN_SUCCESS(ZydisDecoderDecodeFull(&decoder, pBase + secOffset + currentOff, secSize - currentOff, &inst, operands))) {
                        if (IsTargetInstruction(inst)) {
                            CrashLogEntry entry;
                            entry.rva = secRVA + currentOff;
                            entry.instructionLength = inst.length;
                            const char* zStr = ZydisMnemonicGetString(inst.mnemonic);
                            entry.instructionText = zStr ? zStr : "";
                            scannedTargets.push_back(entry);
                        }
                        currentOff += inst.length;
                    }
                    else {
                        currentOff++;
                    }
                }
            }
        }
        std::cout << "[+] Найдено кандидатов под эмуляцию: " << scannedTargets.size() << "\n";
        return scannedTargets;
    }



    // Emulate one instruction; dual-lane for YMM. Never touches RSP.
    // Scratch: .emu slots 0/1 via emitSave/LoadXmmToScratch. Uses xmm0 only as last-resort
    // after saving it — prefer operating through destination/source regs directly.
    // GPRs referenced by the instruction (register operands, memory base/index)
    static uint32_t UsedGprMask(const std::vector<ZydisDecodedOperand>& ops) {
        uint32_t m = 0;
        auto add = [&](uint16_t r) {
            if (r == ZYDIS_REGISTER_NONE) return;
            ZydisRegister big = ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LONG_64, (ZydisRegister)r);
            int i = ZydisToAsmJitMapper::gpArchIndex((uint16_t)big);
            if (i >= 0) m |= (1u << i);
            };
        for (const auto& op : ops) {
            if (op.type == ZYDIS_OPERAND_TYPE_REGISTER) add(op.reg.value);
            else if (op.type == ZYDIS_OPERAND_TYPE_MEMORY) { add(op.mem.base); add(op.mem.index); }
        }
        return m;
    }

    // Emits one instruction. A dry run first counts how many per-thread block accesses the emulation needs;
    // if it needs several, ONE block (pushfq + pointer computation) is opened for the whole instruction instead of
    // one per access. This is what keeps hot audio/DSP loops fast enough.
    // -exactupper: a VEX.128 instruction clears bits 255:128 of its destination. By default the shadow of the
    // upper half is NOT cleared for the (very hot) scalar / 128-bit instructions to keep the game fast; with this
    // switch every VEX.128 write also clears the shadow so the result is bit-exact for all code.
    bool m_zeroUpper = false;

    bool WritesXmmDest(const ZydisDecodedInstruction& inst, const std::vector<ZydisDecodedOperand>& ops, int& yd) const {
        if (inst.encoding != ZYDIS_INSTRUCTION_ENCODING_VEX || ops.empty()) return false;
        const auto& o = ops[0];
        if (o.type != ZYDIS_OPERAND_TYPE_REGISTER) return false;
        if (o.reg.value < ZYDIS_REGISTER_XMM0 || o.reg.value > ZYDIS_REGISTER_XMM15) return false;
        if (!(o.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE)) return false;
        yd = (int)(o.reg.value - ZYDIS_REGISTER_XMM0);
        return true;
    }

    bool EmitInstr(asmjit::x86::Assembler& a, const ZydisDecodedInstruction& inst,
        const std::vector<ZydisDecodedOperand>& ops, uint64_t origRIP) {
        if (!EmitInstrSess(a, inst, ops, origRIP)) return false;
        int yd = -1;
        if (m_zeroUpper && WritesXmmDest(inst, ops, yd)) {      // standalone block: flags/rax/rdx preserved
            emitBlockBegin(a);
            a.mov(asmjit::x86::qword_ptr(asmjit::x86::rax, shadowOff(yd) + 0), asmjit::Imm(0));
            a.mov(asmjit::x86::qword_ptr(asmjit::x86::rax, shadowOff(yd) + 8), asmjit::Imm(0));
            emitBlockEnd(a);
        }
        return true;
    }

    bool EmitInstrSess(asmjit::x86::Assembler& a, const ZydisDecodedInstruction& inst,
        const std::vector<ZydisDecodedOperand>& ops, uint64_t origRIP) {
        bool ok = false; int uses = 0;
        {
            asmjit::CodeHolder dc;
            asmjit::Environment env = asmjit::Environment::host();
            if (dc.init(env, a.code()->baseAddress()) == asmjit::kErrorOk) {
                asmjit::x86::Assembler da(&dc);
                m_sess = false; m_blkUses = 0; m_forceSession = false; m_keepFlagsAtEnd = false; m_extraUsedMask = 0;
                ok = EmitInstrCore(da, inst, ops, origRIP);
                uses = m_blkUses;
            }
            else {
                m_sess = false; m_blkUses = 0; m_keepFlagsAtEnd = false;
                { const bool r = EmitInstrCore(a, inst, ops, origRIP); m_keepFlagsAtEnd = false; return r; }
            }
        }
        if (!ok) { m_forceSession = false; m_keepFlagsAtEnd = false; return false; }
        m_keepFlagsAtEnd = false;

        const bool force = m_forceSession; m_forceSession = false;
        const uint32_t extraUsed = m_extraUsedMask; m_extraUsedMask = 0;
        int blk = -1, tmp = -1, tmp2 = -1;
        if (uses >= 2 || force) {
            const uint32_t used = UsedGprMask(ops) | extraUsed;
            static const int cand[] = { 10, 11, 9, 8, 15, 14, 13, 12, 7, 6, 3, 1 };
            for (int c : cand) {
                if (used & (1u << c)) continue;
                if (blk < 0) blk = c; else if (tmp < 0) tmp = c; else { tmp2 = c; break; }
            }
        }
        if (blk < 0 || tmp < 0 || tmp2 < 0) {            // cheap instruction (or no free GPR trio): per-access blocks
            if (force) return false;                      // needs spare GPRs: cannot be emulated safely
            m_sess = false; m_blkUses = 0; m_keepFlagsAtEnd = false;
            { const bool r = EmitInstrCore(a, inst, ops, origRIP); m_keepFlagsAtEnd = false; return r; }
        }
        m_blkId = blk; m_tmpId = tmp; m_tmp2Id = tmp2; m_blkUses = 0;
        emitBlockBeginRegs(a, blk, tmp, tmp2);
        m_sess = true;                                    // operands with [rsp+x] are shifted by the 4 pushes (32 bytes)
        m_keepFlagsAtEnd = false;
        const bool ok2 = EmitInstrCore(a, inst, ops, origRIP);
        m_sess = false;
        emitBlockEndRegs(a, blk, tmp, tmp2, inst.mnemonic == ZYDIS_MNEMONIC_VPTEST || m_keepFlagsAtEnd);
        m_keepFlagsAtEnd = false; m_forceSession = false;
        return ok2;
    }

    bool EmitInstrCore(asmjit::x86::Assembler& a, const ZydisDecodedInstruction& inst,
        const std::vector<ZydisDecodedOperand>& ops, uint64_t origRIP) {
        asmjit::Operand op0 = ops.size() > 0 ? ZydisToAsmJitMapper::mapOperand(inst, ops[0], origRIP) : asmjit::Operand();
        asmjit::Operand op1 = ops.size() > 1 ? ZydisToAsmJitMapper::mapOperand(inst, ops[1], origRIP) : asmjit::Operand();
        asmjit::Operand op2 = ops.size() > 2 ? ZydisToAsmJitMapper::mapOperand(inst, ops[2], origRIP) : asmjit::Operand();
        asmjit::Operand op3 = ops.size() > 3 ? ZydisToAsmJitMapper::mapOperand(inst, ops[3], origRIP) : asmjit::Operand();
        // If we allocated stack shadow, original [rsp+X] must be shifted by that amount
        const int rspAdj = (int)m_stackShadowBytes + (m_sess ? 32 : 0);
        if (rspAdj > 0) {
            AdjustOperandRsp(op0, rspAdj);
            AdjustOperandRsp(op1, rspAdj);
            AdjustOperandRsp(op2, rspAdj);
            AdjustOperandRsp(op3, rspAdj);
        }

        if (inst.encoding == ZYDIS_INSTRUCTION_ENCODING_EVEX) return false;   // AVX-512: not emulated (would need zmm/k-regs)

        // --- legacy ---
        if (inst.mnemonic == ZYDIS_MNEMONIC_MOV) { a.emit(asmjit::x86::Inst::kIdMov, op0, op1); return true; }
        if (inst.mnemonic == ZYDIS_MNEMONIC_ADD) { a.emit(asmjit::x86::Inst::kIdAdd, op0, op1); return true; }
        if (inst.mnemonic == ZYDIS_MNEMONIC_SUB) { a.emit(asmjit::x86::Inst::kIdSub, op0, op1); return true; }
        if (inst.mnemonic == ZYDIS_MNEMONIC_CMP) { a.emit(asmjit::x86::Inst::kIdCmp, op0, op1); return true; }
        if (inst.mnemonic == ZYDIS_MNEMONIC_TEST) { a.emit(asmjit::x86::Inst::kIdTest, op0, op1); return true; }
        if (inst.mnemonic == ZYDIS_MNEMONIC_XOR) { a.emit(asmjit::x86::Inst::kIdXor, op0, op1); return true; }
        if (inst.mnemonic == ZYDIS_MNEMONIC_XGETBV) return EmulateXGETBV(a);
        if (inst.mnemonic == ZYDIS_MNEMONIC_VZEROUPPER || inst.mnemonic == ZYDIS_MNEMONIC_VZEROALL)
            return EmulateVZEROUPPER(a);

        // --- scalar AVX (affects low 32/64 only; upper bits come from src1 like in AVX) ---
        const bool dst256 = ops.size() > 0 && (ops[0].size == 256 || ops[0].size == 32);
        if (inst.mnemonic == ZYDIS_MNEMONIC_VMOVSS || inst.mnemonic == ZYDIS_MNEMONIC_VMOVSD)
            return EmulateVMOVSS(a, inst, ops, op0, op1, op2);
        if (inst.mnemonic == ZYDIS_MNEMONIC_VXORPS && !dst256)
            return EmulateAVX_FP(a, asmjit::x86::Inst::kIdXorps, ops, op0, op1, op2);
        if (inst.mnemonic == ZYDIS_MNEMONIC_VXORPD && !dst256)
            return EmulateAVX_FP(a, asmjit::x86::Inst::kIdXorpd, ops, op0, op1, op2);
        switch (inst.mnemonic) {
        case ZYDIS_MNEMONIC_VADDSS:  return EmulateAVX_FP(a, asmjit::x86::Inst::kIdAddss,  ops, op0, op1, op2);
        case ZYDIS_MNEMONIC_VSUBSS:  return EmulateAVX_FP(a, asmjit::x86::Inst::kIdSubss,  ops, op0, op1, op2);
        case ZYDIS_MNEMONIC_VMULSS:  return EmulateAVX_FP(a, asmjit::x86::Inst::kIdMulss,  ops, op0, op1, op2);
        case ZYDIS_MNEMONIC_VDIVSS:  return EmulateAVX_FP(a, asmjit::x86::Inst::kIdDivss,  ops, op0, op1, op2);
        case ZYDIS_MNEMONIC_VMAXSS:  return EmulateAVX_FP(a, asmjit::x86::Inst::kIdMaxss,  ops, op0, op1, op2);
        case ZYDIS_MNEMONIC_VMINSS:  return EmulateAVX_FP(a, asmjit::x86::Inst::kIdMinss,  ops, op0, op1, op2);
        case ZYDIS_MNEMONIC_VSQRTSS: return EmulateAVX_FP(a, asmjit::x86::Inst::kIdSqrtss, ops, op0, op1, op2);
        // FIX: double-precision scalar ops were listed as targets but never emulated
        case ZYDIS_MNEMONIC_VADDSD:  return EmulateAVX_FP(a, asmjit::x86::Inst::kIdAddsd,  ops, op0, op1, op2);
        case ZYDIS_MNEMONIC_VSUBSD:  return EmulateAVX_FP(a, asmjit::x86::Inst::kIdSubsd,  ops, op0, op1, op2);
        case ZYDIS_MNEMONIC_VMULSD:  return EmulateAVX_FP(a, asmjit::x86::Inst::kIdMulsd,  ops, op0, op1, op2);
        case ZYDIS_MNEMONIC_VDIVSD:  return EmulateAVX_FP(a, asmjit::x86::Inst::kIdDivsd,  ops, op0, op1, op2);
        case ZYDIS_MNEMONIC_VMAXSD:  return EmulateAVX_FP(a, asmjit::x86::Inst::kIdMaxsd,  ops, op0, op1, op2);
        case ZYDIS_MNEMONIC_VMINSD:  return EmulateAVX_FP(a, asmjit::x86::Inst::kIdMinsd,  ops, op0, op1, op2);
        case ZYDIS_MNEMONIC_VSQRTSD: return EmulateAVX_FP(a, asmjit::x86::Inst::kIdSqrtsd, ops, op0, op1, op2);
        case ZYDIS_MNEMONIC_VCVTSI2SS: return EmulateVCVTSI2S(a, false, ops, op0, op1, op2);
        case ZYDIS_MNEMONIC_VCVTSI2SD: return EmulateVCVTSI2S(a, true,  ops, op0, op1, op2);
        default: break;
        }
        if (inst.mnemonic == ZYDIS_MNEMONIC_VSHUFPS && !dst256)
            return EmulateAVX_FP_Imm(a, asmjit::x86::Inst::kIdShufps, ops, op0, op1, op2, op3);

        // --- F16C, vptest, integer shifts ---
        switch (inst.mnemonic) {
        case ZYDIS_MNEMONIC_VCVTPH2PS: return EmulateVCVTPH2PS(a, ops, op0, op1);
        case ZYDIS_MNEMONIC_VCVTPS2PH: return EmulateVCVTPS2PH(a, ops, op0, op1, op2);
        case ZYDIS_MNEMONIC_VPTEST:    return EmulateVPTEST(a, ops, op0, op1);
        case ZYDIS_MNEMONIC_VPSLLD:    return EmulateVShift(a, asmjit::x86::Inst::kIdPslld,  ops, op0, op1, op2);
        case ZYDIS_MNEMONIC_VPSRLD:    return EmulateVShift(a, asmjit::x86::Inst::kIdPsrld,  ops, op0, op1, op2);
        case ZYDIS_MNEMONIC_VPSRAD:    return EmulateVShift(a, asmjit::x86::Inst::kIdPsrad,  ops, op0, op1, op2);
        case ZYDIS_MNEMONIC_VPSLLQ:    return EmulateVShift(a, asmjit::x86::Inst::kIdPsllq,  ops, op0, op1, op2);
        case ZYDIS_MNEMONIC_VPSRLQ:    return EmulateVShift(a, asmjit::x86::Inst::kIdPsrlq,  ops, op0, op1, op2);
        case ZYDIS_MNEMONIC_VPSLLW:    return EmulateVShift(a, asmjit::x86::Inst::kIdPsllw,  ops, op0, op1, op2);
        case ZYDIS_MNEMONIC_VPSRLW:    return EmulateVShift(a, asmjit::x86::Inst::kIdPsrlw,  ops, op0, op1, op2);
        case ZYDIS_MNEMONIC_VPSRAW:    return EmulateVShift(a, asmjit::x86::Inst::kIdPsraw,  ops, op0, op1, op2);
        case ZYDIS_MNEMONIC_VPSLLDQ:   return EmulateVShift(a, asmjit::x86::Inst::kIdPslldq, ops, op0, op1, op2);
        case ZYDIS_MNEMONIC_VPSRLDQ:   return EmulateVShift(a, asmjit::x86::Inst::kIdPsrldq, ops, op0, op1, op2);
        default: break;
        }

        // helper: get xmm index for operand
        auto xmmId = [&](int opIdx) -> int {
            if (opIdx >= (int)ops.size()) return -1;
            return ymmIndexFromOperand(ops[opIdx]);
            };

        // --- VMOVAPS / VMOVUPS / VMOVDQU ---
        if (inst.mnemonic == ZYDIS_MNEMONIC_VMOVAPS || inst.mnemonic == ZYDIS_MNEMONIC_VMOVUPS ||
            inst.mnemonic == ZYDIS_MNEMONIC_VMOVDQU || inst.mnemonic == ZYDIS_MNEMONIC_VMOVAPD ||
            inst.mnemonic == ZYDIS_MNEMONIC_VMOVUPD || inst.mnemonic == ZYDIS_MNEMONIC_VMOVDQA) {
            bool aln = (inst.mnemonic == ZYDIS_MNEMONIC_VMOVAPS || inst.mnemonic == ZYDIS_MNEMONIC_VMOVAPD ||
                inst.mnemonic == ZYDIS_MNEMONIC_VMOVDQA);
            // reg <- mem
            if (op0.isReg() && op1.isMem()) {
                int yi = xmmId(0);
                asmjit::x86::Xmm dst = asmjit::x86::xmm(yi >= 0 ? yi : op0.as<asmjit::x86::Reg>().id());
                asmjit::x86::Mem m = op1.as<asmjit::x86::Mem>();
                m.setSize(16);
                if (aln) a.movaps(dst, m); else a.movups(dst, m);
                if (yi >= 0 && (ops[0].size == 256 || ops[0].size == 32)) {
                    // high -> shadow, using scratch slot 0 as temp mem-to-mem via a free approach:
                    // load high into scratch slot through dest's sibling: use slot as memory destination
                    asmjit::x86::Mem m2 = m; m2.addOffset(16);
                    // Temporarily use slot0 memory as landing: movups [scratch0], [m2] needs a reg.
                    // Save dst to slot1, load high into dst, store dst to ymm high, restore dst from slot1.
                    emitSaveXmmToScratch(a, dst, 1);
                    a.movups(dst, m2);
                    emitStoreYmmHigh(a, yi, dst);
                    emitLoadXmmFromScratch(a, dst, 1);
                }
                return true;
            }
            // mem <- reg
            if (op0.isMem() && op1.isReg()) {
                int yi = xmmId(1);
                asmjit::x86::Xmm src = asmjit::x86::xmm(yi >= 0 ? yi : op1.as<asmjit::x86::Reg>().id());
                asmjit::x86::Mem m = op0.as<asmjit::x86::Mem>();
                bool is256 = ((ops[0].size == 256 || ops[0].size == 32)) || (m.size() == 32);
                m.setSize(16);
                if (aln) a.movaps(m, src); else a.movups(m, src);
                if (is256) {
                    asmjit::x86::Mem m2 = m; m2.addOffset(16);
                    if (yi >= 0) {
                        emitSaveXmmToScratch(a, src, 1);
                        emitLoadYmmHigh(a, yi, src);
                        a.movups(m2, src);
                        emitLoadXmmFromScratch(a, src, 1);
                    }
                    else {
                        a.movups(m2, src); // duplicate low
                    }
                }
                return true;
            }
            // reg <- reg
            if (op0.isReg() && op1.isReg()) {
                int yd = xmmId(0), ys = xmmId(1);
                asmjit::x86::Xmm d = asmjit::x86::xmm(yd >= 0 ? yd : op0.as<asmjit::x86::Reg>().id());
                asmjit::x86::Xmm s = asmjit::x86::xmm(ys >= 0 ? ys : op1.as<asmjit::x86::Reg>().id());
                a.movaps(d, s);
                if (yd >= 0 && ys >= 0 && (ops[0].size == 256 || ops[0].size == 32)) {
                    emitSaveXmmToScratch(a, d, 1);
                    emitLoadYmmHigh(a, ys, d);
                    emitStoreYmmHigh(a, yd, d);
                    emitLoadXmmFromScratch(a, d, 1);
                }
                return true;
            }
            return false;
        }

        // --- vinsertf128 dest, src1, src2, imm ---
        if (inst.mnemonic == ZYDIS_MNEMONIC_VINSERTF128 || inst.mnemonic == ZYDIS_MNEMONIC_VINSERTI128) {
            return EmulateVINSERTF128(a, ops, op0, op1, op2, op3);
        }


        // --- packed binary YMM/XMM (PS/PD/logic/min/max/shufps/cmpps + integer lane-wise ops) ---
        // Memory sources are loaded with movups into a temp: legacy SSE ops require 16-byte aligned
        // memory operands, VEX encodings do not.
        auto emitPackedBin = [&](asmjit::InstId sseId, bool hasImm = false, int immShift = 0, int immMask = 0xFF) -> bool {
            if (!op0.isReg() || op2.isNone()) return false;
            int yd = xmmId(0), y1 = xmmId(1), y2 = xmmId(2);
            asmjit::x86::Xmm dst = asmjit::x86::xmm(yd >= 0 ? yd : op0.as<asmjit::x86::Reg>().id());
            bool destYmm = ((ops[0].size == 256 || ops[0].size == 32));

            uint8_t immVal = 0;
            bool cmpCompound = false; int cmpP = 0;
            if (hasImm) {
                if (!op3.isImm()) return false;
                immVal = (uint8_t)op3.as<asmjit::Imm>().value();
                if (sseId == asmjit::x86::Inst::kIdCmpps || sseId == asmjit::x86::Inst::kIdCmppd) {
                    cmpP = immVal & 15;                 // bit 4 only changes signaling behaviour
                    if (cmpP > 7) cmpCompound = true; else immVal = (uint8_t)cmpP;
                }
            }

            // temps: [mem source] [cmp: copy, scratch-source]
            const bool memSrc2 = op2.isMem();
            const int nTmp = (memSrc2 ? 1 : 0) + (cmpCompound ? 2 : 0);
            asmjit::x86::Xmm tmp[3];
            if (nTmp > 0 && !FindFreeXmms(ops, nTmp, tmp)) return false;
            int ti = 0;
            asmjit::x86::Xmm mt, cT1, cS;
            if (memSrc2) mt = tmp[ti++];
            if (cmpCompound) { cT1 = tmp[ti++]; cS = tmp[ti++]; }
            if (nTmp > 0) saveTemps(a, tmp, nTmp, 3);

            // AVX compare predicates 8..15 (and 24..31) expressed through the 8 SSE predicates
            uint8_t curImm = immVal;      // lane-specific immediate (blendps/shufpd ...)
            auto laneImm = [&](bool high) { if (!immShift) return immVal; return (uint8_t)(high ? ((immVal >> immShift) & immMask) : (immVal & immMask)); };
            auto doCmpCompound = [&](const asmjit::Operand& s) {
                if (cmpP == 11) { a.xorps(dst, dst); return; }          // FALSE
                if (cmpP == 15) { a.pcmpeqd(dst, dst); return; }        // TRUE
                int p1 = 0, p2 = 0; bool isOr = true;
                switch (cmpP) {
                case 8:  p1 = 0; p2 = 3; isOr = true;  break;   // EQ_UQ  = eq | unord
                case 9:  p1 = 1; p2 = 3; isOr = true;  break;   // NGE    = lt | unord
                case 10: p1 = 2; p2 = 3; isOr = true;  break;   // NGT    = le | unord
                case 12: p1 = 4; p2 = 7; isOr = false; break;   // NEQ_OQ = neq & ord
                case 13: p1 = 5; p2 = 7; isOr = false; break;   // GE     = nlt & ord
                case 14: p1 = 6; p2 = 7; isOr = false; break;   // GT     = nle & ord
                default: break;
                }
                a.movaps(cT1, dst);
                a.emit(sseId, dst, s, asmjit::Imm(p1));
                a.emit(sseId, cT1, s, asmjit::Imm(p2));
                if (isOr) a.orps(dst, cT1); else a.andps(dst, cT1);
                };
            auto doOp = [&](const asmjit::Operand& s) {
                if (cmpCompound) { doCmpCompound(s); return; }
                if (hasImm) a.emit(sseId, dst, s, asmjit::Imm(curImm));
                else a.emit(sseId, dst, s);
                };
            auto doOpScratch = [&](int slot) {
                if (cmpCompound) { emitLoadXmmFromScratch(a, cS, slot); doCmpCompound(cS); return; }
                emitBlockEnter(a);
                doOp(blockMem(scratchOff(slot)));
                emitBlockLeave(a);
                };
            auto memSrcToTemp = [&](int extraOff) -> asmjit::x86::Xmm {
                asmjit::x86::Mem m = op2.as<asmjit::x86::Mem>(); m.setSize(16);
                if (extraOff) m.addOffset(extraOff);
                a.movups(mt, m);
                return mt;
                };

            int id2 = -1;
            if (op2.isReg()) id2 = (y2 >= 0) ? y2 : (int)op2.as<asmjit::x86::Reg>().id();
            const bool src1IsDst = (y1 >= 0 && y1 == (int)dst.id());
            const bool src2IsDst = (id2 >= 0 && id2 == (int)dst.id());

            if (destYmm && yd >= 0) {
                // slot2 = original low(dst) — needed because HIGH uses dst as a temp
                if (src1IsDst || src2IsDst)
                    emitSaveXmmToScratch(a, dst, 2);

                // ---- HIGH ----
                curImm = laneImm(true);
                if (y1 >= 0)
                    emitLoadYmmHigh(a, y1, dst);
                else if (op1.isMem()) {
                    asmjit::x86::Mem m = op1.as<asmjit::x86::Mem>(); m.setSize(16); m.addOffset(16);
                    a.movups(dst, m);
                }
                else {
                    a.xorps(dst, dst);
                }
                emitSaveXmmToScratch(a, dst, 0); // slot0 = high(src1)

                if (y2 >= 0) {
                    emitLoadYmmHigh(a, y2, dst);
                    emitSaveXmmToScratch(a, dst, 1); // slot1 = high(src2)
                    emitLoadXmmFromScratch(a, dst, 0);
                    doOpScratch(1);
                }
                else if (memSrc2) {
                    emitLoadXmmFromScratch(a, dst, 0);
                    doOp(memSrcToTemp(16));
                }
                else {
                    emitLoadXmmFromScratch(a, dst, 0);
                }
                emitStoreYmmHigh(a, yd, dst);

                // ---- LOW ----
                curImm = laneImm(false);
                if (src1IsDst)
                    emitLoadXmmFromScratch(a, dst, 2);       // original low(src1==dst)
                else if (y1 >= 0)
                    a.movups(dst, asmjit::x86::xmm(y1));
                else if (op1.isMem()) {
                    asmjit::x86::Mem m = op1.as<asmjit::x86::Mem>(); m.setSize(16); a.movups(dst, m);
                }

                if (id2 >= 0) {
                    if (src2IsDst) doOpScratch(2);            // original low(src2==dst)
                    else doOp(asmjit::x86::xmm(id2));
                }
                else if (memSrc2) {
                    doOp(memSrcToTemp(0));
                }
            }
            else {
                // 128-bit path
                curImm = laneImm(false);
                if (src2IsDst && !src1IsDst) {
                    // dst currently holds src2: preserve it before loading src1 into dst
                    emitSaveXmmToScratch(a, dst, 2);
                    if (y1 >= 0) a.movups(dst, asmjit::x86::xmm(y1));
                    else if (op1.isMem()) {
                        asmjit::x86::Mem m = op1.as<asmjit::x86::Mem>(); m.setSize(16); a.movups(dst, m);
                    }
                    doOpScratch(2);
                }
                else {
                    if (y1 >= 0) {
                        if (!src1IsDst) a.movups(dst, asmjit::x86::xmm(y1));
                    }
                    else if (op1.isMem()) {
                        asmjit::x86::Mem m = op1.as<asmjit::x86::Mem>(); m.setSize(16); a.movups(dst, m);
                    }
                    if (src2IsDst) {
                        emitSaveXmmToScratch(a, dst, 0);
                        doOpScratch(0);
                    }
                    else if (id2 >= 0) {
                        doOp(asmjit::x86::xmm(id2));
                    }
                    else if (memSrc2) {
                        doOp(memSrcToTemp(0));
                    }
                }
            }
            if (nTmp > 0) restoreTemps(a, tmp, nTmp, 3);
            return true;
            };

        switch (inst.mnemonic) {
        case ZYDIS_MNEMONIC_VADDPS:  return emitPackedBin(asmjit::x86::Inst::kIdAddps);
        case ZYDIS_MNEMONIC_VSUBPS:  return emitPackedBin(asmjit::x86::Inst::kIdSubps);
        case ZYDIS_MNEMONIC_VMULPS:  return emitPackedBin(asmjit::x86::Inst::kIdMulps);
        case ZYDIS_MNEMONIC_VDIVPS:  return emitPackedBin(asmjit::x86::Inst::kIdDivps);
        case ZYDIS_MNEMONIC_VADDPD:  return emitPackedBin(asmjit::x86::Inst::kIdAddpd);
        case ZYDIS_MNEMONIC_VSUBPD:  return emitPackedBin(asmjit::x86::Inst::kIdSubpd);
        case ZYDIS_MNEMONIC_VMULPD:  return emitPackedBin(asmjit::x86::Inst::kIdMulpd);
        case ZYDIS_MNEMONIC_VDIVPD:  return emitPackedBin(asmjit::x86::Inst::kIdDivpd);
        case ZYDIS_MNEMONIC_VXORPS:  return emitPackedBin(asmjit::x86::Inst::kIdXorps);
        case ZYDIS_MNEMONIC_VXORPD:  return emitPackedBin(asmjit::x86::Inst::kIdXorpd);
        case ZYDIS_MNEMONIC_VANDPS:  return emitPackedBin(asmjit::x86::Inst::kIdAndps);
        case ZYDIS_MNEMONIC_VANDNPS: return emitPackedBin(asmjit::x86::Inst::kIdAndnps);
        case ZYDIS_MNEMONIC_VORPS:   return emitPackedBin(asmjit::x86::Inst::kIdOrps);
        case ZYDIS_MNEMONIC_VMAXPS:  return emitPackedBin(asmjit::x86::Inst::kIdMaxps);
        case ZYDIS_MNEMONIC_VMINPS:  return emitPackedBin(asmjit::x86::Inst::kIdMinps);
        case ZYDIS_MNEMONIC_VSHUFPS: return emitPackedBin(asmjit::x86::Inst::kIdShufps, true); // 256-bit (128 handled above)
        case ZYDIS_MNEMONIC_VCMPPS:  return emitPackedBin(asmjit::x86::Inst::kIdCmpps, true);
        // integer lane-wise ops (128-bit = AVX1, 256-bit = AVX2: both halves are processed)
        case ZYDIS_MNEMONIC_VPAND:   return emitPackedBin(asmjit::x86::Inst::kIdPand);
        case ZYDIS_MNEMONIC_VPANDN:  return emitPackedBin(asmjit::x86::Inst::kIdPandn);
        case ZYDIS_MNEMONIC_VPOR:    return emitPackedBin(asmjit::x86::Inst::kIdPor);
        case ZYDIS_MNEMONIC_VPXOR:   return emitPackedBin(asmjit::x86::Inst::kIdPxor);
        case ZYDIS_MNEMONIC_VPADDB:  return emitPackedBin(asmjit::x86::Inst::kIdPaddb);
        case ZYDIS_MNEMONIC_VPADDW:  return emitPackedBin(asmjit::x86::Inst::kIdPaddw);
        case ZYDIS_MNEMONIC_VPADDD:  return emitPackedBin(asmjit::x86::Inst::kIdPaddd);
        case ZYDIS_MNEMONIC_VPADDQ:  return emitPackedBin(asmjit::x86::Inst::kIdPaddq);
        case ZYDIS_MNEMONIC_VPSUBB:  return emitPackedBin(asmjit::x86::Inst::kIdPsubb);
        case ZYDIS_MNEMONIC_VPSUBW:  return emitPackedBin(asmjit::x86::Inst::kIdPsubw);
        case ZYDIS_MNEMONIC_VPSUBD:  return emitPackedBin(asmjit::x86::Inst::kIdPsubd);
        case ZYDIS_MNEMONIC_VPSUBQ:  return emitPackedBin(asmjit::x86::Inst::kIdPsubq);
        case ZYDIS_MNEMONIC_VPCMPEQB: return emitPackedBin(asmjit::x86::Inst::kIdPcmpeqb);
        case ZYDIS_MNEMONIC_VPCMPEQW: return emitPackedBin(asmjit::x86::Inst::kIdPcmpeqw);
        case ZYDIS_MNEMONIC_VPCMPEQD: return emitPackedBin(asmjit::x86::Inst::kIdPcmpeqd);
        case ZYDIS_MNEMONIC_VPCMPGTB: return emitPackedBin(asmjit::x86::Inst::kIdPcmpgtb);
        case ZYDIS_MNEMONIC_VPCMPGTW: return emitPackedBin(asmjit::x86::Inst::kIdPcmpgtw);
        case ZYDIS_MNEMONIC_VPCMPGTD: return emitPackedBin(asmjit::x86::Inst::kIdPcmpgtd);
        // in-lane unpack / pack / misc binary ops (identical per 128-bit lane in AVX/AVX2)
        case ZYDIS_MNEMONIC_VUNPCKLPS: return emitPackedBin(asmjit::x86::Inst::kIdUnpcklps);
        case ZYDIS_MNEMONIC_VUNPCKHPS: return emitPackedBin(asmjit::x86::Inst::kIdUnpckhps);
        case ZYDIS_MNEMONIC_VUNPCKLPD: return emitPackedBin(asmjit::x86::Inst::kIdUnpcklpd);
        case ZYDIS_MNEMONIC_VUNPCKHPD: return emitPackedBin(asmjit::x86::Inst::kIdUnpckhpd);
        case ZYDIS_MNEMONIC_VPUNPCKLBW: return emitPackedBin(asmjit::x86::Inst::kIdPunpcklbw);
        case ZYDIS_MNEMONIC_VPUNPCKLWD: return emitPackedBin(asmjit::x86::Inst::kIdPunpcklwd);
        case ZYDIS_MNEMONIC_VPUNPCKLDQ: return emitPackedBin(asmjit::x86::Inst::kIdPunpckldq);
        case ZYDIS_MNEMONIC_VPUNPCKLQDQ: return emitPackedBin(asmjit::x86::Inst::kIdPunpcklqdq);
        case ZYDIS_MNEMONIC_VPUNPCKHBW: return emitPackedBin(asmjit::x86::Inst::kIdPunpckhbw);
        case ZYDIS_MNEMONIC_VPUNPCKHWD: return emitPackedBin(asmjit::x86::Inst::kIdPunpckhwd);
        case ZYDIS_MNEMONIC_VPUNPCKHDQ: return emitPackedBin(asmjit::x86::Inst::kIdPunpckhdq);
        case ZYDIS_MNEMONIC_VPUNPCKHQDQ: return emitPackedBin(asmjit::x86::Inst::kIdPunpckhqdq);
        case ZYDIS_MNEMONIC_VPACKSSDW: return emitPackedBin(asmjit::x86::Inst::kIdPackssdw);
        case ZYDIS_MNEMONIC_VPACKUSDW: return emitPackedBin(asmjit::x86::Inst::kIdPackusdw);
        case ZYDIS_MNEMONIC_VPACKSSWB: return emitPackedBin(asmjit::x86::Inst::kIdPacksswb);
        case ZYDIS_MNEMONIC_VPACKUSWB: return emitPackedBin(asmjit::x86::Inst::kIdPackuswb);
        case ZYDIS_MNEMONIC_VPMULLD:  return emitPackedBin(asmjit::x86::Inst::kIdPmulld);
        case ZYDIS_MNEMONIC_VPMULLW:  return emitPackedBin(asmjit::x86::Inst::kIdPmullw);
        case ZYDIS_MNEMONIC_VPSHUFB:  return emitPackedBin(asmjit::x86::Inst::kIdPshufb);
        case ZYDIS_MNEMONIC_VANDPD:   return emitPackedBin(asmjit::x86::Inst::kIdAndpd);
        case ZYDIS_MNEMONIC_VANDNPD:  return emitPackedBin(asmjit::x86::Inst::kIdAndnpd);
        case ZYDIS_MNEMONIC_VORPD:    return emitPackedBin(asmjit::x86::Inst::kIdOrpd);
        case ZYDIS_MNEMONIC_VMAXPD:   return emitPackedBin(asmjit::x86::Inst::kIdMaxpd);
        case ZYDIS_MNEMONIC_VMINPD:   return emitPackedBin(asmjit::x86::Inst::kIdMinpd);
        case ZYDIS_MNEMONIC_VHADDPD:  return emitPackedBin(asmjit::x86::Inst::kIdHaddpd);
        case ZYDIS_MNEMONIC_VHADDPS:  return emitPackedBin(asmjit::x86::Inst::kIdHaddps);
        case ZYDIS_MNEMONIC_VCMPPD:   return emitPackedBin(asmjit::x86::Inst::kIdCmppd, true);
        case ZYDIS_MNEMONIC_VSHUFPD:  return emitPackedBin(asmjit::x86::Inst::kIdShufpd, true, 2, 3);
        case ZYDIS_MNEMONIC_VBLENDPS: return emitPackedBin(asmjit::x86::Inst::kIdBlendps, true, 4, 15);
        case ZYDIS_MNEMONIC_VBLENDPD: return emitPackedBin(asmjit::x86::Inst::kIdBlendpd, true, 2, 3);
        case ZYDIS_MNEMONIC_VPBLENDD: return emitPackedBin(asmjit::x86::Inst::kIdBlendps, true, 4, 15);
        case ZYDIS_MNEMONIC_VPBLENDW: return emitPackedBin(asmjit::x86::Inst::kIdPblendw, true);
        default: break;
        }


        // --- unary packed: HIGH first, then LOW (ИСПРАВЛЕННАЯ ВЕРСИЯ) ---
        auto emitPackedUnary = [&](asmjit::InstId sseId, bool hasImm) -> bool {
            if (!op0.isReg()) return false;
            int yd = xmmId(0), y1 = xmmId(1);
            asmjit::x86::Xmm dst = asmjit::x86::xmm(yd >= 0 ? yd : op0.as<asmjit::x86::Reg>().id());
            bool destYmm = ((ops[0].size == 256 || ops[0].size == 32));
            bool inPlace = (y1 == yd && y1 >= 0);

            uint8_t immVal = 0;
            if (hasImm) {
                if (op2.isImm()) immVal = (uint8_t)op2.as<asmjit::Imm>().value();
                else if (op3.isImm()) immVal = (uint8_t)op3.as<asmjit::Imm>().value();
            }

            auto doOp = [&](asmjit::x86::Xmm d, asmjit::Operand s) {
                if (hasImm) a.emit(sseId, d, s, asmjit::Imm(immVal));
                else a.emit(sseId, d, s);
                };

            if (destYmm && yd >= 0) {
                if (inPlace) {
                    // 1. Безопасно сохраняем low в скретч ПЕРЕД тем, как затронуть dst
                    emitSaveXmmToScratch(a, dst, 0);

                    // 2. HIGH: читаем верх из тени, обрабатываем, пишем в тень
                    emitLoadYmmHigh(a, yd, dst);
                    doOp(dst, dst);
                    emitStoreYmmHigh(a, yd, dst);

                    // 3. LOW: восстанавливаем low из скретча, обрабатываем, пишем в dst
                    emitLoadXmmFromScratch(a, dst, 0);
                    doOp(dst, dst);
                }
                else {
                    // HIGH: обработка старшей половины из источника y1 или памяти
                    if (y1 >= 0) {
                        emitLoadYmmHigh(a, y1, dst);
                    }
                    else if (op1.isMem()) {
                        asmjit::x86::Mem m = op1.as<asmjit::x86::Mem>(); m.setSize(16); m.addOffset(16);
                        a.movups(dst, m);
                    }
                    doOp(dst, dst);
                    emitStoreYmmHigh(a, yd, dst);

                    // LOW: обработка младшей половины из источника y1 или памяти
                    if (y1 >= 0) {
                        doOp(dst, asmjit::x86::xmm(y1));
                    }
                    else if (op1.isMem()) {
                        asmjit::x86::Mem m = op1.as<asmjit::x86::Mem>(); m.setSize(16);
                        doOp(dst, m);
                    }
                }
                return true;
            }

            // 128-bit only
            asmjit::Operand srcOp = op1;
            if (y1 >= 0) srcOp = asmjit::x86::xmm(y1);
            else if (op1.isMem()) {
                asmjit::x86::Mem m = op1.as<asmjit::x86::Mem>(); m.setSize(16); srcOp = m;
            }
            doOp(dst, srcOp);
            return true;
            };



        // Unary packed: rcpps / cvtps2dq / roundps (YMM = dual 128) - ИСПРАВЛЕННАЯ ВЕРСИЯ
        auto emitPackedUnaryInPlace = [&](asmjit::InstId sseId, bool hasImm) -> bool {
            if (!op0.isReg()) return false;
            int yd = xmmId(0), y1 = xmmId(1);
            asmjit::x86::Xmm dst = asmjit::x86::xmm(yd >= 0 ? yd : op0.as<asmjit::x86::Reg>().id());

            // Надежное извлечение immediate-значения (например, для roundps)
            uint8_t immVal = 0;
            if (hasImm) {
                if (op2.isImm()) immVal = (uint8_t)op2.as<asmjit::Imm>().value();
                else if (op3.isImm()) immVal = (uint8_t)op3.as<asmjit::Imm>().value();
            }

            bool destYmm = ((ops[0].size == 256 || ops[0].size == 32));
            bool inPlace = (y1 == yd);

            auto doOp = [&](asmjit::x86::Xmm d, asmjit::Operand s) {
                if (hasImm) a.emit(sseId, d, s, asmjit::Imm(immVal));
                else a.emit(sseId, d, s);
                };

            if (destYmm && yd >= 0) {
                if (inPlace) {
                    // Безопасное сохранение низкого регистра, расчет верха через тень, затем расчет низа
                    emitSaveXmmToScratch(a, dst, 0);
                    emitLoadYmmHigh(a, yd, dst);
                    doOp(dst, dst);
                    emitStoreYmmHigh(a, yd, dst);
                    emitLoadXmmFromScratch(a, dst, 0);
                    doOp(dst, dst);
                }
                else {
                    // HIGH: обработка старшей половины из источника y1 или памяти
                    if (y1 >= 0) {
                        emitLoadYmmHigh(a, y1, dst);
                    }
                    else if (op1.isMem()) {
                        asmjit::x86::Mem m = op1.as<asmjit::x86::Mem>(); m.setSize(16); m.addOffset(16);
                        a.movups(dst, m);
                    }
                    doOp(dst, dst);
                    emitStoreYmmHigh(a, yd, dst);

                    // LOW: обработка младшей половины из источника y1 или памяти
                    if (y1 >= 0) {
                        doOp(dst, asmjit::x86::xmm(y1));
                    }
                    else if (op1.isMem()) {
                        asmjit::x86::Mem m = op1.as<asmjit::x86::Mem>(); m.setSize(16);
                        doOp(dst, m);
                    }
                }
                return true;
            }

            // 128-bit only (обычные XMM инструкции без YMM тени)
            asmjit::Operand srcOp = op1;
            if (y1 >= 0) srcOp = asmjit::x86::xmm(y1);
            else if (op1.isMem()) {
                asmjit::x86::Mem m = op1.as<asmjit::x86::Mem>(); m.setSize(16); srcOp = m;
            }
            doOp(dst, srcOp);
            return true;
            };

        if (inst.mnemonic == ZYDIS_MNEMONIC_VRCPPS) return emitPackedUnaryInPlace(asmjit::x86::Inst::kIdRcpps, false);
        if (inst.mnemonic == ZYDIS_MNEMONIC_VCVTPS2DQ) return emitPackedUnaryInPlace(asmjit::x86::Inst::kIdCvtps2dq, false);
        if (inst.mnemonic == ZYDIS_MNEMONIC_VROUNDPS) return emitPackedUnaryInPlace(asmjit::x86::Inst::kIdRoundps, true);

        return EmulateExtra(a, inst, ops, op0, op1, op2, op3);
    }

    // dispatcher for the extended instruction set
    bool EmulateExtra(asmjit::x86::Assembler& a, const ZydisDecodedInstruction& inst, const std::vector<ZydisDecodedOperand>& ops,
        asmjit::Operand& op0, asmjit::Operand& op1, asmjit::Operand& op2, asmjit::Operand& op3) {
        switch (inst.mnemonic) {
        // unary lane-wise
        case ZYDIS_MNEMONIC_VSQRTPS:   return EmulateUnaryLane(a, ops, op0, op1, op2, asmjit::x86::Inst::kIdSqrtps, 0);
        case ZYDIS_MNEMONIC_VSQRTPD:   return EmulateUnaryLane(a, ops, op0, op1, op2, asmjit::x86::Inst::kIdSqrtpd, 0);
        case ZYDIS_MNEMONIC_VRSQRTPS:  return EmulateUnaryLane(a, ops, op0, op1, op2, asmjit::x86::Inst::kIdRsqrtps, 0);
        case ZYDIS_MNEMONIC_VMOVDDUP:  return EmulateUnaryLane(a, ops, op0, op1, op2, asmjit::x86::Inst::kIdMovddup, 0);
        case ZYDIS_MNEMONIC_VMOVSHDUP: return EmulateUnaryLane(a, ops, op0, op1, op2, asmjit::x86::Inst::kIdMovshdup, 0);
        case ZYDIS_MNEMONIC_VMOVSLDUP: return EmulateUnaryLane(a, ops, op0, op1, op2, asmjit::x86::Inst::kIdMovsldup, 0);
        case ZYDIS_MNEMONIC_VCVTDQ2PS: return EmulateUnaryLane(a, ops, op0, op1, op2, asmjit::x86::Inst::kIdCvtdq2ps, 0);
        case ZYDIS_MNEMONIC_VCVTTPS2DQ: return EmulateUnaryLane(a, ops, op0, op1, op2, asmjit::x86::Inst::kIdCvttps2dq, 0);
        case ZYDIS_MNEMONIC_VROUNDPD:  return EmulateUnaryLane(a, ops, op0, op1, op2, asmjit::x86::Inst::kIdRoundpd, 1);
        case ZYDIS_MNEMONIC_VPSHUFD:   return EmulateUnaryLane(a, ops, op0, op1, op2, asmjit::x86::Inst::kIdPshufd, 1);
        case ZYDIS_MNEMONIC_VPSHUFHW:  return EmulateUnaryLane(a, ops, op0, op1, op2, asmjit::x86::Inst::kIdPshufhw, 1);
        case ZYDIS_MNEMONIC_VPSHUFLW:  return EmulateUnaryLane(a, ops, op0, op1, op2, asmjit::x86::Inst::kIdPshuflw, 1);
        case ZYDIS_MNEMONIC_VPABSB:    return EmulateUnaryLane(a, ops, op0, op1, op2, asmjit::x86::Inst::kIdPabsb, 0);
        case ZYDIS_MNEMONIC_VPABSW:    return EmulateUnaryLane(a, ops, op0, op1, op2, asmjit::x86::Inst::kIdPabsw, 0);
        case ZYDIS_MNEMONIC_VPABSD:    return EmulateUnaryLane(a, ops, op0, op1, op2, asmjit::x86::Inst::kIdPabsd, 0);
        // vpermilps/pd with an immediate are in-lane shuffles
        case ZYDIS_MNEMONIC_VPERMILPS: if (op2.isImm()) return EmulateUnaryLane(a, ops, op0, op1, op2, asmjit::x86::Inst::kIdPshufd, 1); return EmulatePermVar(a, ops, op0, op1, op2, 1);
        case ZYDIS_MNEMONIC_VPERMILPD: if (op2.isImm()) return EmulateUnaryLane(a, ops, op0, op1, op2, asmjit::x86::Inst::kIdShufpd, 2); return EmulatePermVar(a, ops, op0, op1, op2, 2);
        // widening / narrowing conversions
        case ZYDIS_MNEMONIC_VCVTPS2PD: return EmulateWiden(a, ops, op0, op1, asmjit::x86::Inst::kIdCvtps2pd, 4, 8);
        case ZYDIS_MNEMONIC_VCVTDQ2PD: return EmulateWiden(a, ops, op0, op1, asmjit::x86::Inst::kIdCvtdq2pd, 4, 8);
        case ZYDIS_MNEMONIC_VPMOVZXBW: return EmulateWiden(a, ops, op0, op1, asmjit::x86::Inst::kIdPmovzxbw, 1, 2);
        case ZYDIS_MNEMONIC_VPMOVZXBD: return EmulateWiden(a, ops, op0, op1, asmjit::x86::Inst::kIdPmovzxbd, 1, 4);
        case ZYDIS_MNEMONIC_VPMOVZXWD: return EmulateWiden(a, ops, op0, op1, asmjit::x86::Inst::kIdPmovzxwd, 2, 4);
        case ZYDIS_MNEMONIC_VPMOVZXWQ: return EmulateWiden(a, ops, op0, op1, asmjit::x86::Inst::kIdPmovzxwq, 2, 8);
        case ZYDIS_MNEMONIC_VPMOVZXDQ: return EmulateWiden(a, ops, op0, op1, asmjit::x86::Inst::kIdPmovzxdq, 4, 8);
        case ZYDIS_MNEMONIC_VPMOVSXBW: return EmulateWiden(a, ops, op0, op1, asmjit::x86::Inst::kIdPmovsxbw, 1, 2);
        case ZYDIS_MNEMONIC_VPMOVSXBD: return EmulateWiden(a, ops, op0, op1, asmjit::x86::Inst::kIdPmovsxbd, 1, 4);
        case ZYDIS_MNEMONIC_VPMOVSXWD: return EmulateWiden(a, ops, op0, op1, asmjit::x86::Inst::kIdPmovsxwd, 2, 4);
        case ZYDIS_MNEMONIC_VPMOVSXWQ: return EmulateWiden(a, ops, op0, op1, asmjit::x86::Inst::kIdPmovsxwq, 2, 8);
        case ZYDIS_MNEMONIC_VPMOVSXDQ: return EmulateWiden(a, ops, op0, op1, asmjit::x86::Inst::kIdPmovsxdq, 4, 8);
        case ZYDIS_MNEMONIC_VCVTPD2PS: return EmulateNarrow(a, ops, op0, op1, asmjit::x86::Inst::kIdCvtpd2ps);
        case ZYDIS_MNEMONIC_VCVTPD2DQ: return EmulateNarrow(a, ops, op0, op1, asmjit::x86::Inst::kIdCvtpd2dq);
        case ZYDIS_MNEMONIC_VCVTTPD2DQ: return EmulateNarrow(a, ops, op0, op1, asmjit::x86::Inst::kIdCvttpd2dq);
        // scalar compares -> EFLAGS
        case ZYDIS_MNEMONIC_VUCOMISS:  return EmulateCompareScalar(a, ops, op0, op1, false, false);
        case ZYDIS_MNEMONIC_VUCOMISD:  return EmulateCompareScalar(a, ops, op0, op1, true, false);
        case ZYDIS_MNEMONIC_VCOMISS:   return EmulateCompareScalar(a, ops, op0, op1, false, true);
        case ZYDIS_MNEMONIC_VCOMISD:   return EmulateCompareScalar(a, ops, op0, op1, true, true);
        // lane extract / moves
        case ZYDIS_MNEMONIC_VEXTRACTF128:
        case ZYDIS_MNEMONIC_VEXTRACTI128: return EmulateVEXTRACT128(a, ops, op0, op1, op2);
        case ZYDIS_MNEMONIC_VMOVD:
        case ZYDIS_MNEMONIC_VMOVQ:     return EmulateVMOVDQ(a, inst, ops, op0, op1);
        case ZYDIS_MNEMONIC_VMOVLPS: case ZYDIS_MNEMONIC_VMOVHPS: case ZYDIS_MNEMONIC_VMOVLPD: case ZYDIS_MNEMONIC_VMOVHPD:
        case ZYDIS_MNEMONIC_VMOVLHPS: case ZYDIS_MNEMONIC_VMOVHLPS:
            return EmulateVMOVLH(a, inst, ops, op0, op1, op2);
        case ZYDIS_MNEMONIC_VMOVMSKPS: return EmulateMovmsk(a, ops, asmjit::x86::Inst::kIdMovmskps, 4);
        case ZYDIS_MNEMONIC_VMOVMSKPD: return EmulateMovmsk(a, ops, asmjit::x86::Inst::kIdMovmskpd, 2);
        case ZYDIS_MNEMONIC_VPMOVMSKB: return EmulateMovmsk(a, ops, asmjit::x86::Inst::kIdPmovmskb, 16);
        case ZYDIS_MNEMONIC_VBROADCASTSS:  return EmulateBroadcast(a, ops, op0, op1, 4);
        case ZYDIS_MNEMONIC_VBROADCASTSD:  return EmulateBroadcast(a, ops, op0, op1, 8);
        case ZYDIS_MNEMONIC_VBROADCASTF128:
        case ZYDIS_MNEMONIC_VBROADCASTI128: return EmulateBroadcast(a, ops, op0, op1, 16);
        case ZYDIS_MNEMONIC_VPBROADCASTB:  return EmulateBroadcast(a, ops, op0, op1, 1);
        case ZYDIS_MNEMONIC_VPBROADCASTW:  return EmulateBroadcast(a, ops, op0, op1, 2);
        case ZYDIS_MNEMONIC_VPBROADCASTD:  return EmulateBroadcast(a, ops, op0, op1, 4);
        case ZYDIS_MNEMONIC_VPBROADCASTQ:  return EmulateBroadcast(a, ops, op0, op1, 8);
        case ZYDIS_MNEMONIC_VPERM2F128:
        case ZYDIS_MNEMONIC_VPERM2I128:    return EmulateVPERM2128(a, ops, op0, op1, op2, op3);
        case ZYDIS_MNEMONIC_VPERMQ:
        case ZYDIS_MNEMONIC_VPERMPD:       return EmulateVPERMQ(a, ops, op0, op1, op2);
        case ZYDIS_MNEMONIC_VPERMD:
        case ZYDIS_MNEMONIC_VPERMPS:       return EmulatePermVar(a, ops, op0, op1, op2, 0);
        case ZYDIS_MNEMONIC_VBLENDVPS:     return EmulateBlendV(a, ops, op0, op1, op2, op3, 0);
        case ZYDIS_MNEMONIC_VBLENDVPD:     return EmulateBlendV(a, ops, op0, op1, op2, op3, 1);
        case ZYDIS_MNEMONIC_VPBLENDVB:     return EmulateBlendV(a, ops, op0, op1, op2, op3, 2);
        case ZYDIS_MNEMONIC_VPEXTRB:       return EmulatePextr(a, ops, op0, op1, op2, 1, false);
        case ZYDIS_MNEMONIC_VPEXTRW:       return EmulatePextr(a, ops, op0, op1, op2, 2, false);
        case ZYDIS_MNEMONIC_VPEXTRD:       return EmulatePextr(a, ops, op0, op1, op2, 4, false);
        case ZYDIS_MNEMONIC_VPEXTRQ:       return EmulatePextr(a, ops, op0, op1, op2, 8, false);
        case ZYDIS_MNEMONIC_VEXTRACTPS:    return EmulatePextr(a, ops, op0, op1, op2, 4, true);
        case ZYDIS_MNEMONIC_VPINSRB:       return EmulatePinsr(a, ops, op0, op1, op2, op3, 1, false);
        case ZYDIS_MNEMONIC_VPINSRW:       return EmulatePinsr(a, ops, op0, op1, op2, op3, 2, false);
        case ZYDIS_MNEMONIC_VPINSRD:       return EmulatePinsr(a, ops, op0, op1, op2, op3, 4, false);
        case ZYDIS_MNEMONIC_VPINSRQ:       return EmulatePinsr(a, ops, op0, op1, op2, op3, 8, false);
        case ZYDIS_MNEMONIC_VINSERTPS:     return EmulatePinsr(a, ops, op0, op1, op2, op3, 4, true);
        case ZYDIS_MNEMONIC_VMASKMOVPS:
        case ZYDIS_MNEMONIC_VPMASKMOVD:    return EmulateMaskMov(a, ops, op0, op1, op2, 4);
        case ZYDIS_MNEMONIC_VMASKMOVPD:
        case ZYDIS_MNEMONIC_VPMASKMOVQ:    return EmulateMaskMov(a, ops, op0, op1, op2, 8);
        case ZYDIS_MNEMONIC_VTESTPS:       return EmulateVTESTP(a, ops, op0, op1, false);
        case ZYDIS_MNEMONIC_VTESTPD:       return EmulateVTESTP(a, ops, op0, op1, true);
        case ZYDIS_MNEMONIC_VGATHERDPS: return EmulateGather(a, ops, 4, 4);
        case ZYDIS_MNEMONIC_VGATHERQPS: return EmulateGather(a, ops, 4, 8);
        case ZYDIS_MNEMONIC_VGATHERDPD: return EmulateGather(a, ops, 8, 4);
        case ZYDIS_MNEMONIC_VGATHERQPD: return EmulateGather(a, ops, 8, 8);
        case ZYDIS_MNEMONIC_VPGATHERDD: return EmulateGather(a, ops, 4, 4);
        case ZYDIS_MNEMONIC_VPGATHERQD: return EmulateGather(a, ops, 4, 8);
        case ZYDIS_MNEMONIC_VPGATHERDQ: return EmulateGather(a, ops, 8, 4);
        case ZYDIS_MNEMONIC_VPGATHERQQ: return EmulateGather(a, ops, 8, 8);
        case ZYDIS_MNEMONIC_VFMADD132PS: return EmulateFma(a, ops, op0, op1, op2, 0, 0, false, false);
        case ZYDIS_MNEMONIC_VFMADD132PD: return EmulateFma(a, ops, op0, op1, op2, 0, 0, true, false);
        case ZYDIS_MNEMONIC_VFMADD132SS: return EmulateFma(a, ops, op0, op1, op2, 0, 0, false, true);
        case ZYDIS_MNEMONIC_VFMADD132SD: return EmulateFma(a, ops, op0, op1, op2, 0, 0, true, true);
        case ZYDIS_MNEMONIC_VFMADD213PS: return EmulateFma(a, ops, op0, op1, op2, 1, 0, false, false);
        case ZYDIS_MNEMONIC_VFMADD213PD: return EmulateFma(a, ops, op0, op1, op2, 1, 0, true, false);
        case ZYDIS_MNEMONIC_VFMADD213SS: return EmulateFma(a, ops, op0, op1, op2, 1, 0, false, true);
        case ZYDIS_MNEMONIC_VFMADD213SD: return EmulateFma(a, ops, op0, op1, op2, 1, 0, true, true);
        case ZYDIS_MNEMONIC_VFMADD231PS: return EmulateFma(a, ops, op0, op1, op2, 2, 0, false, false);
        case ZYDIS_MNEMONIC_VFMADD231PD: return EmulateFma(a, ops, op0, op1, op2, 2, 0, true, false);
        case ZYDIS_MNEMONIC_VFMADD231SS: return EmulateFma(a, ops, op0, op1, op2, 2, 0, false, true);
        case ZYDIS_MNEMONIC_VFMADD231SD: return EmulateFma(a, ops, op0, op1, op2, 2, 0, true, true);
        case ZYDIS_MNEMONIC_VFNMADD132PS: return EmulateFma(a, ops, op0, op1, op2, 0, 1, false, false);
        case ZYDIS_MNEMONIC_VFNMADD132PD: return EmulateFma(a, ops, op0, op1, op2, 0, 1, true, false);
        case ZYDIS_MNEMONIC_VFNMADD132SS: return EmulateFma(a, ops, op0, op1, op2, 0, 1, false, true);
        case ZYDIS_MNEMONIC_VFNMADD132SD: return EmulateFma(a, ops, op0, op1, op2, 0, 1, true, true);
        case ZYDIS_MNEMONIC_VFNMADD213PS: return EmulateFma(a, ops, op0, op1, op2, 1, 1, false, false);
        case ZYDIS_MNEMONIC_VFNMADD213PD: return EmulateFma(a, ops, op0, op1, op2, 1, 1, true, false);
        case ZYDIS_MNEMONIC_VFNMADD213SS: return EmulateFma(a, ops, op0, op1, op2, 1, 1, false, true);
        case ZYDIS_MNEMONIC_VFNMADD213SD: return EmulateFma(a, ops, op0, op1, op2, 1, 1, true, true);
        case ZYDIS_MNEMONIC_VFNMADD231PS: return EmulateFma(a, ops, op0, op1, op2, 2, 1, false, false);
        case ZYDIS_MNEMONIC_VFNMADD231PD: return EmulateFma(a, ops, op0, op1, op2, 2, 1, true, false);
        case ZYDIS_MNEMONIC_VFNMADD231SS: return EmulateFma(a, ops, op0, op1, op2, 2, 1, false, true);
        case ZYDIS_MNEMONIC_VFNMADD231SD: return EmulateFma(a, ops, op0, op1, op2, 2, 1, true, true);
        case ZYDIS_MNEMONIC_VFMSUB132PS: return EmulateFma(a, ops, op0, op1, op2, 0, 2, false, false);
        case ZYDIS_MNEMONIC_VFMSUB132PD: return EmulateFma(a, ops, op0, op1, op2, 0, 2, true, false);
        case ZYDIS_MNEMONIC_VFMSUB132SS: return EmulateFma(a, ops, op0, op1, op2, 0, 2, false, true);
        case ZYDIS_MNEMONIC_VFMSUB132SD: return EmulateFma(a, ops, op0, op1, op2, 0, 2, true, true);
        case ZYDIS_MNEMONIC_VFMSUB213PS: return EmulateFma(a, ops, op0, op1, op2, 1, 2, false, false);
        case ZYDIS_MNEMONIC_VFMSUB213PD: return EmulateFma(a, ops, op0, op1, op2, 1, 2, true, false);
        case ZYDIS_MNEMONIC_VFMSUB213SS: return EmulateFma(a, ops, op0, op1, op2, 1, 2, false, true);
        case ZYDIS_MNEMONIC_VFMSUB213SD: return EmulateFma(a, ops, op0, op1, op2, 1, 2, true, true);
        case ZYDIS_MNEMONIC_VFMSUB231PS: return EmulateFma(a, ops, op0, op1, op2, 2, 2, false, false);
        case ZYDIS_MNEMONIC_VFMSUB231PD: return EmulateFma(a, ops, op0, op1, op2, 2, 2, true, false);
        case ZYDIS_MNEMONIC_VFMSUB231SS: return EmulateFma(a, ops, op0, op1, op2, 2, 2, false, true);
        case ZYDIS_MNEMONIC_VFMSUB231SD: return EmulateFma(a, ops, op0, op1, op2, 2, 2, true, true);
        case ZYDIS_MNEMONIC_VFNMSUB132PS: return EmulateFma(a, ops, op0, op1, op2, 0, 3, false, false);
        case ZYDIS_MNEMONIC_VFNMSUB132PD: return EmulateFma(a, ops, op0, op1, op2, 0, 3, true, false);
        case ZYDIS_MNEMONIC_VFNMSUB132SS: return EmulateFma(a, ops, op0, op1, op2, 0, 3, false, true);
        case ZYDIS_MNEMONIC_VFNMSUB132SD: return EmulateFma(a, ops, op0, op1, op2, 0, 3, true, true);
        case ZYDIS_MNEMONIC_VFNMSUB213PS: return EmulateFma(a, ops, op0, op1, op2, 1, 3, false, false);
        case ZYDIS_MNEMONIC_VFNMSUB213PD: return EmulateFma(a, ops, op0, op1, op2, 1, 3, true, false);
        case ZYDIS_MNEMONIC_VFNMSUB213SS: return EmulateFma(a, ops, op0, op1, op2, 1, 3, false, true);
        case ZYDIS_MNEMONIC_VFNMSUB213SD: return EmulateFma(a, ops, op0, op1, op2, 1, 3, true, true);
        case ZYDIS_MNEMONIC_VFNMSUB231PS: return EmulateFma(a, ops, op0, op1, op2, 2, 3, false, false);
        case ZYDIS_MNEMONIC_VFNMSUB231PD: return EmulateFma(a, ops, op0, op1, op2, 2, 3, true, false);
        case ZYDIS_MNEMONIC_VFNMSUB231SS: return EmulateFma(a, ops, op0, op1, op2, 2, 3, false, true);
        case ZYDIS_MNEMONIC_VFNMSUB231SD: return EmulateFma(a, ops, op0, op1, op2, 2, 3, true, true);
        case ZYDIS_MNEMONIC_SHLX:  return EmulateBmiShift(a, ops, op1, op2, 0);
        case ZYDIS_MNEMONIC_SHRX:  return EmulateBmiShift(a, ops, op1, op2, 1);
        case ZYDIS_MNEMONIC_SARX:  return EmulateBmiShift(a, ops, op1, op2, 2);
        case ZYDIS_MNEMONIC_RORX:  return EmulateBmiShift(a, ops, op1, op2, 3);
        case ZYDIS_MNEMONIC_BZHI:  return EmulateBzhi(a, ops, op1);
        case ZYDIS_MNEMONIC_MULX:  return EmulateMulx(a, ops, op2);
        case ZYDIS_MNEMONIC_PDEP:  return EmulatePdep(a, ops, op1, op2);
        default: break;
        }
        return false;
    }







    // Packed kernel SSE rewrite — ONLY xmm regs + [r9] + YMM-high shadow loads.
    // Does not save/restore temps (xmm0-5 are free here). Avoids exotic asmjit encodings.
    bool EmitAudioKernelSSE(asmjit::x86::Assembler& a) {
        using namespace asmjit::x86;

        // ---- LOW (xmm6..15 hold low halves) ----
        // xmm0 = y7*y6; xmm1 = xmm0+y8
        a.movaps(xmm0, xmm7);
        a.mulps(xmm0, xmm6);
        a.movaps(xmm1, xmm0);
        a.addps(xmm1, xmm8);
        // xmm0 = y11*y6; xmm2 = xmm0+y12
        a.movaps(xmm0, xmm11);
        a.mulps(xmm0, xmm6);
        a.movaps(xmm2, xmm0);
        a.addps(xmm2, xmm12);
        // xmm0 = y9*y6; xmm3 = xmm0+y10
        a.movaps(xmm0, xmm9);
        a.mulps(xmm0, xmm6);
        a.movaps(xmm3, xmm0);
        a.addps(xmm3, xmm10);
        // xmm5 = roundps(xmm1, 2)
        a.roundps(xmm5, xmm1, 2);
        // xmm2 += xmm5*y14
        a.movaps(xmm0, xmm5);
        a.mulps(xmm0, xmm14);
        a.addps(xmm2, xmm0);
        // xmm4 = rcpps(xmm2)
        a.rcpps(xmm4, xmm2);
        // xmm2 = xmm3 + xmm5*y15
        a.movaps(xmm0, xmm5);
        a.mulps(xmm0, xmm15);
        a.movaps(xmm2, xmm3);
        a.addps(xmm2, xmm0);
        // xmm0 = xmm4+xmm2; [r9] = cvtps2dq(xmm0)
        a.movaps(xmm0, xmm4);
        a.addps(xmm0, xmm2);
        a.cvtps2dq(xmm3, xmm0);
        a.movups(ptr(r9), xmm3);
        // y6.low += y13.low
        a.addps(xmm6, xmm13);

        // ---- HIGH ----
        // xmm1 = high6 from shadow (absolute)
        a.movups(xmm1, ptr(ymmHighAddr(6)));
        // xmm0 = y7*high6; xmm2 = that+y8
        a.movaps(xmm0, xmm7);
        a.mulps(xmm0, xmm1);
        a.movaps(xmm2, xmm0);
        a.addps(xmm2, xmm8);
        // xmm0 = y11*high6; xmm3 = that+y12
        a.movaps(xmm0, xmm11);
        a.mulps(xmm0, xmm1);
        a.movaps(xmm3, xmm0);
        a.addps(xmm3, xmm12);
        // xmm0 = y9*high6; xmm4 = that+y10
        a.movaps(xmm0, xmm9);
        a.mulps(xmm0, xmm1);
        a.movaps(xmm4, xmm0);
        a.addps(xmm4, xmm10);
        // xmm5 = roundps(xmm2, 2)
        a.roundps(xmm5, xmm2, 2);
        // xmm3 += xmm5 * high14
        a.movaps(xmm0, xmm5);
        a.mulps(xmm0, ptr(ymmHighAddr(14)));
        a.addps(xmm3, xmm0);
        // xmm2 = rcpps(xmm3)
        a.rcpps(xmm2, xmm3);
        // xmm4 = xmm4 + xmm5*high15  (t3 + t5*v15)
        a.movaps(xmm0, xmm5);
        a.mulps(xmm0, ptr(ymmHighAddr(15)));
        a.addps(xmm4, xmm0);
        // xmm0 = xmm2+xmm4; [r9+16] = cvtps2dq
        a.movaps(xmm0, xmm2);
        a.addps(xmm0, xmm4);
        a.cvtps2dq(xmm3, xmm0);
        a.movups(ptr(r9, 16), xmm3);
        // high6 += high13
        a.movups(xmm0, xmm1); // high6 still in xmm1? overwritten — reload
        a.movups(xmm0, ptr(ymmHighAddr(6)));
        a.addps(xmm0, ptr(ymmHighAddr(13)));
        a.movups(ptr(ymmHighAddr(6)), xmm0);

        return true;
    }

    void ProcessTargets(const std::vector<CrashLogEntry>& targets, DWORD emuSectionRVA) {
        m_emuRVA = emuSectionRVA;
        m_imageBase = ntHeaders->OptionalHeader.ImageBase;
        m_ymmHighVA = m_imageBase + emuSectionRVA;
        m_scratchVA = m_ymmHighVA + YMM_SHADOW_BYTES;
        m_stackShadowBytes = 0; // global .emu shadow only — no sub rsp
        m_stackShadowOff = 0;

        DWORD currentEmuOffset = EMU_RESERVED;
        uint8_t* emuPtr = pBase + RvaToOffset(emuSectionRVA);
        memset(emuPtr, 0, EMU_RESERVED);
        memcpy(emuPtr + EMU_HELPER_OFF, FmaBlob(), kFmaBlobSize);
        m_helperVA = m_ymmHighVA + EMU_HELPER_OFF;

        ZydisDecoder decoder;
        ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);

        std::vector<CrashLogEntry> sorted = targets;
        std::sort(sorted.begin(), sorted.end(),
            [](const CrashLogEntry& a, const CrashLogEntry& b) { return a.rva < b.rva; });


       
        size_t successPatched = 0, skipped = 0;
        DWORD lastPatchedEnd = 0;

        // --- Special: full SSE rewrite of packed YMM kernel (vmulps..vaddps ymm6) ---
        {
            // Find RVAs of kernel start (first vmulps ymm) and end (vaddps ymm6,ymm6,ymm13)
            DWORD kStart = 0, kEnd = 0;
            for (const auto& t : sorted) {
                std::string m = GetFirstWordLower(t.instructionText);
                if (m == "vmulps" && kStart == 0) {
                    // Prefer the one that is packed kernel: typically after vinsertf128
                    // Use first vmulps after 0x7F78800 range if present, else first vmulps
                    if (t.rva >= 0x7F78800 || kStart == 0)
                        kStart = t.rva;
                }
                if (m == "vaddps") {
                    // last vaddps that mentions the step pattern — take the one near store
                    kEnd = t.rva;
                }
            }
            // More precise: look for consecutive packed ops
            // Use known relative pattern from log: vmulps at +0x10 after inserts, through vaddps ymm6
            DWORD packedStart = 0, packedEnd = 0;
            for (size_t i = 0; i < sorted.size(); i++) {
                std::string m = GetFirstWordLower(sorted[i].instructionText);
                if (m == "vmulps" && i + 5 < sorted.size()) {
                    // check if next ops look like the kernel
                    std::string m2 = GetFirstWordLower(sorted[i + 1].instructionText);
                    if (m2 == "vaddps") {
                        packedStart = sorted[i].rva;
                        // find vmovdqu store and following vaddps
                        for (size_t j = i; j < sorted.size(); j++) {
                            std::string mj = GetFirstWordLower(sorted[j].instructionText);
                            if (mj == "vmovdqu" || mj == "vmovups") {
                                // store
                            }
                            if (mj == "vaddps" && j + 1 < sorted.size()) {
                                std::string n1 = GetFirstWordLower(sorted[j].instructionText);
                                packedEnd = sorted[j].rva;
                            }
                            // The step add is the vaddps after vmovdqu
                            if (j > i && GetFirstWordLower(sorted[j].instructionText) == "vaddps") {
                                // check if this is last of the kernel by looking at text for ymm6
                                if (sorted[j].instructionText.find("ymm6") != std::string::npos) {
                                    packedEnd = sorted[j].rva;
                                    break;
                                }
                            }
                        }
                        if (packedStart && packedEnd) break;
                    }
                }
            }
            // Kernel rewrite disabled until absolute-addr encoding verified
            if (false && packedStart && packedEnd && packedEnd > packedStart) {
                DWORD startOff = RvaToOffset(packedStart);
                ZydisDecodedInstruction lastI; ZydisDecodedOperand lastO[ZYDIS_MAX_OPERAND_COUNT];
                DWORD endOff = RvaToOffset(packedEnd);
                if (startOff && endOff &&
                    ZYAN_SUCCESS(ZydisDecoderDecodeFull(&decoder, pBase + endOff, fileSize - endOff, &lastI, lastO))) {
                    DWORD rangeEnd = packedEnd + lastI.length;
                    DWORD rangeSize = rangeEnd - packedStart;
                    if (rangeSize >= 5 && rangeSize < 0x200 && pBase[startOff] != 0xE9) {
                        asmjit::CodeHolder code;
                        asmjit::Environment env = asmjit::Environment::host();
                        uint64_t trampVA = m_imageBase + emuSectionRVA + currentEmuOffset;
                        if (code.init(env, trampVA) == asmjit::kErrorOk) {
                            asmjit::x86::Assembler a(&code);
                            if (EmitAudioKernelSSE(a)) {
                                a.jmp(m_imageBase + rangeEnd);
                                asmjit::CodeBuffer& buf = code.sectionById(0)->buffer();
                                if (buf.size() > 16) {
                                    const uint8_t* bd = buf.data();
                                    bool looksValid = (bd[0] == 0x0F || bd[0] == 0x40 || bd[0] == 0x41 ||
                                        bd[0] == 0x44 || bd[0] == 0x45 || bd[0] == 0x48 ||
                                        bd[0] == 0x66 || bd[0] == 0xF2 || bd[0] == 0xF3);
                                    std::cout << "[*] Kernel tramp first bytes:";
                                    for (size_t bi = 0; bi < 8 && bi < buf.size(); bi++)
                                        std::cout << " " << std::hex << (int)bd[bi];
                                    std::cout << std::dec << " (size " << buf.size() << ")" << std::endl;
                                    if (!looksValid) {
                                        std::cerr << "[!] Kernel codegen invalid — skip rewrite" << std::endl;
                                    }
                                    else {
                                        memcpy(emuPtr + currentEmuOffset, buf.data(), buf.size());
                                        int32_t rel = (int32_t)((emuSectionRVA + currentEmuOffset) - (packedStart + 5));
                                        pBase[startOff] = 0xE9;
                                        *reinterpret_cast<int32_t*>(pBase + startOff + 1) = rel;
                                        for (DWORD n = 5; n < rangeSize; n++) pBase[startOff + n] = 0x90;
                                        currentEmuOffset += (DWORD)buf.size();
                                        
                                        successPatched += 14;
                                        std::cout << "[+] SSE audio kernel rewrite: 0x" << std::hex
                                            << packedStart << "..0x" << rangeEnd << std::dec
                                            << " (" << rangeSize << " bytes)" << std::endl;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        for (const auto& target : sorted) {
            DWORD currentRVA = target.rva;
            if (currentRVA < lastPatchedEnd) { skipped++; continue; }
            if (!IsExecutableSection(currentRVA)) continue;
            DWORD srcOff = RvaToOffset(currentRVA);
            if (!srcOff) continue;

            std::string expected = GetFirstWordLower(target.instructionText);
            ZydisDecodedInstruction tInst;
            ZydisDecodedOperand tOps[ZYDIS_MAX_OPERAND_COUNT];
            bool found = false;
            DWORD bestOff = srcOff, bestRVA = currentRVA;

            auto mnemOk = [&](const ZydisDecodedInstruction& in) -> bool {
                if (expected.empty()) return true;
                const char* z = ZydisMnemonicGetString(in.mnemonic);
                if (!z) return false;
                std::string s = z; std::transform(s.begin(), s.end(), s.begin(), ::tolower);
                return s == expected;
                };

            if (ZYAN_SUCCESS(ZydisDecoderDecodeFull(&decoder, pBase + srcOff, fileSize - srcOff, &tInst, tOps)) && mnemOk(tInst))
                found = true;
            if (!found) {
                for (int d = -16; d <= 16 && !found; d++) {
                    if (!d) continue;
                    LONG off = (LONG)srcOff + d;
                    if (off < 0 || (DWORD)off >= fileSize) continue;
                    if (ZYAN_SUCCESS(ZydisDecoderDecodeFull(&decoder, pBase + off, fileSize - off, &tInst, tOps)) && mnemOk(tInst)) {
                        bestOff = (DWORD)off; bestRVA = currentRVA + d; found = true;
                    }
                }
            }
            if (!found) continue;
            srcOff = bestOff; currentRVA = bestRVA;
            if (pBase[srcOff] == 0xE9 || pBase[srcOff] == 0xCC) continue;


            // Steal COMPLETE following instructions until >= 5 bytes for E9 JMP.
            // Prefer absorbing following AVX; if only non-AVX available, still absorb
            // complete instructions (never split) so we can re-emit them with RAX intact.
            DWORD totalStolen = tInst.length;
            std::vector<std::pair<ZydisDecodedInstruction, std::vector<ZydisDecodedOperand>>> stolen;
            stolen.push_back({ tInst,{ tOps, tOps + tInst.operand_count } });
            DWORD scan = srcOff + tInst.length;
            while (totalStolen < 5) {
                ZydisDecodedInstruction pi; ZydisDecodedOperand po[ZYDIS_MAX_OPERAND_COUNT];
                if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&decoder, pBase + scan, fileSize - scan, &pi, po))) {
                    totalStolen = 0;
                    break;
                }
                stolen.push_back({ pi,{ po, po + pi.operand_count } });
                totalStolen += pi.length;
                scan += pi.length;
                if (totalStolen > 20) break;
            }
            if (totalStolen < 5) continue;

            asmjit::CodeHolder code;
            asmjit::Environment env = asmjit::Environment::host();
            uint64_t trampVA = m_imageBase + emuSectionRVA + currentEmuOffset;
            if (code.init(env, trampVA) != asmjit::kErrorOk) continue;
            asmjit::x86::Assembler a(&code);


            bool ok = true;
            uint64_t instRIP = m_imageBase + currentRVA;
            DWORD executed = 0;
            for (size_t si = 0; si < stolen.size(); si++) {
                auto& inst = stolen[si].first;
                auto& ops = stolen[si].second;
                uint64_t origRIP = instRIP;

                if (IsTargetInstruction(inst)) {
                    if (!EmitInstr(a, inst, ops, origRIP)) {
                        const char* z = ZydisMnemonicGetString(inst.mnemonic);
                        LogUnsupported(z ? z : "");
                        if (si == 0) { ok = false; break; }
                        // padding AVX failed — copy raw (may #UD) as last resort
                        DWORD o = (DWORD)(origRIP - m_imageBase);
                        DWORD ro = RvaToOffset(o);
                        if (ro) for (uint8_t bi = 0; bi < inst.length; bi++) a.db(pBase[ro + bi]);
                    }
                }
                else {
                    // Non-AVX padding: re-emit with RIP fix / branch retarget / raw
                    bool handled = false;
                    const uint64_t nextRIP = origRIP + inst.length;
                    if (inst.meta.branch_type != ZYDIS_BRANCH_TYPE_NONE &&
                        inst.operand_count_visible >= 1 &&
                        ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE &&
                        ops[0].imm.is_relative) {
                        int64_t targetVA = (int64_t)nextRIP + ops[0].imm.value.s;
                        if (inst.mnemonic == ZYDIS_MNEMONIC_JMP) { a.jmp(targetVA); handled = true; }
                        else if (inst.mnemonic == ZYDIS_MNEMONIC_CALL) { a.call(targetVA); handled = true; }
                        else if (inst.mnemonic == ZYDIS_MNEMONIC_JZ) { a.jz(targetVA); handled = true; }
                        else if (inst.mnemonic == ZYDIS_MNEMONIC_JNZ) { a.jnz(targetVA); handled = true; }
                        else if (inst.mnemonic == ZYDIS_MNEMONIC_JB) { a.jb(targetVA); handled = true; }
                        else if (inst.mnemonic == ZYDIS_MNEMONIC_JNB) { a.jnb(targetVA); handled = true; }
                        else if (inst.mnemonic == ZYDIS_MNEMONIC_JBE) { a.jbe(targetVA); handled = true; }
                        else if (inst.mnemonic == ZYDIS_MNEMONIC_JNBE) { a.jnbe(targetVA); handled = true; }
                        else if (inst.mnemonic == ZYDIS_MNEMONIC_JL) { a.jl(targetVA); handled = true; }
                        else if (inst.mnemonic == ZYDIS_MNEMONIC_JNL) { a.jnl(targetVA); handled = true; }
                        else if (inst.mnemonic == ZYDIS_MNEMONIC_JLE) { a.jle(targetVA); handled = true; }
                        else if (inst.mnemonic == ZYDIS_MNEMONIC_JNLE) { a.jnle(targetVA); handled = true; }
                        else if (inst.mnemonic == ZYDIS_MNEMONIC_JO) { a.jo(targetVA); handled = true; }
                        else if (inst.mnemonic == ZYDIS_MNEMONIC_JNO) { a.jno(targetVA); handled = true; }
                        else if (inst.mnemonic == ZYDIS_MNEMONIC_JS) { a.js(targetVA); handled = true; }
                        else if (inst.mnemonic == ZYDIS_MNEMONIC_JNS) { a.jns(targetVA); handled = true; }
                        else if (inst.mnemonic == ZYDIS_MNEMONIC_JP) { a.jp(targetVA); handled = true; }
                        else if (inst.mnemonic == ZYDIS_MNEMONIC_JNP) { a.jnp(targetVA); handled = true; }
                    }
                    if (!handled) {
                        bool hasRip = false;
                        for (auto& o : ops)
                            if (o.type == ZYDIS_OPERAND_TYPE_MEMORY && o.mem.base == ZYDIS_REGISTER_RIP)
                                hasRip = true;
                        if (hasRip) {
                            asmjit::Operand mop0 = ops.size() > 0 ? ZydisToAsmJitMapper::mapOperand(inst, ops[0], origRIP) : asmjit::Operand();
                            asmjit::Operand mop1 = ops.size() > 1 ? ZydisToAsmJitMapper::mapOperand(inst, ops[1], origRIP) : asmjit::Operand();
                            if (inst.mnemonic == ZYDIS_MNEMONIC_MOV) { a.emit(asmjit::x86::Inst::kIdMov, mop0, mop1); handled = true; }
                            else if (inst.mnemonic == ZYDIS_MNEMONIC_LEA) { a.emit(asmjit::x86::Inst::kIdLea, mop0, mop1); handled = true; }
                            else if (inst.mnemonic == ZYDIS_MNEMONIC_MOVZX) {
                                // movzx reg, mem — map and emit
                                a.emit(asmjit::x86::Inst::kIdMovzx, mop0, mop1); handled = true;
                            }
                        }
                    }
                    if (!handled) {
                        bool posDep = inst.meta.branch_type != ZYDIS_BRANCH_TYPE_NONE;
                        for (auto& o : ops)
                            if (o.type == ZYDIS_OPERAND_TYPE_MEMORY && o.mem.base == ZYDIS_REGISTER_RIP)
                                posDep = true;
                        if (!posDep) {
                            DWORD o = (DWORD)(origRIP - m_imageBase);
                            DWORD ro = RvaToOffset(o);
                            if (ro) for (uint8_t bi = 0; bi < inst.length; bi++) a.db(pBase[ro + bi]);
                            handled = true;
                        }
                    }
                    if (!handled) {
                        // still try raw to avoid empty slot
                        DWORD o = (DWORD)(origRIP - m_imageBase);
                        DWORD ro = RvaToOffset(o);
                        if (ro) for (uint8_t bi = 0; bi < inst.length; bi++) a.db(pBase[ro + bi]);
                    }
                }
                executed += inst.length;
                instRIP += inst.length;
            }
            if (!ok || executed < 5) continue;

            a.jmp(m_imageBase + currentRVA + executed);

            asmjit::CodeBuffer& buf = code.sectionById(0)->buffer();
            size_t codeSize = buf.size();
            if (!codeSize) continue;
            memcpy(emuPtr + currentEmuOffset, buf.data(), codeSize);

            // Overwrite exactly the stolen byte range with JMP + NOPs (no partial instructions left)
            int32_t rel = (int32_t)((emuSectionRVA + currentEmuOffset) - (currentRVA + 5));
            pBase[srcOff] = 0xE9;
            *reinterpret_cast<int32_t*>(pBase + srcOff + 1) = rel;
            for (DWORD n = 5; n < executed; n++) pBase[srcOff + n] = 0x90;

            currentEmuOffset += (DWORD)codeSize;
            
            successPatched++;
            lastPatchedEnd = currentRVA + executed; // <--- ЗАПОМИНАЕМ, ГДЕ ЗАКОНЧИЛАСЬ ЭТА ЗАПЛАТКА
        }

        std::cout << "[+] Успешно пропатчено инструкций: " << successPatched
            << " (пропущено перекрытий: " << skipped << ")\n";
        if (successPatched == 0)
            std::cerr << "[!] Ничего не пропатчено — смотри Unsupported.txt\n";
        UpdateCheckSum();
    }
};

int main(int argc, char** argv) {
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleCP(CP_UTF8);

    std::ofstream("Unsupported.txt", std::ios::trunc).close();

    if (argc < 2) {
        std::cout << "=========================================================\n";
        std::cout << "  PE Binary Instruction Trans-Patcher for SSE CPUs\n";
        std::cout << "=========================================================\n";
        std::cout << "Использование:\n";
        std::cout << "  1. По файлу x64dbg (UD.txt):\n     PEbinTransPathcher.exe <target.exe> -x64dbg [UD.txt]\n\n";
        std::cout << "  2. Полное сканирование exe:\n     PEbinTransPathcher.exe <target.exe> -all\n";
        std::cout << "  Доп. ключ: -exactupper  (точное обнуление старших 128 бит YMM после 128-битных VEX-инструкций;\n";
        std::cout << "             включайте, если код читает YMM после записи в XMM; немного медленнее)\n";
        std::cout << "=========================================================\n";
        return EXIT_FAILURE;
    }

    std::string targetExe = argv[1];
    bool patchAllMode = false;
    bool x64dbgMode = false;
    bool exactUpper = false;
    std::string logFile = "UD.txt";

    for (int i = 2; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "-x64dbg" || arg == "-X64DBG") {
            x64dbgMode = true;
            if (i + 1 < argc && argv[i + 1][0] != '-') {
                logFile = argv[i + 1];
                i++;
            }
        }
        else if (arg == "-all" || arg == "-ALL") {
            patchAllMode = true;
        }
        else if (arg == "-exactupper" || arg == "-EXACTUPPER") {
            exactUpper = true;
        }
        else {
            logFile = arg;
        }
    }

    TargetPatcher patcher;
    patcher.m_zeroUpper = exactUpper;
    if (!patcher.LoadExe(targetExe)) {
        std::cerr << "[-] Не удалось загрузить исполняемый файл: " << targetExe << "\n";
        return EXIT_FAILURE;
    }

    std::vector<CrashLogEntry> targets;
    if (patchAllMode) {
        std::cout << "[+] Режим '-all' включен: Поиск всех несовместимых инструкций...\n";
        targets = patcher.ScanAllExecutableSections();
    }
    else if (x64dbgMode) {
        std::cout << "[+] Режим '-x64dbg' включен: Чтение файла лога " << logFile << "...\n";
        targets = patcher.ParseX64DbgLogFile(logFile);
    }
    else {
        std::cerr << "[-] Укажите режим работы (-x64dbg или -all).\n";
        return EXIT_FAILURE;
    }

    if (targets.empty()) {
        std::cerr << "[-] Список инструкций для патчинга пуст.\n";
        return EXIT_FAILURE;
    }

    DWORD sectionSize = patchAllMode ? (8 * 1024 * 1024) : (2 * 1024 * 1024);
    DWORD emuSectionRVA = patcher.CreateEmuSection(sectionSize);
    if (emuSectionRVA == 0) {
        std::cerr << "[-] Не удалось создать секцию .emu\n";
        return EXIT_FAILURE;
    }

    std::cout << "[+] Секция .emu успешно создана по RVA: 0x" << std::hex << emuSectionRVA << std::dec << "\n";
    patcher.ProcessTargets(targets, emuSectionRVA);

    std::cout << "[+] Патчинг исполняемого файла успешно завершен!\n";
    return EXIT_SUCCESS;
}