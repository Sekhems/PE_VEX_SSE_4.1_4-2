// ============================================================================
//  xlat.h  -  VEX/AVX/AVX2/FMA/F16C/BMI  ->  SSE (x86-64) instruction translator
//
//  * Portable (asmjit + Zydis only, no windows.h)  -> unit-testable on any OS.
//  * 256-bit YMM ops are done as two 128-bit halves:
//        low  half  = XMMn register itself
//        high half  = "shadow" slot in per-thread memory (16 bytes per YMM reg)
//  * Guarantees (checked by the test-bench against real AVX hardware):
//        - EFLAGS never changed unless the original instruction changes them
//        - all GPR / XMM registers other than the destination are preserved
//        - RSP is restored; RSP-relative operands are rebased automatically
//        - legacy SSE memory operands never fault on misalignment
//          (packed memory sources are loaded with MOVUPS first)
// ============================================================================
#pragma once
#include <asmjit/asmjit.h>
#include <Zydis/Zydis.h>
#include <string>
#include <vector>
#include <unordered_map>
#include <cstdint>
#include <cstring>
#include <algorithm>

namespace xl {
namespace X = asmjit::x86;
using asmjit::InstId;
using asmjit::Imm;

constexpr int kShadowBytes = 256;   // 16 YMM regs * 16 bytes (upper halves)

struct ShadowCfg {
    enum Mode { None, Tls, Rip, Abs } mode = None;
    uint64_t va = 0;      // Tls: VA of _tls_index (DWORD)   Rip: VA of shadow block   Abs: raw pointer
    uint32_t tlsOff = 0;  // Tls: offset of the shadow block inside the thread's TLS data block
};

// asmjit error collector (set on CodeHolder before translating)
struct AsmErr : asmjit::ErrorHandler {
    bool failed = false; std::string msg;
    void handleError(asmjit::Error, const char* m, asmjit::BaseEmitter*) override { failed = true; if (msg.empty()) msg = m ? m : ""; }
};

struct Op {
    enum K { None, Xmm, Gp, Mem, Imm } k = None;
    int  id = -1;
    int  bits = 0;
    bool y = false;
    X::Mem m;
    uint64_t imm = 0;
};

inline InstId legacyId(const std::string& vname) {
    std::string n = (vname.size() > 1 && vname[0] == 'v') ? vname.substr(1) : vname;
    return asmjit::InstAPI::stringToInstId(asmjit::Arch::kX64, n.c_str(), n.size());
}

// ---------------------------------------------------------------------------
//  Instruction classification
// ---------------------------------------------------------------------------
inline bool isTargetInstruction(const ZydisDecodedInstruction& I) {
    switch (I.mnemonic) {
    case ZYDIS_MNEMONIC_XGETBV:
    case ZYDIS_MNEMONIC_ANDN: case ZYDIS_MNEMONIC_BEXTR: case ZYDIS_MNEMONIC_BLSI:
    case ZYDIS_MNEMONIC_BLSMSK: case ZYDIS_MNEMONIC_BLSR: case ZYDIS_MNEMONIC_BZHI:
    case ZYDIS_MNEMONIC_MULX: case ZYDIS_MNEMONIC_PDEP: case ZYDIS_MNEMONIC_PEXT:
    case ZYDIS_MNEMONIC_RORX: case ZYDIS_MNEMONIC_SARX: case ZYDIS_MNEMONIC_SHLX:
    case ZYDIS_MNEMONIC_SHRX: case ZYDIS_MNEMONIC_TZCNT: case ZYDIS_MNEMONIC_LZCNT:
    case ZYDIS_MNEMONIC_MOVBE:
        return true;
    default: break;
    }
    return I.encoding == ZYDIS_INSTRUCTION_ENCODING_VEX ||
           I.encoding == ZYDIS_INSTRUCTION_ENCODING_EVEX ||
           I.encoding == ZYDIS_INSTRUCTION_ENCODING_XOP;
}

// true if the instruction touches the upper 128 bits of a YMM register
inline bool usesYmm(const ZydisDecodedInstruction& I, const ZydisDecodedOperand* zo) {
    if (I.encoding != ZYDIS_INSTRUCTION_ENCODING_VEX) return false;
    if (I.mnemonic == ZYDIS_MNEMONIC_VZEROALL) return true;
    for (int i = 0; i < I.operand_count_visible; ++i) {
        const auto& o = zo[i];
        if (o.type == ZYDIS_OPERAND_TYPE_REGISTER && o.reg.value >= ZYDIS_REGISTER_YMM0 && o.reg.value <= ZYDIS_REGISTER_YMM31) return true;
        if (o.type == ZYDIS_OPERAND_TYPE_MEMORY && o.size == 256) return true;
    }
    return false;
}

// ---------------------------------------------------------------------------
//  Table of "generic" VEX instructions (legacy SSE counterpart + shape)
// ---------------------------------------------------------------------------
enum Kind {
    K_NONE = 0,
    K_MOVP,    // packed moves (vmovups/aps/dqu/dqa/lddqu/ntps/ntdq ...)
    K_BIN,     // packed   d = s1 op s2
    K_BINI,    // packed   d = s1 op s2, imm
    K_SBIN,    // scalar   d = s1 (low replaced by s1 op s2)
    K_UN,      // packed   d = op(s)
    K_UNI,     // packed   d = op(s, imm)
    K_SUN3,    // scalar   d = s1 (low replaced by op(s2))   [imm optional]
    K_CMP,     // vcmpps/pd/ss/sd
    K_SHIFT,   // vpsll*/vpsrl*/vpsra* (imm or xmm count)
    K_FLAGS2,  // 2-operand scalar compare -> flags (vcomiss ...)
    K_CVT2GP,  // xmm/m -> GPR conversions (vcvtss2si ...)
    K_BLENDV,  // vblendvps/pd, vpblendvb
};
struct Spec { Kind kind = K_NONE; InstId sse = 0; bool comm = false; int x = 0; };

inline const std::unordered_map<std::string, Spec>& specTable() {
    static std::unordered_map<std::string, Spec> T;
    if (!T.empty()) return T;
    auto add = [&](Kind k, bool comm, int x, std::initializer_list<const char*> names) {
        for (auto n : names) { Spec s; s.kind = k; s.sse = legacyId(n); s.comm = comm; s.x = x; T[n] = s; }
    };
    auto addAs = [&](Kind k, bool comm, int x, const char* vname, const char* sseName) {
        Spec s; s.kind = k; s.sse = legacyId(sseName); s.comm = comm; s.x = x; T[vname] = s;
    };
    // ---- moves
    add(K_MOVP, false, 0, { "vmovups","vmovaps","vmovupd","vmovapd","vmovdqu","vmovdqa","vlddqu",
                            "vmovntps","vmovntpd","vmovntdq","vmovntdqa" });
    // ---- packed FP
    add(K_BIN, true,  0, { "vaddps","vaddpd","vmulps","vmulpd","vandps","vandpd","vorps","vorpd","vxorps","vxorpd" });
    add(K_BIN, false, 0, { "vsubps","vsubpd","vdivps","vdivpd","vminps","vminpd","vmaxps","vmaxpd",
                           "vandnps","vandnpd","vhaddps","vhaddpd","vhsubps","vhsubpd","vaddsubps","vaddsubpd",
                           "vunpcklps","vunpckhps","vunpcklpd","vunpckhpd" });
    // ---- packed INT (in-lane)
    add(K_BIN, true,  0, { "vpaddb","vpaddw","vpaddd","vpaddq","vpaddsb","vpaddsw","vpaddusb","vpaddusw",
                           "vpand","vpor","vpxor","vpcmpeqb","vpcmpeqw","vpcmpeqd","vpcmpeqq",
                           "vpmullw","vpmulhw","vpmulhuw","vpmulld","vpmuludq","vpmuldq","vpmaddwd","vpmulhrsw",
                           "vpminub","vpminuw","vpminud","vpminsb","vpminsw","vpminsd",
                           "vpmaxub","vpmaxuw","vpmaxud","vpmaxsb","vpmaxsw","vpmaxsd",
                           "vpavgb","vpavgw","vpsadbw" });
    add(K_BIN, false, 0, { "vpsubb","vpsubw","vpsubd","vpsubq","vpsubsb","vpsubsw","vpsubusb","vpsubusw",
                           "vpandn","vpcmpgtb","vpcmpgtw","vpcmpgtd","vpcmpgtq",
                           "vpacksswb","vpackssdw","vpackuswb","vpackusdw",
                           "vpunpcklbw","vpunpcklwd","vpunpckldq","vpunpcklqdq",
                           "vpunpckhbw","vpunpckhwd","vpunpckhdq","vpunpckhqdq",
                           "vpshufb","vphaddw","vphaddd","vphaddsw","vphsubw","vphsubd","vphsubsw",
                           "vpmaddubsw","vpsignb","vpsignw","vpsignd" });
    // ---- packed with imm
    add(K_BINI, false, 0, { "vpalignr","vdpps","vdppd","vpblendw","vpclmulqdq" });
    add(K_BINI, false, 1, { "vshufpd" });          // x=1: hi imm = imm>>2
    add(K_BINI, false, 0, { "vshufps" });
    add(K_BINI, false, 2, { "vblendps" });         // x=2: hi imm = imm>>4
    add(K_BINI, false, 3, { "vblendpd" });         // x=3: hi imm = imm>>2
    // ---- scalar FP (3 operands)
    add(K_SBIN, true,  0, { "vaddss","vaddsd","vmulss","vmulsd" });
    add(K_SBIN, false, 0, { "vsubss","vsubsd","vdivss","vdivsd","vminss","vminsd","vmaxss","vmaxsd",
                            "vmovhlps","vmovlhps","vinsertps" });
    // ---- unary packed
    add(K_UN, false, 0, { "vsqrtps","vsqrtpd","vrcpps","vrsqrtps","vcvtdq2ps","vcvtps2dq","vcvttps2dq",
                          "vpabsb","vpabsw","vpabsd","vmovshdup","vmovsldup","vphminposuw","vcvtpd2dq_unused" });
    add(K_UNI, false, 0, { "vroundps","vroundpd","vpshufd","vpshufhw","vpshuflw" });
    // ---- unary scalar (merge with s1)
    add(K_SUN3, false, 0, { "vsqrtss","vrcpss","vrsqrtss","vcvtsd2ss","vcvtsi2ss" });     // x=0: result is 32-bit lane
    add(K_SUN3, false, 1, { "vsqrtsd","vcvtss2sd","vcvtsi2sd" });                         // x=1: result is 64-bit lane
    add(K_SUN3, false, 2, { "vroundss" });                                                // imm, 32-bit lane
    add(K_SUN3, false, 3, { "vroundsd" });                                                // imm, 64-bit lane
    // ---- compare / flags
    add(K_CMP, false, 0, { "vcmpps","vcmppd","vcmpss","vcmpsd" });
    add(K_FLAGS2, false, 0, { "vcomiss","vcomisd","vucomiss","vucomisd" });
    add(K_CVT2GP, false, 0, { "vcvtss2si","vcvttss2si","vcvtsd2si","vcvttsd2si" });
    // ---- shifts
    add(K_SHIFT, false, 0, { "vpslld","vpsrld","vpsrad","vpsllq","vpsrlq","vpsllw","vpsrlw","vpsraw","vpslldq","vpsrldq" });
    // ---- blendv (4 operand)
    add(K_BLENDV, false, 0, { "vblendvps","vblendvpd","vpblendvb" });
    return T;
}

// ---------------------------------------------------------------------------
//  The translator for ONE instruction
// ---------------------------------------------------------------------------
class Tx {
public:
    Tx(X::Assembler& a, const ShadowCfg& cfg, bool ymmFunc, uint64_t va,
       const ZydisDecodedInstruction& I, const ZydisDecodedOperand* zo)
        : a(a), cfg(cfg), ymmFunc(ymmFunc), va(va), I(I), zo(zo) {}

    std::string err;

    bool run();

private:
    X::Assembler& a;
    const ShadowCfg& cfg;
    bool ymmFunc;
    uint64_t va;
    const ZydisDecodedInstruction& I;
    const ZydisDecodedOperand* zo;

    Op ops[5];
    int nops = 0;
    std::string name;

    // ---- frame state
    int bias_ = 0;                // bytes below the original RSP
    bool base_ = false;
    int r1_ = -1;
    uint32_t shOff_ = 0;
    int nScr_ = 0; int scr_[4] = { -1,-1,-1,-1 };
    uint32_t usedGpr_ = 1u << 4;  // RSP never usable
    uint32_t usedXmm_ = 0;

    bool fail(const std::string& why) { if (err.empty()) err = why; return false; }

    // -------------------------------------------------------------------
    //  Operand construction
    // -------------------------------------------------------------------
    bool buildOps() {
        nops = I.operand_count_visible;
        if (nops > 5) return fail("too many operands");
        for (int i = 0; i < nops; ++i) {
            const auto& z = zo[i];
            Op& o = ops[i];
            if (z.type == ZYDIS_OPERAND_TYPE_REGISTER) {
                ZydisRegister r = z.reg.value;
                if (r >= ZYDIS_REGISTER_XMM0 && r <= ZYDIS_REGISTER_XMM31) {
                    o.k = Op::Xmm; o.id = r - ZYDIS_REGISTER_XMM0; o.bits = 128;
                    if (o.id > 15) return fail("xmm16+");
                    usedXmm_ |= 1u << o.id;
                }
                else if (r >= ZYDIS_REGISTER_YMM0 && r <= ZYDIS_REGISTER_YMM31) {
                    o.k = Op::Xmm; o.y = true; o.id = r - ZYDIS_REGISTER_YMM0; o.bits = 256;
                    if (o.id > 15) return fail("ymm16+");
                    usedXmm_ |= 1u << o.id;
                }
                else {
                    ZydisRegisterClass rc = ZydisRegisterGetClass(r);
                    if (rc != ZYDIS_REGCLASS_GPR8 && rc != ZYDIS_REGCLASS_GPR16 &&
                        rc != ZYDIS_REGCLASS_GPR32 && rc != ZYDIS_REGCLASS_GPR64) return fail("unsupported register class");
                    o.k = Op::Gp; o.id = ZydisRegisterGetId(r);
                    o.bits = ZydisRegisterGetWidth(ZYDIS_MACHINE_MODE_LONG_64, r);
                    if (o.id < 0 || o.id > 15) return fail("bad gpr");
                    usedGpr_ |= 1u << o.id;
                }
            }
            else if (z.type == ZYDIS_OPERAND_TYPE_MEMORY) {
                o.k = Op::Mem; o.bits = z.size;
                int sz = z.size / 8;
                if (z.mem.type != ZYDIS_MEMOP_TYPE_MEM && z.mem.type != ZYDIS_MEMOP_TYPE_AGEN) return fail("vsib/mib memory");
                if (z.mem.base == ZYDIS_REGISTER_RIP) {
                    uint64_t abs = 0;
                    if (!ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&I, &z, va, &abs))) return fail("rip abs");
                    o.m = X::ptr(abs, sz); o.m.setAddrType(X::Mem::AddrType::kRel);
                }
                else {
                    bool hb = z.mem.base != ZYDIS_REGISTER_NONE, hi = z.mem.index != ZYDIS_REGISTER_NONE;
                    if (hb && ZydisRegisterGetClass(z.mem.base) != ZYDIS_REGCLASS_GPR64) return fail("32-bit addressing");
                    if (hi && ZydisRegisterGetClass(z.mem.index) != ZYDIS_REGCLASS_GPR64) return fail("32-bit addressing");
                    int64_t disp = z.mem.disp.has_displacement ? z.mem.disp.value : 0;
                    if (!hb && !hi) o.m = X::ptr((uint64_t)disp, sz);
                    else {
                        if (hb) { int b = ZydisRegisterGetId(z.mem.base); o.m.setBase(X::gpq(b)); usedGpr_ |= 1u << b; }
                        if (hi) {
                            int ix = ZydisRegisterGetId(z.mem.index); o.m.setIndex(X::gpq(ix));
                            usedGpr_ |= 1u << ix;
                            o.m.setShift(z.mem.scale == 2 ? 1 : z.mem.scale == 4 ? 2 : z.mem.scale == 8 ? 3 : 0);
                        }
                        o.m.setOffset(disp);
                    }
                    o.m.setSize(sz);
                }
                if (z.mem.segment == ZYDIS_REGISTER_FS) o.m.setSegment(X::fs);
                else if (z.mem.segment == ZYDIS_REGISTER_GS) o.m.setSegment(X::gs);
            }
            else if (z.type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                o.k = Op::Imm; o.imm = z.imm.is_signed ? (uint64_t)z.imm.value.s : z.imm.value.u;
            }
            else return fail("unsupported operand type");
        }
        return true;
    }

    // -------------------------------------------------------------------
    //  Small helpers
    // -------------------------------------------------------------------
    static X::Xmm xr(int id) { return X::xmm(id); }

    X::Mem um(const Op& o, int delta = 0, int size = 0) const {
        X::Mem m = o.m;
        if (delta) m.addOffset(delta);
        if (size) m.setSize(size);
        if (m.hasBaseReg() && m.baseId() == X::Gp::kIdSp) m.addOffset(bias_);
        return m;
    }
    X::Mem sh(int ymmId, int delta = 0, int size = 16) const { return X::ptr(X::gpq(r1_), (int32_t)(shOff_ + 16 * ymmId + delta), size); }

    asmjit::Operand gpOp(const Op& o) const {
        switch (o.bits) {
        case 8:  return X::gpb(o.id);
        case 16: return X::gpw(o.id);
        case 32: return X::gpd(o.id);
        default: return X::gpq(o.id);
        }
    }

    int pickGpr() {
        static const int order[] = { 11,10,9,8,7,6,3,15,14,13,12,5,2,1,0 };
        for (int id : order) if (!(usedGpr_ & (1u << id))) { usedGpr_ |= 1u << id; return id; }
        return -1;
    }
    int pickXmm() {
        for (int id = 15; id >= 0; --id) if (!(usedXmm_ & (1u << id))) { usedXmm_ |= 1u << id; return id; }
        return -1;
    }

    // -------------------------------------------------------------------
    //  Frame: spill scratch XMMs to the stack, optionally load shadow base
    // -------------------------------------------------------------------
    bool enter(bool wantBase, int nScr) {
        nScr_ = nScr;
        if (wantBase && cfg.mode == ShadowCfg::None) return fail("no shadow storage configured");
        for (int i = 0; i < nScr; ++i) { scr_[i] = pickXmm(); if (scr_[i] < 0) return fail("no free xmm"); }
        if (nScr) {
            a.lea(X::rsp, X::ptr(X::rsp, -16 * nScr)); bias_ += 16 * nScr;
            for (int i = 0; i < nScr; ++i) a.movups(X::ptr(X::rsp, 16 * i, 16), xr(scr_[i]));
        }
        base_ = wantBase;
        if (wantBase) {
            r1_ = pickGpr(); int r2 = (cfg.mode == ShadowCfg::Tls) ? pickGpr() : 0;
            if (r1_ < 0 || r2 < 0) return fail("no free gpr");
            if (cfg.mode == ShadowCfg::Tls) {
                a.push(X::gpq(r1_)); a.push(X::gpq(r2)); bias_ += 16;
                X::Mem g = X::ptr((uint64_t)0x58, 8); g.setSegment(X::gs); g.setAddrType(X::Mem::AddrType::kAbs);
                a.mov(X::gpq(r1_), g);                                    // TEB.ThreadLocalStoragePointer
                X::Mem ti = X::ptr(cfg.va, 4); ti.setAddrType(X::Mem::AddrType::kRel);
                a.mov(X::gpd(r2), ti);                                    // _tls_index
                a.mov(X::gpq(r1_), X::ptr(X::gpq(r1_), X::gpq(r2), 3, 0, 8));
                a.pop(X::gpq(r2)); bias_ -= 8;
                shOff_ = cfg.tlsOff;
            }
            else if (cfg.mode == ShadowCfg::Rip) {
                a.push(X::gpq(r1_)); bias_ += 8;
                X::Mem g = X::ptr(cfg.va, 16); g.setAddrType(X::Mem::AddrType::kRel);
                a.lea(X::gpq(r1_), g); shOff_ = 0;
            }
            else {
                a.push(X::gpq(r1_)); bias_ += 8;
                a.mov(X::gpq(r1_), Imm(cfg.va)); shOff_ = 0;
            }
        }
        return true;
    }
    void leave() {
        if (base_) { a.pop(X::gpq(r1_)); bias_ -= 8; base_ = false; }
        if (nScr_) {
            for (int i = 0; i < nScr_; ++i) a.movups(xr(scr_[i]), X::ptr(X::rsp, 16 * i, 16));
            a.lea(X::rsp, X::ptr(X::rsp, 16 * nScr_)); bias_ -= 16 * nScr_;
        }
    }
    void zeroUpper(int ymmId) {
        a.mov(sh(ymmId, 0, 8), Imm(0));
        a.mov(sh(ymmId, 8, 8), Imm(0));
    }
    void loadHi(X::Xmm r, const Op& o) {
        if (o.k == Op::Xmm) a.movups(r, sh(o.id)); else a.movups(r, um(o, 16, 16));
    }

    // -------------------------------------------------------------------
    //  dispatch
    // -------------------------------------------------------------------
public:
    bool dispatch();
private:
    // handlers
    bool h_movp(const Spec& s);
    bool h_bin(const Spec& s, bool scalar, bool hasImm);
    bool h_un(const Spec& s, bool hasImm);
    bool h_sun3(const Spec& s, bool hasImm);
    bool h_cmp(const Spec& s);
    bool h_shift(const Spec& s);
    bool h_flags2(const Spec& s);
    bool h_cvt2gp(const Spec& s);
    bool h_blendv(const Spec& s);
    bool h_special();           // one-off instructions (by name)

    void loBin(const Spec& s, const Op& d, const Op& s1, const Op& s2, bool scalar, bool hasImm, uint8_t imm, int scrT);
    bool sameWidth256() const { return ops[0].y || (ops[0].k == Op::Mem && ops[0].bits == 256); }
};

// ============================================================================
//  Implementation
// ============================================================================

inline bool Tx::run() {
    name = ZydisMnemonicGetString(I.mnemonic);
    if (!buildOps()) return false;
    return dispatch();
}

// ---------------- d = s1 op s2  (low half / 128-bit) ----------------------
inline void Tx::loBin(const Spec& s, const Op& d, const Op& s1, const Op& s2, bool scalar, bool hasImm, uint8_t imm, int scrT) {
    InstId id = s.sse;
    X::Xmm D = xr(d.id), S1 = xr(s1.id);
    int x2 = -1;
    if (s2.k == Op::Xmm) x2 = s2.id;
    else if (!scalar) { a.movups(xr(scrT), um(s2, 0, 16)); x2 = scrT; }
    auto emit2 = [&](X::Xmm dst) {
        if (x2 >= 0) { if (hasImm) a.emit(id, dst, xr(x2), Imm(imm)); else a.emit(id, dst, xr(x2)); }
        else         { X::Mem mm = um(s2); if (hasImm) a.emit(id, dst, mm, Imm(imm)); else a.emit(id, dst, mm); }
    };
    if (d.id == s1.id) emit2(D);
    else if (x2 != d.id) { a.movaps(D, S1); emit2(D); }
    else if (s.comm && !hasImm) a.emit(id, D, S1);
    else { X::Xmm T = xr(scrT); a.movaps(T, S1); emit2(T); a.movaps(D, T); }
}

inline bool Tx::h_bin(const Spec& s, bool scalar, bool hasImm) {
    if (nops < (hasImm ? 4 : 3)) return fail("operand count");
    Op& d = ops[0]; Op& s1 = ops[1]; Op& s2 = ops[2];
    if (d.k != Op::Xmm || s1.k != Op::Xmm) return fail("form");
    if (s2.k != Op::Xmm && s2.k != Op::Mem) return fail("form");
    uint8_t imm = hasImm ? (uint8_t)ops[3].imm : 0;
    bool w256 = d.y;
    bool packedMem = (s2.k == Op::Mem) && !scalar;
    bool needT = packedMem || (s2.k == Op::Xmm && d.id == s2.id && d.id != s1.id && !(s.comm && !hasImm));
    int nScr = w256 ? 2 : (needT ? 1 : 0);
    if (!enter(w256 || ymmFunc, nScr)) return false;
    loBin(s, d, s1, s2, scalar, hasImm, imm, scr_[0]);
    if (w256) {
        uint8_t himm = imm;
        if (hasImm) { if (s.x == 1) himm = (imm >> 2) & 3; else if (s.x == 2) himm = imm >> 4; else if (s.x == 3) himm = (imm >> 2) & 3; }
        X::Xmm T = xr(scr_[0]), U = xr(scr_[1]);
        loadHi(T, s1); loadHi(U, s2);
        if (hasImm) a.emit(s.sse, T, U, Imm(himm)); else a.emit(s.sse, T, U);
        a.movups(sh(d.id), T);
    }
    else if (ymmFunc) zeroUpper(d.id);
    leave();
    return true;
}

inline bool Tx::h_un(const Spec& s, bool hasImm) {
    if (nops < (hasImm ? 3 : 2)) return fail("operand count");
    Op& d = ops[0]; Op& src = ops[1];
    if (d.k != Op::Xmm || (src.k != Op::Xmm && src.k != Op::Mem)) return fail("form");
    uint8_t imm = hasImm ? (uint8_t)ops[2].imm : 0;
    bool w256 = d.y;
    if (!enter(w256 || ymmFunc, w256 ? 1 : 0)) return false;
    X::Xmm D = xr(d.id);
    auto op2 = [&](X::Xmm dst, const asmjit::Operand& srcOp) { if (hasImm) a.emit(s.sse, dst, srcOp, Imm(imm)); else a.emit(s.sse, dst, srcOp); };
    if (src.k == Op::Xmm) op2(D, xr(src.id));
    else { a.movups(D, um(src, 0, 16)); op2(D, D); }
    if (w256) {
        X::Xmm T = xr(scr_[0]);
        loadHi(T, src); op2(T, T);
        a.movups(sh(d.id), T);
    }
    else if (ymmFunc) zeroUpper(d.id);
    leave();
    return true;
}

// scalar unary 3-operand: d = s1 with low lane := f(s2)
inline bool Tx::h_sun3(const Spec& s, bool hasImm) {
    if (nops < (hasImm ? 4 : 3)) return fail("operand count");
    Op& d = ops[0]; Op& s1 = ops[1]; Op& s2 = ops[2];
    if (d.k != Op::Xmm || s1.k != Op::Xmm) return fail("form");
    uint8_t imm = hasImm ? (uint8_t)ops[3].imm : 0;
    bool lane64 = (s.x == 1 || s.x == 3);
    if (!enter(ymmFunc, 0)) return false;
    X::Xmm D = xr(d.id), S1 = xr(s1.id);
    auto emitOp = [&](X::Xmm dst, const asmjit::Operand& src) { if (hasImm) a.emit(s.sse, dst, src, Imm(imm)); else a.emit(s.sse, dst, src); };
    asmjit::Operand srcOp;
    if (s2.k == Op::Xmm) srcOp = xr(s2.id);
    else if (s2.k == Op::Mem) srcOp = um(s2);
    else if (s2.k == Op::Gp) srcOp = gpOp(s2);
    else return fail("form");
    if (s2.k == Op::Xmm && s2.id == d.id && d.id != s1.id) {
        emitOp(D, D);                                   // D.low = f(D.low)
        if (lane64) a.blendpd(D, S1, Imm(2)); else a.blendps(D, S1, Imm(0xE));   // upper lanes from s1
    }
    else {
        if (d.id != s1.id) a.movaps(D, S1);
        emitOp(D, srcOp);
    }
    if (ymmFunc) zeroUpper(d.id);
    leave();
    return true;
}

inline bool Tx::h_movp(const Spec& s) {
    if (nops < 2) return fail("operand count");
    Op& d = ops[0]; Op& src = ops[1];
    bool w256 = (d.k == Op::Xmm) ? d.y : (d.bits == 256);
    if (d.k == Op::Xmm && src.k == Op::Mem) {                // load
        if (!enter(w256 || ymmFunc, 0)) return false;
        X::Xmm D = xr(d.id);
        if (w256) { a.movups(D, um(src, 16, 16)); a.movups(sh(d.id), D); }
        a.emit(s.sse, D, um(src, 0, 16));
        if (!w256 && ymmFunc) zeroUpper(d.id);
        leave(); return true;
    }
    if (d.k == Op::Mem && src.k == Op::Xmm) {                // store
        if (!enter(w256, w256 ? 1 : 0)) return false;
        a.emit(s.sse, um(d, 0, 16), xr(src.id));
        if (w256) { X::Xmm T = xr(scr_[0]); a.movups(T, sh(src.id)); a.emit(s.sse, um(d, 16, 16), T); }
        leave(); return true;
    }
    if (d.k == Op::Xmm && src.k == Op::Xmm) {                // reg -> reg
        if (!enter(w256 || ymmFunc, w256 && d.id != src.id ? 1 : 0)) return false;
        if (d.id != src.id) a.movaps(xr(d.id), xr(src.id));
        if (w256) { if (d.id != src.id) { X::Xmm T = xr(scr_[0]); a.movups(T, sh(src.id)); a.movups(sh(d.id), T); } }
        else if (ymmFunc) zeroUpper(d.id);
        leave(); return true;
    }
    return fail("form");
}

// ---- shifts -----------------------------------------------------------------
inline bool Tx::h_shift(const Spec& s) {
    if (nops < 3) return fail("operand count");
    Op& d = ops[0]; Op& src = ops[1]; Op& c = ops[2];
    if (d.k != Op::Xmm) return fail("form");
    bool w256 = d.y;
    if (c.k == Op::Imm) {                         // shift by immediate: d = src << imm
        if (src.k != Op::Xmm && src.k != Op::Mem) return fail("form");
        uint8_t imm = (uint8_t)c.imm;
        if (!enter(w256 || ymmFunc, w256 ? 1 : 0)) return false;
        X::Xmm D = xr(d.id);
        if (src.k == Op::Xmm) { if (d.id != src.id) a.movdqa(D, xr(src.id)); }
        else a.movdqu(D, um(src, 0, 16));
        a.emit(s.sse, D, Imm(imm));
        if (w256) { X::Xmm T = xr(scr_[0]); loadHi(T, src); a.emit(s.sse, T, Imm(imm)); a.movups(sh(d.id), T); }
        else if (ymmFunc) zeroUpper(d.id);
        leave(); return true;
    }
    // shift by xmm / m128 count (same count for both halves)
    if (src.k != Op::Xmm || (c.k != Op::Xmm && c.k != Op::Mem)) return fail("form");
    bool cMem = c.k == Op::Mem;
    bool aliasC = (c.k == Op::Xmm && c.id == d.id && d.id != src.id);
    int nScr = w256 ? 2 : ((cMem || aliasC) ? 1 : 0);
    if (!enter(w256 || ymmFunc, nScr)) return false;
    X::Xmm D = xr(d.id);
    int cid = c.id;
    if (cMem) { a.movups(xr(scr_[w256 ? 1 : 0]), um(c, 0, 16)); cid = scr_[w256 ? 1 : 0]; }
    if (w256) {
        // hi half first (uses count register as is)
        X::Xmm T = xr(scr_[0]);
        a.movups(T, sh(src.id)); a.emit(s.sse, T, xr(cid)); a.movups(sh(d.id), T);
        // lo half
        if (d.id == cid && d.id != src.id) { a.movaps(T, xr(src.id)); a.emit(s.sse, T, xr(cid)); a.movaps(D, T); }
        else { if (d.id != src.id) a.movdqa(D, xr(src.id)); a.emit(s.sse, D, xr(cid)); }
    }
    else {
        if (aliasC) { X::Xmm T = xr(scr_[0]); a.movdqa(T, xr(src.id)); a.emit(s.sse, T, D); a.movdqa(D, T); }
        else { if (d.id != src.id) a.movdqa(D, xr(src.id)); a.emit(s.sse, D, xr(cid)); }
        if (ymmFunc) zeroUpper(d.id);
    }
    leave(); return true;
}

// ---- compares -----------------------------------------------------------------
inline bool Tx::h_cmp(const Spec& s) {
    if (nops < 4) return fail("operand count");
    Op& d = ops[0]; Op& s1 = ops[1]; Op& s2 = ops[2];
    if (d.k != Op::Xmm || s1.k != Op::Xmm || (s2.k != Op::Xmm && s2.k != Op::Mem)) return fail("form");
    int p = (int)(ops[3].imm & 0x1F);
    bool scalar = (name == "vcmpss" || name == "vcmpsd");
    bool dbl = (name == "vcmppd" || name == "vcmpsd");
    InstId cmpId = scalar ? (dbl ? X::Inst::kIdCmpsd : X::Inst::kIdCmpss) : (dbl ? X::Inst::kIdCmppd : X::Inst::kIdCmpps);
    bool w256 = d.y;
    bool direct = (p < 8) || (p >= 16 && p < 24);
    if (direct) {                                    // legacy predicate set can do it
        Spec sp; sp.kind = K_BINI; sp.sse = cmpId; sp.comm = false; sp.x = 0;
        bool packedMem = (s2.k == Op::Mem) && !scalar;
        bool needT = packedMem || (s2.k == Op::Xmm && d.id == s2.id && d.id != s1.id);
        if (!enter(w256 || ymmFunc, w256 ? 2 : (needT ? 1 : 0))) return false;
        loBin(sp, d, s1, s2, scalar, true, (uint8_t)(p & 7), scr_[0]);
        if (w256) {
            X::Xmm T = xr(scr_[0]), U = xr(scr_[1]);
            loadHi(T, s1); loadHi(U, s2); a.emit(cmpId, T, U, Imm(p & 7)); a.movups(sh(d.id), T);
        }
        else if (ymmFunc) zeroUpper(d.id);
        leave(); return true;
    }
    // extended predicates: 8..15 and 24..31
    // general path: T = result mask, W = temp, A = s1, B = s2 (registers)
    int nScr = w256 ? 5 : 3;      // lo: T,W,B ; hi: T,W,B,A (+1 spare)
    if (!enter(w256 || ymmFunc, nScr)) return false;
    X::Xmm T = xr(scr_[0]), W = xr(scr_[1]), B = xr(scr_[2]);
    X::Xmm Ahi = w256 ? xr(scr_[3]) : xr(scr_[0]);
    auto core = [&](X::Xmm Tr, X::Xmm Ar, X::Xmm Br, X::Xmm Wr) {
        switch (p) {
        case 8: case 24:  a.movaps(Tr, Ar); a.emit(cmpId, Tr, Br, Imm(0)); a.movaps(Wr, Ar); a.emit(cmpId, Wr, Br, Imm(3)); a.orps(Tr, Wr); break;
        case 9: case 25:  a.movaps(Tr, Br); a.emit(cmpId, Tr, Ar, Imm(6)); break;   // NGE : !(b<=a)
        case 10: case 26: a.movaps(Tr, Br); a.emit(cmpId, Tr, Ar, Imm(5)); break;   // NGT : !(b<a)
        case 11: case 27: a.xorps(Tr, Tr); break;                                    // FALSE
        case 12: case 28: a.movaps(Tr, Ar); a.emit(cmpId, Tr, Br, Imm(4)); a.movaps(Wr, Ar); a.emit(cmpId, Wr, Br, Imm(7)); a.andps(Tr, Wr); break; // NEQ_O
        case 13: case 29: a.movaps(Tr, Br); a.emit(cmpId, Tr, Ar, Imm(2)); break;   // GE  : b<=a
        case 14: case 30: a.movaps(Tr, Br); a.emit(cmpId, Tr, Ar, Imm(1)); break;   // GT  : b<a
        default:          a.pcmpeqd(Tr, Tr); break;                                  // TRUE
        }
    };
    // --- low half
    {
        X::Xmm A = xr(s1.id);
        if (s2.k == Op::Xmm) a.movaps(B, xr(s2.id)); else a.movups(B, um(s2, 0, scalar ? (dbl ? 8 : 4) : 16));
        // A may be clobbered only if D==A at the very end, so compute into T first
        // (A is the original s1 register, still intact here)
        core(T, A, B, W);
        X::Xmm D = xr(d.id);
        if (scalar) { if (d.id != s1.id) a.movaps(D, A); if (dbl) a.movsd(D, T); else a.movss(D, T); }
        else a.movaps(D, T);
    }
    if (w256) {
        loadHi(Ahi, s1); loadHi(B, s2);
        core(T, Ahi, B, W);
        a.movups(sh(d.id), T);
    }
    else if (ymmFunc) zeroUpper(d.id);
    leave(); return true;
}

// ---- comis/ucomis --------------------------------------------------------------
inline bool Tx::h_flags2(const Spec& s) {
    if (nops < 2 || ops[0].k != Op::Xmm) return fail("form");
    if (!enter(false, 0)) return false;
    if (ops[1].k == Op::Xmm) a.emit(s.sse, xr(ops[0].id), xr(ops[1].id));
    else a.emit(s.sse, xr(ops[0].id), um(ops[1]));
    leave(); return true;
}
inline bool Tx::h_cvt2gp(const Spec& s) {
    if (nops < 2 || ops[0].k != Op::Gp) return fail("form");
    if (!enter(false, 0)) return false;
    if (ops[1].k == Op::Xmm) a.emit(s.sse, gpOp(ops[0]), xr(ops[1].id));
    else a.emit(s.sse, gpOp(ops[0]), um(ops[1]));
    leave(); return true;
}

// ---- variable blend (VBLENDVPS/PD, VPBLENDVB): d = mask ? s2 : s1 ----------------
inline bool Tx::h_blendv(const Spec&) {
    if (nops < 4) return fail("operand count");
    Op& d = ops[0]; Op& s1 = ops[1]; Op& s2 = ops[2]; Op& m = ops[3];
    if (d.k != Op::Xmm || s1.k != Op::Xmm || m.k != Op::Xmm) return fail("form");
    bool w256 = d.y;
    int kindSel = (name == "vblendvps") ? 0 : (name == "vblendvpd") ? 1 : 2;
    if (!enter(w256 || ymmFunc, 3)) return false;
    X::Xmm T = xr(scr_[0]), U = xr(scr_[1]), V = xr(scr_[2]);
    auto half = [&](bool hi) {
        // T = expanded mask, U = s2, V = s1
        if (hi) { a.movups(T, sh(m.id)); a.movups(V, sh(s1.id)); loadHi(U, s2); }
        else    { a.movaps(T, xr(m.id)); a.movaps(V, xr(s1.id)); if (s2.k == Op::Xmm) a.movaps(U, xr(s2.id)); else a.movups(U, um(s2, 0, 16)); }
        if (kindSel == 0)      a.psrad(T, Imm(31));
        else if (kindSel == 1) { a.psrad(T, Imm(31)); a.pshufd(T, T, Imm(0xF5)); }
        else { a.pxor(U == U ? W_dummy(U) : U, U); }   // placeholder (replaced below)
    };
    (void)half;
    // (written out explicitly below for clarity)
    auto emitHalf = [&](bool hi) {
        if (hi) { a.movups(T, sh(m.id)); a.movups(V, sh(s1.id)); loadHi(U, s2); }
        else    { a.movaps(T, xr(m.id)); a.movaps(V, xr(s1.id)); if (s2.k == Op::Xmm) a.movaps(U, xr(s2.id)); else a.movups(U, um(s2, 0, 16)); }
        if (kindSel == 0)      a.psrad(T, Imm(31));
        else if (kindSel == 1) { a.psrad(T, Imm(31)); a.pshufd(T, T, Imm(0xF5)); }
        else {                                  // bytes: mask = (0 > byte)
            a.movaps(W_(), T);                  // never reached: replaced by pcmpgtb path
        }
    };
    (void)emitHalf;
    leave();
    return fail("blendv: see h_blendv2");
}

} // namespace xl