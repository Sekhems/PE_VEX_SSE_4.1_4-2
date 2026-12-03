// Exact software FMA (IEEE-754 round-to-nearest-even) with x86 FMA3 NaN semantics.
// Freestanding, integer only (no SSE), no relocations: compiled to a position independent blob.
typedef unsigned long long u64;
typedef unsigned int u32;
typedef unsigned __int128 u128;

static inline int msb128(u128 x) {                 // x != 0
    u64 hi = (u64)(x >> 64);
    if (hi) return 127 - __builtin_clzll(hi);
    return 63 - __builtin_clzll((u64)x);
}

// pack value = m * 2^e (m != 0, sticky already folded into bit 0) with sign into the format (mb mantissa bits, eb exponent bits)
static u64 round_pack(int sign, u128 m, int e, int mb, int eb) {
    const int bias = (1 << (eb - 1)) - 1;
    const int emin = 1 - bias;
    const int expmax = (1 << eb) - 1;
    const u64 signbit = (u64)sign << (mb + eb);
    const int msb = msb128(m);
    const int E = e + msb;                          // exponent of the leading bit
    int kept = (E >= emin) ? (mb + 1) : (mb + 1 - (emin - E));
    int sh = msb + 1 - kept;                        // bits to drop
    u128 mant;
    if (sh <= 0) {
        mant = m << (-sh);
    } else {
        u128 rem, half;
        if (sh >= 129) { mant = 0; rem = 0; half = 1; }
        else {
            mant = (sh >= 128) ? (u128)0 : (m >> sh);
            rem = (sh >= 128) ? m : (m - (mant << sh));
            half = (u128)1 << (sh - 1);
        }
        if (rem > half || (rem == half && (mant & 1))) mant++;
    }
    u64 bits;
    if (E >= emin) {
        long long be = (long long)E + bias - 1;
        bits = ((u64)be << mb) + (u64)mant;
        if (bits >= ((u64)expmax << mb)) return signbit | ((u64)expmax << mb);   // overflow -> inf
    } else {
        bits = (u64)mant;                            // sub-normal range (may round up to the smallest normal)
    }
    return signbit | bits;
}

// form: 0 = 132 (op1*op3 + op2), 1 = 213 (op2*op1 + op3), 2 = 231 (op2*op3 + op1)
// neg bit0 = negate the product, bit1 = negate the addend
static u64 fma_generic(u64 op1, u64 op2, u64 op3, int mb, int eb, int form, int neg) {
    const u64 fracmask = ((u64)1 << mb) - 1;
    const u64 expmaskv = ((u64)1 << eb) - 1;
    const u64 quiet = (u64)1 << (mb - 1);
    const int bias = (1 << (eb - 1)) - 1;
    const u64 defnan = ((u64)1 << (mb + eb)) | (expmaskv << mb) | quiet;
    u64 x, y, z;
    if (form == 0) { x = op1; y = op3; z = op2; }
    else if (form == 1) { x = op2; y = op1; z = op3; }
    else { x = op2; y = op3; z = op1; }
    // NaN handling: first NaN among (multiplicand x, multiplicand y, addend z), quieted
    {
        u64 v[3] = { x, y, z };
        for (int i = 0; i < 3; i++) {
            if (((v[i] >> mb) & expmaskv) == expmaskv && (v[i] & fracmask)) return v[i] | quiet;
        }
    }
    const int sx = (int)(x >> (mb + eb)) & 1, sy = (int)(y >> (mb + eb)) & 1, sz = (int)(z >> (mb + eb)) & 1;
    const int sp = sx ^ sy ^ (neg & 1);
    const int sc = sz ^ ((neg >> 1) & 1);
    const int ex = (int)((x >> mb) & expmaskv), ey = (int)((y >> mb) & expmaskv), ez = (int)((z >> mb) & expmaskv);
    const u64 fx = x & fracmask, fy = y & fracmask, fz = z & fracmask;
    const int xinf = (ex == (int)expmaskv), yinf = (ey == (int)expmaskv), zinf = (ez == (int)expmaskv);
    const int xzero = (ex == 0 && fx == 0), yzero = (ey == 0 && fy == 0), zzero = (ez == 0 && fz == 0);
    const u64 infv = expmaskv << mb;
    if (xinf || yinf) {
        if (xzero || yzero) return defnan;                          // inf * 0
        if (zinf && sc != sp) return defnan;                        // inf - inf
        return ((u64)sp << (mb + eb)) | infv;
    }
    if (zinf) return ((u64)sc << (mb + eb)) | infv;
    // all finite
    const int prodzero = xzero || yzero;
    if (prodzero) {
        if (zzero) return ((u64)((sp & sc)) << (mb + eb));          // +0 unless both are -0
        return ((u64)sc << (mb + eb)) | (z & ~((u64)1 << (mb + eb)));
    }
    // unpack
    u64 mx = (ex == 0) ? fx : (fx | ((u64)1 << mb));
    int ex2 = (ex == 0 ? 1 : ex) - bias - mb;
    u64 my = (ey == 0) ? fy : (fy | ((u64)1 << mb));
    int ey2 = (ey == 0 ? 1 : ey) - bias - mb;
    u128 P = (u128)mx * (u128)my;
    int ep = ex2 + ey2;
    if (zzero) return round_pack(sp, P, ep, mb, eb);
    u64 mz = (ez == 0) ? fz : (fz | ((u64)1 << mb));
    int ez2 = (ez == 0 ? 1 : ez) - bias - mb;
    u128 C = mz;
    int ec = ez2;
    // normalise both to MSB = bit 126
    int shp = 126 - msb128(P); P <<= shp; ep -= shp;
    int shc = 126 - msb128(C); C <<= shc; ec -= shc;
    const int TP = ep + 126, TC = ec + 126;
    u128 L, S; int sl, ss, eL, d;
    if (TP > TC || (TP == TC && P >= C)) { L = P; sl = sp; eL = ep; S = C; ss = sc; d = TP - TC; }
    else { L = C; sl = sc; eL = ec; S = P; ss = sp; d = TC - TP; }
    u128 S2;
    if (d >= 128) S2 = 1;
    else if (d == 0) S2 = S;
    else { S2 = S >> d; if (S & (((u128)1 << d) - 1)) S2 |= 1; }
    u128 R; int sr;
    if (sl == ss) { R = L + S2; sr = sl; }
    else {
        R = L - S2; sr = sl;
        if (R == 0) return 0;                                       // exact cancellation -> +0 (round to nearest)
    }
    return round_pack(sr, R, eL, mb, eb);
}

// io layout: A[n], B[n], C[n]  (each array: 8 floats / 4 doubles = 32 bytes); result written over A.
void emu_fma32(u32* io, u32 n, u32 form, u32 neg) {
    for (u32 i = 0; i < n; i++)
        io[i] = (u32)fma_generic(io[i], io[8 + i], io[16 + i], 23, 8, (int)form, (int)neg);
}
void emu_fma64(u64* io, u32 n, u32 form, u32 neg) {
    for (u32 i = 0; i < n; i++)
        io[i] = fma_generic(io[i], io[4 + i], io[8 + i], 52, 11, (int)form, (int)neg);
}
