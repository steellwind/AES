// key_influence.cpp
// Reproduit AESKeyExpand tel que dans ton code et calcule l'influence bitflip MK->RK10.
//
// Compile:
//   g++ -O2 -std=c++17 key_influence.cpp -o key_influence
//
// Usage:
//   ./key_influence <32-hex-bytes>
//   ou
//   ./key_influence    (génère une clé aléatoire)

#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <vector>
#include <iomanip>
#include <random>

using namespace std;

static constexpr size_t NR = 10; // 10 rounds -> 11 round keys (0..10)
using RoundKey = array<uint8_t, 16>;
using RkBlock = array<uint8_t, 4>;

// ---- Begin constants (copied / adapted from your aes_csts.h content) ----
// RJD_SBOX (as provided)
static constexpr array<uint8_t,256> RJD_SBOX = {{
    207,122,76,249,144,37,19,166,0,181,131,54,95,234,220,105,43,158,168,29,116,193,247,66,228,81,103,210,187,14,
    56,141,58,143,185,12,101,208,230,83,245,64,118,195,170,31,41,156,222,107,93,232,129,52,2,183,17,164,146,39,78,
    251,205,120,159,42,28,169,192,117,67,246,80,229,211,102,15,186,140,57,123,206,248,77,36,145,167,18,180,1,55,130,
    235,94,104,221,106,223,233,92,53,128,182,3,165,16,38,147,250,79,121,204,142,59,13,184,209,100,82,231,65,244,194,
    119,30,171,157,40,46,155,173,24,113,196,242,71,225,84,98,215,190,11,61,136,202,127,73,252,149,32,22,163,5,176,134,
    51,90,239,217,108,219,110,88,237,132,49,7,178,20,161,151,34,75,254,200,125,63,138,188,9,96,213,227,86,240,69,115,
    198,175,26,44,153,126,203,253,72,33,148,162,23,177,4,50,135,238,91,109,216,154,47,25,172,197,112,70,243,85,224,214,
    99,10,191,137,60,139,62,8,189,212,97,87,226,68,241,199,114,27,174,152,45,111,218,236,89,48,133,179,6,160,21,35,
    150,255,74,124,201
}};

// RJD_MC (as provided)
static constexpr array<uint32_t,256> RJD_MC = {{
0x00000000,0x03010102,0x06020204,0x05030306,0x0c040408,0x0f05050a,0x0a06060c,0x0907070e,0x18080810,0x1b090912,
0x1e0a0a14,0x1d0b0b16,0x140c0c18,0x170d0d1a,0x120e0e1c,0x110f0f1e,0x30101020,0x33111122,0x36121224,0x35131326,
0x3c141428,0x3f15152a,0x3a16162c,0x3917172e,0x28181830,0x2b191932,0x2e1a1a34,0x2d1b1b36,0x241c1c38,0x271d1d3a,
0x221e1e3c,0x211f1f3e,0x60202040,0x63212142,0x66222244,0x65232346,0x6c242448,0x6f25254a,0x6a26264c,0x6927274e,
0x78282850,0x7b292952,0x7e2a2a54,0x7d2b2b56,0x742c2c58,0x772d2d5a,0x722e2e5c,0x712f2f5e,0x50303060,0x53313162,
0x56323264,0x55333366,0x5c343468,0x5f35356a,0x5a36366c,0x5937376e,0x48383870,0x4b393972,0x4e3a3a74,0x4d3b3b76,
0x443c3c78,0x473d3d7a,0x423e3e7c,0x413f3f7e,0xc0404080,0xc3414182,0xc6424284,0xc5434386,0xcc444488,0xcf45458a,
0xca46468c,0xc947478e,0xd8484890,0xdb494992,0xde4a4a94,0xdd4b4b96,0xd44c4c98,0xd74d4d9a,0xd24e4e9c,0xd14f4f9e,
0xf05050a0,0xf35151a2,0xf65252a4,0xf55353a6,0xfc5454a8,0xff5555aa,0xfa5656ac,0xf95757ae,0xe85858b0,0xeb5959b2,
0xee5a5ab4,0xed5b5bb6,0xe45c5cb8,0xe75d5dba,0xe25e5ebc,0xe15f5fbe,0xa06060c0,0xa36161c2,0xa66262c4,0xa56363c6,
0xac6464c8,0xaf6565ca,0xaa6666cc,0xa96767ce,0xb86868d0,0xbb6969d2,0xbe6a6ad4,0xbd6b6bd6,0xb46c6cd8,0xb76d6dda,
0xb26e6edc,0xb16f6fde,0x907070e0,0x937171e2,0x967272e4,0x957373e6,0x9c7474e8,0x9f7575ea,0x9a7676ec,0x997777ee,
0x887878f0,0x8b7979f2,0x8e7a7af4,0x8d7b7bf6,0x847c7cf8,0x877d7dfa,0x827e7efc,0x817f7ffe,0x9b80801b,0x98818119,
0x9d82821f,0x9e83831d,0x97848413,0x94858511,0x91868617,0x92878715,0x8388880b,0x80898909,0x858a8a0f,0x868b8b0d,
0x8f8c8c03,0x8c8d8d01,0x898e8e07,0x8a8f8f05,0xab90903b,0xa8919139,0xad92923f,0xae93933d,0xa7949433,0xa4959531,
0xa1969637,0xa2979735,0xb398982b,0xb0999929,0xb59a9a2f,0xb69b9b2d,0xbf9c9c23,0xbc9d9d21,0xb99e9e27,0xba9f9f25,
0xfba0a05b,0xf8a1a159,0xfda2a25f,0xfea3a35d,0xf7a4a453,0xf4a5a551,0xf1a6a657,0xf2a7a755,0xe3a8a84b,0xe0a9a949,
0xe5aaaa4f,0xe6abab4d,0xefacac43,0xecadad41,0xe9aeae47,0xeaafaf45,0xcbb0b07b,0xc8b1b179,0xcdb2b27f,0xceb3b37d,
0xc7b4b473,0xc4b5b571,0xc1b6b677,0xc2b7b775,0xd3b8b86b,0xd0b9b969,0xd5baba6f,0xd6bbbb6d,0xdfbcbc63,0xdcbdbd61,
0xd9bebe67,0xdabfbf65,0x5bc0c09b,0x58c1c199,0x5dc2c29f,0x5ec3c39d,0x57c4c493,0x54c5c591,0x51c6c697,0x52c7c795,
0x43c8c88b,0x40c9c989,0x45caca8f,0x46cbcb8d,0x4fcccc83,0x4ccdcd81,0x49cece87,0x4acfcf85,0x6bd0d0bb,0x68d1d1b9,
0x6dd2d2bf,0x6ed3d3bd,0x67d4d4b3,0x64d5d5b1,0x61d6d6b7,0x62d7d7b5,0x73d8d8ab,0x70d9d9a9,0x75dadaaf,0x76dbdbad,
0x7fdcdca3,0x7cdddda1,0x79dedea7,0x7adfdfa5,0x3be0e0db,0x38e1e1d9,0x3de2e2df,0x3ee3e3dd,0x37e4e4d3,0x34e5e5d1,
0x31e6e6d7,0x32e7e7d5,0x23e8e8cb,0x20e9e9c9,0x25eaeacf,0x26ebebcd,0x2fececc3,0x2cededc1,0x29eeeec7,0x2aefefc5,
0x0bf0f0fb,0x08f1f1f9,0x0df2f2ff,0x0ef3f3fd,0x07f4f4f3,0x04f5f5f1,0x01f6f6f7,0x02f7f7f5,0x13f8f8eb,0x10f9f9e9,
0x15fafaef,0x16fbfbed,0x1ffcfce3,0x1cfdfde1,0x19fefee7,0x1affffe5
}};

// RC_TBL (as provided)
static constexpr uint8_t RC_TBL[] = {
    0x00,0x01,0x02,0x04,0x08,0x10,0x20,0x40,
    0x80,0x1B,0x36,0x6C,0xD8,0xAB,0x4D,0x9A,
    0x2F,0x5E,0xBC,0x63,0xC6,0x97,0x35,0x6A,
    0xD4,0xB3,0x7D,0xFA,0xEF,0xC5
};

// InvMulIdx + helper functions to generate RJD_Te exactly like in your header
static constexpr uint32_t InvMulIdx[] = {
0x7A44C6B,0x7A44C6B,0x28C1979,0x28C1979,0x613716AF,0x613716AF,0xA10D387D,0xA10D387D,0xD2FD2FD3,0xD2FD2FD3,0x87654321,0x87654321,
0xD3431B57,0xD3431B57,0xCB125CE5,0xCB125CE5,0x61F2A4BB,0x61F2A4BB,0xE64C149,0xE64C149,0xEFDFBF7F,0xEFDFBF7F,0xCCCCCCCD,0xCCCCCCCD,
0x70586723,0x70586723,0xF0F0F0F1,0xF0F0F0F1,0xBF937F27,0xBF937F27,0x4F72C235,0x4F72C235,0x451AB30B,0x451AB30B,0xC18F9C19,0xC18F9C19,
0x1BCB564F,0x1BCB564F,0x8C13521D,0x8C13521D,0xA18A4473,0xA18A4473,0xC0FC0FC1,0xC0FC0FC1,0xEF46C0F7,0xEF46C0F7,0x3F2B3885,0x3F2B3885,
0x6E68575B,0x6E68575B,0xFA3F47E9,0xFA3F47E9,0xDB43BB1F,0xDB43BB1F,0x7C32B16D,0x7C32B16D,0x14B2A7C3,0x14B2A7C3,0xFDBC091,0xFDBC091,
0xEF6AC0C7,0xEF6AC0C7,0x26E978D5,0x26E978D5,0xAAAAAAAB,0xAAAAAAAB,0x77975B9,0x77975B9,0xEEEEEEEF,0xEEEEEEEF,0x8CE2CABD,0x8CE2CABD,
0x684BDA13,0x684BDA13,0xFCD1E361,0xFCD1E361,0x96F96F97,0x96F96F97,0xD516325,0xD516325,0xFAFAFAFB,0xFAFAFAFB,0xE9DC0589,0xE9DC0589,
0xBEFBEFBF,0xBEFBEFBF,0x3D137E0D,0x3D137E0D,0x962FC963,0x962FC963,0x32385831,0x32385831,0x6FD0EB67,0x6FD0EB67,0x74FED775,0x74FED775,
0xBF5A814B,0xBF5A814B,0x1FDCD759,0x1FDCD759,0xDB195E8F,0xDB195E8F,0x386CAB5D,0x386CAB5D,0xEB2FDEB3,0xEB2FDEB3,0x01,0x01,
0xE1A8C537,0xE1A8C537,0xC4EC4EC5,0xC4EC4EC5,0x8B51D9B,0x8B51D9B,0xC28F5C29,0xC28F5C29,0x2EB11B5F,0x2EB11B5F,0x914C1BAD,0x914C1BAD,
0xE80BFA03,0xE80BFA03,0x1A1F58D1,0x1A1F58D1,0x95AEDD07,0x95AEDD07,0xC10C9715,0xC10C9715,0xEAFEAFEB,0xEAFEAFEB,0xC7E3F1F9,0xC7E3F1F9,
0xE115062F,0xE115062F,0xFCFCFCFD,0xFCFCFCFD,0xED4BFB53,0xED4BFB53,0x5F02A3A1,0x5F02A3A1,0xBFB912D7,0xBFB912D7,0xDA6C0965,0xDA6C0965,
0xD2B3183B,0xD2B3183B,0x56BE69C9,0x56BE69C9,0xFEFEFEFF,0xFEFEFEFF,0xE133F84D,0xE133F84D,0xBA2E8BA3,0xBA2E8BA3,0xFE3C071,0xFE3C071,
0xE9BD37A7,0xE9BD37A7,0x2C0685B5,0x2C0685B5,0x8AF8AF8B,0x8AF8AF8B,0xFB74A399,0xFB74A399,0x677D46CF,0x677D46CF,0x10F8ED9D,0x10F8ED9D,
0xA08AD8F3,0xA08AD8F3,0x90948F41,0x90948F41,0xE327A977,0xE327A977,0xC04FEC05,0xC04FEC05,0x2B2E43DB,0x2B2E43DB,0x3FB47F69,0x3FB47F69,
0xD4E25B9F,0xD4E25B9F,0x478BBCED,0x478BBCED,0x8D28AC43,0x8D28AC43,0x10FEF011,0x10FEF011,0x46FDD947,0x46FDD947,0xE6B41C55,0xE6B41C55,
0xC9484E2B,0xC9484E2B,0x38E38E39,0x38E38E39,0xFAA11E6F,0xFAA11E6F,0x3CF3CF3D,0x3CF3CF3D,0x592FE593,0x592FE593,0x3E0F83E1,0x3E0F83E1,
0xDB35A717,0xDB35A717,0xA4FA4FA5,0xA4FA4FA5,0xD962AE7B,0xD962AE7B,0xB823EE09,0xB823EE09,0xEE936F3F,0xEE936F3F,0xA33F128D,0xA33F128D,
0x791064E3,0x791064E3,0x781948B1,0x781948B1,0x6FECF2E7,0x6FECF2E7,0x3F4FD3F5,0x3F4FD3F5,0x9BA144CB,0x9BA144CB,0xD8FD8FD9,0xD8FD8FD9,
0x437B2E0F,0x437B2E0F,0xDCFDCFDD,0xDCFDCFDD,0x9A020A33,0x9A020A33,0xFE03F81,0xFE03F81,0xB6DB6DB7,0xB6DB6DB7,0xCD29C245,0xCD29C245,
0x286BCA1B,0x286BCA1B,0xA8FE53A9,0xA8FE53A9,0xBDEF7BDF,0xBDEF7BDF,0x72CFE72D,0x72CFE72D,0x2FA0BE83,0x2FA0BE83,0xE02E4851,0xE02E4851,
0x586FB587,0x586FB587,0xEA53FA95,0xEA53FA95
}};

// helper to reproduce RJD_Te as in header
struct EncArrayU32 {
    array<uint32_t,256> data{};
    constexpr uint32_t& operator[](size_t v) { return data[v]; }
    constexpr uint32_t operator[](uint8_t v) const { return data[v]; }
};

// dec_te/enc_te from header (we only need to compute gen_te exactly)
static constexpr uint32_t dec_te(uint32_t V, uint8_t Idx) {
    return ((67*(Idx|1))&0xFF)*V+0x94b8211a;
}
static constexpr uint32_t enc_te(uint32_t V, uint8_t Idx) {
    return InvMulIdx[Idx]*(V-0x94b8211a);
}

static constexpr EncArrayU32 gen_te(const array<uint32_t,256>& A, const array<uint8_t,256>& B) {
    EncArrayU32 Ret{};
    for (size_t I = 0; I < 256; ++I) {
        Ret.data[I] = enc_te(A[B[I]], (uint8_t)I);
    }
    return Ret;
}

static constexpr auto RJD_Te = gen_te(RJD_MC, RJD_SBOX);

// ---- End constants ----

// xor_mba0/1 and operator^= for array<uint8_t,4> (exactly as in your code)
template <class T>
inline T xor_mba0(T a, T b) {
    return a + b - ((a & b) << 1);
}
template <class T>
inline T xor_mba1(T x, T y) {
    return (((~x)&y) << 1) + x - y;
}

template <class T, size_t N>
inline array<T,N>& mba_xor_eq(array<T,N>& A, array<T,N> const& B) {
    for (size_t i = 0; i < N; ++i) {
        A[i] = xor_mba0(A[i], B[i]);
    }
    return A;
}

// GetRksBlock equivalent
RkBlock* GetRksBlock(RoundKey* RKeys, size_t n) {
    size_t idx = n * 4;
    // idx/16 selects which RoundKey (each RoundKey is 16 bytes), idx%16 selects offset inside that roundkey
    return (RkBlock*) &((uint8_t*)RKeys)[idx];
}

// ApplySB uses RJD_Te as in your code
template <class Container>
void ApplySB(Container& C) {
    for (uint8_t &V : C) {
        V = (uint8_t)((RJD_Te[V] >> 8) & 0xFF);
    }
}

// AESKeyExpand exactly like in your code (for 128-bit key)
void AESKeyExpand(RoundKey* RKeys, const uint8_t* Key) {
    // RKeys points to array of NR+1 RoundKey
    memcpy(&RKeys[0][0], Key, 16);
    RkBlock Tmp;

    // for BI = 4 .. 4*(NR+1)-1
    for (size_t BI = 4; BI < 4*(NR+1); ++BI) {
        // Tmp = *GetRksBlock(RKeys, BI-1)
        RkBlock tmpPrev;
        {
            uint8_t* ptr = (uint8_t*)GetRksBlock(RKeys, BI-1);
            for (int i=0;i<4;i++) tmpPrev[i] = ptr[i];
        }
        Tmp = tmpPrev;

        if (BI % 4 == 0) {
            // Rotate
            auto First = Tmp[0];
            Tmp[0] = Tmp[1];
            Tmp[1] = Tmp[2];
            Tmp[2] = Tmp[3];
            Tmp[3] = First;

            ApplySB(Tmp);

            Tmp[0] ^= RC_TBL[BI/4];
        }

        // Prev = *GetRksBlock(RKeys, BI-4)
        RkBlock Prev;
        {
            uint8_t* ptr = (uint8_t*)GetRksBlock(RKeys, BI-4);
            for (int i=0;i<4;i++) Prev[i] = ptr[i];
        }

        // Tmp ^= Prev  (using mba XOR)
        Tmp = mba_xor_eq<uint8_t,4>(Tmp, Prev);

        // *GetRksBlock(RKeys, BI) = Tmp;
        {
            uint8_t* ptr = (uint8_t*)GetRksBlock(RKeys, BI);
            for (int i=0;i<4;i++) ptr[i] = Tmp[i];
        }
    }
}

// Utility: print 16-byte roundkey as hex
void print_hex16(const uint8_t* a) {
    for (int i=0;i<16;i++) {
        printf("%02x", a[i]);
    }
}

// Count bit differences
int count_bitdiffs(const uint8_t* a, const uint8_t* b) {
    int c = 0;
    for (int i=0;i<16;i++) {
        uint8_t x = a[i] ^ b[i];
        c += __builtin_popcount((unsigned)x);
    }
    return c;
}

int main(int argc, char** argv) {
    uint8_t MK[16];

    if (argc >= 2) {
        const char* s = argv[1];
        size_t len = strlen(s);
        if (len != 32) {
            printf("Key hex must be 32 hex chars (16 bytes)\n");
            return 1;
        }
        for (int i=0;i<16;i++) {
            char tmp[3] = { s[2*i], s[2*i+1], 0 };
            MK[i] = (uint8_t) strtoul(tmp, nullptr, 16);
        }
    } else {
        // generate random key
        random_device rd;
        mt19937_64 rng(rd());
        for (int i=0;i<16;i++) MK[i] = (uint8_t)(rng() & 0xFF);
        printf("Random MK: ");
        for (int i=0;i<16;i++) printf("%02x", MK[i]);
        printf("\n");
    }

    // Compute base RK10
    vector<RoundKey> RKeys_base(NR+1);
    AESKeyExpand(RKeys_base.data(), MK);
    uint8_t RK10_base[16];
    memcpy(RK10_base, &RKeys_base[NR][0], 16);

    printf("RK10 (base): ");
    print_hex16(RK10_base);
    printf("\n");

    // For each bit in MK (0..127), flip and compute new RK10
    vector<array<uint8_t,16>> deltas(128);
    vector<int> popcnt(128,0);

    for (int bit = 0; bit < 128; ++bit) {
        uint8_t MK2[16];
        memcpy(MK2, MK, 16);
        int byte_idx = bit / 8;
        int bit_idx = bit % 8;
        MK2[byte_idx] ^= (1u << bit_idx);

        vector<RoundKey> RKeys2(NR+1);
        AESKeyExpand(RKeys2.data(), MK2);
        uint8_t RK10_new[16];
        memcpy(RK10_new, &RKeys2[NR][0], 16);

        // delta = RK10_base XOR RK10_new
        for (int i=0;i<16;i++) deltas[bit][i] = RK10_base[i] ^ RK10_new[i];
        popcnt[bit] = count_bitdiffs(RK10_base, RK10_new);
    }

    // Print summarized table
    printf("\nBitIdx  ByteIdx:BitMask  popcnt  Delta(RK10 hex)\n");
    for (int bit=0; bit<128; ++bit) {
        int byte_idx = bit/8;
        int bit_idx = bit%8;
        printf("%3d     %2d:%d       %3d   ", bit, byte_idx, bit_idx, popcnt[bit]);
        for (int i=0;i<16;i++) printf("%02x", deltas[bit][i]);
        printf("\n");
    }

    // Find potential 1:1 mappings (MK bit -> single RK10 bit)
    printf("\nCandidates 1:1 mappings (MKbit -> RK10 byte.bit) where flipping MKbit toggles exactly one RK10 bit:\n");
    for (int bit=0; bit<128; ++bit) {
        if (popcnt[bit] == 1) {
            // find which byte/bit
            bool printed = false;
            for (int b=0;b<16 && !printed;b++) {
                uint8_t d = deltas[bit][b];
                if (d) {
                    // find which bit(s)
                    for (int k=0;k<8;k++) if (d & (1<<k)) {
                        printf("MKbit %3d -> RK10 byte %2d bit %d\n", bit, b, k);
                        printed = true;
                    }
                }
            }
        }
    }

    return 0;
}
