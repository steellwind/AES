#include <array>
#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <iomanip>
#include <cstdint>

#include "aes_csts.h"
#include "intmem.h"

using namespace intmem;

namespace {

template <size_t N, class T>
inline __attribute__((always_inline)) T rol(T const v)
{
  return (v << N)|(v>>(sizeof(T)*8-N));
}

template <size_t N, class T>
inline __attribute__((always_inline)) T ror(T const v)
{
  return (v >> N)|(v<<(sizeof(T)*8-N));
}

template <class T>
inline __attribute__((always_inline)) T xor_mba0(T a, T b) {
  return a+b-((a&b)<<1);
}

template <class T>
inline __attribute__((always_inline)) T xor_mba1(T x, T y) {
  return (((~x)&y)<<1)+x-y;
}

template <class T, size_t N>
inline __attribute__((always_inline)) std::array<T, N>& operator^=(std::array<T,N>& __restrict A, std::array<T,N> const& __restrict B)
{
#pragma unroll
  for (size_t i = 0; i < N; ++i) {
    A[i] = xor_mba0(A[i], B[i]);
  }
  return A;
}

using RoundKey = std::array<uint8_t, 16>;
constexpr size_t NR = 10;

struct AESCtx {
  RoundKey Keys[NR+1];
};

using RkBlock = std::array<uint8_t, 4>;
RkBlock* GetRksBlock(RoundKey* RKeys, size_t n)
{
  size_t idx = n*4;
  return (RkBlock*) &RKeys[idx/16][idx%16];
}

template <class Container>
void ApplySB(Container& C)
{
  for (uint8_t& V: C) {
    V = (RJD_Te[V] >> 8)&0xFF;
  }
}

template <size_t Idx0_, size_t Idx1_, size_t Idx2_, size_t Idx3_>
struct MixCIdx {
  static constexpr size_t Idx0 = Idx0_;
  static constexpr size_t Idx1 = Idx1_;
  static constexpr size_t Idx2 = Idx2_;
  static constexpr size_t Idx3 = Idx3_;
};

using MixC0 = MixCIdx< 0, 5,10,15>;
using MixC1 = MixCIdx< 4, 9,14, 3>;
using MixC2 = MixCIdx< 8,13, 2, 7>;
using MixC3 = MixCIdx<12, 1, 6,11>;

template <class MixC>
uint32_t SRSBMixC(uint8_t const* S)
{
  return xor_mba0(
      xor_mba1(RJD_Te[S[MixC::Idx0]], rol<24>(RJD_Te[S[MixC::Idx3]])),
      xor_mba1(rol<16>(RJD_Te[S[MixC::Idx2]]), rol<8>(RJD_Te[S[MixC::Idx1]])));
}

template <class MixC>
void SRSB(uint8_t* Out, uint8_t const* S)
{
  Out[0] = (RJD_Te[S[MixC::Idx0]] >> 8) & 0xFF;
  Out[1] = (RJD_Te[S[MixC::Idx1]] >> 8) & 0xFF;
  Out[2] = (RJD_Te[S[MixC::Idx2]] >> 8) & 0xFF;
  Out[3] = (RJD_Te[S[MixC::Idx3]] >> 8) & 0xFF;
}

using AESState = std::array<uint8_t, 16>;

void AESEncryptBlock_NoPoly(AESCtx const& C, uint8_t* Out, uint8_t const* In)
{
  alignas(uint32_t) AESState State;

  memcpy(&State[0], In, sizeof(State));
  State ^= C.Keys[0];

#pragma GCC unroll 10
  for (size_t R = 1; R < 10; ++R) {
    auto CurState = State;
    auto* S = &CurState[0];
    storeu_le<uint32_t>(&State[0],  SRSBMixC<MixC0>(S));
    storeu_le<uint32_t>(&State[4],  SRSBMixC<MixC1>(S));
    storeu_le<uint32_t>(&State[8],  SRSBMixC<MixC2>(S));
    storeu_le<uint32_t>(&State[12], SRSBMixC<MixC3>(S));
    State ^= C.Keys[R];
  }

  auto CurState = State;
  auto* S = &CurState[0];
  SRSB<MixC0>(&State[0],  S);
  SRSB<MixC1>(&State[4],  S);
  SRSB<MixC2>(&State[8],  S);
  SRSB<MixC3>(&State[12], S);
  State ^= C.Keys[10];
  
  memcpy(Out, &State[0], sizeof(State));
}

void AESKeyExpand(AESCtx& Ctx, uint8_t const* Key)
{
  RoundKey* RKeys = &Ctx.Keys[0];
  memcpy(&RKeys[0], Key, sizeof(RoundKey));
  RkBlock Tmp;

#pragma GCC unroll 44
  for (size_t BI = 4; BI < 4*(NR+1); ++BI) {
    Tmp = *GetRksBlock(RKeys, BI-1);

    if (BI % 4 == 0) {
      auto First = Tmp[0];
      Tmp[0] = Tmp[1];
      Tmp[1] = Tmp[2];
      Tmp[2] = Tmp[3];
      Tmp[3] = First;

      ApplySB(Tmp);
      Tmp[0] ^= RC_TBL[BI/4];
    }

    auto const& Prev = *GetRksBlock(RKeys, BI-4);
    Tmp ^= Prev;

    *GetRksBlock(RKeys, BI) = Tmp;
  }
}

} // anonymous namespace

// ============================================================
// UTILITAIRES
// ============================================================

void setBit(uint8_t* block, int bit_index) {
    memset(block, 0, 16);
    int byte_index = bit_index / 8;
    int bit_offset = bit_index % 8;
    block[byte_index] |= (1 << bit_offset);
}

bool getBit(const uint8_t* block, int bit_index) {
    int byte_index = bit_index / 8;
    int bit_offset = bit_index % 8;
    return (block[byte_index] >> bit_offset) & 1;
}

void xorBlock(uint8_t* a, const uint8_t* b) {
    for (int i = 0; i < 16; i++) {
        a[i] ^= b[i];
    }
}

void printBlock(const char* label, const uint8_t* block) {
    std::cout << label;
    for (int i = 0; i < 16; i++) {
        std::cout << std::hex << std::setw(2) << std::setfill('0') 
                  << (int)block[i] << " ";
    }
    std::cout << std::dec << std::endl;
}

// Multiplication matrice-vecteur sur GF(2)
void matrixVectorMult(uint8_t* result, const uint8_t Matrix[128][16], const uint8_t* vec) {
    memset(result, 0, 16);
    
    for (int row = 0; row < 128; row++) {
        int bit_result = 0;
        
        for (int col = 0; col < 128; col++) {
            int mat_byte = col / 8;
            int mat_bit = col % 8;
            int vec_byte = col / 8;
            int vec_bit = col % 8;
            
            bool mat_val = (Matrix[row][mat_byte] >> mat_bit) & 1;
            bool vec_val = (vec[vec_byte] >> vec_bit) & 1;
            
            bit_result ^= (mat_val & vec_val);
        }
        
        if (bit_result) {
            result[row / 8] |= (1 << (row % 8));
        }
    }
}

// ============================================================
// TESTS DE VALIDATION
// ============================================================

bool validateMatrix(const AESCtx& ctx, const uint8_t K_net[16], 
                    const uint8_t Matrix[128][16]) {
    std::cout << "\n=== TESTS DE VALIDATION ===" << std::endl;
    
    bool all_pass = true;
    
    // Test 1: Vérifier que Enc(0) = K_net
    std::cout << "\nTest 1: Enc(0) = K_net" << std::endl;
    uint8_t zeros[16] = {0};
    uint8_t enc_zeros[16];
    AESEncryptBlock_NoPoly(ctx, enc_zeros, zeros);
    
    bool test1 = (memcmp(enc_zeros, K_net, 16) == 0);
    std::cout << "  Resultat: " << (test1 ? "OK" : "ECHEC") << std::endl;
    all_pass &= test1;
    
    // Test 2: Vérifier la linéarité
    std::cout << "\nTest 2: Linearite Enc(a XOR b) = Enc(a) XOR Enc(b) XOR Enc(0)" << std::endl;
    uint8_t a[16] = {0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0, 
                     0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
    uint8_t b[16] = {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00, 0x11, 
                     0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99};
    
    uint8_t enc_a[16], enc_b[16], enc_ab[16];
    uint8_t a_xor_b[16];
    
    memcpy(a_xor_b, a, 16);
    xorBlock(a_xor_b, b);
    
    AESEncryptBlock_NoPoly(ctx, enc_a, a);
    AESEncryptBlock_NoPoly(ctx, enc_b, b);
    AESEncryptBlock_NoPoly(ctx, enc_ab, a_xor_b);
    
    uint8_t expected[16];
    memcpy(expected, enc_a, 16);
    xorBlock(expected, enc_b);
    xorBlock(expected, K_net);
    
    bool test2 = (memcmp(enc_ab, expected, 16) == 0);
    std::cout << "  Resultat: " << (test2 ? "OK" : "ECHEC") << std::endl;
    all_pass &= test2;
    
    // Test 3: Vérifier les colonnes de M
    std::cout << "\nTest 3: Colonne i de M = Enc(e_i) XOR K_net" << std::endl;
    int test_indices[] = {0, 1, 7, 64, 127};
    bool test3 = true;
    
    for (int idx : test_indices) {
        uint8_t e_i[16];
        setBit(e_i, idx);
        
        uint8_t enc_ei[16];
        AESEncryptBlock_NoPoly(ctx, enc_ei, e_i);
        xorBlock(enc_ei, K_net);
        
        bool match = true;
        for (int row = 0; row < 128; row++) {
            bool expected_bit = getBit(enc_ei, row);
            bool matrix_bit = (Matrix[row][idx / 8] >> (idx % 8)) & 1;
            
            if (expected_bit != matrix_bit) {
                match = false;
                break;
            }
        }
        
        test3 &= match;
        if (!match) {
            std::cout << "  ECHEC pour colonne " << idx << std::endl;
        }
    }
    
    std::cout << "  Resultat: " << (test3 ? "OK" : "ECHEC") << std::endl;
    all_pass &= test3;
    
    // Test 4: Vérifier Enc(x) = M·x ⊕ K_net
    std::cout << "\nTest 4: Enc(x) = M*x XOR K_net (pour vecteur quelconque)" << std::endl;
    uint8_t test_vec[16] = {0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE,
                            0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF};
    
    uint8_t enc_test[16];
    AESEncryptBlock_NoPoly(ctx, enc_test, test_vec);
    
    uint8_t mat_result[16];
    matrixVectorMult(mat_result, Matrix, test_vec);
    xorBlock(mat_result, K_net);
    
    bool test4 = (memcmp(enc_test, mat_result, 16) == 0);
    std::cout << "  Resultat: " << (test4 ? "OK" : "ECHEC") << std::endl;
    
    if (!test4) {
        printBlock("  Enc(x) attendu: ", enc_test);
        printBlock("  M*x + K_net:    ", mat_result);
    }
    
    all_pass &= test4;
    
    // Test 5: Statistiques
    std::cout << "\nTest 5: Statistiques de la matrice" << std::endl;
    int bits_set = 0;
    for (int i = 0; i < 128; i++) {
        for (int j = 0; j < 16; j++) {
            bits_set += __builtin_popcount(Matrix[i][j]);
        }
    }
    
    double density = (double)bits_set / (128 * 128);
    std::cout << "  Nombre de bits a 1: " << bits_set << "/16384" << std::endl;
    std::cout << "  Densite: " << std::fixed << std::setprecision(2) 
              << (density * 100) << "%" << std::endl;
    
    bool test5 = (density > 0.40 && density < 0.60);
    std::cout << "  Resultat: " << (test5 ? "OK (densite proche de 50%)" : 
                                            "AVERTISSEMENT (densite anormale)") << std::endl;
    
    std::cout << "\n" << std::string(50, '=') << std::endl;
    if (all_pass) {
        std::cout << "OK: TOUS LES TESTS REUSSIS !" << std::endl;
    } else {
        std::cout << "ECHEC: CERTAINS TESTS ONT ECHOUE" << std::endl;
    }
    std::cout << std::string(50, '=') << std::endl;
    
    return all_pass;
}

void saveMatrixAndK(const uint8_t K[16], const uint8_t Matrix[128][16], 
                     const char* filename) {
    std::ofstream file(filename, std::ios::binary);
    
    if (!file.is_open()) {
        std::cerr << "Erreur: Impossible d'ouvrir " << filename << std::endl;
        return;
    }
    
    file.write(reinterpret_cast<const char*>(K), 16);
    
    for (int i = 0; i < 128; i++) {
        file.write(reinterpret_cast<const char*>(Matrix[i]), 16);
    }
    
    file.close();
    std::cout << "OK: Matrice et K_net sauvegardes dans " << filename << std::endl;
}

// ============================================================
// MAIN
// ============================================================

int main(int argc, char** argv) {
    std::cout << "Extracteur de Matrice Lineaire AES (Attaque Differentielle)" << std::endl;
    std::cout << std::string(65, '=') << std::endl;
    
    // IV hardcodé (du code de chiffrement)
    const uint8_t IV[16] = {0xCC,0x54,0x0A,0x10,0xD5,0x13,0x6A,0xD2,
                            0x9A,0x1A,0xC0,0x3A,0xA4,0x5D,0xBF,0x0A};
    
    // Premier plaintext connu (hardcodé dans le chiffreur)
    const uint8_t P0[16] = {'C','D','G',' ','S','E','C',' ',
                            'M','E','S','S','A','G','E','\n'};
    
    // Premier bloc chiffré (après inversion de poly32)
    // Format: 29712150860a455dd9426be5abe56204
    uint8_t C0_prime[16];
    const char* c0_hex = "e88f86c7ec101d5e836f4451ac52b991";
    for (int i = 0; i < 16; i++) {
        sscanf(&c0_hex[i*2], "%2hhx", &C0_prime[i]);
    }
    
    std::cout << "\n=== Donnees connues ===" << std::endl;
    printBlock("IV   = ", IV);
    printBlock("P0   = ", P0);
    printBlock("C0'  = ", C0_prime);
    
    // Utiliser clé nulle (car la transformation est affine)
    uint8_t key[16] = {0};
    std::cout << "\nUtilisation de la cle nulle (transformation affine)" << std::endl;
    printBlock("Cle  = ", key);
    
    AESCtx ctx;
    AESKeyExpand(ctx, key);
    
    // ============================================================
    // ÉTAPE 1 : Extraire la matrice M
    // ============================================================
    std::cout << "\n=== Etape 1: Extraction de la matrice M ===" << std::endl;
    std::cout << "Methode: Colonne i de M = Enc(e_i) XOR Enc(0)" << std::endl;
    
    // D'abord calculer K_net = Enc(0)
    uint8_t K_net[16];
    uint8_t zeros[16] = {0};
    AESEncryptBlock_NoPoly(ctx, K_net, zeros);
    printBlock("Enc(0) = ", K_net);
    
    // Extraire la matrice
    uint8_t Matrix[128][16];
    memset(Matrix, 0, sizeof(Matrix));
    
    for (int i = 0; i < 128; i++) {
        uint8_t input[16];
        setBit(input, i);
        
        uint8_t output[16];
        AESEncryptBlock_NoPoly(ctx, output, input);
        xorBlock(output, K_net);
        
        for (int row = 0; row < 128; row++) {
            bool bit = getBit(output, row);
            if (bit) {
                Matrix[row][i / 8] |= (1 << (i % 8));
            }
        }
        
        if (i % 32 == 0) {
            std::cout << "  Colonne " << std::setw(3) << i << "/128" << std::endl;
        }
    }
    
    std::cout << "OK: Matrice M extraite (128x128 bits)" << std::endl;
    
    // ============================================================
    // ÉTAPE 2 : Calculer K_net à partir du bloc chiffré connu
    // ============================================================
    std::cout << "\n=== Etape 2: Calcul de K_net reel ===" << std::endl;
    std::cout << "Methode: K_net = C0' XOR M*(P0 XOR IV)" << std::endl;
    
    // Input0 = P0 ⊕ IV
    uint8_t Input0[16];
    memcpy(Input0, P0, 16);
    xorBlock(Input0, IV);
    printBlock("Input0 = P0 XOR IV = ", Input0);
    
    // M · Input0
    uint8_t M_Input0[16];
    matrixVectorMult(M_Input0, Matrix, Input0);
    printBlock("M*Input0 = ", M_Input0);
    
    // K_net = C0' ⊕ (M · Input0)
    uint8_t K_net_real[16];
    memcpy(K_net_real, C0_prime, 16);
    xorBlock(K_net_real, M_Input0);
    printBlock("K_net_real = C0' XOR M*Input0 = ", K_net_real);
    
    // Vérification: C0' devrait égaler M*Input0 ⊕ K_net_real
    uint8_t verification[16];
    memcpy(verification, M_Input0, 16);
    xorBlock(verification, K_net_real);
    
    std::cout << "\nVerification: M*Input0 XOR K_net_real = ";
    if (memcmp(verification, C0_prime, 16) == 0) {
        std::cout << "OK (egal a C0')" << std::endl;
    } else {
        std::cout << "ECHEC" << std::endl;
        printBlock("  Attendu (C0'): ", C0_prime);
        printBlock("  Obtenu:        ", verification);
    }
    
    // ============================================================
    // VALIDATION
    // ============================================================
    bool validation_ok = validateMatrix(ctx, K_net, Matrix);
    
    if (!validation_ok) {
        std::cerr << "\n/!\\ ATTENTION: La validation a echoue!" << std::endl;
        std::cerr << "    Continuer avec K_net_real quand meme..." << std::endl;
    }
    
    // ============================================================
    // SAUVEGARDE - Utiliser K_net_real au lieu de K_net
    // ============================================================
    std::cout << "\n=== Sauvegarde ===" << std::endl;
    saveMatrixAndK(K_net_real, Matrix, "matrix_and_k.bin");
    
    std::cout << "\nContenu de matrix_and_k.bin:" << std::endl;
    std::cout << "  - K_net_real: 16 octets" << std::endl;
    std::cout << "  - M:          2048 octets (128 lignes x 16 octets)" << std::endl;
    std::cout << "  - Total:      2064 octets" << std::endl;
    
    std::cout << "\nProchaine etape:" << std::endl;
    std::cout << "  ./poly_inverter message.txt step1_output.bin" << std::endl;
    std::cout << "  ./decrypt step1_output.bin decrypted.txt" << std::endl;
    
    return 0;
}