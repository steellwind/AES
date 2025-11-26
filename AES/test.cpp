#include <iostream>
#include <array>
#include <vector>
#include <iomanip>
#include <cstdint>  // <--- C'était l'include manquant indispensable !

// Votre S-Box exacte
static constexpr std::array<uint8_t, 256> RJD_SBOX = {
    207, 122, 76, 249, 144, 37, 19, 166, 0, 181, 131, 54, 95, 234, 220,
    105, 43, 158, 168, 29, 116, 193, 247, 66, 228, 81, 103, 210, 187, 14,
    56, 141, 58, 143, 185, 12, 101, 208, 230, 83, 245, 64, 118, 195, 170,
    31, 41, 156, 222, 107, 93, 232, 129, 52, 2, 183, 17, 164, 146, 39, 78,
    251, 205, 120, 159, 42, 28, 169, 192, 117, 67, 246, 80, 229, 211, 102,
    15, 186, 140, 57, 123, 206, 248, 77, 36, 145, 167, 18, 180, 1, 55, 130,
    235, 94, 104, 221, 106, 223, 233, 92, 53, 128, 182, 3, 165, 16, 38,
    147, 250, 79, 121, 204, 142, 59, 13, 184, 209, 100, 82, 231, 65, 244,
    194, 119, 30, 171, 157, 40, 46, 155, 173, 24, 113, 196, 242, 71, 225,
    84, 98, 215, 190, 11, 61, 136, 202, 127, 73, 252, 149, 32, 22, 163, 5,
    176, 134, 51, 90, 239, 217, 108, 219, 110, 88, 237, 132, 49, 7, 178,
    20, 161, 151, 34, 75, 254, 200, 125, 63, 138, 188, 9, 96, 213, 227, 86,
    240, 69, 115, 198, 175, 26, 44, 153, 126, 203, 253, 72, 33, 148, 162,
    23, 177, 4, 50, 135, 238, 91, 109, 216, 154, 47, 25, 172, 197, 112, 70,
    243, 85, 224, 214, 99, 10, 191, 137, 60, 139, 62, 8, 189, 212, 97, 87,
    226, 68, 241, 199, 114, 27, 174, 152, 45, 111, 218, 236, 89, 48, 133,
    179, 6, 160, 21, 35, 150, 255, 74, 124, 201
};

// Fonction pour calculer T(x) = S(x) XOR S(0)
uint8_t T(uint8_t x) {
    return RJD_SBOX[x] ^ RJD_SBOX[0];
}

int main() {
    bool is_affine = true;
    int count = 0;

    std::cout << "Verification de la linearite de T(x) = S(x) XOR S(0)...\n" << std::endl;

    // On teste tous les couples possibles x, y
    for (int x = 0; x < 256; ++x) {
        for (int y = 0; y < 256; ++y) {
            
            // Calcul des termes
            uint8_t term1 = T(x) ^ T(y); // T(x) + T(y)
            uint8_t term2 = T(x ^ y);    // T(x + y)

            // Comparaison
            if (term1 != term2) {
                is_affine = false;
                
                // On affiche la PREMIÈRE violation trouvée et on s'arrête
                std::cout << "❌ VIOLATION TROUVEE !" << std::endl;
                std::cout << "Couple (x, y) : (" << x << ", " << y << ")" << std::endl;
                std::cout << "-----------------------------------" << std::endl;
                std::cout << "S(0) = " << (int)RJD_SBOX[0] << std::endl;
                std::cout << "T(" << x << ") = S(" << x << ") ^ S(0) = " << (int)RJD_SBOX[x] << " ^ " << (int)RJD_SBOX[0] << " = " << (int)T(x) << std::endl;
                std::cout << "T(" << y << ") = S(" << y << ") ^ S(0) = " << (int)RJD_SBOX[y] << " ^ " << (int)RJD_SBOX[0] << " = " << (int)T(y) << std::endl;
                std::cout << "T(" << (x^y) << ") = S(" << (x^y) << ") ^ S(0) = " << (int)RJD_SBOX[x^y] << " ^ " << (int)RJD_SBOX[0] << " = " << (int)T(x^y) << std::endl;
                std::cout << "-----------------------------------" << std::endl;
                std::cout << "Test Linearite :" << std::endl;
                std::cout << "T(x) ^ T(y) = " << (int)term1 << std::endl;
                std::cout << "T(x ^ y)    = " << (int)term2 << std::endl;
                std::cout << "RESULTAT : " << (int)term1 << " != " << (int)term2 << std::endl;
                
                return 1; // On sort du programme, preuve faite.
            }
        }
    }

    if (is_affine) {
        std::cout << "✅ La S-Box est AFFINE." << std::endl;
    }

    return 0;
}