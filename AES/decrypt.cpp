#include <iostream>
#include <fstream>
#include <vector>
#include <iomanip>
#include <cstdint>
#include <cstring>

using namespace std;

// ============================================================
// OPÉRATIONS SUR GF(2)
// ============================================================

class GF2Matrix {
public:
    uint8_t data[128][16];
    
    GF2Matrix() {
        memset(data, 0, sizeof(data));
    }
    
    void multiply(uint8_t* result, const uint8_t* vec) const {
        memset(result, 0, 16);
        
        for (int row = 0; row < 128; row++) {
            int bit_result = 0;
            
            for (int col = 0; col < 128; col++) {
                int mat_byte = col / 8;
                int mat_bit = col % 8;
                int vec_byte = col / 8;
                int vec_bit = col % 8;
                
                bool mat_val = (data[row][mat_byte] >> mat_bit) & 1;
                bool vec_val = (vec[vec_byte] >> vec_bit) & 1;
                
                bit_result ^= (mat_val & vec_val);
            }
            
            if (bit_result) {
                result[row / 8] |= (1 << (row % 8));
            }
        }
    }
    
    bool invert(GF2Matrix& inv) const {
        cout << "  Creation de la matrice augmentee [M | I]..." << endl;
        
        uint8_t aug[128][32];
        
        for (int i = 0; i < 128; i++) {
            memcpy(&aug[i][0], data[i], 16);
            memset(&aug[i][16], 0, 16);
            aug[i][16 + i/8] |= (1 << (i % 8));
        }
        
        cout << "  Elimination de Gauss-Jordan..." << endl;
        
        for (int col = 0; col < 128; col++) {
            if (col % 16 == 0 && col > 0) {
                cout << "    Pivot " << col << "/128..." << endl;
            }
            
            int pivot_row = -1;
            for (int row = col; row < 128; row++) {
                int byte_idx = col / 8;
                int bit_idx = col % 8;
                if (aug[row][byte_idx] & (1 << bit_idx)) {
                    pivot_row = row;
                    break;
                }
            }
            
            if (pivot_row == -1) {
                cerr << "ERREUR: Matrice non inversible (pivot manquant)" << endl;
                return false;
            }
            
            if (pivot_row != col) {
                for (int i = 0; i < 32; i++) {
                    swap(aug[pivot_row][i], aug[col][i]);
                }
            }
            
            for (int row = 0; row < 128; row++) {
                if (row == col) continue;
                
                int byte_idx = col / 8;
                int bit_idx = col % 8;
                
                if (aug[row][byte_idx] & (1 << bit_idx)) {
                    for (int i = 0; i < 32; i++) {
                        aug[row][i] ^= aug[col][i];
                    }
                }
            }
        }
        
        cout << "  Extraction de M^(-1)..." << endl;
        
        for (int i = 0; i < 128; i++) {
            memcpy(inv.data[i], &aug[i][16], 16);
        }
        
        return true;
    }
};

// ============================================================
// UTILITAIRES
// ============================================================

void xorBlocks(uint8_t* a, const uint8_t* b) {
    for (int i = 0; i < 16; i++) {
        a[i] ^= b[i];
    }
}

void printBlock(const char* label, const uint8_t* block) {
    cout << label;
    for (int i = 0; i < 16; i++) {
        cout << hex << setw(2) << setfill('0') << (int)block[i] << " ";
    }
    cout << dec << endl;
}

// ============================================================
// DÉCHIFFREUR
// ============================================================

class Decryptor {
private:
    GF2Matrix M;
    GF2Matrix M_inv;
    uint8_t K_net[16];
    
    static constexpr uint8_t IV[16] = {
        0xCC, 0x54, 0x0A, 0x10, 0xD5, 0x13, 0x6A, 0xD2,
        0x9A, 0x1A, 0xC0, 0x3A, 0xA4, 0x5D, 0xBF, 0x0A
    };
    
    static constexpr uint8_t P0[16] = {
        'C', 'D', 'G', ' ', 'S', 'E', 'C', ' ',
        'M', 'E', 'S', 'S', 'A', 'G', 'E', '\n'
    };
    
public:
    bool loadMatrixAndK(const char* filename) {
        cout << "\n[*] Chargement de " << filename << "..." << endl;
        
        ifstream file(filename, ios::binary);
        if (!file.is_open()) {
            cerr << "ERREUR: Impossible d'ouvrir " << filename << endl;
            return false;
        }
        
        file.read(reinterpret_cast<char*>(K_net), 16);
        
        for (int row = 0; row < 128; row++) {
            file.read(reinterpret_cast<char*>(M.data[row]), 16);
        }
        
        file.close();
        
        cout << "[+] K_net et M charges" << endl;
        printBlock("K_net = ", K_net);
        
        int bits_set = 0;
        for (int i = 0; i < 128; i++) {
            for (int j = 0; j < 16; j++) {
                bits_set += __builtin_popcount(M.data[i][j]);
            }
        }
        double density = (double)bits_set / (128 * 128);
        cout << "Densite de M: " << fixed << setprecision(2) << (density * 100) << "%" << endl;
        
        return true;
    }
    
    bool invertMatrix() {
        cout << "\n[*] Inversion de la matrice M (128x128)..." << endl;
        cout << "[!] Cela peut prendre quelques secondes..." << endl;
        
        if (!M.invert(M_inv)) {
            return false;
        }
        
        cout << "[+] Matrice M^(-1) calculee avec succes !" << endl;
        
        // Vérification
        cout << "\n[*] Verification: M*M^(-1) = I" << endl;
        
        bool all_ok = true;
        for (int i = 0; i < 128; i++) {
            uint8_t e_i[16] = {0};
            e_i[i/8] |= (1 << (i % 8));
            
            uint8_t temp[16], result[16];
            M_inv.multiply(temp, e_i);
            M.multiply(result, temp);
            
            if (memcmp(result, e_i, 16) != 0) {
                all_ok = false;
                break;
            }
            
            if (i % 32 == 0 && i > 0) {
                cout << "  Teste " << i << "/128 vecteurs..." << endl;
            }
        }
        
        if (all_ok) {
            cout << "[+] Verification reussie: M*M^(-1) = I" << endl;
        } else {
            cout << "[!] ATTENTION: Verification echouee!" << endl;
            return false;
        }
        
        return true;
    }
    
    bool validateWithKnownPlaintext(const uint8_t* C0_prime) {
        cout << "\n[*] Validation avec plaintext connu (P0)" << endl;
        
        uint8_t Input0[16];
        memcpy(Input0, P0, 16);
        xorBlocks(Input0, IV);
        
        printBlock("P0 = ", P0);
        printBlock("IV = ", IV);
        printBlock("Input0 = P0 XOR IV = ", Input0);
        
        uint8_t M_Input0[16];
        M.multiply(M_Input0, Input0);
        printBlock("M*Input0 = ", M_Input0);
        
        uint8_t expected_C0[16];
        memcpy(expected_C0, M_Input0, 16);
        xorBlocks(expected_C0, K_net);
        
        printBlock("C0' (fichier) = ", C0_prime);
        printBlock("M*Input0 XOR K_net = ", expected_C0);
        
        if (memcmp(C0_prime, expected_C0, 16) == 0) {
            cout << "[+] Validation reussie: C0' = M*Input0 XOR K_net" << endl;
            return true;
        } else {
            cout << "[!] ERREUR: C0' ne correspond pas!" << endl;
            return false;
        }
    }
    
    bool decrypt(const char* encrypted_file, const char* inverted_file, const char* output_file) {
        cout << "\n[*] Lecture des fichiers..." << endl;
        
        // Lire le fichier chiffré (AVANT inversion poly32) pour le chaînage CBC
        ifstream enc_file(encrypted_file, ios::binary);
        if (!enc_file.is_open()) {
            cerr << "ERREUR: Impossible d'ouvrir " << encrypted_file << endl;
            return false;
        }
        
        enc_file.seekg(0, ios::end);
        size_t enc_size = enc_file.tellg();
        enc_file.seekg(0, ios::beg);
        
        vector<uint8_t> encrypted_data(enc_size);
        enc_file.read(reinterpret_cast<char*>(encrypted_data.data()), enc_size);
        enc_file.close();
        
        // Lire le fichier APRÈS inversion poly32 pour le déchiffrement
        ifstream inv_file(inverted_file, ios::binary);
        if (!inv_file.is_open()) {
            cerr << "ERREUR: Impossible d'ouvrir " << inverted_file << endl;
            return false;
        }
        
        inv_file.seekg(0, ios::end);
        size_t inv_size = inv_file.tellg();
        inv_file.seekg(0, ios::beg);
        
        vector<uint8_t> inverted_data(inv_size);
        inv_file.read(reinterpret_cast<char*>(inverted_data.data()), inv_size);
        inv_file.close();
        
        if (enc_size != inv_size) {
            cerr << "[!] ATTENTION: Tailles differentes!" << endl;
            cerr << "    " << encrypted_file << ": " << enc_size << " octets" << endl;
            cerr << "    " << inverted_file << ": " << inv_size << " octets" << endl;
        }
        
        size_t num_blocks = inv_size / 16;
        cout << "[+] Fichiers charges: " << num_blocks << " blocs" << endl;
        
        // Validation avec le premier bloc
        if (!validateWithKnownPlaintext(&inverted_data[0])) {
            cerr << "\n[!] La validation a echoue." << endl;
            cerr << "    Continuer quand meme? (o/n): ";
            char response;
            cin >> response;
            if (response != 'o' && response != 'O') {
                return false;
            }
        }
        
        cout << "\n[*] Dechiffrement en cours..." << endl;
        
        vector<uint8_t> plaintext;
        uint8_t prev_cipher_poly[16];
        memcpy(prev_cipher_poly, IV, 16);
        
        for (size_t i = 0; i < num_blocks; i++) {
            uint8_t* Ci_poly = &encrypted_data[i * 16];  // AVANT poly32_inv
            uint8_t* Ci_prime = &inverted_data[i * 16];  // APRÈS poly32_inv
            
            // 1. Inputi = M⁻¹·(Ci' ⊕ K_net)
            uint8_t temp[16];
            memcpy(temp, Ci_prime, 16);
            xorBlocks(temp, K_net);
            
            uint8_t Inputi[16];
            M_inv.multiply(Inputi, temp);
            
            // 2. Pi = Inputi ⊕ Ci-1_poly (AVANT poly32_inv pour CBC!)
            uint8_t Pi[16];
            memcpy(Pi, Inputi, 16);
            xorBlocks(Pi, prev_cipher_poly);
            
            // Ajouter au plaintext
            for (int j = 0; j < 16; j++) {
                plaintext.push_back(Pi[j]);
            }
            
            // 3. Mettre à jour: prev = Ci_poly (AVANT inversion!)
            memcpy(prev_cipher_poly, Ci_poly, 16);
            
            if (i < 3 || i >= num_blocks - 1) {
                cout << "  Bloc " << setw(3) << i << ": ";
                printBlock("", Pi);
            } else if (i == 3) {
                cout << "  ..." << endl;
            }
        }
        
        // Sauvegarder
        ofstream outfile(output_file, ios::binary);
        if (!outfile.is_open()) {
            cerr << "ERREUR: Impossible d'ecrire dans " << output_file << endl;
            return false;
        }
        
        outfile.write(reinterpret_cast<const char*>(plaintext.data()), plaintext.size());
        outfile.close();
        
        cout << "\n[+] Fichier dechiffre sauvegarde: " << output_file << endl;
        cout << "    Taille: " << plaintext.size() << " octets" << endl;
        
        // Aperçu ASCII
        cout << "\n" << string(60, '=') << endl;
        cout << "APERCU DU CONTENU DECHIFFRE (512 premiers octets):" << endl;
        cout << string(60, '=') << endl;
        for (size_t i = 0; i < min(plaintext.size(), size_t(512)); i++) {
            char c = plaintext[i];
            if (c >= 32 && c <= 126) {
                cout << c;
            } else if (c == '\n') {
                cout << '\n';
            } else if (c == '\t') {
                cout << "    ";
            } else {
                cout << '.';
            }
        }
        if (plaintext.size() > 512) {
            cout << "\n[... " << (plaintext.size() - 512) << " octets restants ...]";
        }
        cout << "\n" << string(60, '=') << endl;
        
        return true;
    }
};

// ============================================================
// MAIN
// ============================================================

int main(int argc, char* argv[]) {
    cout << "==================================" << endl;
    cout << "  Dechiffreur AES White-Box" << endl;
    cout << "==================================" << endl;
    
    if (argc != 4) {
        cerr << "\nUsage: " << argv[0] << " <message.txt> <step1_output.bin> <output.txt>" << endl;
        cerr << "\nArguments:" << endl;
        cerr << "  <message.txt>      : Fichier chiffre AVANT inversion poly32" << endl;
        cerr << "  <step1_output.bin> : Fichier APRES inversion poly32" << endl;
        cerr << "  <output.txt>       : Fichier de sortie dechiffre" << endl;
        cerr << "\nNote: matrix_and_k.bin doit exister dans le repertoire courant" << endl;
        cerr << "\nExemple:" << endl;
        cerr << "  " << argv[0] << " message.txt step1_output.bin decrypted.txt" << endl;
        return 1;
    }
    
    Decryptor decryptor;
    
    if (!decryptor.loadMatrixAndK("matrix_and_k.bin")) {
        return 1;
    }
    
    if (!decryptor.invertMatrix()) {
        cerr << "\nERREUR: Impossible d'inverser la matrice M" << endl;
        return 1;
    }
    
    if (!decryptor.decrypt(argv[1], argv[2], argv[3])) {
        cerr << "\nERREUR: Echec du dechiffrement" << endl;
        return 1;
    }
    
    cout << "\n[SUCCESS] Dechiffrement termine avec succes!" << endl;
    cout << "\nVous pouvez maintenant examiner le fichier: " << argv[3] << endl;
    
    return 0;
}