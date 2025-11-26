#include <iostream>
#include <fstream>
#include <vector>
#include <iomanip>
#include <cstdint>
#include <string>
#include <cstring>
#include <cctype>

using namespace std;

// Constantes du polynôme
constexpr uint32_t A = 621221138UL;
constexpr uint32_t B = 2867098301UL;
constexpr uint32_t C = 211712510UL;

class PolynomialInverter {
public:
    static uint32_t poly(uint32_t x) {
        uint64_t x64 = x;
        uint64_t result = (A * x64 * x64 + B * x64 + C);
        return static_cast<uint32_t>(result);
    }
    
    static uint64_t mod_inverse_pow2(uint64_t a, int k) {
        if ((a & 1) == 0) return 0;
        
        uint64_t x = 1;
        
        for (int i = 1; i < k; i++) {
            if (((a * x) & ((1ULL << i) - 1)) == 1) {
                continue;
            }
            x += (1ULL << (i - 1));
        }
        
        // Newton-Raphson pour stabilité
        for (int iter = 0; iter < 5; iter++) {
            uint64_t mask = (1ULL << k) - 1;
            x = (x * (2 - (a * x & mask))) & mask;
        }
        
        return x;
    }
    
    static uint32_t hensel_lift_inverse(uint32_t y) {
        uint32_t x = y & 1;
        
        for (int k = 1; k < 32; k++) {
            uint64_t two_k1 = 1ULL << (k + 1);
            
            uint64_t x64 = x;
            uint64_t fx = (A * x64 * x64 + B * x64 + C) & (two_k1 - 1);
            uint64_t y_mod = y & (two_k1 - 1);
            
            if (fx == y_mod) continue;
            
            uint64_t diff = (y_mod - fx) & (two_k1 - 1);
            uint64_t fpx = ((2ULL * A * x64 + B) & (two_k1 - 1));
            uint64_t fpx_inv = mod_inverse_pow2(fpx, k + 1);
            uint64_t t = (diff * fpx_inv) & (two_k1 - 1);
            
            x = (x + t) & (two_k1 - 1);
        }
        
        return x;
    }
};

class FileProcessor {
private:
    string input_filename;
    string output_filename;
    vector<uint8_t> data;
    
    // Détecte si le fichier est en format hexadécimal texte
    bool isHexFile(const vector<uint8_t>& content) const {
        if (content.empty()) return false;
        
        // Vérifier les premiers octets
        size_t hex_count = 0;
        size_t check_size = min(content.size(), size_t(100));
        
        for (size_t i = 0; i < check_size; i++) {
            char c = content[i];
            if (isxdigit(c) || isspace(c) || c == '\n' || c == '\r') {
                hex_count++;
            }
        }
        
        // Si > 90% sont des caractères hex ou espaces → fichier hex
        return (hex_count > check_size * 0.9);
    }
    
    // Convertit une chaîne hex en octets binaires
    bool hexToBytes(const string& hex_str, vector<uint8_t>& bytes) {
        bytes.clear();
        
        string clean_hex;
        for (char c : hex_str) {
            if (isxdigit(c)) {
                clean_hex += c;
            }
        }
        
        if (clean_hex.size() % 2 != 0) {
            cerr << "⚠️  Nombre impair de caractères hex" << endl;
            return false;
        }
        
        for (size_t i = 0; i < clean_hex.size(); i += 2) {
            string byte_str = clean_hex.substr(i, 2);
            uint8_t byte = static_cast<uint8_t>(stoi(byte_str, nullptr, 16));
            bytes.push_back(byte);
        }
        
        return true;
    }
    
public:
    FileProcessor(const string& input_fname, const string& output_fname = "") 
        : input_filename(input_fname), output_filename(output_fname) {}
    
    bool readFile() {
        ifstream file(input_filename, ios::binary);
        
        if (!file.is_open()) {
            cerr << "❌ Erreur: Impossible d'ouvrir '" << input_filename << "'" << endl;
            return false;
        }
        
        file.seekg(0, ios::end);
        size_t file_size = file.tellg();
        file.seekg(0, ios::beg);
        
        vector<uint8_t> raw_content(file_size);
        file.read(reinterpret_cast<char*>(raw_content.data()), file_size);
        file.close();
        
        cout << "✓ Fichier lu: " << file_size << " octets" << endl;
        
        // Détecter le format
        if (isHexFile(raw_content)) {
            cout << "📝 Format détecté: Hexadécimal (texte)" << endl;
            
            // Convertir en binaire
            string hex_str(raw_content.begin(), raw_content.end());
            if (!hexToBytes(hex_str, data)) {
                cerr << "❌ Erreur lors de la conversion hexadécimale" << endl;
                return false;
            }
            
            cout << "✓ Converti en binaire: " << data.size() << " octets" << endl;
        } else {
            cout << "🔢 Format détecté: Binaire brut" << endl;
            data = raw_content;
        }
        
        return true;
    }
    
    void displayHex(size_t max_bytes = 64) const {
        cout << "\n=== Contenu (premiers octets en HEX) ===" << endl;
        size_t display_size = min(data.size(), max_bytes);
        for (size_t i = 0; i < display_size; i++) {
            cout << hex << setw(2) << setfill('0') << static_cast<int>(data[i]) << " ";
            if ((i + 1) % 16 == 0) cout << endl;
        }
        if (data.size() > max_bytes) {
            cout << "... (" << data.size() - max_bytes << " octets supplémentaires)";
        }
        cout << dec << endl;
    }
    
    vector<uint32_t> toUint32() const {
        vector<uint32_t> values;
        
        for (size_t i = 0; i + 3 < data.size(); i += 4) {
            uint32_t val = static_cast<uint32_t>(data[i]) |
                          (static_cast<uint32_t>(data[i + 1]) << 8) |
                          (static_cast<uint32_t>(data[i + 2]) << 16) |
                          (static_cast<uint32_t>(data[i + 3]) << 24);
            values.push_back(val);
        }
        
        return values;
    }
    
    bool processAndInvert() {
        if (data.size() < 16) {
            cerr << "❌ Erreur: Le fichier doit contenir au moins 16 octets" << endl;
            return false;
        }
        
        if (data.size() % 16 != 0) {
            cerr << "⚠️  Avertissement: La taille (" << data.size() 
                 << ") n'est pas un multiple de 16 octets" << endl;
            // On continue quand même avec les blocs complets
        }
        
        displayHex();
        
        auto values = toUint32();
        size_t num_complete_blocks = values.size() / 4;
        
        cout << "\n=== Traitement de " << num_complete_blocks << " blocs complets de 128 bits ===" << endl;
        
        vector<uint32_t> inverted;
        inverted.reserve(values.size());
        
        int errors = 0;
        
        for (size_t i = 0; i < values.size(); i++) {
            if (i % 4 == 0 && i / 4 < 5) {
                cout << "\n--- Bloc " << (i / 4) << " ---" << endl;
            }
            
            uint32_t y = values[i];
            uint32_t x = PolynomialInverter::hensel_lift_inverse(y);
            inverted.push_back(x);
            
            if (i / 4 < 5) {
                cout << "  [" << (i % 4) << "] y=0x" << hex << setw(8) << setfill('0') << y 
                     << " -> x=0x" << setw(8) << setfill('0') << x;
                
                uint32_t check = PolynomialInverter::poly(x);
                if (check == y) {
                    cout << " ✓" << endl;
                } else {
                    cout << " ❌ (f(x)=0x" << setw(8) << check << ")" << endl;
                    errors++;
                }
            }
        }
        cout << dec;
        
        if (errors > 0) {
            cerr << "\n⚠️  " << errors << " erreurs détectées!" << endl;
        }
        
        // Convertir en bytes
        vector<uint8_t> result_bytes;
        result_bytes.reserve(inverted.size() * 4);
        
        for (uint32_t val : inverted) {
            result_bytes.push_back(val & 0xFF);
            result_bytes.push_back((val >> 8) & 0xFF);
            result_bytes.push_back((val >> 16) & 0xFF);
            result_bytes.push_back((val >> 24) & 0xFF);
        }
        
        cout << "\n=== Résultat après inversion poly32 (premiers octets) ===" << endl;
        for (size_t i = 0; i < min(result_bytes.size(), size_t(64)); i++) {
            cout << hex << setw(2) << setfill('0') << static_cast<int>(result_bytes[i]) << " ";
            if ((i + 1) % 16 == 0) cout << endl;
        }
        cout << dec << endl;
        
        // Sauvegarder
        if (!output_filename.empty()) {
            ofstream outfile(output_filename, ios::binary);
            if (outfile.is_open()) {
                outfile.write(reinterpret_cast<const char*>(result_bytes.data()), result_bytes.size());
                outfile.close();
                cout << "\n✓ Résultat sauvegardé dans: " << output_filename << endl;
            } else {
                cerr << "❌ Erreur: Impossible d'écrire dans " << output_filename << endl;
                return false;
            }
        }
        
        return errors == 0;
    }
};

int main(int argc, char* argv[]) {
    cout << "🔓 Inverseur de Polynôme AES (Auto-détection format)" << endl;
    cout << "====================================================" << endl;
    
    if (argc < 2 || argc > 3) {
        cerr << "Usage: " << argv[0] << " <fichier_entrée> [fichier_sortie]" << endl;
        cerr << "Formats acceptés:" << endl;
        cerr << "  - Binaire brut (.bin)" << endl;
        cerr << "  - Hexadécimal texte (.txt avec hex)" << endl;
        cerr << "\nExemple: " << argv[0] << " encrypted.txt step1_output.bin" << endl;
        return 1;
    }
    
    string input_file = argv[1];
    string output_file = (argc == 3) ? argv[2] : "step1_output.bin";
    
    FileProcessor processor(input_file, output_file);
    
    if (!processor.readFile()) {
        return 1;
    }
    
    if (!processor.processAndInvert()) {
        cerr << "\n⚠️  Le traitement a échoué ou contient des erreurs." << endl;
        return 1;
    }
    
    cout << "\n✅ Étape 1 terminée avec succès!" << endl;
    cout << "Fichier de sortie: " << output_file << endl;
    cout << "\nProchaine étape: Extraire la matrice avec matrix_extractor" << endl;
    
    return 0;
}