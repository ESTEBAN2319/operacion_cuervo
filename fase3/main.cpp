#include <iostream>
#include <fstream>
#include <sstream>
#include <iomanip>
#include <vector>
#include <string>
#include <array>
#include <cstdint>

struct RegistroUsuario {
    std::string usuario;
    std::string salt;
    std::string hashObjetivo;
};

/**
 * Implementacion estandar de SHA-256 en C++17 (sin dependencias externas).
 */
class SHA256 {
public:
    static std::string calcular(const std::string& entrada) {
        uint32_t estado[8] = {
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
            0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
        };

        std::vector<uint8_t> datos(entrada.begin(), entrada.end());
        uint64_t longitudBits = static_cast<uint64_t>(datos.size()) * 8;

        datos.push_back(0x80);
        while ((datos.size() % 64) != 56) {
            datos.push_back(0x00);
        }

        for (int i = 7; i >= 0; --i) {
            datos.push_back(static_cast<uint8_t>((longitudBits >> (i * 8)) & 0xFF));
        }

        for (size_t offset = 0; offset < datos.size(); offset += 64) {
            uint32_t w[64];
            for (int i = 0; i < 16; ++i) {
                w[i] = (static_cast<uint32_t>(datos[offset + i * 4]) << 24) |
                       (static_cast<uint32_t>(datos[offset + i * 4 + 1]) << 16) |
                       (static_cast<uint32_t>(datos[offset + i * 4 + 2]) << 8) |
                       (static_cast<uint32_t>(datos[offset + i * 4 + 3]));
            }
            for (int i = 16; i < 64; ++i) {
                uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
                uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
                w[i] = w[i - 16] + s0 + w[i - 7] + s1;
            }

            uint32_t a = estado[0], b = estado[1], c = estado[2], d = estado[3];
            uint32_t e = estado[4], f = estado[5], g = estado[6], h = estado[7];

            for (int i = 0; i < 64; ++i) {
                uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
                uint32_t ch = (e & f) ^ ((~e) & g);
                uint32_t temp1 = h + S1 + ch + K[i] + w[i];
                uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
                uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
                uint32_t temp2 = S0 + maj;

                h = g;
                g = f;
                f = e;
                e = d + temp1;
                d = c;
                c = b;
                b = a;
                a = temp1 + temp2;
            }

            estado[0] += a; estado[1] += b; estado[2] += c; estado[3] += d;
            estado[4] += e; estado[5] += f; estado[6] += g; estado[7] += h;
        }

        std::ostringstream oss;
        oss << std::hex << std::setfill('0');
        for (int i = 0; i < 8; ++i) {
            oss << std::setw(8) << estado[i];
        }
        return oss.str();
    }

private:
    static uint32_t rotr(uint32_t x, uint32_t n) {
        return (x >> n) | (x << (32 - n));
    }

    static constexpr std::array<uint32_t, 64> K = {
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
    };
};

void limpiarLinea(std::string& linea) {
    while (!linea.empty() && (linea.back() == '\r' || linea.back() == '\n' ||
                              linea.back() == ' '  || linea.back() == '\t')) {
        linea.pop_back();
    }
}

int main() {
    std::ifstream archivoDump("fase3.dump");
    if (!archivoDump.is_open()) {
        std::cerr << "Error: No se pudo abrir el fichero fase3.dump" << std::endl;
        return 1;
    }

    std::vector<RegistroUsuario> registros;
    std::string linea;
    while (std::getline(archivoDump, linea)) {
        limpiarLinea(linea);
        if (linea.empty()) continue;

        size_t pos1 = linea.find(':');
        size_t pos2 = linea.find(':', pos1 + 1);
        if (pos1 != std::string::npos && pos2 != std::string::npos) {
            RegistroUsuario reg;
            reg.usuario = linea.substr(0, pos1);
            reg.salt = linea.substr(pos1 + 1, pos2 - pos1 - 1);
            reg.hashObjetivo = linea.substr(pos2 + 1);
            registros.push_back(reg);
        }
    }
    archivoDump.close();

    std::ifstream archivoPass("passwords_fase3.txt");
    if (!archivoPass.is_open()) {
        std::cerr << "Error: No se pudo abrir el fichero passwords_fase3.txt" << std::endl;
        return 1;
    }

    std::vector<std::string> diccionario;
    while (std::getline(archivoPass, linea)) {
        limpiarLinea(linea);
        if (!linea.empty()) {
            diccionario.push_back(linea);
        }
    }
    archivoPass.close();

    std::cout << "=== AUDITORIA DE CREDENCIALES FASE 3 ===" << std::endl;
    std::cout << "Usuarios analizados : " << registros.size() << std::endl;
    std::cout << "Claves en diccionario: " << diccionario.size() << std::endl;
    std::cout << "----------------------------------------" << std::endl;

    std::string usuarioBackdoor;
    std::string passwordBackdoor;
    std::string formatoHashEncontrado;
    int cuentasVulnerables = 0;

    for (const auto& reg : registros) {
        bool esBackdoor = (reg.usuario.find("redcrow") != std::string::npos ||
                           reg.usuario.find("crow") != std::string::npos ||
                           reg.usuario.find("bk") != std::string::npos);

        for (const auto& pass : diccionario) {
            // Probamos tanto salt + password como password + salt
            std::string hashSaltPrimero = SHA256::calcular(reg.salt + pass);
            std::string hashPassPrimero = SHA256::calcular(pass + reg.salt);

            if (hashSaltPrimero == reg.hashObjetivo || hashPassPrimero == reg.hashObjetivo) {
                cuentasVulnerables++;
                std::string formato = (hashSaltPrimero == reg.hashObjetivo)
                                      ? "SHA256(salt + password)"
                                      : "SHA256(password + salt)";

                std::cout << "[CRACKEADA] Usuario: " << std::left << std::setw(12) << reg.usuario
                          << " | Salt: " << reg.salt
                          << " | Password: " << pass
                          << " (" << formato << ")";

                if (esBackdoor) {
                    std::cout << "  <-- CUENTA BACKDOOR DEL ATACANTE";
                    usuarioBackdoor = reg.usuario;
                    passwordBackdoor = pass;
                    formatoHashEncontrado = formato;
                }
                std::cout << std::endl;
                break;
            }
        }
    }

    std::cout << "----------------------------------------" << std::endl;
    std::cout << "Total cuentas vulnerables : " << cuentasVulnerables << " / " << registros.size() << std::endl;

    if (!usuarioBackdoor.empty()) {
        std::cout << "\n=== RESULTADO FINAL FASE 3 ===" << std::endl;
        std::cout << "Usuario backdoor          : " << usuarioBackdoor << std::endl;
        std::cout << "Contrasena de esa cuenta  : " << passwordBackdoor << std::endl;
        std::cout << "Esquema criptografico     : " << formatoHashEncontrado << std::endl;
    } else {
        std::cout << "\nNo se encontro coincidencia para la cuenta backdoor." << std::endl;
    }

    return 0;
}