#include <iostream>
#include <fstream>
#include <vector>
#include <string>
#include <cctype>

/**
 * Carga un fichero binario completo en un vector de bytes.
 */
std::vector<unsigned char> leerBinario(const std::string& ruta) {
    std::ifstream archivo(ruta, std::ios::binary);
    if (!archivo.is_open()) {
        return {};
    }
    return std::vector<unsigned char>(
        std::istreambuf_iterator<char>(archivo),
        std::istreambuf_iterator<char>()
    );
}

/**
 * Aplica descifrado XOR ciclico sobre los datos usando la clave proporcionada.
 */
std::string descifrarXOR(const std::vector<unsigned char>& datos, const std::string& clave) {
    std::string resultado;
    resultado.reserve(datos.size());

    for (size_t i = 0; i < datos.size(); ++i) {
        unsigned char descifrado = datos[i] ^ static_cast<unsigned char>(clave[i % clave.size()]);
        resultado.push_back(static_cast<char>(descifrado));
    }
    return resultado;
}

/**
 * Comprueba que el texto resultante este compuesto mayoritariamente por caracteres ASCII legibles.
 */
bool esTextoLegible(const std::string& texto) {
    if (texto.empty()) return false;
    size_t imprimibles = 0;
    for (unsigned char c : texto) {
        if ((c >= 32 && c <= 126) || c == '\n' || c == '\r' || c == '\t') {
            ++imprimibles;
        }
    }
    return (static_cast<double>(imprimibles) / texto.size()) > 0.95;
}

/**
 * Extrae el token con formato FASE3-XXXXXX del mensaje descifrado.
 */
std::string extraerCodigoFase3(const std::string& texto) {
    const std::string prefijo = "FASE3-";
    size_t pos = texto.find(prefijo);
    if (pos == std::string::npos) return "";

    size_t fin = pos + prefijo.size();
    while (fin < texto.size() && std::isalnum(static_cast<unsigned char>(texto[fin]))) {
        ++fin;
    }
    return texto.substr(pos, fin - pos);
}

int main() {
    const std::string rutaBinario = "fase2.bin";
    const std::string rutaDiccionario = "diccionario_fase2.txt";

    // 1. Leer el fichero binario cifrado
    std::vector<unsigned char> datosCifrados = leerBinario(rutaBinario);
    if (datosCifrados.empty()) {
        std::cerr << "Error: No se pudo abrir o esta vacio " << rutaBinario << "\n";
        return 1;
    }

    // 2. Abrir el diccionario de claves candidatas
    std::ifstream diccionario(rutaDiccionario);
    if (!diccionario.is_open()) {
        std::cerr << "Error: No se pudo abrir " << rutaDiccionario << "\n";
        return 1;
    }

    std::string palabra;
    bool encontrada = false;

    // 3. Fuerza bruta sobre el diccionario mediante XOR ciclico
    while (std::getline(diccionario, palabra)) {
        // Eliminar posible '\r' (CRLF de Windows) o espacios finales
        while (!palabra.empty() && (palabra.back() == '\r' || palabra.back() == ' ')) {
            palabra.pop_back();
        }
        if (palabra.empty()) continue;

        std::string candidato = descifrarXOR(datosCifrados, palabra);
        std::string codigo = extraerCodigoFase3(candidato);

        if (!codigo.empty() && esTextoLegible(candidato)) {
            std::cout << "=== RESULTADO DESCIFRADO FASE 2 ===\n";
            std::cout << "Clave XOR encontrada : " << palabra << "\n";
            std::cout << "Codigo descubierto   : " << codigo << "\n";
            std::cout << "------------------------------------\n";
            std::cout << "Mensaje descifrado completo:\n\n" << candidato << "\n";
            encontrada = true;
            break;
        }
    }

    if (!encontrada) {
        std::cerr << "No se encontro ninguna clave valida en el diccionario.\n";
        return 1;
    }

    return 0;
}