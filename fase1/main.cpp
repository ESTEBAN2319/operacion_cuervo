#include <iostream>
#include <fstream>
#include <string>
#include <map>
#include <vector>
#include <regex>

// Estructura para almacenar los datos de un acceso exitoso
struct AccesoExitoso {
    std::string ip;
    std::string usuario;
    std::string hora; // Formato HH:MM
};

int main() {
    std::ifstream archivo("fase1.log");
    if (!archivo.is_open()) {
        std::cerr << "Error: No se pudo abrir el fichero fase1.log" << std::endl;
        return 1;
    }

    // Mapa para contar intentos fallidos por cada IP: clave = IP, valor = contador
    std::map<std::string, int> intentosFallidos;
    // Vector para guardar todos los accesos aceptados y cruzarlos despues
    std::vector<AccesoExitoso> accesosAceptados;

    std::string linea;
    int lineasCorruptas = 0;

    // Patron compilado una sola vez (fuera del bucle). Grupos:
    // 1 = HH:MM, 2 = Failed|Accepted, 3 = usuario, 4 = IP
    const std::regex reAuth(
        R"(\w{3}\s+\d{1,2}\s+(\d{2}:\d{2}):\d{2}\s+\S+\s+sshd\[\d+\]:\s+(Failed|Accepted) password for (.+?) from ([\d.]+) port \d+)"
    );

    while (std::getline(archivo, linea)) {
        std::smatch m;
        if (!std::regex_search(linea, m, reAuth)) {
            // Ruido CRON, lineas truncadas o basura: no encajan en el patron sshd
            if (linea.length() < 30 || linea.find("sshd") == std::string::npos) {
                lineasCorruptas++;
            }
            continue;
        }

        const std::string hora = m[1];
        const bool esFallo = (m[2] == "Failed");
        const std::string usuario = m[3];
        const std::string ip = m[4];

        if (esFallo) {
            intentosFallidos[ip]++;
        } else {
            accesosAceptados.push_back({ip, usuario, hora});
        }
    }

    archivo.close();

    // 5. Identificar al atacante: quien combina muchos fallos y logra entrar
    std::string ipAtacante = "";
    std::string usuarioComprometido = "";
    std::string horaIntrusion = "";
    int maxFallos = 0;

    for (const auto& acceso : accesosAceptados) {
        // Comprobamos si esta IP tuvo intentos fallidos previos
        if (intentosFallidos.count(acceso.ip) > 0) {
            int fallos = intentosFallidos[acceso.ip];
            if (fallos > maxFallos) {
                maxFallos = fallos;
                ipAtacante = acceso.ip;
                usuarioComprometido = acceso.usuario;
                horaIntrusion = acceso.hora;
            }
        }
    }

    // 6. Informe final por consola
    std::cout << "==========================================" << std::endl;
    std::cout << "   INFORME DE INTRUSION - FASE 1" << std::endl;
    std::cout << "==========================================" << std::endl;
    if (!ipAtacante.empty()) {
        std::cout << "IP del atacante       : " << ipAtacante << std::endl;
        std::cout << "Intentos fallidos     : " << maxFallos << std::endl;
        std::cout << "Hora de la intrusion  : " << horaIntrusion << std::endl;
        std::cout << "Usuario comprometido  : " << usuarioComprometido << std::endl;
    } else {
        std::cout << "No se detecto ninguna intrusion confirmada." << std::endl;
    }
    std::cout << "------------------------------------------" << std::endl;
    std::cout << "Lineas corruptas/ruido filtradas: " << lineasCorruptas << std::endl;
    std::cout << "==========================================" << std::endl;

    return 0;
}