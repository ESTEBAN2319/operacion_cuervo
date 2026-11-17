#include <iostream>
#include <fstream>
#include <string>
#include <map>
#include <vector>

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

    while (std::getline(archivo, linea)) {
        // 1. Filtrar ruido y lineas corruptas/truncadas
        // Una linea valida de sshd debe tener al menos la hora al inicio y "sshd" + "password for "
        if (linea.length() < 30 || linea.find("sshd") == std::string::npos) {
            lineasCorruptas++;
            continue;
        }

        bool esFallo = (linea.find("Failed password for ") != std::string::npos);
        bool esExito = (linea.find("Accepted password for ") != std::string::npos);

        if (!esFallo && !esExito) {
            continue; // Ignoramos otras lineas validas de sshd si las hubiera
        }

        // 2. Extraer la hora en formato HH:MM
        // Formato inicio: "Nov 03 03:35:59 ..." -> HH:MM esta en la posicion 7 con longitud 5
        std::string hora = linea.substr(7, 5);

        // 3. Extraer usuario e IP usando find y substr
        std::string marcadorUsuario = esFallo ? "Failed password for " : "Accepted password for ";
        size_t posInicioUser = linea.find(marcadorUsuario);
        size_t posFrom = linea.find(" from ", posInicioUser);
        size_t posPort = linea.find(" port ", posFrom);

        // Si falta alguno de estos marcadores, la linea esta truncada/corrupta
        if (posInicioUser == std::string::npos || posFrom == std::string::npos || posPort == std::string::npos) {
            lineasCorruptas++;
            continue;
        }

        posInicioUser += marcadorUsuario.length();
        std::string usuario = linea.substr(posInicioUser, posFrom - posInicioUser);

        size_t posInicioIP = posFrom + 6; // Longitud de " from " es 6
        std::string ip = linea.substr(posInicioIP, posPort - posInicioIP);

        // 4. Registrar en los contenedores STL correspondientes
        if (esFallo) {
            intentosFallidos[ip]++;
        } else if (esExito) {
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