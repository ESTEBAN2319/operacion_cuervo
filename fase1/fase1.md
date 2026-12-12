# Fase 1: El rastro en los registros

## 1. Descripción del problema

Durante la noche un atacante logró entrar a un servidor de la empresa. La única evidencia disponible es el registro de autenticación `fase1.log`: cientos de líneas donde se mezclan inicios de sesión legítimos, ruido (`CRON`), líneas corruptas y el rastro de un ataque por fuerza bruta.

El objetivo del programa es leer ese archivo línea a línea (`std::ifstream`) y obtener:

- la **IP del atacante** (muchos `Failed password` y, después, un `Accepted password`);
- la **hora exacta** de la intrusión (`HH:MM`);
- el **usuario comprometido**.

El archivo `fase1.log` se descarga de la web de la asignatura y se coloca junto a `main.cpp`. No forma parte del repositorio.

## 2. ¿Qué buscábamos y por qué?

El enunciado descarta dos trampas: accesos normales y direcciones que fallan pero nunca entran. El atacante es quien **combina ambas cosas**. En nuestro log aparecen exactamente esos tres perfiles:

| Tipo | Evidencia en `fase1.log` | Conclusión |
| --- | --- | --- |
| Acceso legítimo | `Accepted password for nalvarez from 67.3.66.32` sin fallos previos de esa IP | Usuario de la empresa |
| Fuerza bruta fallida | `150.17.139.213` con `Failed password` para `test` y `root`; nunca hay `Accepted` | No entra |
| Atacante | `111.248.214.193` con cientos de `Failed password for administrator` y luego un `Accepted` | Fallos masivos y un éxito |

Por eso no basta con contar fallos ni con listar logins correctos: hay que **cruzar** ambos conjuntos. `std::map<std::string, int>` asocia cada IP con su contador de fallos (consulta por clave). `std::vector` guarda los `Accepted` para recorrerlos y quedarnos con la IP que, teniendo fallos, acumula el máximo.

Líneas reales del registro:

```
Nov 03 03:23:36 server sshd[2810]: Failed password for administrator from 111.248.214.193 port 50478 ssh2
Nov 03 03:35:59 server sshd[2811]: Accepted password for administrator from 111.248.214.193 port 5393 ssh2
o+Mo:~yG3oh/4`Zy4NRz"{83_`4]^^WxJ8NEeXK27_XqK3U
Nov 03 06:44:36 server CRON[2829]: session opened for user root
```

Las dos primeras son el ataque: coinciden con el regex de `sshd` + `Failed`/`Accepted`. La tercera es ruido corrupto y la cuarta es `CRON`: ninguna encaja en el patrón y se descartan.

El formato syslog (`Nov 03 03:35:59`) se captura con un `std::regex` compilado una vez: el grupo 1 es `HH:MM`, el 2 `Failed|Accepted`, el 3 el usuario y el 4 la IP. Por eso el informe reporta `03:35` sin depender de `substr(7, 5)`.

## 3. Resultados

| Campo | Valor |
| --- | --- |
| IP del atacante | `111.248.214.193` |
| Intentos fallidos | `379` |
| Hora de la intrusión | `03:35` (línea `Accepted` a las `03:35:59`) |
| Usuario comprometido | `administrator` |
| Líneas de ruido o corruptas filtradas | `23` |

**Actividad justo después del acceso.** El `auth.log` solo deja constancia del login SSH correcto. No hay `session opened` para `administrator`, ni `sudo`, ni transferencia de archivos. No se puede afirmar, con este registro, que el atacante dejó `fase2.bin`: ese artefacto pertenece al contexto de la Fase 2, no a una línea de la Fase 1.

Texto equivalente:

```
IP del atacante       : 111.248.214.193
Intentos fallidos     : 379
Hora de la intrusion  : 03:35
Usuario comprometido  : administrator
Lineas corruptas/ruido filtradas: 23
```

## 4. Implementación

Requisitos cubiertos: C++ estándar, `ifstream`, análisis con `std::regex`, contenedor STL (`map` y `vector`), `Makefile`, informe por consola.

Compilación y ejecución (el binario busca `fase1.log` en el directorio actual):

```
cd fase1
make
./analizar_log
```

En Windows, si `make` no está en el PATH:

```
g++ -std=c++17 -Wall -Wextra -O2 -o analizar_log.exe main.cpp
.\analizar_log.exe
```

### 4.1. Por qué `std::map` y no un `vector` para los fallos

Un `vector` de pares `(IP, contador)` obligaría a recorrer toda la lista en cada fallo para saber si esa IP ya existía. Un `map` indexa por la propia IP: al ver un `Failed password`, `intentosFallidos[ip]++` crea o incrementa el contador en una sola operación. Esa es la razón de diseño; no se eligió por “ser más rápido en general”.

### 4.2. Flujo

```mermaid
flowchart TD
  A[Leer línea] --> B{Coincide reAuth?}
  B -->|No| C{Corta o sin sshd?}
  C -->|Sí| D[Ruido o corrupta]
  C -->|No| E[Ignorar]
  B -->|Sí| F[Grupos: hora, Failed/Accepted, usuario, IP]
  F --> G{Failed?}
  G -->|Sí| H[map: IP += 1]
  G -->|No| I[vector: IP, usuario, hora]
  D --> J[Siguiente línea]
  E --> J
  H --> J
  I --> J
  J --> K[Cruzar Accepted con el map]
  K --> L[IP con más fallos y un éxito]
```

## 5. Código fuente comentado

El programa completo está en `fase1/main.cpp`. A continuación se comentan los bloques que importan para defender el trabajo.

**Lectura del archivo y estructuras.** Si el log no está al lado del ejecutable, el programa termina con error. El `map` cuenta fallos; el `vector` guarda logins correctos para el cruce posterior.

```cpp
std::ifstream archivo("fase1.log");
if (!archivo.is_open()) {
    std::cerr << "Error: No se pudo abrir el fichero fase1.log" << std::endl;
    return 1;
}

std::map<std::string, int> intentosFallidos;
std::vector<AccesoExitoso> accesosAceptados;
```

**Filtro y extracción con** `std::regex`**.** El patrón se compila una vez, fuera del `while`. Si la línea no encaja (CRON, basura, truncada), se descarta; las cortas o sin `sshd` suman al contador de ruido. Los grupos 1–4 son hora, tipo, usuario e IP.

```cpp
const std::regex reAuth(
    R"(\w{3}\s+\d{1,2}\s+(\d{2}:\d{2}):\d{2}\s+\S+\s+sshd\[\d+\]:\s+(Failed|Accepted) password for (.+?) from ([\d.]+) port \d+)"
);

std::smatch m;
if (!std::regex_search(linea, m, reAuth)) {
    if (linea.length() < 30 || linea.find("sshd") == std::string::npos) {
        lineasCorruptas++;
    }
    continue;
}

const std::string hora = m[1];      // "03:35"
const bool esFallo = (m[2] == "Failed");
const std::string usuario = m[3];
const std::string ip = m[4];
```

**Cruce.** Recorremos los accesos aceptados. Si esa IP tiene fallos en el `map`, comparamos el contador. Nos quedamos con el máximo: en este log, `111.248.214.193` con 379 fallos.

```cpp
for (const auto& acceso : accesosAceptados) {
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
```

Con esto se descartan los logins a 0 fallos (`nalvarez`, `mgarcia`, etc.) y la IP `150.17.139.213`, que solo aparece en `Failed password`.
