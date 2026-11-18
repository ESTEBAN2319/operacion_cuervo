# Fase 1: El rastro en los registros

## 1. Descripcion del problema

Durante la noche un atacante logro entrar a un servidor de la empresa. La unica evidencia disponible es el registro de autenticacion `fase1.log`: cientos de lineas donde se mezclan inicios de sesion legitimos, ruido (`CRON`), lineas corruptas y el rastro de un ataque por fuerza bruta.

El objetivo del programa es leer ese archivo linea a linea (`std::ifstream`) y obtener:

- la **IP del atacante** (muchos `Failed password` y, despues, un `Accepted password`);
- la **hora exacta** de la intrusion (`HH:MM`);
- el **usuario comprometido**.

El archivo `fase1.log` se descarga de la web de la asignatura y se coloca junto a `main.cpp`. No forma parte del repositorio.

## 2. ¿Que buscabamos y por qué?

El enunciado descarta dos trampas: accesos normales y direcciones que fallan pero nunca entran. El atacante es quien **combina ambas cosas**. En nuestro log aparecen exactamente esos tres perfiles:

| Tipo | Evidencia en `fase1.log` | Conclusion |
| --- | --- | --- |
| Acceso legitimo | `Accepted password for nalvarez from 67.3.66.32` sin fallos previos de esa IP | Usuario de la empresa |
| Fuerza bruta fallida | `150.17.139.213` con `Failed password` para `test` y `root`; nunca hay `Accepted` | No entra |
| Atacante | `111.248.214.193` con cientos de `Failed password for administrator` y luego un `Accepted` | Fallos masivos y un exito |

Por eso no basta con contar fallos ni con listar logins correctos: hay que **cruzar** ambos conjuntos. `std::map<std::string, int>` asocia cada IP con su contador de fallos (consulta por clave). `std::vector` guarda los `Accepted` para recorrerlos y quedarnos con la IP que, teniendo fallos, acumula el maximo.

Lineas reales del registro:

```
Nov 03 03:23:36 server sshd[2810]: Failed password for administrator from 111.248.214.193 port 50478 ssh2
Nov 03 03:35:59 server sshd[2811]: Accepted password for administrator from 111.248.214.193 port 5393 ssh2
o+Mo:~yG3oh/4`Zy4NRz"{83_`4]^^WxJ8NEeXK27_XqK3U
Nov 03 06:44:36 server CRON[2829]: session opened for user root
```

Las dos primeras son el ataque. La tercera es ruido corrupto. La cuarta es `CRON`: se descarta porque no contiene `sshd`.

El formato syslog del inicio de linea (`Nov 03 03:35:59`) coloca `HH:MM` en la posicion 7, con longitud 5. Por eso el programa usa `linea.substr(7, 5)` y reporta `03:35`.

## 3. Resultados

| Campo | Valor |
| --- | --- |
| IP del atacante | `111.248.214.193` |
| Intentos fallidos | `379` |
| Hora de la intrusion | `03:35` (linea `Accepted` a las `03:35:59`) |
| Usuario comprometido | `administrator` |
| Lineas de ruido o corruptas filtradas | `23` |

**Actividad justo despues del acceso.** El `auth.log` solo deja constancia del login SSH correcto. No hay `session opened` para `administrator`, ni `sudo`, ni transferencia de archivos. No se puede afirmar, con este registro, que el atacante dejo `fase2.bin`: ese artefacto pertenece al contexto de la Fase 2, no a una linea de la Fase 1.

Texto equivalente:

```
IP del atacante       : 111.248.214.193
Intentos fallidos     : 379
Hora de la intrusion  : 03:35
Usuario comprometido  : administrator
Lineas corruptas/ruido filtradas: 23
```

## 4. Implementacion

Requisitos cubiertos: C++ estandar, `ifstream`, `find` / `substr`, contenedor STL (`map` y `vector`), `Makefile`, informe por consola.

Compilacion y ejecucion (el binario busca `fase1.log` en el directorio actual):

```
cd fase1
make
./analizar_log
```

En Windows, el ejecutable puede llamarse `analizar_log.exe`.

### 4.1. Por que `std::map` y no un `vector` para los fallos

Un `vector` de pares `(IP, contador)` obligaria a recorrer toda la lista en cada fallo para saber si esa IP ya existia. Un `map` indexa por la propia IP: al ver un `Failed password`, `intentosFallidos[ip]++` crea o incrementa el contador en una sola operacion. Esa es la razon de diseno; no se eligio por “ser mas rapido en general”.

### 4.2. Flujo

```mermaid
flowchart TD
  A[Leer linea] --> B{Longitud menor a 30 o sin sshd?}
  B -->|Si| C[Ruido o corrupta]
  B -->|No| D{Failed o Accepted?}
  D -->|Failed| E[map: IP += 1]
  D -->|Accepted| F[vector: IP, usuario, hora]
  D -->|Otra| G[Ignorar]
  E --> H[Siguiente linea]
  F --> H
  C --> H
  H --> I[Cruzar Accepted con el map]
  I --> J[IP con mas fallos y un exito]
```

## 5. Codigo fuente comentado

El programa completo esta en `fase1/main.cpp`. A continuacion se comentan los bloques que importan para defender el trabajo.

**Lectura del archivo y estructuras.** Si el log no esta al lado del ejecutable, el programa termina con error. El `map` cuenta fallos; el `vector` guarda logins correctos para el cruce posterior.

```cpp
std::ifstream archivo("fase1.log");
if (!archivo.is_open()) {
    std::cerr << "Error: No se pudo abrir el fichero fase1.log" << std::endl;
    return 1;
}

std::map<std::string, int> intentosFallidos;
std::vector<AccesoExitoso> accesosAceptados;
```

**Filtro de ruido.** Una linea valida de `sshd` es larga y contiene esa etiqueta. Asi se eliminan basura truncada y tareas `CRON`.

```cpp
if (linea.length() < 30 || linea.find("sshd") == std::string::npos) {
    lineasCorruptas++;
    continue;
}

bool esFallo = (linea.find("Failed password for ") != std::string::npos);
bool esExito = (linea.find("Accepted password for ") != std::string::npos);
if (!esFallo && !esExito) {
    continue;
}
```

**Extraccion con** `find` **y** `substr`**.** Entre `"Failed/Accepted password for "` y `" from "` esta el usuario; entre `" from "` y `" port "` esta la IP. Si falta un marcador, la linea esta truncada y se cuenta como corrupta.

```cpp
std::string hora = linea.substr(7, 5); // "Nov 03 03:35:59" -> "03:35"

std::string marcadorUsuario = esFallo ? "Failed password for "
                                      : "Accepted password for ";
size_t posInicioUser = linea.find(marcadorUsuario);
size_t posFrom = linea.find(" from ", posInicioUser);
size_t posPort = linea.find(" port ", posFrom);

if (posInicioUser == std::string::npos || posFrom == std::string::npos
    || posPort == std::string::npos) {
    lineasCorruptas++;
    continue;
}

posInicioUser += marcadorUsuario.length();
std::string usuario = linea.substr(posInicioUser, posFrom - posInicioUser);
std::string ip = linea.substr(posFrom + 6, posPort - (posFrom + 6));
```

**Cruce.** Recorremos los accesos aceptados. Si esa IP tiene fallos en el `map`, comparamos el contador. Nos quedamos con el maximo: en este log, `111.248.214.193` con 379 fallos.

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
