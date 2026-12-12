# Fase 3: Desenmascarar al atacante

## 1. Descripción del problema

En la nota de la Fase 2, `RedCrow` afirma que se llevó la tabla de usuarios del servidor. Ese volcado es `fase3.dump`: 20 líneas con el formato `usuario:salt:hash`, donde el hash es SHA-256 de `salt + contraseña`. Junto al volcado viene una lista de contraseñas comunes (`passwords_fase3.txt`, 218 entradas), del mismo tipo que usan los crackers reales.

El objetivo del programa es leer ambos archivos (`std::ifstream`), recuperar las contraseñas y señalar la cuenta que el atacante dejó como puerta trasera. Esa cuenta lleva su firma. Hay que obtener:

- la **tabla de usuarios y contraseñas** recuperadas;
- el **usuario de la cuenta backdoor**;
- la **contraseña** de esa cuenta, que es lo que se envía a la web.

Los archivos `fase3.dump` y `passwords_fase3.txt` se descargan de la web de la asignatura y se colocan junto a `main.cpp`, dentro de `fase3/`. No forman parte del repositorio.

## 2. ¿Qué buscábamos y por qué?

Una función hash (aquí SHA-256) convierte una entrada en una huella de 256 bits. Es unidireccional: del hash no se recupera la contraseña. Por eso el ataque no “rompe” SHA-256; prueba candidatas del diccionario, calcula el hash y compara con el valor guardado. Si coinciden, esa es la contraseña.

El **salt** es un valor aleatorio distinto por cuenta (en este volcado, 8 hexadecimales). Se concatena con la contraseña **antes** de hashear: `SHA-256(salt + password)`. Sin salt, dos usuarios con `123456` tendrían el mismo hash y ese hash aparecería en tablas rainbow o en webs de consulta (CrackStation y similares). Con salt único, el hash de `quintero` no sirve para `jimenez` aunque usaran la misma palabra, y no está precalculado en esas webs.

El volcado se parsea con `std::regex`, igual que el log de la Fase 1: una línea `usuario:salt:hash`. Ejemplo real:

```
redcrow_bk:9728e7fd:2dc8651b9ee242d4352326e21f21e4793b8cdc4ba887be9ca6b117d471895f83
quintero:4eba866e:9d51b8f9e95d75bd9f08970f48e8eca7fb4566b368931b9d1a4d0cf8eff63ac5
```

La cuenta del atacante no se reconoce por tener un hash especial. Se reconoce porque el usuario lleva el alias de la Fase 2 (`RedCrow` → `redcrow_bk`). El resto son cuentas de la empresa; sus contraseñas importan para medir el daño, no para cerrar el caso.

El programa recorre las 20 cuentas y, por cada una, las 218 palabras. Calcula `SHA-256(salt + password)` y también `SHA-256(password + salt)` por si el orden estuviera invertido. En este volcado **todas** coinciden con `salt + password`, que es el esquema del enunciado.

## 3. Resultados

| Campo | Valor |
| --- | --- |
| Cuentas en el volcado | `20` |
| Palabras en el diccionario | `218` |
| Cuentas recuperadas | `20 / 20` |
| Usuario backdoor | `redcrow_bk` |
| Contraseña de esa cuenta | `amanda` |
| Esquema | `SHA-256(salt + password)` |

**Tabla de contraseñas recuperadas.** La fila del atacante va marcada.

| Usuario | Salt | Contraseña | Backdoor |
| --- | --- | --- | --- |
| `quintero` | `4eba866e` | `Password1` | |
| `jimenez` | `13acdab6` | `abc123` | |
| `iglesias` | `e9971d8f` | `tigger` | |
| `serrano` | `77a818af` | `primavera1` | |
| `vega` | `20786e3e` | `amazon` | |
| `soler` | `458d968c` | `111111` | |
| `moya` | `2c183896` | `almendras` | |
| `beltran` | `04610762` | `sevilla123` | |
| `mtorres` | `7400d4d4` | `contrasena1` | |
| `vidal` | `b2f7b408` | `espinaca1` | |
| `reyes` | `4f06a6c5` | `tortilla1` | |
| `ndiaz` | `e9aa9903` | `pokemon` | |
| `redcrow_bk` | `9728e7fd` | `amanda` | Sí |
| `herrera` | `2b95a477` | `cerveza12` | |
| `canovas` | `dd8866d2` | `telegram` | |
| `campos22` | `3c6b8b24` | `holamundo` | |
| `truiz` | `b0150f5a` | `sevilla123` | |
| `salas` | `4e6f93d8` | `pepper` | |
| `pardo` | `5e1f920b` | `snapchat` | |
| `esteban` | `86221815` | `chicken` | |

Dos empleados (`beltran` y `truiz`) comparten `sevilla123`. El salt distinto hace que sus hashes no se parezcan; el diccionario las recupera por separado. Eso ilustra para qué sirve el salt: no evita un ataque de diccionario local, evita reutilizar un hash entre cuentas o buscarlo en una web.

Salida exacta por consola (resumen final):

```
=== RESULTADO FINAL FASE 3 ===
Usuario backdoor          : redcrow_bk
Contrasena de esa cuenta  : amanda
Esquema criptografico     : SHA256(salt + password)
```

## 4. Implementación

Requisitos cubiertos: C++ estándar, parseo del volcado con `std::regex` (`usuario:salt:hash`), lectura con `ifstream`, ataque de diccionario sobre las 20 cuentas, identificación del backdoor con otro regex (`redcrow|_bk`), `Makefile`, informe por consola con la tabla y la cuenta del atacante.

Compilación y ejecución (el binario busca `fase3.dump` y `passwords_fase3.txt` en el directorio actual):

```
cd fase3
make -f Makefile.txt
./desenmascarar_atacante
```

En Windows, si `make` no está en el PATH:

```
g++ -std=c++17 -Wall -Wextra -O2 -o desenmascarar_atacante.exe main.cpp
.\desenmascarar_atacante.exe
```

El fichero de compilación se llama `Makefile.txt` (no `Makefile`); por eso, si hay `make`, hace falta `-f Makefile.txt`.

### 4.1. Por qué el salt impide crackear el hash en una web

Una web de hashes guarda, como mucho, SHA-256 de palabras sueltas (`amanda`, `123456`, …). El valor `2dc8651b9ee242d4352326e21f21e4793b8cdc4ba887be9ca6b117d471895f83` es SHA-256 de `9728e7fd` concatenado con `amanda`. Esa cadena no está en esas tablas. Hay que conocer el salt **y** probar el diccionario en local, que es lo que hace el programa.

### 4.2. Flujo

```mermaid
flowchart TD
  A[Leer fase3.dump] --> B["regex usuario:salt:hash"]
  B --> C[Leer passwords_fase3.txt]
  C --> D[Por cada cuenta y cada palabra]
  D --> E["SHA-256(salt + password)"]
  E --> F{Coincide con el hash?}
  F -->|Sí| G[Anotar contraseña]
  F -->|No| H[Siguiente palabra]
  G --> I{regex redcrow o _bk?}
  I -->|Sí| J[Marcar backdoor]
  I -->|No| K[Siguiente cuenta]
  H --> D
```

## 5. Código fuente comentado

El programa completo está en `fase3/main.cpp`. A continuación se comentan los bloques que importan para defender el trabajo.

**Parseo del volcado.** Un `std::regex` ancla la línea a `usuario:salt:hash`. Los tres grupos van al `vector` de registros. El patrón se compila una vez. Se recorta `\r` por si el dump viene en CRLF.

```cpp
const std::regex reDump(R"(^([^:]+):([^:]+):([0-9a-fA-F]+)$)");
std::smatch m;
if (std::regex_match(linea, m, reDump)) {
    RegistroUsuario reg;
    reg.usuario = m[1];
    reg.salt = m[2];
    reg.hashObjetivo = m[3];
    registros.push_back(reg);
}
```

**Ataque de diccionario.** Por cada cuenta se prueba cada palabra. El enunciado fija `SHA-256(salt + password)`; el programa calcula también el orden inverso y se queda con el que coincida. En este volcado gana siempre `salt + password`.

```cpp
for (const auto& pass : diccionario) {
    std::string hashSaltPrimero = SHA256::calcular(reg.salt + pass);
    std::string hashPassPrimero = SHA256::calcular(pass + reg.salt);

    if (hashSaltPrimero == reg.hashObjetivo || hashPassPrimero == reg.hashObjetivo) {
        cuentasVulnerables++;
        std::string formato = (hashSaltPrimero == reg.hashObjetivo)
                              ? "SHA256(salt + password)"
                              : "SHA256(password + salt)";
        // ... imprimir usuario, salt y password ...
        break;
    }
}
```

**Cuenta backdoor.** No se busca un hash “especial”. Un segundo regex (`redcrow|_bk`, sin distinguir mayúsculas) localiza el alias de la Fase 2. En este dump solo `redcrow_bk` cumple.

```cpp
const std::regex reBackdoor(R"(redcrow|_bk)", std::regex_constants::icase);
bool esBackdoor = std::regex_search(reg.usuario, reBackdoor);
if (esBackdoor) {
    usuarioBackdoor = reg.usuario;
    passwordBackdoor = pass;
}
```

Con eso el programa recorre las 20 cuentas solo, recupera las 20 contraseñas y señala `redcrow_bk` / `amanda` como la puerta trasera.
