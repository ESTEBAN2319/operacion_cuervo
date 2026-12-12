# Fase 2: El fichero cifrado

## 1. Descripción del problema

Tras el acceso de la fase anterior, en el servidor aparece un fichero binario oculto (`fase2.bin`, 271 bytes). Esta cifrado con un **XOR ciclico** de palabra clave, el mismo visto en clase. La clave es texto plano y es una de las 539 entradas de `diccionario_fase2.txt`.

El objetivo del programa es leer el fichero byte a byte (`std::ifstream` en modo `std::ios::binary`), probar cada palabra del diccionario y quedarse con la unica que devuelve texto legible en espanol. De ese texto hay que extraer:

- la **clave XOR exacta**;
- el **codigo de seguimiento** (`FASE3-XXXXXX`) para desbloquear la fase siguiente;
- el **mensaje descifrado completo** dejado por `RedCrow`.

Los archivos `fase2.bin` y `diccionario_fase2.txt` se descargan de la web de la asignatura y se colocan junto a `main.cpp`, dentro de `fase2/`. No forman parte del repositorio.

## 2. ¿Que buscabamos y por qué?

El XOR de palabra clave mezcla cada byte del mensaje original `M` con el byte de la clave `K` que toca en ese momento. Cuando se acaba la clave, vuelve a empezar por el principio:

```
C[i] = M[i] XOR K[i % longitud(K)]
```

La operacion es simetrica: aplicar otra vez el mismo XOR con la misma clave deshace el cifrado (`A XOR B XOR B = A`). Cifrar y descifrar son, por tanto, el mismo bucle. Con la clave correcta se recupera el texto sin perdida. Con cualquier otra, el resultado no es el mensaje.

En este fichero el primer byte cifrado es `0x30`. La clave `concierto` empieza por `c` (`0x63`). `0x30 XOR 0x63` da `0x53`, que es la letra `S` de `Si estas leyendo...`. El byte 9 vuelve a usar `c`, porque el indice es `i % 9`.

El programa no recibe la clave por argumento. Recorre las 539 entradas del diccionario, descifra el fichero de 271 bytes con cada una y acepta un candidato solo cuando se cumplen las dos condiciones a la vez:

1. un `std::regex` `FASE3-[A-Za-z0-9]+` extrae el codigo;
2. mas del 95 % de los bytes son ASCII imprimible (`0x20`–`0x7E`) o un salto de linea, retorno de carro o tabulador.

Las dos condiciones se exigen a la vez. El umbral del 95 % deja pasar 394 palabras incorrectas cuyo resultado sigue siendo basura. La marca `FASE3-` aparece en una unica descifracion.

| Clave probada | ASCII imprimible | Contiene `FASE3-` | Decision |
| --- | --- | --- | --- |
| `concierto` | 100 % (`Si estas leyendo esto...`) | Si | Aceptada |
| `dia` | 98,9 % (`To/bspwn.kcvbn...`) | No | Descartada |
| Otras 393 entradas por encima del 95 % | Mas del 95 %, texto ilegible | No | Descartada |
| Resto del diccionario | 95 % o menos | No | Descartada por el filtro de legibilidad |

El mensaje recuperado esta en ASCII sin tildes (`estas`, `abrio`, `sabras`). Por eso el filtro de imprimibles encaja con este fichero: un texto en UTF-8 con acentos meteria bytes por encima de `0x7F` y podria rechazar la clave buena.

## 3. Resultados

| Campo | Valor |
| --- | --- |
| Clave XOR encontrada | `concierto` |
| Codigo descubierto | `FASE3-518869` |
| Autor identificado en la nota | `RedCrow` |
| Indicio sobre la siguiente fase | Exfiltracion de la tabla de usuarios del servidor |

**Que dice la nota.** El atacante afirma que se llevo la tabla de usuarios completa del servidor. Esa frase es la pista de la Fase 3: el trabajo siguiente parte de esas credenciales, no de otra linea de este fichero.

Salida exacta por consola:

```
=== RESULTADO DESCIFRADO FASE 2 ===
Clave XOR encontrada : concierto
Codigo descubierto   : FASE3-518869
------------------------------------
Mensaje descifrado completo:

Si estas leyendo esto es que has encontrado mi nota.
Fuiste tu quien me abrio la puerta sin darte cuenta.
Me he llevado la tabla de usuarios completa de tu servidor.
Cuando la encuentres, sabras que esto no ha terminado.
Codigo para seguir: FASE3-518869
Firmado: RedCrow
```

## 4. Implementacion

Requisitos cubiertos: C++ estandar, XOR de palabra clave implementado en el propio programa (sin librerias de cifrado), lectura del binario y del diccionario con `ifstream`, `std::regex` para el codigo `FASE3-XXXXXX`, prueba automatica de todas las palabras e informe por consola con la clave y el mensaje.

Compilacion y ejecucion (el binario busca `fase2.bin` y `diccionario_fase2.txt` en el directorio actual):

```
cd fase2
make
./descifrar_xor
```

En Windows, si `make` no esta en el PATH:

```
g++ -std=c++17 -Wall -Wextra -O2 -o descifrar_xor.exe main.cpp
.\descifrar_xor.exe
```

### 4.1. Por que el codigo `FASE3-` ademas del porcentaje

Un porcentaje alto de ASCII solo dice que casi todos los bytes estan en el rango imprimible. En este diccionario eso le ocurre a centenares de claves, porque al mezclar texto en espanol con otra palabra en espanol muchos bytes caen otra vez en letras y simbolos. La condicion que identifica el mensaje es la marca que el propio atacante dejo dentro: `FASE3-` seguido de caracteres alfanumericos. `concierto` es la unica entrada que la produce, y ademas con el 100 % de bytes imprimibles. El programa se detiene en el primer candidato que cumple ambas; en este diccionario ese candidato es unico.

### 4.2. Flujo

```mermaid
flowchart TD
  A[Leer fase2.bin en binario] --> B[Leer palabra del diccionario]
  B --> C[XOR ciclico: byte i con clave i % longitud]
  C --> D{Regex FASE3-XXXXXX y mas del 95% imprimible?}
  D -->|Si| E[Imprimir clave, codigo y mensaje]
  D -->|No| F[Siguiente palabra]
  F --> B
```

## 5. Codigo fuente comentado

El programa completo esta en `fase2/main.cpp`. A continuacion se comentan los bloques que importan para defender el trabajo.

**Lectura del cifrado.** El modo `std::ios::binary` evita que el flujo traduzca saltos de linea. El fichero entero queda en un `vector<unsigned char>` para poder indexar cada byte.

```cpp
std::ifstream archivo(ruta, std::ios::binary);
if (!archivo.is_open()) {
    return {};
}
return std::vector<unsigned char>(
    std::istreambuf_iterator<char>(archivo),
    std::istreambuf_iterator<char>()
);
```

**XOR ciclico.** La misma funcion sirve para cifrar y para descifrar. `i % clave.size()` repite la clave a lo largo de los 271 bytes.

```cpp
for (size_t i = 0; i < datos.size(); ++i) {
    unsigned char descifrado = datos[i] ^ static_cast<unsigned char>(clave[i % clave.size()]);
    resultado.push_back(static_cast<char>(descifrado));
}
```

**Filtro de texto.** Cuenta bytes imprimibles y acepta el candidato solo por encima del 95 %. Los saltos de linea del mensaje cuentan como validos; un byte de control o un valor por encima de `0x7E` no.

```cpp
if ((c >= 32 && c <= 126) || c == '\n' || c == '\r' || c == '\t') {
    ++imprimibles;
}
return (static_cast<double>(imprimibles) / texto.size()) > 0.95;
```

**Codigo de la fase siguiente.** Un `std::regex` con `FASE3-[A-Za-z0-9]+` extrae el token. Es `static` para no recompilar el patron en cada palabra del diccionario. Si no hay coincidencia, la clave se descarta.

```cpp
static const std::regex reCodigo(R"(FASE3-[A-Za-z0-9]+)");
std::smatch m;
if (std::regex_search(texto, m, reCodigo)) {
    return m.str();
}
return "";
```

**Ataque de diccionario.** Cada linea es una clave. Se quita el `\r` final por si el diccionario viene en CRLF. Solo se imprime el candidato que trae codigo y supera el filtro de legibilidad.

```cpp
while (std::getline(diccionario, palabra)) {
    while (!palabra.empty() && (palabra.back() == '\r' || palabra.back() == ' ')) {
        palabra.pop_back();
    }
    if (palabra.empty()) continue;

    std::string candidato = descifrarXOR(datosCifrados, palabra);
    std::string codigo = extraerCodigoFase3(candidato);

    if (!codigo.empty() && esTextoLegible(candidato)) {
        std::cout << "Clave XOR encontrada : " << palabra << "\n";
        std::cout << "Codigo descubierto   : " << codigo << "\n";
        std::cout << "Mensaje descifrado completo:\n\n" << candidato << "\n";
        encontrada = true;
        break;
    }
}
```

Con eso el programa recorre el diccionario sin que se le indique la clave y se queda con `concierto`, el codigo `FASE3-518869` y la nota firmada por `RedCrow`.
