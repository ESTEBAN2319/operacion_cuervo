# Fase 1: El rastro en los registros

## 1. Descripción del problema
Durante la madrugada se produjo una intrusión en uno de los servidores de la empresa. A partir del registro de autenticación (`fase1.log`), el objetivo es filtrar el ruido y las líneas corruptas para identificar la dirección IP del atacante, la hora exacta de la intrusión y el usuario comprometido.

## 2. Metodología de detección
El programa en C++ analiza el fichero línea a línea mediante `std::ifstream` siguiendo estos pasos:
1. **Filtrado de ruido:** Se descartan líneas corruptas o truncadas (longitud insuficiente o ausencia de la etiqueta `sshd`) y eventos ajenos a SSH (como tareas `CRON`). En total se filtraron 23 líneas corruptas/ruido.
2. **Conteo de intentos fallidos:** Mediante un contenedor `std::map<std::string, int>`, se contabilizan las ocurrencias de `Failed password for` agrupadas por dirección IP. Se eligió `std::map` porque asocia directamente cada IP única con su contador de fallos con búsqueda eficiente.
3. **Cruce con accesos exitosos:** Se almacenan las entradas `Accepted password for` en un `std::vector` y se cruzan con el mapa de fallos. De este modo descartamos tanto usuarios legítimos (0 fallos previos) como ataques de fuerza bruta frustrados.

## 3. Resultados obtenidos
* **IP del atacante:** `111.248.214.193`
* **Número de intentos fallidos:** `379`
* **Hora de la intrusión:** `03:35` 
* **Usuario comprometido:** `administrator`
* **Actividad posterior al acceso:** Tras superar la autenticación por fuerza bruta, el atacante obtuvo sesión SSH válida como `administrator`, dejando un artefacto cifrado (`fase2.bin`) en el servidor.

## 4. Código fuente comentado
El código completo se encuentra en `fase1/main.cpp` junto con su `Makefile` para compilación portable.