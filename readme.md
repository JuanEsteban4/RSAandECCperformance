# Benchmark ECC – RSA
---

Este programa ejecuta pruebas de rendimiento para distintos niveles de seguridad criptográfica y guarda los resultados en archivos CSV.

## Características

- Por defecto ejecuta solo el nivel más bajo disponible.

- Se pueden especificar los niveles a ejecutar pasándolos como argumentos.

- Cada nivel genera un archivo CSV independiente con los resultados.

---

## Uso

### Compilar

```bash
gcc ecc_rsa.c -o ecc_rsa -lcrypto -lm
```

### Ejecutar con configuración por defecto

Ejecuta únicamente el nivel más bajo.
```bash
./ecc_rsa
```
### Ejecutar niveles específicos

Pasar los niveles deseados como argumentos separados por espacio:
```bash
./ecc_rsa 128 192 256
```

| Comando                   | Acción                                      |
| ------------------------- | ------------------------------------------- |
| `./ecc_rsa`             | Ejecuta solo el nivel mínimo (ej: 128 bits) |
| `./ecc_rsa 256`         | Ejecuta solo nivel 256                      |
| `./ecc_rsa 128 256`     | Ejecuta niveles 128 y 256                   |
| `./ecc_rsa 128 192 256` | Ejecuta todos los niveles                   |
---

Los resultados se guardan en archivos .csv:

```bash
RSAvsECC_80bits.csv
RSAvsECC_192bits.csv
RSAvsECC_256bits.csv
```

## Requisitos

OpenSSL instalado

Librería ```crypto```

Linux recomendado (funciona también en Windows mediante MinGW o WSL)

---
### Notas

Si se pasa un nivel no soportado, el programa continúa e imprime una advertencia.

Para agregar nuevos niveles solo se deben añadir a la lista interna en el código.