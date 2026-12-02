/* sample_tool.c  -  programa de prueba BENIGNO para validar la maquinaria de
 * medición (conjunto de referencia controlado).
 *
 * NO es malware. Es un indexador de archivos: recorre una carpeta, lee cada
 * archivo y calcula un hash, lee un valor de configuración del registro y
 * escribe un índice. Usa a propósito las mismas CATEGORÍAS de API que el
 * catálogo de comportamientos (descubrimiento de archivos, lectura de archivos,
 * contexto criptográfico, acceso al registro) para que el detector de semillas
 * tenga algo que encontrar. Las funciones que aquí se definen son la "verdad de
 * terreno" de funciones relevantes; el código de librería enlazado es el ruido.
 *
 * Compilar con MSVC generando el .map:
 *   cl /nologo /Od /Zi /Gy sample_tool.c /link /MAP:sample_tool.map advapi32.lib
 */

#include <windows.h>
#include <wincrypt.h>
#include <stdio.h>

/* Convierte un buffer a texto hexadecimal. */
void to_hex(const unsigned char *buf, int n, char *out)
{
    int i;
    for (i = 0; i < n; i++)
        sprintf(out + i * 2, "%02x", buf[i]);
    out[n * 2] = 0;
}

/* Calcula el hash SHA-256 de un archivo ya abierto (categoría: cripto). */
int hash_file(HANDLE h, char *hex_out)
{
    HCRYPTPROV prov = 0;
    HCRYPTHASH hash = 0;
    unsigned char buf[4096];
    unsigned char digest[32];
    DWORD leido = 0, dlen = 32;
    int ok = 0;

    if (!CryptAcquireContextW(&prov, NULL, NULL, PROV_RSA_AES,
                              CRYPT_VERIFYCONTEXT))
        return 0;
    if (CryptCreateHash(prov, CALG_SHA_256, 0, 0, &hash)) {
        while (ReadFile(h, buf, sizeof(buf), &leido, NULL) && leido > 0)
            CryptHashData(hash, buf, leido, 0);
        if (CryptGetHashParam(hash, HP_HASHVAL, digest, &dlen, 0)) {
            to_hex(digest, 32, hex_out);
            ok = 1;
        }
        CryptDestroyHash(hash);
    }
    CryptReleaseContext(prov, 0);
    return ok;
}

/* Abre un archivo de solo lectura y lo pasa al hasher (categoría: operaciones
 * sobre archivos). */
int process_file(const wchar_t *ruta, char *hex_out)
{
    HANDLE h;
    int ok;
    h = CreateFileW(ruta, GENERIC_READ, FILE_SHARE_READ, NULL,
                    OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE)
        return 0;
    ok = hash_file(h, hex_out);
    CloseHandle(h);
    return ok;
}

/* Lee un valor de configuración del registro (categoría: registro). */
int read_config_registry(wchar_t *dest, DWORD dest_bytes)
{
    HKEY k;
    DWORD tipo = 0;
    LONG r;
    r = RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\RansomfocusMock",
                      0, KEY_READ, &k);
    if (r != ERROR_SUCCESS)
        return 0;
    r = RegQueryValueExW(k, L"IndexPath", NULL, &tipo,
                         (LPBYTE)dest, &dest_bytes);
    RegCloseKey(k);
    return r == ERROR_SUCCESS;
}

/* Escribe la línea de índice de un archivo. */
void write_index(FILE *idx, const wchar_t *ruta, const char *hex)
{
    fwprintf(idx, L"%s\t", ruta);
    fprintf(idx, "%s\n", hex);
}

/* Recorre una carpeta y procesa cada archivo (categoría: descubrimiento de
 * archivos). */
int scan_directory(const wchar_t *carpeta, FILE *idx)
{
    WIN32_FIND_DATAW fd;
    HANDLE hb;
    wchar_t patron[MAX_PATH];
    wchar_t ruta[MAX_PATH];
    char hex[80];
    int n = 0;

    _snwprintf(patron, MAX_PATH, L"%s\\*", carpeta);
    hb = FindFirstFileExW(patron, FindExInfoStandard, &fd,
                          FindExSearchNameMatch, NULL, 0);
    if (hb == INVALID_HANDLE_VALUE)
        return 0;
    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
            continue;
        _snwprintf(ruta, MAX_PATH, L"%s\\%s", carpeta, fd.cFileName);
        if (process_file(ruta, hex)) {
            write_index(idx, ruta, hex);
            n++;
        }
    } while (FindNextFileW(hb, &fd));
    FindClose(hb);
    return n;
}

int wmain(int argc, wchar_t **argv)
{
    wchar_t carpeta[MAX_PATH];
    FILE *idx;
    int n;

    if (argc > 1)
        wcsncpy(carpeta, argv[1], MAX_PATH);
    else if (!read_config_registry(carpeta, sizeof(carpeta)))
        wcsncpy(carpeta, L".", MAX_PATH);

    idx = fopen("indice.txt", "w");
    if (!idx)
        return 1;
    n = scan_directory(carpeta, idx);
    fclose(idx);
    wprintf(L"Indexados %d archivos de %s\n", n, carpeta);
    return 0;
}
