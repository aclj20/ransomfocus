
#include <windows.h>
#include <wincrypt.h>
#include <stdio.h>

static void to_hex(const unsigned char *buf, int n, char *out)
{
    int i;
    for (i = 0; i < n; i++)
        sprintf(out + i * 2, "%02x", buf[i]);
    out[n * 2] = 0;
}

static int hash_abierto(HANDLE h, char *hex_out)
{
    HCRYPTPROV prov = 0;
    HCRYPTHASH hash = 0;
    unsigned char buf[8192];
    unsigned char digest[32];
    DWORD leido = 0, dlen = 32;
    int ok = 0;

    if (!CryptAcquireContextW(&prov, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT))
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

static int hash_de_ruta(const wchar_t *ruta, char *hex_out)
{
    HANDLE h;
    int ok;
    h = CreateFileW(ruta, GENERIC_READ, FILE_SHARE_READ, NULL,
                    OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE)
        return 0;
    ok = hash_abierto(h, hex_out);
    CloseHandle(h);
    return ok;
}

static int tamano_archivo(const wchar_t *ruta, LARGE_INTEGER *out)
{
    WIN32_FILE_ATTRIBUTE_DATA fa;
    if (!GetFileAttributesExW(ruta, GetFileExInfoStandard, &fa))
        return 0;
    out->HighPart = fa.nFileSizeHigh;
    out->LowPart = fa.nFileSizeLow;
    return 1;
}

static int escribir_entrada(HANDLE salida, const wchar_t *ruta, const char *hex, LARGE_INTEGER sz)
{
    char linea[1024];
    int n;
    DWORD esc = 0;
    n = sprintf(linea, "%ls,%s,%lld\r\n", ruta, hex, (long long)sz.QuadPart);
    return WriteFile(salida, linea, (DWORD)n, &esc, NULL) ? 1 : 0;
}

static int recorrer(const wchar_t *carpeta, HANDLE salida, int *contados)
{
    WIN32_FIND_DATAW fd;
    wchar_t patron[MAX_PATH], ruta[MAX_PATH];
    HANDLE hb;

    _snwprintf(patron, MAX_PATH, L"%s\\*", carpeta);
    hb = FindFirstFileW(patron, &fd);
    if (hb == INVALID_HANDLE_VALUE)
        return 0;
    do {
        if (fd.cFileName[0] == L'.')
            continue;
        _snwprintf(ruta, MAX_PATH, L"%s\\%s", carpeta, fd.cFileName);
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            recorrer(ruta, salida, contados);
        } else {
            char hex[80];
            LARGE_INTEGER sz = {0};
            tamano_archivo(ruta, &sz);
            if (hash_de_ruta(ruta, hex)) {
                escribir_entrada(salida, ruta, hex, sz);
                (*contados)++;
            }
        }
    } while (FindNextFileW(hb, &fd));
    FindClose(hb);
    return 1;
}

int main(int argc, char **argv)
{
    wchar_t carpeta[MAX_PATH];
    HANDLE salida;
    int contados = 0;

    if (argc > 1)
        _snwprintf(carpeta, MAX_PATH, L"%hs", argv[1]);
    else
        GetCurrentDirectoryW(MAX_PATH, carpeta);

    salida = CreateFileW(L"integridad.csv", GENERIC_WRITE, 0, NULL,
                         CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (salida == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "no se pudo crear el listado\n");
        return 1;
    }
    recorrer(carpeta, salida, &contados);
    CloseHandle(salida);
    printf("hash_scan: %d archivos procesados\n", contados);
    return 0;
}
