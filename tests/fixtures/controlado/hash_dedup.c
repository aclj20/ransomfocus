
#include <windows.h>
#include <wincrypt.h>
#include <stdio.h>
#include <string.h>

#define MAX_REG 256

typedef struct {
    char hex[72];
    int conteo;
} Entrada;

static Entrada g_reg[MAX_REG];
static int g_n = 0;

static void bytes_a_hex(const unsigned char *d, int n, char *out)
{
    int i;
    for (i = 0; i < n; i++)
        sprintf(out + i * 2, "%02x", d[i]);
    out[n * 2] = 0;
}

static int digerir(HANDLE h, unsigned char *digest)
{
    HCRYPTPROV prov = 0;
    HCRYPTHASH hash = 0;
    unsigned char buf[8192];
    DWORD leido = 0, dlen = 32;
    int ok = 0;

    if (!CryptAcquireContextW(&prov, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT))
        return 0;
    if (CryptCreateHash(prov, CALG_SHA_256, 0, 0, &hash)) {
        while (ReadFile(h, buf, sizeof(buf), &leido, NULL) && leido > 0)
            CryptHashData(hash, buf, leido, 0);
        ok = CryptGetHashParam(hash, HP_HASHVAL, digest, &dlen, 0) ? 1 : 0;
        CryptDestroyHash(hash);
    }
    CryptReleaseContext(prov, 0);
    return ok;
}

static int hash_de_ruta(const wchar_t *ruta, char *hex)
{
    HANDLE h;
    unsigned char digest[32];
    int ok = 0;
    h = CreateFileW(ruta, GENERIC_READ, FILE_SHARE_READ, NULL,
                    OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE)
        return 0;
    if (digerir(h, digest)) {
        bytes_a_hex(digest, 32, hex);
        ok = 1;
    }
    CloseHandle(h);
    return ok;
}

static void registrar(const char *hex)
{
    int i;
    for (i = 0; i < g_n; i++) {
        if (strcmp(g_reg[i].hex, hex) == 0) {
            g_reg[i].conteo++;
            return;
        }
    }
    if (g_n < MAX_REG) {
        strncpy(g_reg[g_n].hex, hex, 71);
        g_reg[g_n].hex[71] = 0;
        g_reg[g_n].conteo = 1;
        g_n++;
    }
}

static void considerar(const wchar_t *ruta)
{
    char hex[72];
    if (hash_de_ruta(ruta, hex))
        registrar(hex);
}

static int recorrer(const wchar_t *carpeta)
{
    WIN32_FIND_DATAW fd;
    wchar_t patron[MAX_PATH], ruta[MAX_PATH];
    HANDLE hb;
    int vistos = 0;

    _snwprintf(patron, MAX_PATH, L"%s\\*", carpeta);
    hb = FindFirstFileW(patron, &fd);
    if (hb == INVALID_HANDLE_VALUE)
        return 0;
    do {
        if (fd.cFileName[0] == L'.')
            continue;
        _snwprintf(ruta, MAX_PATH, L"%s\\%s", carpeta, fd.cFileName);
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            vistos += recorrer(ruta);
        } else {
            considerar(ruta);
            vistos++;
        }
    } while (FindNextFileW(hb, &fd));
    FindClose(hb);
    return vistos;
}

static int reportar(const wchar_t *destino)
{
    HANDLE h;
    char linea[128];
    DWORD esc = 0;
    int i, dup = 0;

    h = CreateFileW(destino, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                    FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE)
        return -1;
    for (i = 0; i < g_n; i++) {
        if (g_reg[i].conteo > 1) {
            int n = sprintf(linea, "%s x%d\r\n", g_reg[i].hex, g_reg[i].conteo);
            WriteFile(h, linea, (DWORD)n, &esc, NULL);
            dup++;
        }
    }
    CloseHandle(h);
    return dup;
}

int main(int argc, char **argv)
{
    wchar_t carpeta[MAX_PATH];
    int vistos, dup;
    if (argc > 1)
        _snwprintf(carpeta, MAX_PATH, L"%hs", argv[1]);
    else
        GetCurrentDirectoryW(MAX_PATH, carpeta);
    vistos = recorrer(carpeta);
    dup = reportar(L"duplicados.txt");
    printf("hash_dedup: %d archivos, %d grupos duplicados\n", vistos, dup);
    return 0;
}
