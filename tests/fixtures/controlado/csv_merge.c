
#include <windows.h>
#include <stdio.h>
#include <string.h>

#define MAX_CLAVES 512

static char g_claves[MAX_CLAVES][64];
static int g_nclaves = 0;

static int clave_vista(const char *clave)
{
    int i;
    for (i = 0; i < g_nclaves; i++)
        if (strcmp(g_claves[i], clave) == 0)
            return 1;
    return 0;
}

static void recordar_clave(const char *clave)
{
    if (g_nclaves < MAX_CLAVES) {
        strncpy(g_claves[g_nclaves], clave, 63);
        g_claves[g_nclaves][63] = 0;
        g_nclaves++;
    }
}

static void primera_columna(const char *linea, char *out, int cb)
{
    int i = 0;
    while (linea[i] && linea[i] != ',' && i < cb - 1) {
        out[i] = linea[i];
        i++;
    }
    out[i] = 0;
}

static int leer_archivo(const wchar_t *ruta, char *buf, int cap)
{
    HANDLE h;
    DWORD leido = 0;
    h = CreateFileW(ruta, GENERIC_READ, FILE_SHARE_READ, NULL,
                    OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE)
        return -1;
    ReadFile(h, buf, cap - 1, &leido, NULL);
    CloseHandle(h);
    buf[leido] = 0;
    return (int)leido;
}

static int emitir_linea(HANDLE salida, const char *linea)
{
    char clave[64];
    DWORD esc = 0;
    primera_columna(linea, clave, sizeof(clave));
    if (clave[0] == 0 || clave_vista(clave))
        return 0;
    recordar_clave(clave);
    WriteFile(salida, linea, (DWORD)strlen(linea), &esc, NULL);
    WriteFile(salida, "\r\n", 2, &esc, NULL);
    return 1;
}

static int procesar_buffer(HANDLE salida, char *buf)
{
    int emitidas = 0;
    char *ctx = NULL;
    char *linea = strtok_s(buf, "\r\n", &ctx);
    while (linea) {
        emitidas += emitir_linea(salida, linea);
        linea = strtok_s(NULL, "\r\n", &ctx);
    }
    return emitidas;
}

static int fusionar(const wchar_t *a, const wchar_t *b, const wchar_t *destino)
{
    static char buf[1 << 18];
    HANDLE salida;
    int total = 0, n;

    salida = CreateFileW(destino, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                         FILE_ATTRIBUTE_NORMAL, NULL);
    if (salida == INVALID_HANDLE_VALUE)
        return -1;
    n = leer_archivo(a, buf, sizeof(buf));
    if (n > 0) total += procesar_buffer(salida, buf);
    n = leer_archivo(b, buf, sizeof(buf));
    if (n > 0) total += procesar_buffer(salida, buf);
    CloseHandle(salida);
    return total;
}

int main(int argc, char **argv)
{
    wchar_t a[MAX_PATH], b[MAX_PATH];
    int total;
    if (argc > 2) {
        _snwprintf(a, MAX_PATH, L"%hs", argv[1]);
        _snwprintf(b, MAX_PATH, L"%hs", argv[2]);
    } else {
        wcscpy(a, L"parte1.csv");
        wcscpy(b, L"parte2.csv");
    }
    total = fusionar(a, b, L"fusion.csv");
    printf("csv_merge: %d filas unicas\n", total);
    return 0;
}
