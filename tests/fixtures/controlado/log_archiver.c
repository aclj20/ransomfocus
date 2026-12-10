
#include <windows.h>
#include <stdio.h>

static int formatear_fecha(char *out, int cb)
{
    SYSTEMTIME st;
    GetLocalTime(&st);
    return _snprintf(out, cb, "%04d%02d%02d", st.wYear, st.wMonth, st.wDay);
}

static int normalizar_texto(char *buf, int n)
{
    int i, w = 0;
    for (i = 0; i < n; i++) {
        if (buf[i] == '\r')
            continue;
        buf[w++] = buf[i];
    }
    return w;
}

static int transformar(char *buf, int n)
{
    int m = normalizar_texto(buf, n);
    int i;
    for (i = 0; i < m; i++)
        if (buf[i] == '\t')
            buf[i] = ' ';
    return m;
}

static int leer_todo(const wchar_t *ruta, char *buf, int cap)
{
    HANDLE h;
    DWORD leido = 0;
    h = CreateFileW(ruta, GENERIC_READ, FILE_SHARE_READ, NULL,
                    OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE)
        return -1;
    ReadFile(h, buf, cap, &leido, NULL);
    CloseHandle(h);
    return (int)leido;
}

static int escribir_salida(const wchar_t *ruta, const char *buf, int n)
{
    HANDLE h;
    DWORD esc = 0;
    h = CreateFileW(ruta, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                    FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE)
        return 0;
    WriteFile(h, buf, (DWORD)n, &esc, NULL);
    CloseHandle(h);
    return 1;
}

static int archivar_archivo(const wchar_t *origen)
{
    static char buf[1 << 16];
    wchar_t destino[MAX_PATH];
    char fecha[16];
    int n;

    n = leer_todo(origen, buf, sizeof(buf));
    if (n < 0)
        return 0;
    n = transformar(buf, n);
    formatear_fecha(fecha, sizeof(fecha));
    _snwprintf(destino, MAX_PATH, L"%s.%hs.bak", origen, fecha);
    return escribir_salida(destino, buf, n);
}

static int procesar_carpeta(const wchar_t *carpeta, int *n_ok)
{
    WIN32_FIND_DATAW fd;
    wchar_t patron[MAX_PATH], ruta[MAX_PATH];
    HANDLE hb;

    _snwprintf(patron, MAX_PATH, L"%s\\*.log", carpeta);
    hb = FindFirstFileW(patron, &fd);
    if (hb == INVALID_HANDLE_VALUE)
        return 0;
    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
            continue;
        _snwprintf(ruta, MAX_PATH, L"%s\\%s", carpeta, fd.cFileName);
        if (archivar_archivo(ruta))
            (*n_ok)++;
    } while (FindNextFileW(hb, &fd));
    FindClose(hb);
    return 1;
}

int main(int argc, char **argv)
{
    wchar_t carpeta[MAX_PATH];
    int n_ok = 0;
    if (argc > 1)
        _snwprintf(carpeta, MAX_PATH, L"%hs", argv[1]);
    else
        GetCurrentDirectoryW(MAX_PATH, carpeta);
    procesar_carpeta(carpeta, &n_ok);
    printf("log_archiver: %d logs archivados\n", n_ok);
    return 0;
}
