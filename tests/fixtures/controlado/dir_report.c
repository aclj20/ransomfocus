
#include <windows.h>
#include <stdio.h>

#define MAX_EXT 64

typedef struct {
    wchar_t ext[16];
    unsigned long long bytes;
    int conteo;
} Grupo;

static Grupo g_grupos[MAX_EXT];
static int g_n = 0;

static const wchar_t *extension_de(const wchar_t *nombre)
{
    const wchar_t *p = nombre + lstrlenW(nombre);
    while (p > nombre && *p != L'.' && *p != L'\\')
        p--;
    return (*p == L'.') ? p : L"";
}

static Grupo *buscar_grupo(const wchar_t *ext)
{
    int i;
    for (i = 0; i < g_n; i++)
        if (lstrcmpiW(g_grupos[i].ext, ext) == 0)
            return &g_grupos[i];
    if (g_n < MAX_EXT) {
        _snwprintf(g_grupos[g_n].ext, 16, L"%s", ext);
        g_grupos[g_n].bytes = 0;
        g_grupos[g_n].conteo = 0;
        return &g_grupos[g_n++];
    }
    return NULL;
}

static void acumular(const wchar_t *nombre, const WIN32_FIND_DATAW *fd)
{
    Grupo *gr = buscar_grupo(extension_de(nombre));
    LARGE_INTEGER sz;
    if (!gr)
        return;
    sz.HighPart = fd->nFileSizeHigh;
    sz.LowPart = fd->nFileSizeLow;
    gr->bytes += (unsigned long long)sz.QuadPart;
    gr->conteo++;
}

static void recorrer(const wchar_t *carpeta)
{
    WIN32_FIND_DATAW fd;
    wchar_t patron[MAX_PATH], ruta[MAX_PATH];
    HANDLE hb;

    _snwprintf(patron, MAX_PATH, L"%s\\*", carpeta);
    hb = FindFirstFileW(patron, &fd);
    if (hb == INVALID_HANDLE_VALUE)
        return;
    do {
        if (fd.cFileName[0] == L'.')
            continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            _snwprintf(ruta, MAX_PATH, L"%s\\%s", carpeta, fd.cFileName);
            recorrer(ruta);
        } else {
            acumular(fd.cFileName, &fd);
        }
    } while (FindNextFileW(hb, &fd));
    FindClose(hb);
}

static int escribir_informe(const wchar_t *destino)
{
    HANDLE h;
    char linea[512];
    DWORD esc = 0;
    int i, n;

    h = CreateFileW(destino, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                    FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE)
        return 0;
    n = sprintf(linea, "extension,archivos,bytes\r\n");
    WriteFile(h, linea, (DWORD)n, &esc, NULL);
    for (i = 0; i < g_n; i++) {
        n = sprintf(linea, "%ls,%d,%llu\r\n",
                    g_grupos[i].ext[0] ? g_grupos[i].ext : L"(sin)",
                    g_grupos[i].conteo, g_grupos[i].bytes);
        WriteFile(h, linea, (DWORD)n, &esc, NULL);
    }
    CloseHandle(h);
    return 1;
}

int main(int argc, char **argv)
{
    wchar_t carpeta[MAX_PATH];
    if (argc > 1)
        _snwprintf(carpeta, MAX_PATH, L"%hs", argv[1]);
    else
        GetCurrentDirectoryW(MAX_PATH, carpeta);
    recorrer(carpeta);
    escribir_informe(L"uso_disco.csv");
    printf("dir_report: %d grupos de extension\n", g_n);
    return 0;
}
