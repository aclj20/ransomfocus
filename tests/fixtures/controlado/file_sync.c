
#include <windows.h>
#include <stdio.h>

static long long tamano_de(const wchar_t *ruta)
{
    WIN32_FILE_ATTRIBUTE_DATA fa;
    LARGE_INTEGER sz;
    if (!GetFileAttributesExW(ruta, GetFileExInfoStandard, &fa))
        return -1;
    sz.HighPart = fa.nFileSizeHigh;
    sz.LowPart = fa.nFileSizeLow;
    return sz.QuadPart;
}

static int copiar_contenido(const wchar_t *origen, const wchar_t *destino)
{
    static char buf[1 << 16];
    HANDLE hi, ho;
    DWORD leido = 0, esc = 0;
    int ok = 1;

    hi = CreateFileW(origen, GENERIC_READ, FILE_SHARE_READ, NULL,
                     OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hi == INVALID_HANDLE_VALUE)
        return 0;
    ho = CreateFileW(destino, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                     FILE_ATTRIBUTE_NORMAL, NULL);
    if (ho == INVALID_HANDLE_VALUE) {
        CloseHandle(hi);
        return 0;
    }
    while (ReadFile(hi, buf, sizeof(buf), &leido, NULL) && leido > 0) {
        if (!WriteFile(ho, buf, leido, &esc, NULL)) { ok = 0; break; }
    }
    CloseHandle(hi);
    CloseHandle(ho);
    return ok;
}

static int necesita_copia(const wchar_t *origen, const wchar_t *destino)
{
    long long so = tamano_de(origen);
    long long sd = tamano_de(destino);
    return (sd < 0) || (so != sd);
}

static int sincronizar_archivo(const wchar_t *dir_o, const wchar_t *dir_d,
                               const wchar_t *nombre)
{
    wchar_t ro[MAX_PATH], rd[MAX_PATH];
    _snwprintf(ro, MAX_PATH, L"%s\\%s", dir_o, nombre);
    _snwprintf(rd, MAX_PATH, L"%s\\%s", dir_d, nombre);
    if (!necesita_copia(ro, rd))
        return 0;
    return copiar_contenido(ro, rd) ? 1 : 0;
}

static int recorrer(const wchar_t *dir_o, const wchar_t *dir_d, int *copiados)
{
    WIN32_FIND_DATAW fd;
    wchar_t patron[MAX_PATH];
    HANDLE hb;

    _snwprintf(patron, MAX_PATH, L"%s\\*", dir_o);
    hb = FindFirstFileW(patron, &fd);
    if (hb == INVALID_HANDLE_VALUE)
        return 0;
    do {
        if (fd.cFileName[0] == L'.')
            continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
            continue;
        *copiados += sincronizar_archivo(dir_o, dir_d, fd.cFileName);
    } while (FindNextFileW(hb, &fd));
    FindClose(hb);
    return 1;
}

int main(int argc, char **argv)
{
    wchar_t origen[MAX_PATH], destino[MAX_PATH];
    int copiados = 0;
    if (argc > 2) {
        _snwprintf(origen, MAX_PATH, L"%hs", argv[1]);
        _snwprintf(destino, MAX_PATH, L"%hs", argv[2]);
    } else {
        wcscpy(origen, L".");
        wcscpy(destino, L"respaldo");
    }
    CreateDirectoryW(destino, NULL);
    recorrer(origen, destino, &copiados);
    printf("file_sync: %d archivos copiados\n", copiados);
    return 0;
}
