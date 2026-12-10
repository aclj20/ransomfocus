
#include <windows.h>
#include <stdio.h>

static HANDLE abrir_salida(const wchar_t *destino)
{
    return CreateFileW(destino, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                       FILE_ATTRIBUTE_NORMAL, NULL);
}

static void escribir_linea(HANDLE h, const char *s)
{
    DWORD esc = 0;
    WriteFile(h, s, (DWORD)lstrlenA(s), &esc, NULL);
}

static void volcar_valor(HANDLE salida, const wchar_t *nombre,
                         DWORD tipo, const BYTE *datos, DWORD cb)
{
    char linea[1024];
    if (tipo == REG_SZ || tipo == REG_EXPAND_SZ) {
        sprintf(linea, "%ls=REG_SZ:%ls\r\n", nombre, (const wchar_t *)datos);
    } else if (tipo == REG_DWORD && cb >= 4) {
        sprintf(linea, "%ls=REG_DWORD:%lu\r\n", nombre, *(const DWORD *)datos);
    } else {
        sprintf(linea, "%ls=tipo%lu(%lu bytes)\r\n", nombre, tipo, cb);
    }
    escribir_linea(salida, linea);
}

static int inventariar_clave(HKEY raiz, const wchar_t *subclave, HANDLE salida)
{
    HKEY k;
    DWORD idx = 0;
    wchar_t nombre[256];
    BYTE datos[2048];
    DWORD cn, cd, tipo;
    LONG r;

    if (RegOpenKeyExW(raiz, subclave, 0, KEY_READ, &k) != ERROR_SUCCESS)
        return 0;
    for (;;) {
        cn = 256; cd = sizeof(datos); tipo = 0;
        r = RegEnumValueW(k, idx++, nombre, &cn, NULL, &tipo, datos, &cd);
        if (r != ERROR_SUCCESS)
            break;
        volcar_valor(salida, nombre, tipo, datos, cd);
    }
    RegCloseKey(k);
    return 1;
}

static int leer_valor_unico(HKEY raiz, const wchar_t *subclave,
                            const wchar_t *valor, wchar_t *dest, DWORD dest_cb)
{
    HKEY k;
    DWORD tipo = 0;
    LONG r;
    if (RegOpenKeyExW(raiz, subclave, 0, KEY_READ, &k) != ERROR_SUCCESS)
        return 0;
    r = RegQueryValueExW(k, valor, NULL, &tipo, (BYTE *)dest, &dest_cb);
    RegCloseKey(k);
    return r == ERROR_SUCCESS;
}

int main(int argc, char **argv)
{
    HANDLE salida;
    wchar_t ver[256] = L"";
    int claves = 0;

    salida = abrir_salida(L"inventario_reg.txt");
    if (salida == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "no se pudo crear el inventario\n");
        return 1;
    }

    if (inventariar_clave(HKEY_CURRENT_USER, L"Environment", salida)) claves++;
    if (inventariar_clave(HKEY_CURRENT_USER,
            L"Software\\Microsoft\\Windows\\CurrentVersion\\Run", salida)) claves++;
    if (leer_valor_unico(HKEY_LOCAL_MACHINE,
            L"Software\\Microsoft\\Windows NT\\CurrentVersion",
            L"ProductName", ver, sizeof(ver))) {
        char linea[512];
        sprintf(linea, "SO=%ls\r\n", ver);
        escribir_linea(salida, linea);
    }

    CloseHandle(salida);
    printf("reg_inventory: %d claves inventariadas\n", claves);
    return 0;
}
