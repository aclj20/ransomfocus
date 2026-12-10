
#include <windows.h>
#include <stdio.h>

static HANDLE g_out;

static void emitir(const char *s)
{
    DWORD esc = 0;
    if (g_out != INVALID_HANDLE_VALUE)
        WriteFile(g_out, s, (DWORD)lstrlenA(s), &esc, NULL);
}

static void emitir_par(const char *clave, const char *valor)
{
    char linea[1024];
    _snprintf(linea, sizeof(linea), "%s=%s\r\n", clave, valor);
    emitir(linea);
}

static void recoger_nombre(void)
{
    char nombre[256];
    DWORD cb = sizeof(nombre);
    if (GetComputerNameA(nombre, &cb))
        emitir_par("equipo", nombre);
}

static void recoger_variable(const char *nombre)
{
    char val[1024];
    DWORD n = GetEnvironmentVariableA(nombre, val, sizeof(val));
    if (n > 0 && n < sizeof(val))
        emitir_par(nombre, val);
}

static void recoger_entorno(void)
{
    recoger_variable("USERNAME");
    recoger_variable("COMPUTERNAME");
    recoger_variable("PROCESSOR_ARCHITECTURE");
    recoger_variable("NUMBER_OF_PROCESSORS");
}

static int leer_registro(const char *subclave, const char *valor, char *dest, DWORD cb)
{
    HKEY k;
    DWORD tipo = 0;
    LONG r;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, subclave, 0, KEY_READ, &k) != ERROR_SUCCESS)
        return 0;
    r = RegQueryValueExA(k, valor, NULL, &tipo, (BYTE *)dest, &cb);
    RegCloseKey(k);
    return r == ERROR_SUCCESS;
}

static void recoger_registro(void)
{
    char val[512];
    if (leer_registro("Software\\Microsoft\\Windows NT\\CurrentVersion",
                      "ProductName", val, sizeof(val)))
        emitir_par("so", val);
    if (leer_registro("Hardware\\Description\\System\\CentralProcessor\\0",
                      "ProcessorNameString", val, sizeof(val)))
        emitir_par("cpu", val);
}

int main(int argc, char **argv)
{
    g_out = CreateFileA("entorno.txt", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                        FILE_ATTRIBUTE_NORMAL, NULL);
    if (g_out == INVALID_HANDLE_VALUE) {
        fprintf(stderr, "no se pudo crear el informe\n");
        return 1;
    }
    recoger_nombre();
    recoger_entorno();
    recoger_registro();
    CloseHandle(g_out);
    printf("env_probe: informe de entorno escrito\n");
    return 0;
}
