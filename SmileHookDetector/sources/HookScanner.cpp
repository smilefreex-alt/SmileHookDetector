#include "HookScanner.h" // Ruta corregida
#include <iostream>
#include <sstream>
#include <iomanip>

namespace Smile {

    std::string BytesToHex(const BYTE* bytes, size_t length) {
        std::stringstream ss;
        for (size_t i = 0; i < length; ++i) {
            ss << std::hex << std::setw(2) << std::setfill('0') << std::uppercase << (int)bytes[i] << " ";
        }
        return ss.str();
    }

    std::vector<HookResult> ScanForHooks(DWORD pid) {
        std::vector<HookResult> results;

        HANDLE hProcess = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
        if (!hProcess) return results;

        struct TargetAPI {
            std::string moduleName;
            std::string functionName;
        };

        std::vector<TargetAPI> targets = {
            {"ntdll.dll", "NtReadVirtualMemory"},
            {"ntdll.dll", "NtWriteVirtualMemory"},
            {"kernel32.dll", "OpenProcess"},
            {"kernel32.dll", "WriteProcessMemory"},
            {"ws2_32.dll", "send"},
            {"user32.dll", "GetAsyncKeyState"}
        };

        const size_t BYTES_TO_READ = 5;

        for (const auto& target : targets) {
            HookResult res;
            res.moduleName = target.moduleName;
            res.functionName = target.functionName;
            res.isHooked = false;

            HMODULE hModuleLocal = LoadLibraryA(target.moduleName.c_str());
            if (!hModuleLocal) {
                res.diagnostic = "ERROR: Módulo no cargado localmente.";
                results.push_back(res);
                continue;
            }

            FARPROC pFuncLocal = GetProcAddress(hModuleLocal, target.functionName.c_str());
            if (!pFuncLocal) {
                res.diagnostic = "ERROR: Función no encontrada localmente.";
                results.push_back(res);
                continue;
            }

            BYTE originalBytes[BYTES_TO_READ] = { 0 };
            memcpy(originalBytes, pFuncLocal, BYTES_TO_READ);

            BYTE remoteBytes[BYTES_TO_READ] = { 0 };
            SIZE_T bytesRead = 0;

            if (ReadProcessMemory(hProcess, pFuncLocal, remoteBytes, BYTES_TO_READ, &bytesRead)) {
                res.bytesHex = BytesToHex(remoteBytes, bytesRead);

                if (memcmp(originalBytes, remoteBytes, BYTES_TO_READ) != 0) {
                    res.isHooked = true;

                    if (remoteBytes[0] == 0xE9) {
                        res.diagnostic = "SALTO JMP (E9) -> Hook Inline Clásico";
                    }
                    else if (remoteBytes[0] == 0xFF && remoteBytes[1] == 0x25) {
                        res.diagnostic = "SALTO JMP (FF 25) -> Hook de Tabla (Detour)";
                    }
                    else {
                        res.diagnostic = "BYTES MODIFICADOS -> Modificación Desconocida";
                    }
                }
                else {
                    res.diagnostic = "LIMPIO";
                }
            }
            else {
                res.diagnostic = "ERROR: No se pudo leer la memoria remota.";
            }

            results.push_back(res);
        }

        CloseHandle(hProcess);
        return results;
    }
}