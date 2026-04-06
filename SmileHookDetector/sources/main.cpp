#include <iostream>
#include <string>
#include <iomanip>
#include <vector>     
#include <windows.h>
#include "ProcessHelper.h" 
#include "HookScanner.h"   

std::string WStringToString(const std::wstring& wstr) {
    if (wstr.empty()) return std::string();
    int size_needed = WideCharToMultiByte(CP_UTF8, 0, &wstr[0], (int)wstr.size(), NULL, 0, NULL, NULL);
    std::string strTo(size_needed, 0);
    WideCharToMultiByte(CP_UTF8, 0, &wstr[0], (int)wstr.size(), &strTo[0], size_needed, NULL, NULL);
    return strTo;
}

void SetColor(int colorCode) {
    SetConsoleTextAttribute(GetStdHandle(STD_OUTPUT_HANDLE), colorCode);
}

int main() {
    SetConsoleTitleA("SMILE // API-HOOK DETECTOR");

    SetColor(11);
    std::cout << "=========================================\n";
    std::cout << "      SMILE API-HOOK DETECTOR (x64)      \n";
    std::cout << "=========================================\n\n";

    SetColor(8);
    std::cout << "[*] inicializando motor heuristico...\n";

    if (Smile::EnableDebugPrivilege()) {
        SetColor(10);
        std::cout << "[+] sedebugprivilege escalado correctamente.\n";
    }
    else {
        SetColor(12);
        std::cout << "[-] fallo al obtener sedebugprivilege. ejecuta como administrador.\n";
        system("pause");
        return 1;
    }

    SetColor(15);
    std::cout << "\n[>] ingresa el nombre del proceso a analizar (ej. javaw.exe): ";
    std::wstring procName;
    std::wcin >> procName;

    DWORD pid = Smile::GetProcessIdByName(procName);

    if (pid == 0) {
        SetColor(12);
        std::cout << "[-] proceso no encontrado. asegurate de que este en ejecucion.\n";
        system("pause");
        return 1;
    }

    SetColor(14);
    std::string procNameStr = WStringToString(procName);
    std::cout << "[*] proceso objetivo: " << procNameStr << " (PID: " << pid << ")\n\n";

    SetColor(8);
    std::cout << "[*] escaneando apis criticas en busca de desviaciones...\n\n";

    std::vector<HookResult> results = Smile::ScanForHooks(pid);

    SetColor(11);
    std::cout << "--------------------------------------------------------------------------------\n";
    std::cout << std::left << std::setw(15) << "MODULO"
        << " | " << std::setw(25) << "FUNCION"
        << " | " << std::setw(10) << "ESTADO"
        << " | DIAGNOSTICO\n";
    std::cout << "--------------------------------------------------------------------------------\n";

    int hooksFound = 0;

    for (const auto& res : results) {
        if (res.isHooked || res.diagnostic.find("ERROR") != std::string::npos) {
            SetColor(12);
            if (res.isHooked) hooksFound++;
        }
        else {
            SetColor(15);
        }

        std::cout << std::left << std::setw(15) << res.moduleName
            << " | " << std::setw(25) << res.functionName
            << " | ";

        if (res.isHooked) {
            std::cout << std::setw(10) << "[!] HOOK";
        }
        else if (res.diagnostic == "LIMPIO") {
            SetColor(10);
            std::cout << std::setw(10) << "LIMPIO";
            SetColor(15);
        }
        else {
            std::cout << std::setw(10) << "ERROR";
        }

        std::cout << " | " << res.bytesHex << " -> " << res.diagnostic << "\n";
    }

    SetColor(11);
    std::cout << "--------------------------------------------------------------------------------\n\n";

    SetColor(14);
    std::cout << "[!] RESULTADO DEL ANALISIS DINAMICO:\n";

    if (hooksFound == 0) {
        SetColor(10);
        std::cout << ">>> SEGURO: No se detectaron intercepciones en las APIs escaneadas.\n";
    }
    else {
        SetColor(12);
        std::cout << ">>> ADVERTENCIA: Se detectaron " << hooksFound << " funciones interceptadas.\n";
        std::cout << ">>> DIAGNOSTICO: El proceso esta siendo manipulado en memoria.\n";
        std::cout << "    - Esto es indicativo de inyeccion de DLLs o Ghost Clients.\n";
    }

    std::cout << "\n";
    SetColor(15);
    system("pause");
    return 0;
}