#pragma once
#include <windows.h>
#include <string>

namespace Smile {
    bool EnableDebugPrivilege();
    DWORD GetProcessIdByName(const std::wstring& processName);
}