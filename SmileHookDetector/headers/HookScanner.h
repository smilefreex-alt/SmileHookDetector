#pragma once
#include <windows.h>
#include <string>
#include <vector>

struct HookResult {
    std::string moduleName;
    std::string functionName;
    bool isHooked;
    std::string bytesHex;
    std::string diagnostic;
};

namespace Smile {
    std::vector<HookResult> ScanForHooks(DWORD pid);
}