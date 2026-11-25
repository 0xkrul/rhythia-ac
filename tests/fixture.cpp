#include <windows.h>

extern "C" decltype(&GetKeyboardType) __imp_GetKeyboardType;

extern "C" __declspec(dllexport) DWORD WINAPI FixtureVersion() {
    return static_cast<DWORD>(GetKeyboardType(0));
}

extern "C" __declspec(dllexport) decltype(&__imp_GetKeyboardType) WINAPI FixtureImportSlot() {
    return &__imp_GetKeyboardType;
}
