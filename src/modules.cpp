#include "internal.hpp"

#include <softpub.h>
#include <tlhelp32.h>
#include <wincrypt.h>
#include <mscat.h>
#include <wintrust.h>

#include <array>

namespace rac::detail {
namespace {

struct TrustState {
    explicit TrustState(WINTRUST_DATA& trust) noexcept : data(trust) {}
    TrustState(const TrustState&) = delete;
    TrustState& operator=(const TrustState&) = delete;

    WINTRUST_DATA& data;
    GUID policy = WINTRUST_ACTION_GENERIC_VERIFY_V2;

    ~TrustState() noexcept {
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(nullptr, &policy, &data);
    }
};

Signature verified_signer(WINTRUST_DATA& data) {
    data.cbStruct = sizeof(data);
    data.dwUIChoice = WTD_UI_NONE;
    data.fdwRevocationChecks = WTD_REVOKE_NONE;
    data.dwStateAction = WTD_STATEACTION_VERIFY;
    data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE;
    TrustState state{data};
    Signature signature;
    signature.trusted = WinVerifyTrust(nullptr, &state.policy, &data) == ERROR_SUCCESS;
    if (signature.trusted) {
        auto* provider = WTHelperProvDataFromStateData(data.hWVTStateData);
        auto* signer = provider ? WTHelperGetProvSignerFromChain(provider, 0, FALSE, 0) : nullptr;
        auto* cert = signer ? WTHelperGetProvCertFromChain(signer, 0) : nullptr;
        if (cert && cert->pCert) {
            const auto length = CertGetNameStringW(cert->pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE,
                                                   0, nullptr, nullptr, 0);
            if (length > 1) {
                signature.publisher.resize(length);
                CertGetNameStringW(cert->pCert, CERT_NAME_SIMPLE_DISPLAY_TYPE,
                                   0, nullptr, signature.publisher.data(), length);
                signature.publisher.pop_back();
            }
        }
    }
    return signature;
}

Signature catalog_signature(const std::wstring& path, HANDLE file, const wchar_t* algorithm) {
    static const auto acquire = dll_export<decltype(&CryptCATAdminAcquireContext2)>(
        L"wintrust.dll", "CryptCATAdminAcquireContext2");
    static const auto hash_file = dll_export<decltype(&CryptCATAdminCalcHashFromFileHandle2)>(
        L"wintrust.dll", "CryptCATAdminCalcHashFromFileHandle2");
    static const auto first_catalog = dll_export<decltype(&CryptCATAdminEnumCatalogFromHash)>(
        L"wintrust.dll", "CryptCATAdminEnumCatalogFromHash");
    static const auto catalog_info = dll_export<decltype(&CryptCATCatalogInfoFromContext)>(
        L"wintrust.dll", "CryptCATCatalogInfoFromContext");
    static const auto release_catalog = dll_export<decltype(&CryptCATAdminReleaseCatalogContext)>(
        L"wintrust.dll", "CryptCATAdminReleaseCatalogContext");
    static const auto release_admin = dll_export<decltype(&CryptCATAdminReleaseContext)>(
        L"wintrust.dll", "CryptCATAdminReleaseContext");
    if (!acquire || !hash_file || !first_catalog || !catalog_info || !release_catalog || !release_admin) return {};

    HCATADMIN admin{};
    if (!acquire(&admin, nullptr, algorithm, nullptr, 0)) return {};
    const auto close_admin = [](HCATADMIN value) noexcept { release_admin(value, 0); };
    const std::unique_ptr<std::remove_pointer_t<HCATADMIN>, decltype(close_admin)> admin_ref(admin, close_admin);
    std::array<BYTE, 64> hash{};
    auto size = static_cast<DWORD>(hash.size());
    Signature result;
    LARGE_INTEGER start{};
    if (SetFilePointerEx(file, start, nullptr, FILE_BEGIN) &&
        hash_file(admin, file, &size, hash.data(), 0) && size <= hash.size()) {
        const auto close_catalog = [admin](HCATINFO value) noexcept { release_catalog(admin, value, 0); };
        const std::unique_ptr<std::remove_pointer_t<HCATINFO>, decltype(close_catalog)> catalog(
            first_catalog(admin, hash.data(), size, 0, nullptr), close_catalog);
        if (catalog) {
            CATALOG_INFO info{};
            info.cbStruct = sizeof(info);
            if (catalog_info(catalog.get(), &info, 0)) {
                constexpr wchar_t digits[] = L"0123456789ABCDEF";
                std::wstring tag;
                for (const auto byte : std::span(hash).first(size)) {
                    tag += digits[byte >> 4];
                    tag += digits[byte & 0xf];
                }
                WINTRUST_CATALOG_INFO member{};
                member.cbStruct = sizeof(member);
                member.pcwszCatalogFilePath = info.wszCatalogFile;
                member.pcwszMemberTag = tag.c_str();
                member.pcwszMemberFilePath = path.c_str();
                member.hMemberFile = file;
                member.pbCalculatedFileHash = hash.data();
                member.cbCalculatedFileHash = size;
                member.hCatAdmin = admin;
                WINTRUST_DATA data{};
                data.dwUnionChoice = WTD_CHOICE_CATALOG;
                data.pCatalog = &member;
                result = verified_signer(data);
            }
        }
    }
    return result;
}

Signature verify(const std::wstring& path) {
    WINTRUST_FILE_INFO file{};
    file.cbStruct = sizeof(file);
    file.pcwszFilePath = path.c_str();
    WINTRUST_DATA data{};
    data.dwUnionChoice = WTD_CHOICE_FILE;
    data.pFile = &file;
    auto result = verified_signer(data);
    if (result.trusted) return result;

    const Handle image(CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE,
                                  nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (!image) return result;
    result = catalog_signature(path, image.get(), L"SHA256");
    return result.trusted ? result : catalog_signature(path, image.get(), L"SHA1");
}

bool under(std::wstring_view path, std::wstring_view root) {
    return !root.empty() && path.size() > root.size() && same_path(path.substr(0, root.size()), root);
}

}

std::optional<Modules> list_modules(DWORD pid, Report& report) {
    for (int attempt = 0; attempt < 3; ++attempt) {
        Handle snapshot(CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, pid));
        if (!snapshot) {
            const auto error = GetLastError();
            if (error == ERROR_BAD_LENGTH && attempt < 2) continue;
            win_error(report, "module.status", L"Module snapshot failed", error);
            return std::nullopt;
        }
        MODULEENTRY32W entry{};
        entry.dwSize = sizeof(entry);
        if (!Module32FirstW(snapshot.get(), &entry)) {
            win_error(report, "module.status", L"Module iteration failed", GetLastError());
            return std::nullopt;
        }
        Modules modules;
        do {
            modules.push_back({reinterpret_cast<std::uintptr_t>(entry.modBaseAddr),
                               entry.modBaseSize, entry.szExePath});
        } while (Module32NextW(snapshot.get(), &entry));
        const auto error = GetLastError();
        if (error == ERROR_NO_MORE_FILES) return modules;
        win_error(report, "module.status", L"Module iteration truncated", error);
        return std::nullopt;
    }
    return std::nullopt;
}

const Signature& signature(const std::wstring& path, TrustCache& cache) {
    auto [entry, inserted] = cache.try_emplace(path);
    if (inserted) entry->second = verify(path);
    return entry->second;
}

bool overlay_publisher(const Signature& signature) {
    if (!signature.trusted) return false;
    constexpr std::wstring_view publishers[] = {
        L"Discord Inc.", L"Discord Inc", L"OBS Project", L"Valve Corp.",
        L"Valve Corporation", L"NVIDIA Corporation", L"Advanced Micro Devices, Inc.",
        L"MICRO-STAR INTERNATIONAL CO., LTD.", L"Unwinder"
    };
    for (auto publisher : publishers) if (same_path(signature.publisher, publisher)) return true;
    return false;
}

Severity hook_severity(const Signature* destination) {
    if (!destination || !destination->trusted) return Severity::high;
    return overlay_publisher(*destination) ? Severity::info : Severity::medium;
}

bool bundled_module(std::wstring_view path, std::wstring_view game_dir) {
    if (!under(path, game_dir)) return false;
    constexpr std::wstring_view runtime = L"runtimes\\win-x64\\native\\";
    const auto relative = path.substr(game_dir.size());
    return relative.find_first_of(L"\\/") == relative.npos || under(relative, runtime);
}

void check_modules(const Target& target, std::wstring_view game_dir, TrustCache& cache, Report& report) {
    std::array<wchar_t, MAX_PATH> windows{};
    const auto length = GetWindowsDirectoryW(windows.data(), MAX_PATH);
    if (!length || length >= windows.size()) diagnostic(report, "module.status", L"Windows directory unavailable");
    const auto root = length && length < windows.size() ? std::wstring(windows.data()) + L"\\" : L"";
    const auto system = root.empty() ? root : root + L"System32\\";
    const auto sxs = root.empty() ? root : root + L"WinSxS\\";
    for (const auto& module : target.modules) {
        if (bundled_module(module.path, game_dir) || under(module.path, system) || under(module.path, sxs))
            continue;
        const auto& trust = signature(module.path, cache);
        if (!trust.trusted)
            report.findings.push_back({"module.untrusted", Severity::medium, module.path});
    }
}

}
