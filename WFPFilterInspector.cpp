// WFPFilterInspector.cpp - Énumération filtres Windows Filtering Platform
// Détection rootkits réseau et modifications suspectes
// Partie de WinToolsSuite - forensics.malware-analysis.windows-internals
// Unicode, Win32 GUI, Threading, UI Français, RAII, CSV UTF-8, Logging

#define UNICODE
#define _UNICODE
#define _WIN32_WINNT 0x0601
#include <windows.h>
#include <commctrl.h>
#include <fwpmu.h>
#include <vector>
#include <string>
#include <fstream>
#include <sstream>
#include <iomanip>
#include <cmath>
#include <set>

#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "fwpuclnt.lib")
#pragma comment(lib, "rpcrt4.lib")
#pragma comment(linker, "\"/manifestdependency:type='win32' name='Microsoft.Windows.Common-Controls' version='6.0.0.0' processorArchitecture='*' publickeytoken='6595b64144ccf1df' language='*'\"")

// === RAII Wrappers ===
class WFPEngine {
    HANDLE hEngine = nullptr;
public:
    WFPEngine() {}
    ~WFPEngine() { if (hEngine) FwpmEngineClose0(hEngine); }
    bool Open() {
        DWORD res = FwpmEngineOpen0(nullptr, RPC_C_AUTHN_WINNT, nullptr, nullptr, &hEngine);
        return res == ERROR_SUCCESS;
    }
    HANDLE Get() const { return hEngine; }
};

class FileHandle {
    HANDLE h = INVALID_HANDLE_VALUE;
public:
    explicit FileHandle(HANDLE handle) : h(handle) {}
    ~FileHandle() { if (h != INVALID_HANDLE_VALUE) CloseHandle(h); }
    HANDLE Get() const { return h; }
    bool IsValid() const { return h != INVALID_HANDLE_VALUE; }
};

// === Structures ===
struct WFPFilterInfo {
    std::wstring filterKey;
    std::wstring name;
    std::wstring layerName;
    UINT64 weight;
    std::wstring action;
    std::wstring provider;
    std::wstring conditions;
    bool suspect;
    std::wstring reason;
};

// === Globals ===
HWND g_hMainWnd = nullptr;
HWND g_hListView = nullptr;
HWND g_hStatusBar = nullptr;
HWND g_hBtnEnum = nullptr;
HWND g_hBtnExport = nullptr;
HWND g_hBtnCompare = nullptr;
HWND g_hBtnDelete = nullptr;
HINSTANCE g_hInst = nullptr;
std::vector<WFPFilterInfo> g_Filters;
HANDLE g_hScanThread = nullptr;
std::wstring g_LogFile = L"WFPFilterInspector_log.txt";

// === Logging ===
void Log(const std::wstring& msg) {
    SYSTEMTIME st;
    GetLocalTime(&st);

    std::wofstream log(g_LogFile, std::ios::app);
    if (log.is_open()) {
        log << L"[" << st.wYear << L"-"
            << std::setw(2) << std::setfill(L'0') << st.wMonth << L"-"
            << std::setw(2) << std::setfill(L'0') << st.wDay << L" "
            << std::setw(2) << std::setfill(L'0') << st.wHour << L":"
            << std::setw(2) << std::setfill(L'0') << st.wMinute << L":"
            << std::setw(2) << std::setfill(L'0') << st.wSecond << L"] "
            << msg << L"\n";
    }
}

void StatusBar(const std::wstring& msg) {
    if (g_hStatusBar) {
        SendMessageW(g_hStatusBar, SB_SETTEXTW, 0, (LPARAM)msg.c_str());
    }
    Log(msg);
}

// === Helper Functions ===
std::wstring GUIDToString(const GUID& guid) {
    wchar_t buf[64];
    swprintf_s(buf, L"{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
               guid.Data1, guid.Data2, guid.Data3,
               guid.Data4[0], guid.Data4[1], guid.Data4[2], guid.Data4[3],
               guid.Data4[4], guid.Data4[5], guid.Data4[6], guid.Data4[7]);
    return buf;
}

std::wstring GetLayerName(HANDLE hEngine, const GUID& layerKey) {
    FWPM_LAYER0* layer = nullptr;
    if (FwpmLayerGetByKey0(hEngine, &layerKey, &layer) == ERROR_SUCCESS && layer) {
        std::wstring name = layer->displayData.name ? layer->displayData.name : L"";
        FwpmFreeMemory0((void**)&layer);
        return name;
    }
    return GUIDToString(layerKey);
}

std::wstring GetProviderName(HANDLE hEngine, const GUID* providerKey) {
    if (!providerKey) return L"(Système)";

    FWPM_PROVIDER0* provider = nullptr;
    if (FwpmProviderGetByKey0(hEngine, providerKey, &provider) == ERROR_SUCCESS && provider) {
        std::wstring name = provider->displayData.name ? provider->displayData.name : L"";
        FwpmFreeMemory0((void**)&provider);
        return name;
    }
    return GUIDToString(*providerKey);
}

std::wstring GetActionString(FWP_ACTION_TYPE action) {
    switch (action) {
        case FWP_ACTION_BLOCK: return L"BLOCK";
        case FWP_ACTION_PERMIT: return L"PERMIT";
        case FWP_ACTION_CALLOUT_TERMINATING: return L"CALLOUT_TERM";
        case FWP_ACTION_CALLOUT_INSPECTION: return L"CALLOUT_INSP";
        case FWP_ACTION_CALLOUT_UNKNOWN: return L"CALLOUT_UNK";
        default: return L"UNKNOWN";
    }
}

std::wstring GetConditionsSummary(const FWPM_FILTER0* filter) {
    if (filter->numFilterConditions == 0) return L"(Aucune)";

    std::wstringstream ss;
    ss << filter->numFilterConditions << L" condition(s)";
    return ss.str();
}

bool IsFilterSuspect(const WFPFilterInfo& filter, std::wstring& reason) {
    // 1. Poids très élevé (> 15 = hijacking priorité)
    if (filter.weight > 15) {
        reason = L"Poids très élevé (" + std::to_wstring(filter.weight) + L")";
        return true;
    }

    // 2. Nom vide
    if (filter.name.empty()) {
        reason = L"Nom vide (anonyme)";
        return true;
    }

    // 3. Provider inconnu ou vide
    if (filter.provider.empty() || filter.provider == L"(Système)") {
        if (filter.weight > 10) {
            reason = L"Provider inconnu + poids élevé";
            return true;
        }
    }

    // 4. Action BLOCK avec poids élevé (peut bloquer tout le trafic)
    if (filter.action.find(L"BLOCK") != std::wstring::npos && filter.weight > 12) {
        reason = L"BLOCK avec poids critique";
        return true;
    }

    return false;
}

// === WFP Enumeration ===
void EnumerateWFPFilters() {
    g_Filters.clear();

    WFPEngine engine;
    if (!engine.Open()) {
        StatusBar(L"Erreur: Impossible d'ouvrir le moteur WFP (droits admin requis)");
        return;
    }

    HANDLE hEnum = nullptr;
    FWPM_FILTER0** filters = nullptr;
    UINT32 numFilters = 0;

    DWORD res = FwpmFilterCreateEnumHandle0(engine.Get(), nullptr, &hEnum);
    if (res != ERROR_SUCCESS) {
        StatusBar(L"Erreur: FwpmFilterCreateEnumHandle0 échoué");
        return;
    }

    int totalFilters = 0;
    do {
        res = FwpmFilterEnum0(engine.Get(), hEnum, 100, &filters, &numFilters);
        if (res == ERROR_SUCCESS && numFilters > 0) {
            for (UINT32 i = 0; i < numFilters; i++) {
                WFPFilterInfo info;

                info.filterKey = GUIDToString(filters[i]->filterKey);
                info.name = filters[i]->displayData.name ? filters[i]->displayData.name : L"";
                info.layerName = GetLayerName(engine.Get(), filters[i]->layerKey);
                info.weight = filters[i]->weight.type == FWP_UINT64 ? filters[i]->weight.uint64 : 0;
                info.action = GetActionString(filters[i]->action.type);
                info.provider = GetProviderName(engine.Get(), filters[i]->providerKey);
                info.conditions = GetConditionsSummary(filters[i]);

                std::wstring reason;
                info.suspect = IsFilterSuspect(info, reason);
                info.reason = reason;

                g_Filters.push_back(info);
                totalFilters++;
            }

            FwpmFreeMemory0((void**)&filters);
        }
    } while (res == ERROR_SUCCESS && numFilters > 0);

    FwpmFilterDestroyEnumHandle0(engine.Get(), hEnum);

    std::wstringstream ss;
    ss << totalFilters << L" filtres WFP énumérés";
    StatusBar(ss.str());
}

// === ListView Functions ===
void InitListView() {
    LVCOLUMNW lvc = {0};
    lvc.mask = LVCF_TEXT | LVCF_WIDTH;

    lvc.cx = 180; lvc.pszText = (LPWSTR)L"Nom Filtre"; ListView_InsertColumn(g_hListView, 0, &lvc);
    lvc.cx = 150; lvc.pszText = (LPWSTR)L"Layer"; ListView_InsertColumn(g_hListView, 1, &lvc);
    lvc.cx = 80; lvc.pszText = (LPWSTR)L"Poids"; ListView_InsertColumn(g_hListView, 2, &lvc);
    lvc.cx = 100; lvc.pszText = (LPWSTR)L"Action"; ListView_InsertColumn(g_hListView, 3, &lvc);
    lvc.cx = 140; lvc.pszText = (LPWSTR)L"Provider"; ListView_InsertColumn(g_hListView, 4, &lvc);
    lvc.cx = 100; lvc.pszText = (LPWSTR)L"Conditions"; ListView_InsertColumn(g_hListView, 5, &lvc);
    lvc.cx = 80; lvc.pszText = (LPWSTR)L"Suspect"; ListView_InsertColumn(g_hListView, 6, &lvc);
    lvc.cx = 200; lvc.pszText = (LPWSTR)L"Raison"; ListView_InsertColumn(g_hListView, 7, &lvc);

    ListView_SetExtendedListViewStyle(g_hListView, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES | LVS_EX_DOUBLEBUFFER);
}

void PopulateListView() {
    ListView_DeleteAllItems(g_hListView);

    LVITEMW lvi = {0};
    lvi.mask = LVIF_TEXT;

    for (size_t i = 0; i < g_Filters.size(); i++) {
        const auto& f = g_Filters[i];

        lvi.iItem = (int)i;
        lvi.iSubItem = 0; lvi.pszText = (LPWSTR)f.name.c_str(); ListView_InsertItem(g_hListView, &lvi);
        lvi.iSubItem = 1; lvi.pszText = (LPWSTR)f.layerName.c_str(); ListView_SetItem(g_hListView, &lvi);

        std::wstring weightStr = std::to_wstring(f.weight);
        lvi.iSubItem = 2; lvi.pszText = (LPWSTR)weightStr.c_str(); ListView_SetItem(g_hListView, &lvi);

        lvi.iSubItem = 3; lvi.pszText = (LPWSTR)f.action.c_str(); ListView_SetItem(g_hListView, &lvi);
        lvi.iSubItem = 4; lvi.pszText = (LPWSTR)f.provider.c_str(); ListView_SetItem(g_hListView, &lvi);
        lvi.iSubItem = 5; lvi.pszText = (LPWSTR)f.conditions.c_str(); ListView_SetItem(g_hListView, &lvi);
        lvi.iSubItem = 6; lvi.pszText = (LPWSTR)(f.suspect ? L"OUI" : L""); ListView_SetItem(g_hListView, &lvi);
        lvi.iSubItem = 7; lvi.pszText = (LPWSTR)f.reason.c_str(); ListView_SetItem(g_hListView, &lvi);
    }
}

// === CSV Export ===
void ExportToCSV(const std::wstring& filename) {
    FileHandle hFile(CreateFileW(filename.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (!hFile.IsValid()) {
        StatusBar(L"Erreur: Impossible de créer le fichier CSV");
        return;
    }

    // BOM UTF-8
    const unsigned char bom[] = {0xEF, 0xBB, 0xBF};
    DWORD written;
    WriteFile(hFile.Get(), bom, 3, &written, nullptr);

    std::wstringstream ss;
    ss << L"NomFiltre,Layer,Poids,Action,Provider,Conditions,Suspect,Raison\n";

    for (const auto& f : g_Filters) {
        ss << L"\"" << f.name << L"\",";
        ss << L"\"" << f.layerName << L"\",";
        ss << f.weight << L",";
        ss << L"\"" << f.action << L"\",";
        ss << L"\"" << f.provider << L"\",";
        ss << L"\"" << f.conditions << L"\",";
        ss << (f.suspect ? L"OUI" : L"NON") << L",";
        ss << L"\"" << f.reason << L"\"\n";
    }

    std::wstring data = ss.str();
    int len = WideCharToMultiByte(CP_UTF8, 0, data.c_str(), -1, nullptr, 0, nullptr, nullptr);
    if (len > 0) {
        std::vector<char> utf8(len);
        WideCharToMultiByte(CP_UTF8, 0, data.c_str(), -1, utf8.data(), len, nullptr, nullptr);
        WriteFile(hFile.Get(), utf8.data(), len - 1, &written, nullptr);
    }

    StatusBar(L"Baseline exportée: " + filename);
}

void CompareWithBaseline(const std::wstring& filename) {
    std::wifstream file(filename);
    if (!file.is_open()) {
        StatusBar(L"Erreur: Impossible d'ouvrir la baseline");
        return;
    }

    // Skip BOM UTF-8
    wchar_t bom;
    file >> bom;
    if (bom != 0xFEFF) file.seekg(0);

    std::set<std::wstring> baselineFilters;
    std::wstring line;
    std::getline(file, line); // Header

    while (std::getline(file, line)) {
        size_t pos = line.find(L',');
        if (pos != std::wstring::npos) {
            std::wstring name = line.substr(1, pos - 2); // Remove quotes
            baselineFilters.insert(name);
        }
    }

    int newFilters = 0;
    for (auto& f : g_Filters) {
        if (baselineFilters.find(f.name) == baselineFilters.end()) {
            f.suspect = true;
            f.reason = L"Nouveau filtre (absent de baseline)";
            newFilters++;
        }
    }

    PopulateListView();

    std::wstringstream ss;
    ss << newFilters << L" nouveaux filtres détectés vs baseline";
    StatusBar(ss.str());
}

// === Thread Scan ===
DWORD WINAPI ScanThread(LPVOID param) {
    StatusBar(L"Énumération des filtres WFP...");
    EnableWindow(g_hBtnEnum, FALSE);

    EnumerateWFPFilters();
    PopulateListView();

    int suspects = 0;
    for (const auto& f : g_Filters) {
        if (f.suspect) suspects++;
    }

    std::wstringstream ss;
    ss << g_Filters.size() << L" filtres énumérés, " << suspects << L" suspects";
    StatusBar(ss.str());

    EnableWindow(g_hBtnEnum, TRUE);
    return 0;
}

// === Window Procedure ===
LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
        case WM_CREATE: {
            // ListView
            g_hListView = CreateWindowExW(0, WC_LISTVIEWW, nullptr,
                WS_CHILD | WS_VISIBLE | WS_BORDER | LVS_REPORT | LVS_SINGLESEL,
                10, 10, 1180, 500, hwnd, (HMENU)1, g_hInst, nullptr);
            InitListView();

            // Buttons
            g_hBtnEnum = CreateWindowW(L"BUTTON", L"Énumérer Filtres",
                WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                10, 520, 140, 30, hwnd, (HMENU)2, g_hInst, nullptr);

            g_hBtnExport = CreateWindowW(L"BUTTON", L"Exporter Baseline",
                WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                160, 520, 140, 30, hwnd, (HMENU)3, g_hInst, nullptr);

            g_hBtnCompare = CreateWindowW(L"BUTTON", L"Comparer Baseline",
                WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                310, 520, 140, 30, hwnd, (HMENU)4, g_hInst, nullptr);

            g_hBtnDelete = CreateWindowW(L"BUTTON", L"Supprimer Filtre",
                WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                460, 520, 140, 30, hwnd, (HMENU)5, g_hInst, nullptr);

            // StatusBar
            g_hStatusBar = CreateWindowExW(0, STATUSCLASSNAMEW, nullptr,
                WS_CHILD | WS_VISIBLE | SBARS_SIZEGRIP,
                0, 0, 0, 0, hwnd, nullptr, g_hInst, nullptr);

            StatusBar(L"WFPFilterInspector v1.0 - Prêt (droits admin requis)");
            break;
        }

        case WM_COMMAND: {
            int id = LOWORD(wParam);

            if (id == 2) { // Énumérer
                if (g_hScanThread) CloseHandle(g_hScanThread);
                g_hScanThread = CreateThread(nullptr, 0, ScanThread, nullptr, 0, nullptr);
            }
            else if (id == 3) { // Exporter baseline
                if (g_Filters.empty()) {
                    StatusBar(L"Aucun filtre à exporter");
                    break;
                }

                wchar_t path[MAX_PATH];
                GetModuleFileNameW(nullptr, path, MAX_PATH);
                wcsrchr(path, L'\\')[1] = 0;
                wcscat_s(path, L"wfp_baseline.csv");

                ExportToCSV(path);
            }
            else if (id == 4) { // Comparer baseline
                if (g_Filters.empty()) {
                    StatusBar(L"Énumérez d'abord les filtres");
                    break;
                }

                wchar_t path[MAX_PATH];
                GetModuleFileNameW(nullptr, path, MAX_PATH);
                wcsrchr(path, L'\\')[1] = 0;
                wcscat_s(path, L"wfp_baseline.csv");

                CompareWithBaseline(path);
            }
            else if (id == 5) { // Supprimer filtre
                int sel = ListView_GetNextItem(g_hListView, -1, LVNI_SELECTED);
                if (sel == -1) {
                    StatusBar(L"Sélectionnez un filtre à supprimer");
                    break;
                }

                MessageBoxW(hwnd,
                    L"Fonctionnalité 'Supprimer Filtre' requiert FwpmFilterDeleteByKey0.\n"
                    L"ATTENTION: Supprimer des filtres système peut casser le réseau!\n"
                    L"Non implémenté pour sécurité (forensics en lecture seule).",
                    L"Avertissement", MB_ICONWARNING);
            }
            break;
        }

        case WM_SIZE: {
            int width = LOWORD(lParam);
            int height = HIWORD(lParam);

            MoveWindow(g_hListView, 10, 10, width - 20, height - 100, TRUE);
            MoveWindow(g_hBtnEnum, 10, height - 80, 140, 30, TRUE);
            MoveWindow(g_hBtnExport, 160, height - 80, 140, 30, TRUE);
            MoveWindow(g_hBtnCompare, 310, height - 80, 140, 30, TRUE);
            MoveWindow(g_hBtnDelete, 460, height - 80, 140, 30, TRUE);
            SendMessage(g_hStatusBar, WM_SIZE, 0, 0);
            break;
        }

        case WM_DESTROY:
            if (g_hScanThread) {
                WaitForSingleObject(g_hScanThread, 2000);
                CloseHandle(g_hScanThread);
            }
            PostQuitMessage(0);
            break;

        default:
            return DefWindowProcW(hwnd, msg, wParam, lParam);
    }
    return 0;
}

// === Entry Point ===
int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, LPWSTR, int nCmdShow) {
    g_hInst = hInstance;

    INITCOMMONCONTROLSEX icex = {0};
    icex.dwSize = sizeof(INITCOMMONCONTROLSEX);
    icex.dwICC = ICC_LISTVIEW_CLASSES | ICC_BAR_CLASSES;
    InitCommonControlsEx(&icex);

    WNDCLASSEXW wc = {0};
    wc.cbSize = sizeof(WNDCLASSEXW);
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInstance;
    wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wc.lpszClassName = L"WFPFilterInspectorClass";
    wc.hIcon = LoadIcon(nullptr, IDI_SHIELD);
    wc.hIconSm = LoadIcon(nullptr, IDI_SHIELD);

    RegisterClassExW(&wc);

    g_hMainWnd = CreateWindowExW(0, L"WFPFilterInspectorClass",
        L"WFPFilterInspector v1.0 - Énumération Filtres WFP | WinToolsSuite",
        WS_OVERLAPPEDWINDOW,
        CW_USEDEFAULT, CW_USEDEFAULT, 1220, 640,
        nullptr, nullptr, hInstance, nullptr);

    ShowWindow(g_hMainWnd, nCmdShow);
    UpdateWindow(g_hMainWnd);

    MSG msg;
    while (GetMessage(&msg, nullptr, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessage(&msg);
    }

    return (int)msg.wParam;
}
