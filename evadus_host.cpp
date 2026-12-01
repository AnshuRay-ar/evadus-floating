#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <tlhelp32.h>
#include <string>
#include <atomic>

static const DWORD ZBID_SYSTEM_TOOLS = 16;
static const wchar_t* OVERLAY_TITLE = L"Evadus AI Chat";

typedef BOOL (WINAPI *pSetWindowBand)(HWND, HWND, DWORD);
static pSetWindowBand SetWindowBand_ = nullptr;
typedef BOOL (WINAPI *pSetWindowDisplayAffinity)(HWND, DWORD);
static pSetWindowDisplayAffinity SetWindowDisplayAffinity_ = nullptr;
typedef BOOL (WINAPI *pQueryFullProcessImageNameW)(HANDLE, DWORD, LPWSTR, LPDWORD);
static pQueryFullProcessImageNameW QueryFullProcessImageNameW_ = nullptr;
typedef ULONGLONG (WINAPI *pGetTickCount64)(VOID);
static pGetTickCount64 GetTickCount64_ = nullptr;
static DWORD WINAPI WorkerThread(LPVOID);

static HANDLE g_child = nullptr;
static DWORD  g_childPid = 0;
static HWND   g_overlay = nullptr;
static HWND   g_browser = nullptr;
static HANDLE g_wake = nullptr;
static std::atomic<bool> g_run{ true };
static wchar_t g_script[MAX_PATH];

static void Log(const wchar_t* fmt, ...) {
    wchar_t path[MAX_PATH], buf[1024];
    ExpandEnvironmentStringsW(L"%APPDATA%\\Evadus\\host.log", path, MAX_PATH);
    FILE* f = _wfopen(path, L"a");
    if (!f) return;
    va_list ap; va_start(ap, fmt);
    vswprintf(buf, fmt, ap);
    va_end(ap);
    fwprintf(f, L"%s\n", buf);
    fclose(f);
}

static bool IsBrowserExe(const wchar_t* name) {
    const wchar_t* list[] = { L"msb.exe", L"mettlsecurebrowser.exe",
                              L"mettl secure browser.exe", L"lockdownbrowser.exe",
                              L"msb_launcher.exe" };
    for (auto s : list) if (_wcsicmp(name, s) == 0) return true;
    return false;
}

static void ProcName(DWORD pid, wchar_t* out, DWORD cch) {
    out[0] = 0;
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return;
    wchar_t full[MAX_PATH]; DWORD n = MAX_PATH;
    if (QueryFullProcessImageNameW_ && QueryFullProcessImageNameW_(h, 0, full, &n)) {
        const wchar_t* base = wcsrchr(full, L'\\');
        wcsncpy(out, base ? base + 1 : full, cch);
        if (cch) out[cch - 1] = 0;
    }
    CloseHandle(h);
}

struct FindCtx { HWND found; DWORD pid; int mode; };

static BOOL CALLBACK EnumProc(HWND h, LPARAM lp) {
    FindCtx* c = (FindCtx*)lp;
    if (!IsWindowVisible(h) || IsIconic(h)) return TRUE;

    DWORD pid = 0;
    GetWindowThreadProcessId(h, &pid);

    if (c->mode == 0) {                      // overlay: owned by child pid
        if (pid == c->pid) { c->found = h; return FALSE; }
    } else if (c->mode == 1) {               // browser: by image name
        wchar_t name[MAX_PATH];
        ProcName(pid, name, MAX_PATH);
        if (IsBrowserExe(name)) { c->found = h; return FALSE; }
    } else {                                 // browser fallback: by title
        wchar_t title[256];
        GetWindowTextW(h, title, 256);
        if (wcsstr(title, L"ettl") || wcsstr(title, L"ecure Browser")) {
            c->found = h; return FALSE;
        }
    }
    return TRUE;
}

static HWND FindOverlay() {
    FindCtx c{ nullptr, g_childPid, 0 };
    EnumWindows(EnumProc, (LPARAM)&c);
    return c.found;
}

static HWND FindBrowser() {
    FindCtx c{ nullptr, 0, 1 };
    EnumWindows(EnumProc, (LPARAM)&c);
    if (c.found) return c.found;
    FindCtx c2{ nullptr, 0, 2 };
    EnumWindows(EnumProc, (LPARAM)&c2);
    return c2.found;
}

static void Enforce() {
    if (!g_overlay || !IsWindow(g_overlay)) return;

    if (g_browser && IsWindow(g_browser)) {
        SetWindowLongPtrW(g_overlay, GWLP_HWNDPARENT, (LONG_PTR)g_browser);
        if (SetWindowBand_) SetWindowBand_(g_overlay, HWND_TOPMOST, ZBID_SYSTEM_TOOLS);
    }
    SetWindowPos(g_overlay, HWND_TOPMOST, 0, 0, 0, 0,
                 SWP_NOSIZE | SWP_NOMOVE | SWP_NOACTIVATE | SWP_NOSENDCHANGING);
}

static void CALLBACK WinEvent(HWINEVENTHOOK, DWORD ev, HWND, LONG, LONG, DWORD, DWORD) {
    if (ev == EVENT_SYSTEM_FOREGROUND || ev == EVENT_OBJECT_SHOW ||
        ev == EVENT_OBJECT_LOCATIONCHANGE)
        SetEvent(g_wake);
}

static bool SpawnChild() {
    wchar_t exe[MAX_PATH] = { 0 };

    wchar_t venv[MAX_PATH];
    if (GetEnvironmentVariableW(L"VIRTUAL_ENV", venv, MAX_PATH)) {
        swprintf(exe, L"%s\\Scripts\\pythonw.exe", venv);
        if (GetFileAttributesW(exe) == INVALID_FILE_ATTRIBUTES) exe[0] = 0;
    }

    if (!exe[0]) {
        if (!SearchPathW(nullptr, L"pythonw.exe", nullptr, MAX_PATH, exe, nullptr)) {
            Log(L"[-] pythonw.exe not found");
            return false;
        }
    }

    std::wstring cmd = L"\"" + std::wstring(exe) + L"\" \"" + g_script + L"\" --hosted";

    STARTUPINFOW si{ sizeof(si) };
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(exe, &cmd[0], nullptr, nullptr, FALSE,
                        CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        Log(L"[-] CreateProcess failed: %lu", GetLastError());
        return false;
    }
    g_child = pi.hProcess;
    g_childPid = pi.dwProcessId;
    CloseHandle(pi.hThread);
    Log(L"[+] child pid %lu", g_childPid);
    return true;
}

static void Worker() {
    ULONGLONG lastRespawn = 0, lastBrowser = 0, childDiedAt = 0, childSpawnedAt = 0;
    int respawnCount = 0;
    bool childDead = false;

    while (g_run) {
        if (!g_overlay || !IsWindow(g_overlay)) {
            g_overlay = FindOverlay();
            if (g_overlay) {
                if (SetWindowDisplayAffinity_) SetWindowDisplayAffinity_(g_overlay, 0x11);
                Log(L"[+] overlay hwnd %p", g_overlay);
            }
        }

        ULONGLONG now = GetTickCount64_ ? GetTickCount64_() : GetTickCount();
        if (now - lastBrowser > 1000) {
            lastBrowser = now;
            if (!g_browser || !IsWindow(g_browser)) g_browser = FindBrowser();
        }

        Enforce();

        // reset backoff counter after stable run
        if (g_child && now - childSpawnedAt > 60000) {
            respawnCount = 0;
            childSpawnedAt = now;
        }

        // watchdog
        if (g_child && WaitForSingleObject(g_child, 0) == WAIT_OBJECT_0 && !childDead) {
            DWORD ec = 0;
            GetExitCodeProcess(g_child, &ec);
            Log(L"[!] child died, exit=%lu", ec);
            CloseHandle(g_child); g_child = nullptr;
            g_overlay = nullptr;
            childDead = true;
            childDiedAt = now;
            respawnCount++;
        }
        if (childDead && !g_child) {
            ULONGLONG backoff = 1500ULL;
            for (int i = 1; i < respawnCount && i < 4; i++) backoff *= 2ULL;
            if (now - childDiedAt > backoff) {
                childDead = false;
                SpawnChild();
                childSpawnedAt = now;
            }
        }

        WaitForSingleObject(g_wake, 30);
    }
}

static DWORD WINAPI WorkerThread(LPVOID) {
    Worker();
    return 0;
}

int main() {
    CreateMutexW(nullptr, FALSE, L"Global\\EvadusHostMutex");
    if (GetLastError() == ERROR_ALREADY_EXISTS) return 0;

    wchar_t dir[MAX_PATH];
    ExpandEnvironmentStringsW(L"%APPDATA%\\Evadus", dir, MAX_PATH);
    CreateDirectoryW(dir, nullptr);

    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    SetWindowBand_ = (pSetWindowBand)GetProcAddress(u32, "SetWindowBand");
    SetWindowDisplayAffinity_ = (pSetWindowDisplayAffinity)GetProcAddress(u32, "SetWindowDisplayAffinity");
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    QueryFullProcessImageNameW_ = (pQueryFullProcessImageNameW)GetProcAddress(k32, "QueryFullProcessImageNameW");
    GetTickCount64_ = (pGetTickCount64)GetProcAddress(k32, "GetTickCount64");
    Log(L"[i] start, SetWindowBand=%p", SetWindowBand_);

    // masquerade own PEB
    wchar_t sys[MAX_PATH];
    GetSystemDirectoryW(sys, MAX_PATH);
    wcscat(sys, L"\\svchost.exe");
    // (PEB rewrite is done by the python child; host name is already svchost.exe)

    GetModuleFileNameW(nullptr, g_script, MAX_PATH);
    wchar_t* slash = wcsrchr(g_script, L'\\');
    if (slash) *(slash + 1) = 0;
    wcscat(g_script, L"evadus_floating.py");

    g_wake = CreateEventW(nullptr, FALSE, FALSE, nullptr);

    SetWinEventHook(EVENT_SYSTEM_FOREGROUND, EVENT_OBJECT_LOCATIONCHANGE,
                    nullptr, WinEvent, 0, 0,
                    WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNPROCESS);

    if (!SpawnChild()) return 1;

    CloseHandle(CreateThread(nullptr, 0, WorkerThread, nullptr, 0, nullptr));

    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    g_run = false;
    return 0;
}