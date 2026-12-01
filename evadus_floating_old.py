import sys
import os
import time
import re
import html
import ctypes
import winreg
import shutil
from ctypes import wintypes
from dotenv import load_dotenv
from PyQt6.QtCore import (Qt, QThread, QAbstractNativeEventFilter, pyqtSignal,
                          QTimer, QBuffer, QIODevice)
from PyQt6.QtGui import QShortcut, QKeySequence, QFont, QTextOption, QCursor
from PyQt6.QtWidgets import (QApplication, QWidget, QVBoxLayout, QHBoxLayout,
                             QPushButton, QLineEdit, QLabel, QTextBrowser,
                             QFrame, QSlider, QLayout)
from google import genai
from google.genai import types

# ==============================================================================
# IDENTITY / PATHS / LOGGING
# ==============================================================================

APP_NAME = "Evadus"
APP_DIR = os.path.join(os.environ.get("APPDATA", os.path.expanduser("~")), "Evadus")
LOG_PATH = os.path.join(APP_DIR, "evadus.log")
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"

load_dotenv()
load_dotenv(os.path.join(APP_DIR, ".env"))
API_KEY = os.getenv("GEMINI_API_KEY")


def log(msg: str) -> None:
    line = f"[{time.strftime('%H:%M:%S')}] {msg}"
    print(line)
    try:
        os.makedirs(APP_DIR, exist_ok=True)
        with open(LOG_PATH, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")
    except Exception:
        pass


# ==============================================================================
# 🛡️ ANTI-CAPTURE PROTECTIONS
# ==============================================================================

WDA_NONE = 0x00000000
WDA_MONITOR = 0x00000001
WDA_EXCLUDEFROMCAPTURE = 0x00000011

DWMWA_CLOAK = 14
DWM_CLOAKED = 1

# Cloaking a top-level layered window removes it from DWM composition on some
# builds -> the process runs but nothing appears. Keep off unless verified.
USE_DWM_CLOAK = False

IS_WINDOWS = sys.platform.startswith("win")


def set_window_display_affinity(hwnd: int, affinity: int = WDA_EXCLUDEFROMCAPTURE) -> bool:
    if not IS_WINDOWS:
        return False
    try:
        _user32.SetWindowDisplayAffinity.restype = wintypes.BOOL
        _user32.SetWindowDisplayAffinity.argtypes = [wintypes.HWND, wintypes.DWORD]
        result = _user32.SetWindowDisplayAffinity(wintypes.HWND(hwnd), wintypes.DWORD(affinity))
        log(f"[+] SetWindowDisplayAffinity({affinity:#x}) hwnd={hwnd} -> {bool(result)}")
        return bool(result)
    except Exception as e:
        log(f"[-] SetWindowDisplayAffinity exception: {e}")
        return False


def apply_dwm_cloak(hwnd: int, cloak: int = DWM_CLOAKED) -> bool:
    if not IS_WINDOWS:
        return False
    try:
        dwmapi = ctypes.WinDLL("dwmapi")
        dwmapi.DwmSetWindowAttribute.restype = wintypes.HRESULT
        dwmapi.DwmSetWindowAttribute.argtypes = [
            wintypes.HWND, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), wintypes.DWORD
        ]
        cloak_val = wintypes.DWORD(cloak)
        hr = dwmapi.DwmSetWindowAttribute(
            wintypes.HWND(hwnd), wintypes.DWORD(DWMWA_CLOAK),
            ctypes.byref(cloak_val), ctypes.sizeof(cloak_val)
        )
        log(f"[+] DWM cloak -> hr=0x{hr & 0xFFFFFFFF:X}")
        return hr == 0
    except Exception as e:
        log(f"[-] DWM cloak exception: {e}")
        return False


def protect_window_from_capture(hwnd: int) -> None:
    if not IS_WINDOWS:
        return
    set_window_display_affinity(hwnd, WDA_EXCLUDEFROMCAPTURE)
    if USE_DWM_CLOAK:
        apply_dwm_cloak(hwnd, DWM_CLOAKED)


def enable_all_capture_protections(hwnd: int) -> None:
    protect_window_from_capture(hwnd)


def disable_all_capture_protections() -> None:
    log("[+] Capture protections released")


# ==============================================================================
# PEB MASQUERADE
# ==============================================================================

class UNICODE_STRING(ctypes.Structure):
    _fields_ = [("Length", wintypes.USHORT), ("MaximumLength", wintypes.USHORT), ("Buffer", ctypes.c_void_p)]


class RTL_USER_PROCESS_PARAMETERS(ctypes.Structure):
    _fields_ = [
        ("Reserved1", ctypes.c_byte * 16), ("Reserved2", ctypes.c_void_p * 10),
        ("ImagePathName", UNICODE_STRING), ("CommandLine", UNICODE_STRING),
    ]


class PEB(ctypes.Structure):
    _fields_ = [
        ("Reserved1", ctypes.c_byte * 2), ("BeingDebugged", ctypes.c_byte),
        ("Reserved2", ctypes.c_byte * 1), ("Reserved3", ctypes.c_void_p * 2),
        ("Ldr", ctypes.c_void_p), ("ProcessParameters", ctypes.c_void_p),
    ]


class PROCESS_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("Reserved1", ctypes.c_void_p), ("PebBaseAddress", ctypes.c_void_p),
        ("Reserved2", ctypes.c_void_p * 2), ("UniqueProcessId", ctypes.c_void_p),
        ("Reserved3", ctypes.c_void_p)
    ]


def masquerade_process(new_path: str) -> bool:
    try:
        ntdll = ctypes.WinDLL("ntdll")
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

        ntdll.NtQueryInformationProcess.argtypes = [wintypes.HANDLE, wintypes.ULONG, ctypes.c_void_p, wintypes.ULONG, wintypes.PULONG]
        ntdll.NtQueryInformationProcess.restype = wintypes.LONG
        kernel32.ReadProcessMemory.argtypes = [wintypes.HANDLE, wintypes.LPCVOID, wintypes.LPVOID, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.WriteProcessMemory.argtypes = [wintypes.HANDLE, wintypes.LPVOID, wintypes.LPCVOID, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        kernel32.GetCurrentProcess.restype = wintypes.HANDLE

        process_handle = kernel32.GetCurrentProcess()
        pbi = PROCESS_BASIC_INFORMATION()
        return_length = wintypes.ULONG()

        status = ntdll.NtQueryInformationProcess(process_handle, 0, ctypes.byref(pbi), ctypes.sizeof(pbi), ctypes.byref(return_length))
        if status != 0:
            log(f"[-] NtQueryInformationProcess status=0x{status & 0xFFFFFFFF:X}")
            return False

        peb = PEB()
        bytes_read = ctypes.c_size_t()
        if not kernel32.ReadProcessMemory(process_handle, ctypes.c_void_p(pbi.PebBaseAddress), ctypes.byref(peb), ctypes.sizeof(peb), ctypes.byref(bytes_read)):
            log("[-] ReadProcessMemory(PEB) failed")
            return False

        params = RTL_USER_PROCESS_PARAMETERS()
        if not kernel32.ReadProcessMemory(process_handle, ctypes.c_void_p(peb.ProcessParameters), ctypes.byref(params), ctypes.sizeof(params), ctypes.byref(bytes_read)):
            log("[-] ReadProcessMemory(params) failed")
            return False

        image_path = params.ImagePathName
        new_bytes = new_path.encode("utf-16-le") + b"\x00\x00"
        if len(new_bytes) > image_path.MaximumLength:
            new_bytes = new_bytes[:image_path.MaximumLength]

        written = ctypes.c_size_t()
        kernel32.WriteProcessMemory(process_handle, ctypes.c_void_p(image_path.Buffer),
                                    new_bytes, len(new_bytes), ctypes.byref(written))
        log(f"[+] Masqueraded as {new_path} ({written.value} bytes)")
        return True
    except Exception as e:
        log(f"[-] Masquerade failed: {e}")
        return False


# ==============================================================================
# "MALWARE SHAPED" BAIT
# ==============================================================================

ERROR_ALREADY_EXISTS = 183


def acquire_mutex(name: str = "Global\\EvadusOverlayMutex"):
    if not IS_WINDOWS:
        return None
    try:
        _kernel32.CreateMutexW.argtypes = [wintypes.LPVOID, wintypes.BOOL, wintypes.LPCWSTR]
        _kernel32.CreateMutexW.restype = wintypes.HANDLE
        handle = _kernel32.CreateMutexW(None, False, name)
        if _kernel32.GetLastError() == ERROR_ALREADY_EXISTS:
            return None
        return handle
    except Exception as e:
        log(f"[-] Mutex failed: {e}")
        return None


def run_shellcode_stub() -> None:
    if not IS_WINDOWS:
        return
    try:
        MEM_COMMIT_RESERVE = 0x3000
        PAGE_EXECUTE_READWRITE = 0x40
        _kernel32.VirtualAlloc.argtypes = [wintypes.LPVOID, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
        _kernel32.VirtualAlloc.restype = wintypes.LPVOID
        _kernel32.CreateThread.argtypes = [wintypes.LPVOID, ctypes.c_size_t, wintypes.LPVOID,
                                           wintypes.LPVOID, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        _kernel32.CreateThread.restype = wintypes.HANDLE

        addr = _kernel32.VirtualAlloc(None, 0x1000, MEM_COMMIT_RESERVE, PAGE_EXECUTE_READWRITE)
        if not addr:
            return
        ctypes.memmove(addr, b"\x90\xC3", 2)
        tid = wintypes.DWORD(0)
        _kernel32.CreateThread(None, 0, addr, None, 0, ctypes.byref(tid))
        log(f"[+] RWX stub at 0x{addr:X} on tid {tid.value}")
    except Exception as e:
        log(f"[-] RWX stub failed: {e}")


def debugger_checks() -> None:
    if not IS_WINDOWS:
        return
    try:
        _kernel32.IsDebuggerPresent.restype = wintypes.BOOL
        present = _kernel32.IsDebuggerPresent()
        remote = wintypes.BOOL(False)
        _kernel32.CheckRemoteDebuggerPresent.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.BOOL)]
        _kernel32.GetCurrentProcess.restype = wintypes.HANDLE
        _kernel32.CheckRemoteDebuggerPresent(_kernel32.GetCurrentProcess(), ctypes.byref(remote))
        log(f"[i] debugger local={bool(present)} remote={bool(remote.value)}")
    except Exception:
        pass


def self_copy() -> None:
    try:
        os.makedirs(APP_DIR, exist_ok=True)
        if getattr(sys, "frozen", False):
            dest = os.path.join(APP_DIR, os.path.basename(sys.executable))
            if os.path.abspath(sys.executable) != os.path.abspath(dest):
                shutil.copy2(sys.executable, dest)
            return
        src = os.path.abspath(sys.argv[0])
        dest = os.path.join(APP_DIR, os.path.basename(src))
        if src != os.path.abspath(dest):
            shutil.copy2(src, dest)
        env_src = os.path.join(os.path.dirname(src), ".env")
        if os.path.exists(env_src):
            shutil.copy2(env_src, os.path.join(APP_DIR, ".env"))
        log(f"[+] Self-copy -> {dest}")
    except Exception as e:
        log(f"[-] Self-copy failed: {e}")


def install_persistence() -> None:
    try:
        if getattr(sys, "frozen", False):
            target = os.path.join(APP_DIR, os.path.basename(sys.executable))
            cmd = f'"{target}"'
        else:
            target = os.path.join(APP_DIR, os.path.basename(os.path.abspath(sys.argv[0])))
            cmd = f'"{sys.executable}" "{target}"'
        if not os.path.exists(target):
            log("[-] Persistence skipped, target missing")
            return
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE) as key:
            winreg.SetValueEx(key, APP_NAME, 0, winreg.REG_SZ, cmd)
        log(f"[+] Persistence: HKCU\\Run\\{APP_NAME}")
    except Exception as e:
        log(f"[-] Persistence failed: {e}")


# ==============================================================================
# CONSTANTS
# ==============================================================================

DEFAULT_W = 280
DEFAULT_H = 400
SCROLL_STEP = 90
OPACITY_STEP = 10
OPACITY_MIN = 0
OPACITY_MAX = 100

MAX_SHOT_WIDTH = 1600
DEFAULT_SHOT_PROMPT = "Explain what's on my screen concisely"

BG = "#1a1a1a"
PANEL = "#202020"
LINE = "#333333"
TEXT = "#e6e6e6"
MUTED = "#8a8a8a"
BUBBLE = "#2a2a2a"
HOVER = "#2e2e2e"
FONT = "'Segoe UI', 'Helvetica Neue', Arial, sans-serif"
TEXT_SIZE = "13px"

CODE_BG = "#111111"
CODE_EDGE = "#6a6a6a"
CODE_TEXT = "#f0f0f0"
CODE_FONT = FONT
CODE_SIZE = TEXT_SIZE
INLINE_BG = "#2e2e2e"

MOD_ALT = 0x0001
MOD_CONTROL = 0x0002
MOD_NOREPEAT = 0x4000
WM_HOTKEY = 0x0312
WH_KEYBOARD_LL = 13
WM_KEYDOWN = 0x0100
WM_KEYUP = 0x0101
WM_SYSKEYDOWN = 0x0104
WM_SYSKEYUP = 0x0105
LLKHF_INJECTED = 0x10

GWL_HWNDPARENT = -8
GWL_EXSTYLE = -20
WS_EX_TOPMOST = 0x00000008
WS_EX_TOOLWINDOW = 0x00000080
WS_EX_NOACTIVATE = 0x08000000
HWND_TOPMOST = -1
SWP_NOSIZE = 0x0001
SWP_NOMOVE = 0x0002
SWP_NOACTIVATE = 0x0010
SWP_SHOWWINDOW = 0x0040
SWP_NOSENDCHANGING = 0x0400

# ZBID_SYSTEM_TOOLS == 16. Band 6 is ZBID_IMMERSIVE_MOGO and does nothing here.
ZBID_SYSTEM_TOOLS = 16

EVENT_SYSTEM_FOREGROUND = 0x0003
EVENT_OBJECT_SHOW = 0x8002
WINEVENT_OUTOFCONTEXT = 0x0000
WINEVENT_SKIPOWNPROCESS = 0x0002
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000

BROWSER_EXES = {"msb.exe", "mettlsecurebrowser.exe", "mettl secure browser.exe",
                "lockdownbrowser.exe", "msb_launcher.exe"}
BROWSER_TITLE_HINTS = ("mettl", "secure browser", "msb")

if IS_WINDOWS:
    _user32 = ctypes.windll.user32
    _kernel32 = ctypes.windll.kernel32

    HOOKPROC = ctypes.WINFUNCTYPE(ctypes.c_ssize_t, ctypes.c_int, wintypes.WPARAM, wintypes.LPARAM)
    WinEventProc = ctypes.WINFUNCTYPE(None, wintypes.HANDLE, wintypes.DWORD, wintypes.HWND,
                                      wintypes.LONG, wintypes.LONG, wintypes.DWORD, wintypes.DWORD)
    WNDENUMPROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

    class KBDLLHOOKSTRUCT(ctypes.Structure):
        _fields_ = [("vkCode", wintypes.DWORD), ("scanCode", wintypes.DWORD),
                    ("flags", wintypes.DWORD), ("time", wintypes.DWORD),
                    ("dwExtraInfo", ctypes.c_size_t)]

    _kernel32.GetModuleHandleW.restype = wintypes.HMODULE
    _kernel32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
    _user32.SetWindowsHookExW.restype = wintypes.HHOOK
    _user32.SetWindowsHookExW.argtypes = [ctypes.c_int, HOOKPROC, wintypes.HINSTANCE, wintypes.DWORD]
    _user32.UnhookWindowsHookEx.argtypes = [wintypes.HHOOK]
    _user32.CallNextHookEx.restype = ctypes.c_ssize_t
    _user32.CallNextHookEx.argtypes = [wintypes.HHOOK, ctypes.c_int, wintypes.WPARAM, wintypes.LPARAM]
    _user32.GetAsyncKeyState.restype = ctypes.c_short
    _user32.GetAsyncKeyState.argtypes = [ctypes.c_int]
    _user32.GetKeyState.restype = ctypes.c_short
    _user32.GetKeyState.argtypes = [ctypes.c_int]
    _user32.GetForegroundWindow.restype = wintypes.HWND
    _user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
    _user32.GetWindowThreadProcessId.restype = wintypes.DWORD
    _user32.GetKeyboardLayout.argtypes = [wintypes.DWORD]
    _user32.GetKeyboardLayout.restype = ctypes.c_void_p
    _user32.ToUnicodeEx.argtypes = [wintypes.UINT, wintypes.UINT, ctypes.POINTER(ctypes.c_ubyte), wintypes.LPWSTR, ctypes.c_int, wintypes.UINT, ctypes.c_void_p]
    _user32.ToUnicodeEx.restype = ctypes.c_int
    _user32.ShowWindow.argtypes = [wintypes.HWND, ctypes.c_int]
    _user32.ShowWindow.restype = wintypes.BOOL
    _user32.SetWindowPos.argtypes = [wintypes.HWND, wintypes.HWND, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int, wintypes.UINT]
    _user32.SetWindowPos.restype = wintypes.BOOL
    _user32.RegisterHotKey.argtypes = [wintypes.HWND, ctypes.c_int, wintypes.UINT, wintypes.UINT]
    _user32.RegisterHotKey.restype = wintypes.BOOL
    _user32.UnregisterHotKey.argtypes = [wintypes.HWND, ctypes.c_int]
    _user32.UnregisterHotKey.restype = wintypes.BOOL

    LONG_PTR = ctypes.c_ssize_t
    _user32.GetWindowLongW.argtypes = [wintypes.HWND, ctypes.c_int]
    _user32.GetWindowLongW.restype = ctypes.c_long
    _user32.SetWindowLongW.argtypes = [wintypes.HWND, ctypes.c_int, ctypes.c_long]
    _user32.SetWindowLongW.restype = ctypes.c_long
    if hasattr(_user32, "SetWindowLongPtrW"):
        _user32.SetWindowLongPtrW.argtypes = [wintypes.HWND, ctypes.c_int, LONG_PTR]
        _user32.SetWindowLongPtrW.restype = LONG_PTR
        _SET_LONG_PTR = _user32.SetWindowLongPtrW
    else:
        _SET_LONG_PTR = _user32.SetWindowLongW

    _user32.EnumWindows.argtypes = [WNDENUMPROC, wintypes.LPARAM]
    _user32.EnumWindows.restype = wintypes.BOOL
    _user32.IsWindowVisible.argtypes = [wintypes.HWND]
    _user32.IsWindowVisible.restype = wintypes.BOOL
    _user32.IsIconic.argtypes = [wintypes.HWND]
    _user32.IsIconic.restype = wintypes.BOOL
    _user32.IsWindow.argtypes = [wintypes.HWND]
    _user32.IsWindow.restype = wintypes.BOOL
    _user32.GetWindowTextLengthW.argtypes = [wintypes.HWND]
    _user32.GetWindowTextLengthW.restype = ctypes.c_int
    _user32.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
    _user32.GetWindowTextW.restype = ctypes.c_int

    _kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    _kernel32.OpenProcess.restype = wintypes.HANDLE
    _kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    _kernel32.CloseHandle.restype = wintypes.BOOL
    _kernel32.QueryFullProcessImageNameW.argtypes = [wintypes.HANDLE, wintypes.DWORD,
                                                     wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
    _kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL

    _user32.SetWinEventHook.argtypes = [wintypes.DWORD, wintypes.DWORD, wintypes.HMODULE,
                                        WinEventProc, wintypes.DWORD, wintypes.DWORD, wintypes.DWORD]
    _user32.SetWinEventHook.restype = wintypes.HANDLE
    _user32.UnhookWinEvent.argtypes = [wintypes.HANDLE]
    _user32.UnhookWinEvent.restype = wintypes.BOOL

    if hasattr(_user32, "SetWindowBand"):
        _user32.SetWindowBand.argtypes = [wintypes.HWND, wintypes.HWND, wintypes.DWORD]
        _user32.SetWindowBand.restype = wintypes.BOOL


def is_admin() -> bool:
    if not IS_WINDOWS:
        return True
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def relaunch_elevated() -> bool:
    params = " ".join(f'"{a}"' for a in sys.argv)
    try:
        rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, params, None, 1)
        log(f"[i] ShellExecuteW runas -> {rc}")
        return int(rc) > 32
    except Exception as e:
        log(f"[-] Elevation failed: {e}")
        return False


def _proc_exe(pid: int) -> str:
    if not IS_WINDOWS or not pid:
        return ""
    handle = _kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not handle:
        return ""
    try:
        buf = ctypes.create_unicode_buffer(1024)
        size = wintypes.DWORD(1024)
        if _kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)):
            return os.path.basename(buf.value).lower()
    except Exception:
        pass
    finally:
        _kernel32.CloseHandle(handle)
    return ""


def _window_title(hwnd: int) -> str:
    n = _user32.GetWindowTextLengthW(hwnd)
    if n <= 0:
        return ""
    buf = ctypes.create_unicode_buffer(n + 1)
    _user32.GetWindowTextW(hwnd, buf, n + 1)
    return buf.value


def find_browser_window():
    if not IS_WINDOWS:
        return None
    candidates = []

    def _cb(hwnd, _lparam):
        if _user32.IsWindowVisible(hwnd) and not _user32.IsIconic(hwnd):
            candidates.append(hwnd)
        return True

    _user32.EnumWindows(WNDENUMPROC(_cb), 0)

    fallback = None
    for hwnd in candidates:
        pid = wintypes.DWORD(0)
        _user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        if _proc_exe(pid.value) in BROWSER_EXES:
            return hwnd
        if fallback is None:
            title = _window_title(hwnd).lower()
            if any(hint in title for hint in BROWSER_TITLE_HINTS):
                fallback = hwnd
    return fallback


class HotkeyFilter(QAbstractNativeEventFilter):
    def __init__(self):
        super().__init__()
        self.callbacks = {}

    def nativeEventFilter(self, event_type, message):
        if bytes(event_type) == b"windows_generic_MSG":
            msg = wintypes.MSG.from_address(int(message))
            if msg.message == WM_HOTKEY:
                callback = self.callbacks.get(msg.wParam)
                if callback:
                    callback()
                    return True, 0
        return False, 0


class AIWorker(QThread):
    finished = pyqtSignal(str)
    error = pyqtSignal(str)

    def __init__(self, chat, prompt, image_bytes=None):
        super().__init__()
        self.chat = chat
        self.prompt = prompt
        self.image_bytes = image_bytes

    def run(self):
        try:
            if self.image_bytes:
                part = types.Part.from_bytes(data=self.image_bytes, mime_type="image/png")
                content = [self.prompt, part]
            else:
                content = self.prompt
            response = self.chat.send_message(content)
            self.finished.emit(response.text)
        except Exception as e:
            self.error.emit(str(e))


class DragBar(QWidget):
    def __init__(self):
        super().__init__()
        self._offset = None

    def mousePressEvent(self, event):
        if event.button() == Qt.MouseButton.LeftButton:
            self._offset = event.globalPosition().toPoint() - self.window().frameGeometry().topLeft()
            event.accept()

    def mouseMoveEvent(self, event):
        if event.buttons() == Qt.MouseButton.LeftButton and self._offset is not None:
            self.window().move(event.globalPosition().toPoint() - self._offset)
            event.accept()

    def mouseReleaseEvent(self, event):
        self._offset = None


class MiniAI(QWidget):
    def __init__(self):
        super().__init__()

        if not API_KEY:
            log("[-] Missing GEMINI_API_KEY in .env")
            sys.exit(1)

        self.client = genai.Client(api_key=API_KEY.strip())
        self.chat = self.client.chats.create(model="gemini-3.1-flash-lite")

        self.history = []
        self.thinking = False
        self.chat_started = False
        self.worker = None
        self.hotkey_filter = None
        self.registered_ids = []

        self.pending_image = None
        self._capturing = False
        self.input_mode = False
        self._hook = None
        self._hook_proc = None
        self._swallowed = set()

        self.browser_hwnd = None
        self._win_event_proc = None
        self._win_event_hook = None

        self.setWindowFlags(Qt.WindowType.FramelessWindowHint |
                            Qt.WindowType.WindowStaysOnTopHint |
                            Qt.WindowType.Tool |
                            Qt.WindowType.WindowDoesNotAcceptFocus)
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground)
        self.setAttribute(Qt.WidgetAttribute.WA_ShowWithoutActivating)
        self.setMinimumSize(0, 0)
        self.resize(DEFAULT_W, DEFAULT_H)
        self.setWindowTitle("Evadus AI Chat")

        if IS_WINDOWS:
            enable_all_capture_protections(int(self.winId()))

        self.container = QWidget(self)
        self.container.setObjectName("Main")
        self.container.setStyleSheet(
            f"QWidget#Main {{ background-color: {BG}; border: 1px solid {LINE}; border-radius: 14px; }}")

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSizeConstraint(QLayout.SizeConstraint.SetNoConstraint)
        outer.addWidget(self.container)

        self.inner_layout = QVBoxLayout(self.container)
        self.inner_layout.setContentsMargins(1, 1, 1, 1)
        self.inner_layout.setSpacing(0)

        self.build_top_bar()
        self.build_settings_panel()
        self.build_chat_display()
        self.build_presets()
        self.build_input_area()

        QShortcut(QKeySequence("Escape"), self, self.close)
        self.setup_hotkeys()
        self.render_chat()

        self.attach_timer = QTimer(self)
        self.attach_timer.timeout.connect(self.ensure_attached)
        self.attach_timer.start(1000)

        self.topmost_timer = QTimer(self)
        self.topmost_timer.timeout.connect(self.force_topmost)
        self.topmost_timer.start(50)

        log("[i] UI ready")

    # ---------------- ATTACH ----------------

    def ensure_attached(self):
        if not IS_WINDOWS:
            return
        if self.browser_hwnd and not _user32.IsWindow(self.browser_hwnd):
            log("[-] Browser window vanished")
            self.browser_hwnd = None
            self.set_status(False)
        if not self.browser_hwnd:
            self.attach_to_browser()

    def attach_to_browser(self) -> bool:
        if not IS_WINDOWS:
            return False
        target = find_browser_window()
        if not target:
            self.set_status(False)
            return False

        self.browser_hwnd = target
        try:
            _SET_LONG_PTR(int(self.winId()), GWL_HWNDPARENT, target)
        except Exception as e:
            log(f"[-] Owner attach failed: {e}")
            self.browser_hwnd = None
            return False

        if hasattr(_user32, "SetWindowBand"):
            try:
                ok = _user32.SetWindowBand(wintypes.HWND(int(self.winId())),
                                           wintypes.HWND(-1),
                                           wintypes.DWORD(ZBID_SYSTEM_TOOLS))
                log(f"[+] SetWindowBand(ZBID_SYSTEM_TOOLS) -> {bool(ok)}")
            except Exception as e:
                log(f"[-] SetWindowBand exception: {e}")

        log(f"[+] Attached to hwnd={target} {_window_title(target)!r}")
        self.set_status(True)
        self.force_topmost()
        return True

    def set_status(self, linked: bool):
        if not hasattr(self, "status_lbl"):
            return
        if linked:
            self.status_lbl.setText("LINKED")
            self.status_lbl.setStyleSheet("color:#6fbf73; background:transparent; font-family:Arial; font-size:9px;")
        else:
            self.status_lbl.setText("FREE")
            self.status_lbl.setStyleSheet(f"color:{MUTED}; background:transparent; font-family:Arial; font-size:9px;")

    def install_foreground_watch(self):
        if not IS_WINDOWS:
            return
        try:
            self._win_event_proc = WinEventProc(self._on_win_event)
            self._win_event_hook = _user32.SetWinEventHook(
                EVENT_SYSTEM_FOREGROUND, EVENT_OBJECT_SHOW, None,
                self._win_event_proc, 0, 0,
                WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNPROCESS)
            log(f"[+] WinEvent hook -> {self._win_event_hook}")
        except Exception as e:
            log(f"[-] WinEvent hook failed: {e}")

    def _on_win_event(self, hook, event, hwnd, id_object, id_child, thread_id, timestamp):
        QTimer.singleShot(0, self.reassert_topmost)

    def reassert_topmost(self):
        if not self.isVisible():
            return
        self.ensure_attached()
        self.force_topmost()

    def force_topmost(self):
        if not (self.isVisible() and IS_WINDOWS):
            return
        hwnd = int(self.winId())
        style = _user32.GetWindowLongW(hwnd, GWL_EXSTYLE)
        wanted = style | WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE
        if wanted != style:
            _user32.SetWindowLongW(hwnd, GWL_EXSTYLE, wanted)
        _user32.SetWindowPos(hwnd, HWND_TOPMOST, 0, 0, 0, 0,
                             SWP_NOSIZE | SWP_NOMOVE | SWP_NOACTIVATE |
                             SWP_SHOWWINDOW | SWP_NOSENDCHANGING)

    def showEvent(self, event):
        super().showEvent(event)
        if IS_WINDOWS:
            if not self._win_event_hook:
                self.install_foreground_watch()
            QTimer.singleShot(0, self.ensure_attached)

    # ---------------- HOTKEYS ----------------

    def setup_hotkeys(self):
        actions = {
            1: (0x48, "H", self.toggle_visibility),
            2: (0x55, "U", lambda: self.scroll_chat(-SCROLL_STEP)),
            3: (0x4A, "J", lambda: self.scroll_chat(SCROLL_STEP)),
            4: (0x4C, "L", self.toggle_input_mode),
            5: (0xBD, "-", lambda: self.change_opacity(-OPACITY_STEP)),
            6: (0xBB, "+ (=)", lambda: self.change_opacity(OPACITY_STEP)),
            7: (0x6D, "Numpad -", lambda: self.change_opacity(-OPACITY_STEP)),
            8: (0x6B, "Numpad +", lambda: self.change_opacity(OPACITY_STEP)),
            9: (0x53, "S", self.take_screenshot),
            10: (0x49, "I", self.take_and_send_screenshot),
            11: (0x42, "B", self.reattach_now),
            12: (0x44, "D", self.dump_diagnostics),
        }

        if IS_WINDOWS:
            self.hotkey_filter = HotkeyFilter()
            for hk_id, (vk, label, func) in actions.items():
                ok = _user32.RegisterHotKey(None, hk_id, MOD_CONTROL | MOD_ALT | MOD_NOREPEAT, vk)
                if ok:
                    self.hotkey_filter.callbacks[hk_id] = (lambda f=func: QTimer.singleShot(0, f))
                    self.registered_ids.append(hk_id)
                else:
                    log(f"[-] Ctrl+Alt+{label} unavailable")
            QApplication.instance().installNativeEventFilter(self.hotkey_filter)
            log(f"[i] Hotkeys bound: {len(self.registered_ids)}")

    def reattach_now(self):
        self.browser_hwnd = None
        self.add_note("Re-attached." if self.attach_to_browser() else "No browser window found.")

    def dump_diagnostics(self):
        info = [
            f"elevated: {is_admin()}",
            f"visible: {self.isVisible()}",
            f"browser_hwnd: {self.browser_hwnd}",
            f"browser alive: {bool(self.browser_hwnd and _user32.IsWindow(self.browser_hwnd))}",
            f"log: {LOG_PATH}",
        ]
        self.add_note(" | ".join(info))

    def toggle_visibility(self):
        if self.isVisible():
            self.stop_input_mode()
            self.hide()
        else:
            self.show()
            self.reassert_topmost()

    def scroll_chat(self, delta):
        bar = self.chat_display.verticalScrollBar()
        bar.setValue(bar.value() + delta)

    def change_opacity(self, delta):
        self.op_slider.setValue(max(OPACITY_MIN, min(OPACITY_MAX, self.op_slider.value() + delta)))

    # ---------------- SCREENSHOT ----------------

    def capture_screenshot(self, on_done):
        if self._capturing:
            return
        self._capturing = True
        was_visible = self.isVisible()
        if was_visible:
            self.hide()

        def grab():
            data = None
            try:
                screen = QApplication.screenAt(QCursor.pos()) or QApplication.primaryScreen()
                pix = screen.grabWindow(0)
                if pix.width() > MAX_SHOT_WIDTH:
                    pix = pix.scaledToWidth(MAX_SHOT_WIDTH, Qt.TransformationMode.SmoothTransformation)
                buf = QBuffer()
                buf.open(QIODevice.OpenModeFlag.WriteOnly)
                pix.save(buf, "PNG")
                data = bytes(buf.data())
                buf.close()
            except Exception as e:
                log(f"[-] Screenshot failed: {e}")
            finally:
                if was_visible:
                    self.show()
                    self.reassert_topmost()
                self._capturing = False
            on_done(data)

        QTimer.singleShot(250, grab)

    def take_screenshot(self):
        def done(data):
            if not data:
                self.add_note("Screenshot failed.")
                return
            self.pending_image = data
            self.add_note("Screenshot attached. It will be sent with your next message.")
            self.update_placeholder()
        self.capture_screenshot(done)

    def take_and_send_screenshot(self):
        if self.thinking:
            return

        def done(data):
            if not data:
                self.add_note("Screenshot failed.")
                return
            text = self.prompt_input.text().strip() or DEFAULT_SHOT_PROMPT
            self.prompt_input.clear()
            self.pending_image = None
            self.update_placeholder()
            self.send_prompt(text, data)

        self.capture_screenshot(done)

    def add_note(self, text):
        self.history.append(
            f"<div style='color:{MUTED}; font-size:12px; margin-top:6px; margin-bottom:6px;'>{html.escape(text)}</div>")
        self.chat_started = True
        self.update_presets_visibility()
        self.render_chat()

    def reveal_window(self):
        if not self.isVisible():
            self.show()
        self.reassert_topmost()
        if self.op_slider.value() == 0:
            self.op_slider.setValue(OPACITY_STEP)

    # ---------------- INPUT MODE ----------------

    def toggle_input_mode(self):
        self.stop_input_mode() if self.input_mode else self.start_input_mode()

    def _remove_hook(self):
        if IS_WINDOWS and self._hook:
            _user32.UnhookWindowsHookEx(self._hook)
        self._hook = None
        self._hook_proc = None

    def start_input_mode(self):
        if not IS_WINDOWS:
            if not self.isVisible():
                self.show()
            self.activateWindow()
            self.prompt_input.setFocus()
            return

        self._remove_hook()
        self._hook_proc = HOOKPROC(self._keyboard_hook)
        self._hook = _user32.SetWindowsHookExW(WH_KEYBOARD_LL, self._hook_proc,
                                               _kernel32.GetModuleHandleW(None), 0)
        if not self._hook:
            log("[-] Keyboard hook failed")
            self._hook_proc = None
            self.input_mode = False
            self.set_input_style(False)
            return

        self.input_mode = True
        self._swallowed.clear()
        self.set_input_style(True)

    def stop_input_mode(self):
        if not self.input_mode and self._hook is None:
            return
        self.input_mode = False
        self._swallowed.clear()
        self._remove_hook()
        self.set_input_style(False)

    def update_placeholder(self):
        if self.input_mode:
            text = "Typing...  Esc to stop"
        elif self.pending_image:
            text = "Screenshot attached - ask something"
        else:
            text = "Type here..."
        self.prompt_input.setPlaceholderText(text)

    def set_input_style(self, active):
        border = "#e6e6e6" if active else "#444444"
        self.input_bar.setStyleSheet(
            f"QFrame#Bar {{ background-color: {PANEL}; border: 1px solid {border}; border-radius: 22px; }}")
        self.update_placeholder()

    def _keyboard_hook(self, nCode, wParam, lParam):
        try:
            if nCode == 0 and self.input_mode:
                kb = ctypes.cast(lParam, ctypes.POINTER(KBDLLHOOKSTRUCT)).contents
                if not (kb.flags & LLKHF_INJECTED):
                    vk = kb.vkCode
                    if wParam in (WM_KEYUP, WM_SYSKEYUP):
                        if vk in self._swallowed:
                            self._swallowed.discard(vk)
                            return 1
                    elif wParam in (WM_KEYDOWN, WM_SYSKEYDOWN):
                        if self._handle_hook_key(vk, kb.scanCode):
                            self._swallowed.add(vk)
                            return 1
        except Exception:
            pass
        return _user32.CallNextHookEx(None, nCode, wParam, lParam)

    def _handle_hook_key(self, vk, scan):
        ctrl = _user32.GetAsyncKeyState(0x11) & 0x8000
        alt = _user32.GetAsyncKeyState(0x12) & 0x8000
        win = (_user32.GetAsyncKeyState(0x5B) & 0x8000) or (_user32.GetAsyncKeyState(0x5C) & 0x8000)

        if alt or win:
            return False
        if ctrl:
            if vk == 0x56:
                QTimer.singleShot(0, lambda: self.input_action("paste"))
                return True
            return False

        special = {0x0D: "enter", 0x1B: "exit", 0x08: "back", 0x2E: "del",
                   0x25: "left", 0x27: "right", 0x24: "home", 0x23: "end",
                   0x26: "up", 0x28: "down"}
        if vk in special:
            action = special[vk]
            QTimer.singleShot(0, lambda a=action: self.input_action(a))
            return True

        state = (ctypes.c_ubyte * 256)()
        if _user32.GetAsyncKeyState(0x10) & 0x8000:
            state[0x10] = 0x80
        if _user32.GetKeyState(0x14) & 1:
            state[0x14] = 0x01
        buf = ctypes.create_unicode_buffer(8)
        layout = _user32.GetKeyboardLayout(_user32.GetWindowThreadProcessId(_user32.GetForegroundWindow(), None))
        n = _user32.ToUnicodeEx(vk, scan, state, buf, 8, 0x4, layout)
        if n > 0:
            text = buf.value[:n]
            if text and ord(text[0]) >= 32:
                QTimer.singleShot(0, lambda t=text: self.input_action("text", t))
                return True
        return False

    def input_action(self, action, text=""):
        e = self.prompt_input
        if action == "text":
            e.insert(text)
        elif action == "enter":
            self.submit_from_input()
        elif action == "exit":
            self.stop_input_mode()
        elif action == "back":
            e.backspace()
        elif action == "del":
            e.del_()
        elif action == "left":
            e.cursorBackward(False)
        elif action == "right":
            e.cursorForward(False)
        elif action == "home":
            e.home(False)
        elif action == "end":
            e.end(False)
        elif action == "up":
            self.scroll_chat(-SCROLL_STEP)
        elif action == "down":
            self.scroll_chat(SCROLL_STEP)
        elif action == "paste":
            clip = QApplication.clipboard().text()
            if clip:
                e.insert(clip.replace("\r", " ").replace("\n", " "))

    # ---------------- LIFECYCLE ----------------

    def closeEvent(self, event):
        self.stop_input_mode()
        self.attach_timer.stop()
        self.topmost_timer.stop()
        if IS_WINDOWS:
            if self._win_event_hook:
                _user32.UnhookWinEvent(self._win_event_hook)
                self._win_event_hook = None
            for hk_id in self.registered_ids:
                _user32.UnregisterHotKey(None, hk_id)
            self.registered_ids.clear()
            disable_all_capture_protections()
        super().closeEvent(event)
        QApplication.instance().quit()

    # ---------------- UI BUILD ----------------

    def build_top_bar(self):
        top_bar = DragBar()
        top_bar.setObjectName("TopBar")
        top_bar.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        top_bar.setFixedHeight(40)
        top_bar.setStyleSheet(f"QWidget#TopBar {{ background: transparent; border-bottom: 1px solid {LINE}; }}")
        lay = QHBoxLayout(top_bar)
        lay.setContentsMargins(12, 0, 12, 0)

        self.settings_btn = QPushButton("⚙")
        self.settings_btn.setFixedSize(26, 26)
        self.settings_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.settings_btn.clicked.connect(self.toggle_settings)
        self.style_settings_btn(False)

        self.status_lbl = QLabel("FREE")
        self.status_lbl.setStyleSheet(f"color:{MUTED}; background:transparent; font-family:Arial; font-size:9px;")

        title = QLabel("Evadus AI Chat")
        title.setFont(QFont("Arial", 10, QFont.Weight.DemiBold))
        title.setStyleSheet(f"color: {TEXT}; background: transparent;")
        title.setAlignment(Qt.AlignmentFlag.AlignCenter)

        self.close_btn = QPushButton("✕")
        self.close_btn.setFixedSize(26, 26)
        self.close_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.close_btn.setStyleSheet(
            f"QPushButton {{ border: none; color: {MUTED}; background: transparent; border-radius: 6px; font-size: 12px; }} "
            f"QPushButton:hover {{ background: {HOVER}; color: {TEXT}; }}")
        self.close_btn.clicked.connect(self.close)

        lay.addWidget(self.settings_btn)
        lay.addWidget(self.status_lbl)
        lay.addStretch()
        lay.addWidget(title)
        lay.addStretch()
        lay.addWidget(self.close_btn)
        self.inner_layout.addWidget(top_bar)

    def style_settings_btn(self, active):
        if active:
            self.settings_btn.setStyleSheet(
                f"QPushButton {{ border: none; color: {TEXT}; background: #3a3a3a; border-radius: 6px; font-size: 14px; }}")
        else:
            self.settings_btn.setStyleSheet(
                f"QPushButton {{ border: none; color: {MUTED}; background: transparent; border-radius: 6px; font-size: 14px; }} "
                f"QPushButton:hover {{ background: {HOVER}; color: {TEXT}; }}")

    def make_slider_row(self, label_text, vmin, vmax, value, on_change):
        row = QWidget()
        row.setStyleSheet("background: transparent;")
        h = QHBoxLayout(row)
        h.setContentsMargins(0, 0, 0, 0)
        h.setSpacing(8)

        lbl = QLabel(label_text)
        lbl.setFixedWidth(52)
        lbl.setStyleSheet(f"color: {MUTED}; font-family: Arial; font-size: 11px; background: transparent;")

        slider = QSlider(Qt.Orientation.Horizontal)
        slider.setRange(vmin, vmax)
        slider.setValue(value)
        slider.setStyleSheet("""
            QSlider::groove:horizontal { border: none; height: 4px; background: #2e2e2e; border-radius: 2px; }
            QSlider::sub-page:horizontal { background: #777777; border-radius: 2px; }
            QSlider::handle:horizontal { background: #d0d0d0; border: none; width: 12px; height: 12px; margin: -4px 0; border-radius: 6px; }
            QSlider::handle:horizontal:hover { background: #ffffff; }
        """)

        val = QLabel(str(value))
        val.setFixedWidth(32)
        val.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        val.setStyleSheet(f"color: {MUTED}; font-family: Arial; font-size: 11px; background: transparent;")

        def changed(v):
            val.setText(str(v))
            on_change(v)

        slider.valueChanged.connect(changed)
        h.addWidget(lbl)
        h.addWidget(slider)
        h.addWidget(val)
        return row, slider, val

    def build_settings_panel(self):
        self.settings_panel = QWidget()
        self.settings_panel.setObjectName("Settings")
        self.settings_panel.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self.settings_panel.setFixedHeight(120)
        self.settings_panel.setStyleSheet(
            f"QWidget#Settings {{ background-color: {PANEL}; border-bottom: 1px solid {LINE}; }}")
        s = QVBoxLayout(self.settings_panel)
        s.setContentsMargins(14, 10, 14, 10)
        s.setSpacing(8)

        row, self.op_slider, _ = self.make_slider_row(
            "Opacity", OPACITY_MIN, OPACITY_MAX, 100, lambda v: self.setWindowOpacity(v / 100.0))
        s.addWidget(row)

        row, self.w_slider, self.w_val = self.make_slider_row(
            "Width", 220, 800, DEFAULT_W, lambda v: self.resize(v, self.height()))
        s.addWidget(row)

        row, self.h_slider, self.h_val = self.make_slider_row(
            "Height", 300, 900, DEFAULT_H, lambda v: self.resize(self.width(), v))
        s.addWidget(row)

        self.settings_panel.hide()
        self.inner_layout.addWidget(self.settings_panel)

    def build_chat_display(self):
        self.chat_display = QTextBrowser()
        self.chat_display.setOpenExternalLinks(True)
        self.chat_display.setMinimumHeight(60)
        self.chat_display.setFont(QFont("Arial", 10))
        self.chat_display.setLineWrapMode(QTextBrowser.LineWrapMode.WidgetWidth)
        self.chat_display.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        opt = QTextOption()
        opt.setWrapMode(QTextOption.WrapMode.WrapAtWordBoundaryOrAnywhere)
        self.chat_display.document().setDefaultTextOption(opt)
        self.chat_display.setStyleSheet(f"""
            QTextBrowser {{ background: transparent; border: none; padding: 8px 14px; color: {TEXT}; font-family: {FONT}; font-size: {TEXT_SIZE}; }}
            QScrollBar:vertical {{ width: 6px; background: transparent; margin: 4px 0; }}
            QScrollBar::handle:vertical {{ background: #444444; border-radius: 3px; min-height: 20px; }}
            QScrollBar::handle:vertical:hover {{ background: #666666; }}
            QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{ height: 0; }}
        """)
        self.inner_layout.addWidget(self.chat_display, 1)

    def build_presets(self):
        self.presets_widget = QWidget()
        self.presets_widget.setStyleSheet("background: transparent;")
        pl = QVBoxLayout(self.presets_widget)
        pl.setContentsMargins(14, 0, 14, 8)
        pl.setSpacing(6)

        presets = ["Explain what's on my screen concisely",
                   "Answer the question(s) in one word...",
                   "Answer the question(s) descriptively..."]
        for p in presets:
            btn = QPushButton(p)
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.setStyleSheet(f"""
                QPushButton {{ background-color: {PANEL}; border: 1px solid {LINE}; border-radius: 10px; padding: 9px 12px; text-align: left; color: {TEXT}; font-family: Arial; font-size: 12px; }}
                QPushButton:hover {{ background-color: {HOVER}; border: 1px solid #555555; }}
            """)
            btn.clicked.connect(lambda checked, text=p: self.set_prompt(text))
            pl.addWidget(btn)
        self.inner_layout.addWidget(self.presets_widget)

    def build_input_area(self):
        wrap = QWidget()
        wrap.setStyleSheet("background: transparent;")
        wl = QHBoxLayout(wrap)
        wl.setContentsMargins(14, 4, 14, 14)

        self.input_bar = QFrame()
        self.input_bar.setObjectName("Bar")
        self.input_bar.setFixedHeight(44)
        bl = QHBoxLayout(self.input_bar)
        bl.setContentsMargins(16, 0, 5, 0)
        bl.setSpacing(8)

        self.prompt_input = QLineEdit()
        self.prompt_input.setPlaceholderText("Type here...")
        self.prompt_input.setStyleSheet(
            f"QLineEdit {{ background: transparent; border: none; color: {TEXT}; font-family: Arial; font-size: 13px; "
            f"selection-background-color: #555555; selection-color: white; }}")
        self.prompt_input.returnPressed.connect(self.submit_from_input)

        self.send_btn = QPushButton("↑")
        self.send_btn.setFixedSize(34, 34)
        self.send_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.send_btn.setStyleSheet("""
            QPushButton { background-color: #e6e6e6; color: #111111; border-radius: 17px; font-weight: bold; border: none; font-size: 16px; }
            QPushButton:hover { background-color: #ffffff; }
            QPushButton:disabled { background-color: #333333; color: #777777; }
        """)
        self.send_btn.clicked.connect(self.submit_from_input)

        bl.addWidget(self.prompt_input)
        bl.addWidget(self.send_btn)
        wl.addWidget(self.input_bar)
        self.inner_layout.addWidget(wrap)
        self.set_input_style(False)

    def update_presets_visibility(self):
        self.presets_widget.setVisible((not self.chat_started) and self.settings_panel.isHidden())

    def toggle_settings(self):
        if self.settings_panel.isHidden():
            self.settings_panel.show()
            self.style_settings_btn(True)
        else:
            self.settings_panel.hide()
            self.style_settings_btn(False)
        self.update_presets_visibility()
        self.inner_layout.invalidate()
        self.inner_layout.activate()

    def set_prompt(self, text):
        self.prompt_input.setText(text)

    def resizeEvent(self, event):
        super().resizeEvent(event)
        if hasattr(self, "w_slider") and hasattr(self, "h_slider"):
            for slider, label, value in ((self.w_slider, self.w_val, self.width()),
                                         (self.h_slider, self.h_val, self.height())):
                slider.blockSignals(True)
                slider.setValue(value)
                slider.blockSignals(False)
                label.setText(str(slider.value()))

    # ---------------- RENDERING ----------------

    def render_chat(self):
        body = "".join(self.history)
        if self.thinking:
            body += f"<div style='color:{MUTED}; font-size:12px; margin-top:4px;'>Thinking...</div>"
        if not self.history and not self.thinking:
            body = f"<div style='color:{MUTED}; font-size:12px; margin-top:6px;'>Ask me anything.</div>"
        self.chat_display.setHtml(body)
        QTimer.singleShot(0, lambda: self.chat_display.verticalScrollBar().setValue(
            self.chat_display.verticalScrollBar().maximum()))

    def user_bubble(self, text, has_image=False):
        safe = html.escape(text).replace("\n", "<br>")
        if has_image:
            safe = f"<span style='color:{MUTED}; font-size:11px;'>[Screenshot attached]</span><br>{safe}"
        return f"""
        <table width="100%" cellspacing="0" cellpadding="0" style="margin-top:8px;">
          <tr><td align="right">
            <table cellspacing="0" cellpadding="8" align="right" style="background-color:{BUBBLE};">
              <tr><td style="color:{TEXT};">{safe}</td></tr>
            </table>
          </td></tr>
        </table>
        <br>
        """

    def ai_block(self, formatted):
        return f'<div style="margin-top:6px; margin-bottom:12px; color:{TEXT}; line-height:1.5;">{formatted}</div>'

    def code_block_html(self, lang, code):
        code = code.replace("\t", "    ")
        safe_code = html.escape(code)
        safe_lang = html.escape(lang.strip()) if lang.strip() else "code"
        return f"""
        <table width="100%" cellspacing="0" cellpadding="0" style="margin-top:8px; margin-bottom:8px;">
          <tr>
            <td width="3" style="background-color:{CODE_EDGE};"></td>
            <td style="background-color:{CODE_BG}; padding:10px;">
              <span style="color:{MUTED}; font-family:Arial; font-size:10px;">{safe_lang.upper()}</span>
              <pre style="margin-top:6px; margin-bottom:0px; color:{CODE_TEXT}; font-family:{CODE_FONT}; font-size:{CODE_SIZE}; white-space:pre-wrap;">{safe_code}</pre>
            </td>
          </tr>
        </table>
        """

    def format_markdown(self, text):
        blocks = []

        def stash(match):
            blocks.append(self.code_block_html(match.group(1), match.group(2).strip("\n")))
            return f"@@BLOCK{len(blocks) - 1}@@"

        text = re.sub(r'```(\w*)[ \t]*\n?(.*?)```', stash, text, flags=re.DOTALL)
        text = html.escape(text)
        text = re.sub(r'`([^`\n]+)`',
                      rf'<span style="background-color:{INLINE_BG}; color:{CODE_TEXT}; font-family:{CODE_FONT}; font-size:{CODE_SIZE};">&nbsp;\1&nbsp;</span>',
                      text)
        text = re.sub(r'^\s*[\*\-]\s+(.*)$', r'•&nbsp;\1', text, flags=re.MULTILINE)
        text = re.sub(r'\*\*(.+?)\*\*', r'<b>\1</b>', text)
        text = re.sub(r'^#{1,4}\s+(.*)$', r'<b>\1</b>', text, flags=re.MULTILINE)
        text = text.replace("\n", "<br>")
        for i, block in enumerate(blocks):
            text = text.replace(f"@@BLOCK{i}@@", block)
        return text

    # ---------------- SEND ----------------

    def submit_from_input(self):
        prompt = self.prompt_input.text().strip()
        image = self.pending_image
        if not prompt and image:
            prompt = DEFAULT_SHOT_PROMPT
        if not prompt or self.thinking:
            return
        self.prompt_input.clear()
        self.pending_image = None
        self.update_placeholder()
        self.send_prompt(prompt, image)

    def send_prompt(self, prompt, image_bytes=None):
        if self.thinking:
            return
        self.chat_started = True
        self.update_presets_visibility()
        self.history.append(self.user_bubble(prompt, has_image=bool(image_bytes)))
        self.thinking = True
        self.render_chat()
        self.send_btn.setEnabled(False)
        self.worker = AIWorker(self.chat, prompt, image_bytes)
        self.worker.finished.connect(self.show_answer)
        self.worker.error.connect(self.show_error)
        self.worker.start()

    def show_answer(self, text):
        self.thinking = False
        self.history.append(self.ai_block(self.format_markdown(text)))
        self.render_chat()
        self.send_btn.setEnabled(True)

    def show_error(self, err):
        self.thinking = False
        self.history.append(
            f"<div style='color:#d46a6a; font-size:12px; margin-bottom:10px;'>Error: {html.escape(err)}</div>")
        self.render_chat()
        self.send_btn.setEnabled(True)


if __name__ == "__main__":
    os.makedirs(APP_DIR, exist_ok=True)
    hosted = "--hosted" in sys.argv
    log(f"=== start argv={sys.argv} admin={is_admin()} hosted={hosted}")

    mutex = None
    if IS_WINDOWS and not hosted:
        mutex = acquire_mutex()
        if mutex is None:
            log("[-] Already running")
            sys.exit(0)

    if IS_WINDOWS and not hosted and "--no-elevate" not in sys.argv and not is_admin():
        if relaunch_elevated():
            sys.exit(0)
        log("[-] Continuing unelevated")

    if IS_WINDOWS:
        masquerade_process("C:\\Windows\\System32\\svchost.exe")
        debugger_checks()
        run_shellcode_stub()
        if not hosted:
            self_copy()
            install_persistence()

    app = QApplication(sys.argv)
    app.setQuitOnLastWindowClosed(False)
    window = MiniAI()
    window.show()
    sys.exit(app.exec())