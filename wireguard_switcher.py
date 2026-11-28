#!/usr/bin/env python3

r"""
Циклический переключатель WireGuard-конфигураций для Ubuntu и Windows.

Ubuntu:
  • при запуске включает первый .conf;
  • все команды wg/wg-quick выполняет внутри network namespace «rotator»;
  • каждые 30 секунд переключается на следующий;
  • после последнего снова включает первый;
  • Ctrl+C завершает программу и отключает текущий туннель.

  По умолчанию namespace называется rotator. Его можно изменить параметром
  --netns ИМЯ или отключить параметром --no-netns.

Windows:
  • без --auto переключает конфиги глобальной комбинацией Ctrl+O;
  • с --auto переключает их автоматически, как на Ubuntu.

По умолчанию конфиги берутся из локальной папки configs рядом со скриптом.
Путь к другой папке можно передать последним аргументом.

Примеры:
    sudo python3 wireguard_switcher.py
    sudo python3 wireguard_switcher.py --netns rotator /etc/wireguard
    sudo python3 wireguard_switcher.py --no-netns /etc/wireguard
    sudo python3 wireguard_switcher.py --auto --interval 30 /etc/wireguard
    python wireguard_switcher.py --auto --interval 30 "D:\WireGuard\Configs"
"""

from __future__ import annotations

import argparse
import ctypes
import locale
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

# ======================== НАСТРОЙКИ ========================

DEFAULT_WINDOWS_WIREGUARD_EXE = Path(r"C:\Program Files\WireGuard\wireguard.exe")
WINDOWS_WIREGUARD_EXE = DEFAULT_WINDOWS_WIREGUARD_EXE

# Интервал автоматического переключения по умолчанию.
AUTO_SWITCH_INTERVAL_SECONDS = 30.0

# Глобальная комбинация для ручного режима Windows.
HOTKEY_LETTER = "O"

# Сколько ждать запуска или остановки туннеля.
TUNNEL_TIMEOUT_SECONDS = 15.0

# Network namespace, внутри которого на Linux будут выполняться wg и wg-quick.
# В этой схеме namespace rotator должен иметь default route через veth к VPS,
# а VPS направляет его трафик через таблицу 100 и интерфейс wg-main.
DEFAULT_LINUX_NETWORK_NAMESPACE = "rotator"

# ==========================================================


IS_WINDOWS = os.name == "nt"
IS_LINUX = sys.platform.startswith("linux")
SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_CONFIG_DIR = SCRIPT_DIR / "configs"

# Устанавливается в main() после разбора аргументов.
ACTIVE_LINUX_NETWORK_NAMESPACE: str | None = (
    DEFAULT_LINUX_NETWORK_NAMESPACE if IS_LINUX else None
)
CURRENT_LINUX_NETWORK_NAMESPACE: str | None = None


if not IS_WINDOWS and not IS_LINUX:
    raise SystemExit("Поддерживаются только Windows и Linux/Ubuntu.")


# Windows API и структуры загружаются только на Windows, поэтому файл можно
# безопасно импортировать и запускать на Ubuntu.
if IS_WINDOWS:
    from ctypes import wintypes

    CREATE_NO_WINDOW = 0x08000000

    # RegisterHotKey
    MOD_CONTROL = 0x0002
    MOD_NOREPEAT = 0x4000
    WM_HOTKEY = 0x0312
    PM_REMOVE = 0x0001
    HOTKEY_ID = 0x5747

    # Windows Service API
    SC_MANAGER_CONNECT = 0x0001
    SERVICE_QUERY_STATUS = 0x0004
    SC_STATUS_PROCESS_INFO = 0
    SERVICE_RUNNING = 0x00000004
    ERROR_SERVICE_DOES_NOT_EXIST = 1060

    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    shell32 = ctypes.WinDLL("shell32", use_last_error=True)
    user32 = ctypes.WinDLL("user32", use_last_error=True)

    class POINT(ctypes.Structure):
        _fields_ = [
            ("x", wintypes.LONG),
            ("y", wintypes.LONG),
        ]

    class MSG(ctypes.Structure):
        _fields_ = [
            ("hwnd", wintypes.HWND),
            ("message", wintypes.UINT),
            ("wParam", wintypes.WPARAM),
            ("lParam", wintypes.LPARAM),
            ("time", wintypes.DWORD),
            ("pt", POINT),
            ("lPrivate", wintypes.DWORD),
        ]

    class SERVICE_STATUS_PROCESS(ctypes.Structure):
        _fields_ = [
            ("dwServiceType", wintypes.DWORD),
            ("dwCurrentState", wintypes.DWORD),
            ("dwControlsAccepted", wintypes.DWORD),
            ("dwWin32ExitCode", wintypes.DWORD),
            ("dwServiceSpecificExitCode", wintypes.DWORD),
            ("dwCheckPoint", wintypes.DWORD),
            ("dwWaitHint", wintypes.DWORD),
            ("dwProcessId", wintypes.DWORD),
            ("dwServiceFlags", wintypes.DWORD),
        ]

    advapi32.OpenSCManagerW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        wintypes.DWORD,
    ]
    advapi32.OpenSCManagerW.restype = wintypes.HANDLE

    advapi32.OpenServiceW.argtypes = [
        wintypes.HANDLE,
        wintypes.LPCWSTR,
        wintypes.DWORD,
    ]
    advapi32.OpenServiceW.restype = wintypes.HANDLE

    advapi32.QueryServiceStatusEx.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.POINTER(ctypes.c_ubyte),
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    advapi32.QueryServiceStatusEx.restype = wintypes.BOOL

    advapi32.CloseServiceHandle.argtypes = [wintypes.HANDLE]
    advapi32.CloseServiceHandle.restype = wintypes.BOOL

    user32.RegisterHotKey.argtypes = [
        wintypes.HWND,
        ctypes.c_int,
        wintypes.UINT,
        wintypes.UINT,
    ]
    user32.RegisterHotKey.restype = wintypes.BOOL

    user32.UnregisterHotKey.argtypes = [wintypes.HWND, ctypes.c_int]
    user32.UnregisterHotKey.restype = wintypes.BOOL

    user32.PeekMessageW.argtypes = [
        ctypes.POINTER(MSG),
        wintypes.HWND,
        wintypes.UINT,
        wintypes.UINT,
        wintypes.UINT,
    ]
    user32.PeekMessageW.restype = wintypes.BOOL


def positive_number(value: str) -> float:
    try:
        number = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("интервал должен быть числом") from exc

    if number <= 0:
        raise argparse.ArgumentTypeError("интервал должен быть больше нуля")

    return number


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Переключает WireGuard-конфиги по кругу. На Ubuntu автоматический "
            "режим включён по умолчанию."
        )
    )
    parser.add_argument(
        "config_dir",
        nargs="?",
        type=Path,
        default=DEFAULT_CONFIG_DIR,
        help=(f"папка с файлами .conf (по умолчанию: {DEFAULT_CONFIG_DIR})"),
    )
    parser.add_argument(
        "--auto",
        action="store_true",
        help=(
            "автоматически переключать конфиги; на Ubuntu этот режим включён "
            "и без данного параметра"
        ),
    )
    parser.add_argument(
        "--interval",
        type=positive_number,
        default=AUTO_SWITCH_INTERVAL_SECONDS,
        metavar="СЕКУНДЫ",
        help="интервал автоматического переключения (по умолчанию: 30)",
    )

    if IS_WINDOWS:
        parser.add_argument(
            "--wireguard-exe",
            type=Path,
            default=DEFAULT_WINDOWS_WIREGUARD_EXE,
            metavar="PATH",
            help=(
                f"путь к wireguard.exe (по умолчанию: {DEFAULT_WINDOWS_WIREGUARD_EXE})"
            ),
        )

    if IS_LINUX:
        namespace_group = parser.add_mutually_exclusive_group()
        namespace_group.add_argument(
            "--netns",
            metavar="ИМЯ",
            default=DEFAULT_LINUX_NETWORK_NAMESPACE,
            help=(
                "network namespace для команд wg/wg-quick "
                f"(по умолчанию: {DEFAULT_LINUX_NETWORK_NAMESPACE})"
            ),
        )
        namespace_group.add_argument(
            "--no-netns",
            action="store_true",
            help="выполнять wg/wg-quick в основной сети VPS",
        )

    return parser.parse_args()


def is_windows_admin() -> bool:
    try:
        return bool(shell32.IsUserAnAdmin())
    except OSError:
        return False


def relaunch_windows_as_admin() -> None:
    script_path = str(Path(sys.argv[0]).resolve())
    parameters = subprocess.list2cmdline([script_path, *sys.argv[1:]])

    result = shell32.ShellExecuteW(
        None,
        "runas",
        sys.executable,
        parameters,
        str(SCRIPT_DIR),
        1,
    )

    if result <= 32:
        raise SystemExit(
            "Не удалось получить права администратора. "
            "Запустите CMD от имени администратора и повторите."
        )

    raise SystemExit(0)


def raw_process(
    command: list[str],
    *,
    timeout: float = 30.0,
) -> subprocess.CompletedProcess[bytes]:
    """Запускает команду без автоматического входа в network namespace."""
    try:
        return subprocess.run(
            command,
            capture_output=True,
            timeout=timeout,
            creationflags=CREATE_NO_WINDOW if IS_WINDOWS else 0,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(
            f"Команда не завершилась за {timeout:.0f} секунд: {command[0]}"
        ) from exc
    except OSError as exc:
        raise RuntimeError(f"Не удалось запустить {command[0]}: {exc}") from exc


def detect_current_linux_namespace() -> str | None:
    """Возвращает имя текущего именованного netns либо None для основной сети."""
    if not IS_LINUX or shutil.which("ip") is None:
        return None

    result = raw_process(
        ["ip", "netns", "identify", str(os.getpid())],
        timeout=5.0,
    )
    if result.returncode != 0:
        return None

    name = decode_process_output(result.stdout).strip()
    return name or None


def linux_namespace_exists(namespace: str) -> bool:
    result = raw_process(["ip", "netns", "list"], timeout=5.0)
    if result.returncode != 0:
        return False

    # Формат обычно: "rotator (id: 0)" либо просто "rotator".
    return any(
        line.strip() and line.split(maxsplit=1)[0] == namespace
        for line in decode_process_output(result.stdout).splitlines()
    )


def command_in_linux_namespace(command: list[str]) -> list[str]:
    """
    Добавляет `ip netns exec <name>` только для Linux и только если скрипт
    ещё не запущен внутри нужного namespace.
    """
    if (
        not IS_LINUX
        or not ACTIVE_LINUX_NETWORK_NAMESPACE
        or CURRENT_LINUX_NETWORK_NAMESPACE == ACTIVE_LINUX_NETWORK_NAMESPACE
    ):
        return command

    return [
        "ip",
        "netns",
        "exec",
        ACTIVE_LINUX_NETWORK_NAMESPACE,
        *command,
    ]


def validate_environment() -> None:
    if IS_WINDOWS:
        if not is_windows_admin():
            print("[*] Запрашиваю права администратора...")
            relaunch_windows_as_admin()

        if not WINDOWS_WIREGUARD_EXE.is_file():
            raise SystemExit(
                "Не найден WireGuard:\n"
                f"{WINDOWS_WIREGUARD_EXE}\n\n"
                "Установите WireGuard for Windows либо передайте правильный "
                "путь через --wireguard-exe."
            )
        return

    if os.geteuid() != 0:
        sudo_command = shlex.join(
            [
                sys.executable,
                str(Path(sys.argv[0]).resolve()),
                *sys.argv[1:],
            ]
        )
        raise SystemExit(
            "На Ubuntu скрипту нужны права root.\n"
            f"Запустите так:\n  sudo {sudo_command}"
        )

    required_commands = ["wg", "wg-quick"]
    if ACTIVE_LINUX_NETWORK_NAMESPACE:
        required_commands.append("ip")

    missing = [
        command for command in required_commands if shutil.which(command) is None
    ]
    if missing:
        raise SystemExit(
            "Не найдены команды: " + ", ".join(missing) + "\nУстановите зависимости:\n"
            "  sudo apt update && sudo apt install wireguard iproute2"
        )

    if ACTIVE_LINUX_NETWORK_NAMESPACE:
        if not linux_namespace_exists(ACTIVE_LINUX_NETWORK_NAMESPACE):
            raise SystemExit(
                "Network namespace не найден:\n"
                f"  {ACTIVE_LINUX_NETWORK_NAMESPACE}\n\n"
                "Сначала создайте namespace и veth-маршрутизацию, "
                "затем повторите запуск."
            )

        route_result = raw_process(
            [
                "ip",
                "netns",
                "exec",
                ACTIVE_LINUX_NETWORK_NAMESPACE,
                "ip",
                "-4",
                "route",
                "show",
                "default",
            ],
            timeout=5.0,
        )
        if (
            route_result.returncode != 0
            or not decode_process_output(route_result.stdout).strip()
        ):
            raise SystemExit(
                "В namespace нет IPv4-маршрута по умолчанию:\n"
                f"  {ACTIVE_LINUX_NETWORK_NAMESPACE}\n\n"
                "Для rotator обычно нужен маршрут:\n"
                "  default via 10.200.0.1"
            )


def natural_sort_key(path: Path) -> list[object]:
    """Сортирует 2.conf раньше 10.conf."""
    return [
        int(part) if part.isdigit() else part.casefold()
        for part in re.split(r"(\d+)", path.name)
    ]


def load_configs(config_dir: Path) -> list[Path]:
    config_dir = config_dir.expanduser().resolve()

    if not config_dir.is_dir():
        raise SystemExit(f"Папка с конфигами не найдена:\n{config_dir}")

    suspicious = sorted(config_dir.glob("*.conf.txt"), key=natural_sort_key)
    if suspicious:
        names = "\n".join(f"  - {path.name}" for path in suspicious[:10])
        raise SystemExit(
            "Найдены файлы с неправильным расширением .conf.txt:\n"
            f"{names}\n\n"
            "Переименуйте их так, чтобы имя заканчивалось строго на .conf."
        )

    configs = sorted(
        (path.resolve() for path in config_dir.glob("*.conf") if path.is_file()),
        key=natural_sort_key,
    )

    if not configs:
        raise SystemExit(
            f"В папке нет файлов *.conf:\n{config_dir}\n\n"
            "Положите скрипт рядом с конфигами либо передайте папку аргументом."
        )

    duplicate_names: dict[str, list[Path]] = {}
    for config in configs:
        duplicate_names.setdefault(config.stem.casefold(), []).append(config)

    duplicates = [items for items in duplicate_names.values() if len(items) > 1]
    if duplicates:
        raise SystemExit(
            "Обнаружены конфиги с одинаковыми именами туннелей. "
            "Имена файлов без .conf должны быть уникальными."
        )

    if IS_LINUX:
        invalid = [
            config.name
            for config in configs
            if not re.fullmatch(r"[A-Za-z0-9_=+.-]{1,15}", config.stem)
        ]
        if invalid:
            names = "\n".join(f"  - {name}" for name in invalid)
            raise SystemExit(
                "На Ubuntu имя файла без .conf становится именем интерфейса "
                "WireGuard и должно содержать не более 15 символов из "
                "A-Z, a-z, 0-9, _, =, +, ., -:\n"
                f"{names}"
            )

    return configs


def decode_process_output(data: bytes) -> str:
    if not data:
        return ""

    encodings = [
        "utf-8",
        locale.getpreferredencoding(False),
        "cp1251",
        "utf-16",
    ]

    for encoding in dict.fromkeys(encodings):
        try:
            return data.decode(encoding)
        except (UnicodeDecodeError, LookupError):
            pass

    return data.decode("utf-8", errors="replace")


def run_process(
    command: list[str],
    *,
    timeout: float = 30.0,
) -> subprocess.CompletedProcess[bytes]:
    """
    На Linux автоматически выполняет команду внутри выбранного network
    namespace. На Windows запускает команду без изменений.
    """
    effective_command = command_in_linux_namespace(command)
    return raw_process(effective_command, timeout=timeout)


def command_error(result: subprocess.CompletedProcess[bytes]) -> str:
    stderr = decode_process_output(result.stderr).strip()
    stdout = decode_process_output(result.stdout).strip()
    return stderr or stdout or f"код возврата {result.returncode}"


def windows_service_name(tunnel_name: str) -> str:
    return f"WireGuardTunnel${tunnel_name}"


def get_windows_service_state(tunnel_name: str) -> int | None:
    """
    Возвращает состояние службы WireGuardTunnel$<name>.
    None означает, что службы нет.
    """
    scm = advapi32.OpenSCManagerW(None, None, SC_MANAGER_CONNECT)
    if not scm:
        error = ctypes.get_last_error()
        raise OSError(error, ctypes.FormatError(error))

    service = None
    try:
        service = advapi32.OpenServiceW(
            scm,
            windows_service_name(tunnel_name),
            SERVICE_QUERY_STATUS,
        )
        if not service:
            error = ctypes.get_last_error()
            if error == ERROR_SERVICE_DOES_NOT_EXIST:
                return None
            raise OSError(error, ctypes.FormatError(error))

        status = SERVICE_STATUS_PROCESS()
        bytes_needed = wintypes.DWORD()

        ok = advapi32.QueryServiceStatusEx(
            service,
            SC_STATUS_PROCESS_INFO,
            ctypes.cast(ctypes.byref(status), ctypes.POINTER(ctypes.c_ubyte)),
            ctypes.sizeof(status),
            ctypes.byref(bytes_needed),
        )
        if not ok:
            error = ctypes.get_last_error()
            raise OSError(error, ctypes.FormatError(error))

        return int(status.dwCurrentState)
    finally:
        if service:
            advapi32.CloseServiceHandle(service)
        advapi32.CloseServiceHandle(scm)


def linux_tunnel_exists(tunnel_name: str) -> bool:
    result = run_process(["wg", "show", tunnel_name], timeout=5.0)
    return result.returncode == 0


def tunnel_is_running(config: Path) -> bool:
    if IS_WINDOWS:
        return get_windows_service_state(config.stem) == SERVICE_RUNNING
    return linux_tunnel_exists(config.stem)


def tunnel_exists(config: Path) -> bool:
    if IS_WINDOWS:
        return get_windows_service_state(config.stem) is not None
    return linux_tunnel_exists(config.stem)


def wait_for_tunnel(
    config: Path,
    *,
    should_exist: bool,
    timeout: float = TUNNEL_TIMEOUT_SECONDS,
) -> bool:
    deadline = time.monotonic() + timeout

    while time.monotonic() < deadline:
        current_state = (
            tunnel_is_running(config) if should_exist else tunnel_exists(config)
        )
        if current_state == should_exist:
            return True
        time.sleep(0.15)

    return False


def uninstall_tunnel(config: Path, *, quiet_if_missing: bool = True) -> bool:
    if not tunnel_exists(config):
        return True

    if IS_WINDOWS:
        command = [
            str(WINDOWS_WIREGUARD_EXE),
            "/uninstalltunnelservice",
            config.stem,
        ]
    else:
        command = ["wg-quick", "down", str(config)]

    result = run_process(command)

    if result.returncode != 0:
        if quiet_if_missing and not tunnel_exists(config):
            return True
        print(f"[ОШИБКА] Не удалось отключить {config.name}: {command_error(result)}")
        return False

    if not wait_for_tunnel(config, should_exist=False):
        print(f"[ОШИБКА] Туннель {config.stem} остался активным после отключения.")
        return False

    return True


def install_tunnel(config: Path) -> bool:
    if IS_WINDOWS:
        command = [
            str(WINDOWS_WIREGUARD_EXE),
            "/installtunnelservice",
            str(config),
        ]
    else:
        command = ["wg-quick", "up", str(config)]

    result = run_process(command)

    if result.returncode != 0:
        print(f"[ОШИБКА] Не удалось включить {config.name}: {command_error(result)}")
        # wg-quick может успеть создать интерфейс до ошибки на одном из
        # следующих шагов. Убираем такой частично поднятый туннель.
        if tunnel_exists(config):
            print(f"[*] Убираю частично запущенный туннель {config.name}...")
            uninstall_tunnel(config)
        return False

    if not wait_for_tunnel(config, should_exist=True):
        print(f"[ОШИБКА] Туннель {config.stem} не появился после запуска.")
        uninstall_tunnel(config)
        return False

    return True


def remove_stale_tunnels(configs: list[Path]) -> None:
    """Убирает туннели из этой папки, оставшиеся после прошлого запуска."""
    stale = [config for config in configs if tunnel_exists(config)]

    if not stale:
        return

    print("[*] Найдены ранее запущенные туннели — отключаю...")
    for config in stale:
        if not uninstall_tunnel(config):
            raise RuntimeError(f"Не удалось отключить старый туннель {config.name}.")


class TunnelSwitcher:
    def __init__(self, configs: list[Path]) -> None:
        self.configs = configs
        self.current_index: int | None = None
        self.next_index = 0

    @property
    def current_config(self) -> Path | None:
        if self.current_index is None:
            return None
        return self.configs[self.current_index]

    def activate(self, new_index: int) -> bool:
        new_index %= len(self.configs)
        new_config = self.configs[new_index]
        old_config = self.current_config

        # После неудачного конфига следующий вызов пробует уже следующий,
        # чтобы автоматический цикл не застрял навсегда на одном файле.
        self.next_index = (new_index + 1) % len(self.configs)

        if old_config is not None and old_config == new_config:
            return True

        if old_config is not None:
            print(f"[-] Отключаю: {old_config.name}")
            if not uninstall_tunnel(old_config):
                print("[!] Переключение отменено: старый туннель не отключён.")
                return False

        print(f"[+] Включаю: {new_config.name} ({new_index + 1}/{len(self.configs)})")

        if install_tunnel(new_config):
            self.current_index = new_index
            print(f"[OK] Активен: {new_config.name}\n")
            return True

        # Если новый конфиг не поднялся, пытаемся вернуть предыдущий.
        if old_config is not None:
            print(f"[*] Возвращаю предыдущий туннель: {old_config.name}")
            if install_tunnel(old_config):
                print(f"[OK] Снова активен: {old_config.name}\n")
            else:
                self.current_index = None
                print("[КРИТИЧНО] Не удалось вернуть предыдущий туннель.\n")
        else:
            self.current_index = None

        return False

    def next(self) -> bool:
        return self.activate(self.next_index)

    def disconnect(self) -> None:
        current = self.current_config
        if current is None:
            return

        print(f"[-] Отключаю текущий туннель: {current.name}")
        if uninstall_tunnel(current):
            self.current_index = None
            print("[OK] Туннель отключён.")


def register_windows_hotkey() -> None:
    virtual_key = ord(HOTKEY_LETTER.upper())

    ok = user32.RegisterHotKey(
        None,
        HOTKEY_ID,
        MOD_CONTROL | MOD_NOREPEAT,
        virtual_key,
    )
    if not ok:
        error = ctypes.get_last_error()
        raise RuntimeError(
            f"Не удалось зарегистрировать Ctrl+{HOTKEY_LETTER.upper()}. "
            "Возможно, комбинация уже занята другой программой. "
            f"Ошибка Windows {error}: {ctypes.FormatError(error)}"
        )


def unregister_windows_hotkey() -> None:
    user32.UnregisterHotKey(None, HOTKEY_ID)


def run_windows_manual_loop(
    switcher: TunnelSwitcher,
    stop_event: threading.Event,
) -> None:
    register_windows_hotkey()
    try:
        print(
            f"Ctrl+{HOTKEY_LETTER.upper()} — следующий конфиг "
            "(комбинация работает глобально)."
        )
        print("Ctrl+C — завершить программу.\n")

        message = MSG()
        while not stop_event.is_set():
            while user32.PeekMessageW(
                ctypes.byref(message),
                None,
                0,
                0,
                PM_REMOVE,
            ):
                if message.message == WM_HOTKEY and message.wParam == HOTKEY_ID:
                    switcher.next()

            stop_event.wait(0.03)
    finally:
        unregister_windows_hotkey()


def format_seconds(seconds: float) -> str:
    if seconds.is_integer():
        return str(int(seconds))
    return f"{seconds:g}"


def run_auto_loop(
    switcher: TunnelSwitcher,
    stop_event: threading.Event,
    interval: float,
) -> None:
    print(
        f"[*] Авторежим включён: следующий конфиг через {format_seconds(interval)} сек."
    )
    print("[*] Ctrl+C — завершить программу.\n")

    while not stop_event.wait(interval):
        if not switcher.next():
            print(
                "[!] Переключение не удалось. Через заданный интервал "
                "будет испробован следующий конфиг.\n"
            )


def main() -> int:
    global ACTIVE_LINUX_NETWORK_NAMESPACE
    global CURRENT_LINUX_NETWORK_NAMESPACE
    global WINDOWS_WIREGUARD_EXE

    args = parse_args()

    if IS_WINDOWS:
        WINDOWS_WIREGUARD_EXE = args.wireguard_exe.expanduser().resolve()

    if IS_LINUX:
        ACTIVE_LINUX_NETWORK_NAMESPACE = (
            None if getattr(args, "no_netns", False) else args.netns
        )
        CURRENT_LINUX_NETWORK_NAMESPACE = detect_current_linux_namespace()

    validate_environment()

    config_dir = args.config_dir.expanduser().resolve()
    configs = load_configs(config_dir)

    print(f"[*] Система: {'Windows' if IS_WINDOWS else 'Ubuntu/Linux'}")
    if IS_LINUX:
        if ACTIVE_LINUX_NETWORK_NAMESPACE:
            location = (
                "скрипт уже внутри namespace"
                if CURRENT_LINUX_NETWORK_NAMESPACE == ACTIVE_LINUX_NETWORK_NAMESPACE
                else "команды будут запускаться через ip netns exec"
            )
            print(
                f"[*] Network namespace: {ACTIVE_LINUX_NETWORK_NAMESPACE} ({location})"
            )
        else:
            print("[*] Network namespace: отключён")
    print(f"[*] Папка: {config_dir}")
    print(f"[*] Найдено конфигов: {len(configs)}")
    print("[*] Порядок:")
    for index, config in enumerate(configs, start=1):
        print(f"    {index}. {config.name}")
    print()

    remove_stale_tunnels(configs)

    switcher = TunnelSwitcher(configs)
    stop_event = threading.Event()

    def request_stop(_signum: int, _frame: object) -> None:
        stop_event.set()

    signal.signal(signal.SIGINT, request_stop)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, request_stop)

    try:
        if not switcher.activate(0):
            return 1

        # На Ubuntu autorежим является режимом по умолчанию. На Windows
        # прежний ручной режим сохраняется, пока явно не передан --auto.
        auto_mode = IS_LINUX or args.auto
        if auto_mode:
            run_auto_loop(switcher, stop_event, args.interval)
        else:
            run_windows_manual_loop(switcher, stop_event)
    finally:
        switcher.disconnect()

    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        raise SystemExit(0)
    except (OSError, RuntimeError, ValueError) as exc:
        print(f"\n[КРИТИЧНО] {exc}", file=sys.stderr)
        raise SystemExit(1)
