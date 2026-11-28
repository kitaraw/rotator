# WireGuard Config Rotator

## Русский

Небольшой кроссплатформенный переключатель WireGuard-конфигураций для Linux/Ubuntu и Windows.
Скрипт по очереди поднимает `.conf`-файлы, ждёт заданный интервал и переключается на следующий.

> **Безопасность:** WireGuard-конфигурации содержат приватные ключи. Файлы из `configs/` намеренно
> исключены из Git. Если реальные ключи уже когда-либо попали в публичный репозиторий или были
> переданы третьим лицам, их нужно отозвать и сгенерировать заново. Одного `.gitignore` для очистки
> истории недостаточно.

### Возможности

- автоматическое переключение конфигураций на Linux;
- ручной режим Windows через глобальное сочетание `Ctrl+O`;
- автоматический режим Windows через `--auto`;
- запуск команд `wg`/`wg-quick` внутри Linux network namespace;
- естественная сортировка: `2.conf` идёт перед `10.conf`;
- откат к предыдущему туннелю, если новый конфиг не запустился;
- отключение активного туннеля при завершении программы.

### Требования

- Python 3.10 или новее;
- Linux: WireGuard, `wg-quick`, `iproute2` и права root;
- Windows: установленный WireGuard for Windows и права администратора.

Дополнительные Python-пакеты не нужны.

### Быстрый запуск

1. Скопируйте свои WireGuard-конфигурации в локальную папку `configs/` рядом со скриптом.
2. На Linux запустите:

   ```bash
   sudo python3 wireguard_switcher.py
   ```

3. На Windows запустите PowerShell или CMD от имени администратора:

   ```powershell
   python wireguard_switcher.py
   ```

По умолчанию скрипт ищет конфигурации именно в `./configs`. Другую папку можно передать последним
аргументом:

```bash
sudo python3 wireguard_switcher.py /etc/wireguard
python wireguard_switcher.py "D:\WireGuard\Configs"
```

### Linux network namespace

По умолчанию Linux-команды выполняются через `ip netns exec rotator`. Namespace `rotator` должен
существовать и иметь IPv4-маршрут по умолчанию, например через заранее настроенный veth/VPS.

Если namespace не нужен, используйте:

```bash
sudo python3 wireguard_switcher.py --no-netns
```

Для другого namespace:

```bash
sudo python3 wireguard_switcher.py --netns my-namespace
```

### Windows

Без `--auto` следующий конфиг включается глобальным сочетанием `Ctrl+O`.
Для автоматического переключения:

```powershell
python wireguard_switcher.py --auto --interval 30
```

Если WireGuard установлен не в стандартную папку:

```powershell
python wireguard_switcher.py --wireguard-exe "D:\Apps\WireGuard\wireguard.exe"
```

### Параметры

| Параметр | Описание |
| --- | --- |
| `CONFIG_DIR` | Папка с `.conf`; по умолчанию `./configs` |
| `--auto` | Автоматическое переключение; на Linux включено всегда |
| `--interval SECONDS` | Интервал переключения, по умолчанию `30` |
| `--netns NAME` | Linux network namespace, по умолчанию `rotator` |
| `--no-netns` | Не использовать network namespace на Linux |
| `--wireguard-exe PATH` | Путь к `wireguard.exe` на Windows |

Имена файлов без `.conf` становятся именами интерфейсов WireGuard. На Linux они должны содержать
не более 15 символов и использовать только `A-Z`, `a-z`, `0-9`, `_`, `=`, `+`, `.`, `-`.

### Поведение при переключении

При запуске скрипт отключает оставшиеся от прошлого запуска туннели из выбранной папки, включает
первый конфиг и затем переключается по кругу. При ошибке запуска нового конфига предыдущий туннель
восстанавливается. При `Ctrl+C` текущий туннель отключается.

### Проверка кода

Проверка синтаксиса и стиля выполняется без сторонних зависимостей проекта:

```bash
python3 -m py_compile wireguard_switcher.py
ruff check wireguard_switcher.py
ruff format --check wireguard_switcher.py
```

---

## English

A small cross-platform WireGuard configuration rotator for Linux/Ubuntu and Windows.
It starts `.conf` files one by one, waits for the configured interval, and switches to the next one.

> **Security:** WireGuard configuration files contain private keys. Files in `configs/` are intentionally
> ignored by Git. If real keys have ever been committed to a public repository or shared with anyone else,
> revoke them and generate new keys. Adding `.gitignore` does not clean Git history.

### Features

- automatic rotation on Linux;
- manual Windows mode with the global `Ctrl+O` hotkey;
- automatic Windows mode with `--auto`;
- execution of `wg`/`wg-quick` inside a Linux network namespace;
- natural sorting: `2.conf` comes before `10.conf`;
- rollback to the previous tunnel when a new config fails;
- cleanup of the active tunnel on exit.

### Requirements

- Python 3.10 or newer;
- Linux: WireGuard, `wg-quick`, `iproute2`, and root privileges;
- Windows: WireGuard for Windows and administrator privileges.

No extra Python packages are required.

### Quick start

1. Copy your WireGuard configuration files into the local `configs/` directory next to the script.
2. On Linux, run:

   ```bash
   sudo python3 wireguard_switcher.py
   ```

3. On Windows, run PowerShell or CMD as administrator:

   ```powershell
   python wireguard_switcher.py
   ```

By default, the script reads configurations from `./configs`. A different directory can be passed as
the last argument:

```bash
sudo python3 wireguard_switcher.py /etc/wireguard
python wireguard_switcher.py "D:\WireGuard\Configs"
```

### Linux network namespace

By default, Linux commands run through `ip netns exec rotator`. The `rotator` namespace must already
exist and have an IPv4 default route, for example through a preconfigured veth/VPS setup.

To disable namespace execution:

```bash
sudo python3 wireguard_switcher.py --no-netns
```

To use another namespace:

```bash
sudo python3 wireguard_switcher.py --netns my-namespace
```

### Windows

Without `--auto`, press the global `Ctrl+O` hotkey to activate the next config.
For automatic rotation:

```powershell
python wireguard_switcher.py --auto --interval 30
```

If WireGuard is installed outside its default location:

```powershell
python wireguard_switcher.py --wireguard-exe "D:\Apps\WireGuard\wireguard.exe"
```

### Options

| Option | Description |
| --- | --- |
| `CONFIG_DIR` | Directory with `.conf` files; defaults to `./configs` |
| `--auto` | Automatic rotation; always enabled on Linux |
| `--interval SECONDS` | Rotation interval, defaults to `30` |
| `--netns NAME` | Linux network namespace, defaults to `rotator` |
| `--no-netns` | Disable network namespace execution on Linux |
| `--wireguard-exe PATH` | Path to `wireguard.exe` on Windows |

The filename without `.conf` becomes the WireGuard interface name. On Linux it must be at most
15 characters and use only `A-Z`, `a-z`, `0-9`, `_`, `=`, `+`, `.`, and `-`.

### Rotation behavior

At startup, the script removes stale tunnels from the selected directory, activates the first config,
and then rotates through the list. If a new config fails, the previous tunnel is restored. On `Ctrl+C`,
the active tunnel is disconnected.

### Code checks

Run syntax and style checks without project dependencies:

```bash
python3 -m py_compile wireguard_switcher.py
ruff check wireguard_switcher.py
ruff format --check wireguard_switcher.py
```
