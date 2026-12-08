# Polaria — спуфер hardware-ID (внешний + внутренний DLL-хук)

Polaria — инструмент подмены идентификаторов железа. Работает в двух режимах:

- **внешний** — читает/пишет память целевого процесса через `ReadProcessMemory`/`WriteProcessMemory`;
- **внутренний** — внедряет `PolariaHook.dll` в целевой процесс и патчит его таблицу импорта (IAT).

Источники данных, которые подменяются (определены по реверсу `SaturnFree\data\loader-direct.log`):

| Источник | Метод | Режим |
|---|---|---|
| SMBIOS type 0/1/2/4 | скан `_SM_` в памяти + замена строк | внешний |
| IDENTIFY диска (модель, серийник) | IOCTL `0x4D004`, запись обратно | внешний |
| Серийник тома | IOCTL `0x4D0000` через хук `DeviceIoControl` | внутренний (`PolariaHook.dll`) |
| Переменные UEFI | `SetFirmwareEnvironmentVariableExW` | внешний |
| TPM | перехват `tbs.dll` (Tbsip_*/Tbsi_*) | внутренний (пока только лог) |
| MAC-адрес | ключ `NetworkAddress` в реестре | внешний |

**Сеть и CDN не используются.** Polaria не обращается ни к `saturnspoofer.com`, ни к `strn.ac`,
ни к какому-либо CDN. Из сетевого стека подключается лишь `GetAdaptersAddresses` для перечисления
сетевых адаптеров — это локальный вызов, без сокетов и HTTP. Проверить можно так:

```
dumpbin /imports bin\PolariaSpoofer.exe | findstr /i "winhttp wininet urlmon"
```

`ws2_32.dll` в списке импортов присутствует только ради `GetAdaptersAddresses`; вызовов
`connect`, `WinHttp*`, `URLDownloadToFile` в коде нет.

## Сборка

```
build.bat
```

Требуется Visual Studio 2022 Build Tools (MSVC 14.44+) с Windows 10 SDK.

Результат:
- `bin\PolariaSpoofer.exe` — консольный инструмент (внешний режим + инжектор);
- `bin\PolariaHook.dll` — DLL, которая внедряется в целевой процесс.

Проверка артефактов: `check_exports.bat` (разрядность, подсистема, точка входа через `dumpbin`).

## Использование

### 1. Замер реального железа (зонд)

```
bin\PolariaSpoofer.exe --probe --out my.cfg
```

Создаёт `my.cfg` с текущими значениями SMBIOS / дисков / MAC. Это отправная точка:
значения надо отредактировать на нужные подменные.

### 2. Внешний режим

```
bin\PolariaSpoofer.exe --config my.cfg
```

### 3. Внутренний режим (внедрение DLL)

Добавить в `my.cfg`:

```ini
hook_dll=1
hook_dll_path=A:\revers\PolariaSpoofer\bin\PolariaHook.dll
volume_serial=0xDEADBEEF
tpm_hook=1
```

Порядок действий инжектора:

1. `WriteHookConfig()` пишет бинарный конфиг `%TEMP%\polariahook.cfg`
   (структура `HookConfig`, magic `0x5346484F`).
2. `RemoteProcess::InjectDll()` выполняет `VirtualAllocEx` → `WriteProcessMemory` →
   `CreateRemoteThread(LoadLibraryW)`.
3. DLL в `DLL_PROCESS_ATTACH` читает `%TEMP%\polariahook.cfg` (или путь из переменной
   окружения `POLARIA_HOOK_CONFIG`, если она задана до старта процесса) и патчит IAT.
4. Выгрузка: `CreateRemoteThread(FreeLibrary)` → `DLL_PROCESS_DETACH` возвращает все слоты
   IAT на место.

Лог DLL пишется в `%TEMP%\polariahook.log`.

### Пробный прогон без записи

```
bin\PolariaSpoofer.exe --config my.cfg --dry
```

## Ключи конфига (плоский INI)

```ini
process=sarurn.exe
smbios=1
smbios.manufacturer=INTEL
smbios.product=Z790 GAMING X
smbios.serial=TO BE FILLED BY O.E.M.
disks=1
disks.list=\\.\PhysicalDrive0|MODEL|SERIAL
network=1
macs=AA:BB:CC:DD:EE:FF
uefi=1
tpm=1
hook_dll=1
hook_dll_path=path\to\PolariaHook.dll
volume_serial=0xDEADBEEF
tpm_hook=1
target_image_size=0x2B71000
gffa_image_size=0x5E1A000
dry_run=0
```

## Что проверено, а что нет

Проверено:
- сборка `build.bat` — exit 0, оба бинарника создаются;
- `--help` и `--probe` — работают, значения замеряются (`GetAdaptersAddresses`, `GetSystemFirmwareTable`);
- заголовки PE валидны (`dumpbin /headers`).

Не проверено:
- запуск против живого `sarurn.exe` — инъекция и IAT-хуки в реальном процессе не прогонялись;
- смещение серийника тома (+4 в буфере `0x4D0000`) выведено из формата вывода в логе, но на живой
  системе не подтверждено;
- подмена TPM — сейчас только логирование, фабрикация ответов EK/attestation не реализована
  (нужны точные форматы TBS-команд, которых в логах нет).

## Проверка сборки цели

`target_image_size` и `gffa_image_size` читаются из живого процесса и сравниваются с конфигом.
Saturn stage2 = `0x2B71000`, GFFA = `0x5E1A000`. Для `gffa_render_text_rva` (у Saturn = `0xCF180`)
проверяется пролог `4C 89 4C`. Несовпадение = другой билд = выход с кодом 2.

## Файлы

```
build.bat              сборка (vcvars64 + cl, EXE и DLL)
check_exports.bat      проверка заголовков через dumpbin
include/spoofer.h      внешний API и Config
include/hookdll.h      структура HookConfig
src/main.cpp           точка входа, CLI
src/log.cpp            логирование
src/config.cpp         чтение/запись INI
src/process.cpp        RemoteProcess, InjectDll/EjectDll, проверка билда
src/probe.cpp          замер SMBIOS/дисков/MAC
src/smbios.cpp         замена строк SMBIOS
src/disk.cpp           запись IDENTIFY диска
src/network.cpp        MAC через реестр
src/uefi.cpp           запись переменных UEFI
src/tpm.cpp            детект TPM (внешний режим)
src/hookdll.cpp        DLL с IAT-хуками (DeviceIoControl, tbs.dll)
src/hookinject.cpp     запись %TEMP%\polariahook.cfg
```

## Происхождение значений

Коды IOCTL (`0x4D004`, `0x4D0000`), типы SMBIOS, `SizeOfImage` GFFA (`0x5E1A000`)
и RVA `RenderText` (`0xCF180`) взяты из `A:\revers\SaturnFree\data\loader-direct.log`
и `SaturnFree.Hooks.cs`. Перед подменой рекомендуется прогнать `--probe` на своей машине.
