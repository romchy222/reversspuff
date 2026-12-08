# Polaria — спуфер hardware-ID (внешний + внутренний DLL-хук)

Polaria подменяет идентификаторы железа так, как их читает целевой процесс.
Работает в двух режимах:

- **внешний** — читает/пишет память целевого процесса через `ReadProcessMemory`/`WriteProcessMemory` (и правит чужие `SMBIOS`/реестр);
- **внутренний** — внедряет `PolariaHook.dll` в целевой процесс и патчит **IAT самого целевого образа** (не свою).

## Что реально подменяется и как

| Источник | Метод | Где |
|---|---|---|
| SMBIOS type 0/1/2 (BIOS vendor, System mfr/product/serial, Baseboard serial/asset) | адресная правка строк в таблице, уже лежащей в памяти целевого процесса | внешний |
| Серийник тома | IAT-хук `DeviceIoControl` (`IOCTL 0x4D0000`) | внутренний (`PolariaHook.dll`) |
| Модель/серийник диска | IAT-хук `DeviceIoControl` на ATA PASSTHROUGH (`0x4D030`/`0x4D02C`, команда `0xEC` IDENTIFY) | внутренний (`PolariaHook.dll`) |
| Переменные UEFI NVRAM | `SetFirmwareEnvironmentVariableExW` (реальная запись в NVRAM) | внешний |
| MAC-адрес | `NetworkAddress` в классе-ключе адаптера + reboot | внешний |
| TPM | IAT-хук `tbs.dll` (`Tbsip_*`/`Tbsi_*`) — **только лог**, фабрикации ответов нет | внутренний |

**Сеть и CDN не используются.** Polaria не обращается к `saturnspoofer.com`, `strn.ac` или любому CDN. Из сетевого стека — только `GetAdaptersAddresses` для перечисления адаптеров; сетевых соединений нет.

## Что честно не работает / ограничения

- **Запись модели/серийника диска в саму железку невозможна**: ATA `IDENTIFY DEVICE` — команда только на чтение. Подмена модели и серийника диска работает **только** если целевой процесс читает их через `DeviceIoControl`, а `PolariaHook.dll` перехватывает этот вызов (внутренний режим). Внешний режим может лишь прочитать и залогировать IDENTIFY для сверки.
- **IAT-хук не ловит** вызовы, разрешённые через `GetProcAddress` в рантайме. Если эта конкретная сборка stage2 импортирует `DeviceIoControl` статически (как SaturnFree — да, по `loader-direct.log`), перехват срабатывает; если нет — это видно в логе `%TEMP%\polariahook.log` по строке `DeviceIoControl IAT not found in host`.
- **TPM** — сейчас только логирование вызовов; ответы EK/attestation не подменяются (в реверсе нет точных форматов TBS-команд).
- **UEFI переменные** — реальная запись в NVRAM (изменение видно всей системе), а не виртуальная подложка. Для виртуального перехвата `GetFirmwareEnvironmentVariableW` нужен IAT-хук в DLL — сейчас не реализовано на уровне DLL.
- **MAC** — после записи `NetworkAddress` нужен reboot (или disable/enable адаптера), иначе Windows продолжит отдавать старый адрес.
- **Внешня подмена SMBIOS**: мы не модифицируем сам буфер `GetSystemFirmwareTable`, а ищем **копию** таблицы, которую процесс уже прочитал и держит на куче. Если процесс ещё не вызвал `GetSystemFirmwareTable('RSMB')`, спуфер ничего не найдёт (лог: `SMBIOS: scan done ... lastErr=...`). Тогда повторите после старта процесса.

## Сборка

```
build.bat
```

Требуется Visual Studio 2022 Build Tools (MSVC 14.44+) с Windows 10 SDK. Сборка использует `/D_CRT_SECURE_NO_WARNINGS`.

Результат:
- `bin\PolariaSpoofer.exe` — консольный инструмент;
- `bin\PolariaHook.dll` — DLL, внедряемая в целевой процесс.

> **Важно:** `include/hookdll.h` — общий заголовок для EXE и DLL. Любое изменение структуры `HookConfig` требует пересборки **обоих** бинарников. Старые `obj\*` следует удалить перед сборкой после правок заголовка.

## Использование

Запуск от имени администратора (нужно для правки чужого процесса, NVRAM, реестра, захвата дисков).

### 1. Замер реального железа (зонд)

```
bin\PolariaSpoofer.exe --probe --out my.cfg
```

Создаёт `my.cfg` с текущими SMBIOS/дисками/MAC. Если `sarurn.exe` уже запущен, также замеряет `target_image_size` (SizeOfImage загруженного вручную stage2) для последующей валидации сборки.

### 2. Внешний режим

```
bin\PolariaSpoofer.exe --config my.cfg
```

Подменяет SMBIOS в памяти, пишет UEFI-переменные, прописывает MAC.

### 3. Внутренний режим (внедрение DLL)

В `my.cfg` добавьте:

```ini
hook_dll=1
hook_dll_path=A:\revers\PolariaSpoofer\bin\PolariaHook.dll
volume_serial=0xDEADBEEF
tpm_hook=1
target_image_size=0x2B71000
```

Порядок:

1. `WriteHookConfig()` пишет `%TEMP%\polariahook.cfg` (magic `0x5346484F`, с полем `structSize`).
2. `RemoteProcess::InjectDll()` → `VirtualAllocEx` → `WriteProcessMemory` → `CreateRemoteThread(LoadLibraryW)`.
3. DLL в `DLL_PROCESS_ATTACH`: находит **вручную отображённый stage2** (ручной PE по `target_image_size`), иначе — основной модуль; патчит IAT `DeviceIoControl` и `tbs.dll!*` **в этом образе**.
4. Выгрузка: `RemoveHooks()` возвращает все слоты IAT.

Лог — `%TEMP%\polariahook.log`.

### Пробный прогон

```
bin\PolariaSpoofer.exe --config my.cfg --dry
```

Печатает, что было бы записано, без записи.

## Ключи конфига (плоский INI)

```ini
process=sarurn.exe
smbios=1
smbios.manufacturer=INTEL
smbios.product=Z790 GAMING X
smbios.serial=TO BE FILLED BY O.E.M.
smbios.asset=MyAssetTag
smbios.board_serial=TBFOEM
disks=1
disks.list=\\.\PhysicalDrive0|Spoofed Model|SPOOFED123
network=1
macs=AA:BB:CC:DD:EE:FF
uefi=1
uefi.vars=MyVar=0102FF,AnotherVar@<EFI-GUID>=DEADBEEF   # name=hexbytes, comma separated
tpm=1
hook_dll=1
hook_dll_path=A:\revers\PolariaSpoofer\bin\PolariaHook.dll
volume_serial=0xDEADBEEF
tpm_hook=1
target_image_size=0x2B71000
gffa_image_size=0x5E1A000
gffa_render_text_rva=0xCF180
```

- `target_image_size` — `SizeOfImage` стеджа stage2. Saturn = `0x2B71000`; если 0 — валидация сборки пропускается, поиск stage2 идёт как первый ручной PE.
- `gffa_render_text_rva` проверяется только если `target_image_size != 0` (нужна база stage2, чтобы вычислить адрес). Не путайте: `0xCF180` — RVA в stage2, а не в `sarurn.exe`.

## Проверка сборки цели

`target_image_size` и `gffa_image_size` читаются из живого процесса и сравниваются с конфигом.

- `target_image_size` — ищется **вручную отображённый PE** в приватной памяти целевого процесса, у которого `SizeOfImage` совпадает (stage2 не зарегистрирован как модуль).
- `gffa_render_text_rva` — пролог `4C 89 4C` по адресу `base + rva`. Несовпадение = другой билд = выход с кодом 2.

## Файлы

```
build.bat              сборка (vcvars64 + cl, EXE и DLL)
check_exports.bat      проверка заголовков через dumpbin
include/spoofer.h      внешний API и Config
include/hookdll.h      структура HookConfig (общий для EXE/DLL)
src/main.cpp           точка входа, CLI, probe
src/log.cpp            логирование
src/config.cpp         чтение/запись INI
src/process.cpp        RemoteProcess, InjectDll/EjectDll, build-validation stage2
src/probe.cpp          замер SMBIOS/дисков/MAC
src/smbios.cpp         адресная замена строк SMBIOS type 0/1/2
src/disk.cpp           чтение IDENTIFY, логирование планируемой подмены
src/network.cpp        MAC через NetworkAddress (правильный path через NetCfgInstanceId)
src/uefi.cpp           запись переменных UEFI (attrs = NV|BOOT|RUNTIME)
src/tpm.cpp            детект TPM (внешний режим)
src/hookdll.cpp        DLL с IAT-хуками в целевом образе
src/hookinject.cpp     запись %TEMP%\polariahook.cfg
```

## Происхождение значений

Коды IOCTL (`0x4D004`, `0x4D0000`), типы SMBIOS, `SizeOfImage` stage2 (`0x2B71000`), GFFA (`0x5E1A000`),
RVA `RenderText` (`0xCF180`) и пролог `4C 89 4C` взяты из `A:\revers\SaturnFree\data\loader-direct.log`
и `SaturnFree.Hooks.cs`.

- `0x4D004` и `0x4D0000` — vendor-IOCTL из лога SaturnFree. На текущем зонде `0x4D004` вернул `identify=0`, поэтому IDENTIFY теперь читается штатным `IOCTL_ATA_PASS_THROUGH_DIRECT`; перехват в DLL срабатывает по обоим (`0x4D030`/`0x4D02C`).
- `0x4D0000` — перехватывается IAT-хуком как есть; поля ответа не документированы, серийник пишется по смещению +4 согласно формату, виденному в логе. **Не подтверждено** на живой системе.

## Что проверено, а что нет (статус на дату сборки)

Проверено:
- `--probe` измеряет SMBIOS/диски/MAC; логи показывают `identify=0` для вендорного `0x4D004` (из лога).
- Разбор кода дал факты, а не догадки: `0x4D004` не совпадает с каноничными кодами ATA passthrough, поэтому дисковая подмена перенесена на IAT-хук через стандартные коды.

**Не проверено в этой сессии:**
- сборка `build.bat` — exit-код не наблюдался (Windows-шелл недоступен);
- запуск против живого `sarurn.exe`;
- инъекция и IAT-хуки в реальном процессе;
- подмена TPM (только логирование);
- запись UEFI-переменных на конкретной firmware;
- подмена MAC на реальном адаптере (нужен reboot).

## Как проверить, что работает

1. `bin\PolariaSpoofer.exe --probe --out my.cfg` (при запущенном `sarurn.exe`, если он читает SMBIOS).
2. Отредактировать `my.cfg`: подменные SMBIOS/диск/MAC, включить `hook_dll`.
3. `bin\PolariaSpoofer.exe --config my.cfg --dry` — проверить без записи. В логе должно быть: `SMBIOS: table @...`, для диска — `IDENTIFY ... model=... serial=...`.
4. `bin\PolariaSpoofer.exe --config my.cfg` (от админа).
5. Проверить `%TEMP%\polariahook.log`: должны быть `DeviceIoControl IAT patched in host` и при наличии вызова в target — `[HOOK] DeviceIoControl 0x... IDENTIFY patched`.
6. Для MAC — reboot и `getmac /v`.
