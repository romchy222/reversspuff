# HANDOFF — PolariaSpoofer после доработки «сделать рабочим»

Дата: 2026-12-08. Контекст: проект `A:\revers\PolariaSpoofer` (внешний спуфер HW-ID +
`PolariaHook.dll`), построен на реверсе `SaturnFree`. Оригинал `SaturnFree` в этой
сессии не смонтирован — `loader-direct.log` не читался, значения оттуда (IOCTL,
SizeOfImage, RVA) взяты из комментариев кода и README.

## Что исправлено

1. **SMBIOS** (`src/smbios.cpp`) — переписан целиком.
   - Было: три поля (serial/asset/board_serial) заменялись одной подстрокой
     `"To Be Filled By O.E.M."` — схлопывались в одно значение.
   - Стало: адресная замена по структуре SMBIOS type 0/1/2 и смещению поля
     (см. `FieldTarget`). Длина строки сохраняется (pad/truncate).
   - Поиск таблицы: структурная валидация (type 0 → walk до 127, должен быть type 1),
     сканируются модули и приватные регионы процесса.
   - Учтено `RawSMBIOSData` (длина по +4, данные с +8) и «голое» начало.

2. **UEFI** (`src/uefi.cpp`).
   - Было: `SetFirmwareEnvironmentVariableExW(..., attrs=0)` — всегда
     `ERROR_INVALID_PARAMETER`; `uefiVars` нигде не заполнялся.
   - Стало: `attrs = NON_VOLATILE | 0x2 | 0x4`; предупреждение при пустом `uefi.vars`;
     поддержка `Name@GUID`; разбор legacy-BIOS ошибок.

3. **MAC** (`src/network.cpp`).
   - Было: путь реестра строился по `IfIndex` — не совпадал с ключом класса адаптера.
   - Стало: `AdapterName` (GUID) → поиск по `NetCfgInstanceId` в
     `Control\Class\{4d36e972-...}\NNNN`, запись `NetworkAddress` (REG_SZ, 12 hex,
     без разделителей). Требуется reboot / disable-enable.

4. **Диск** (`src/disk.cpp` + `src/hookdll.cpp`).
   - Было: `IOCTL 0x4D004` (вендорный) — на текущем зонде вернул `identify=0`;
     внешняя запись модели/серийника физически невозможна (ATA IDENTIFY read-only);
     `IdentifyDataPtr`/`DataBufferOffset` были выставлены неверно для обоих
     вариантов ATA passthrough.
   - Стало: чтение — через стандартный `IOCTL_ATA_PASS_THROUGH_DIRECT` (0x4D030) или
     `IOCTL_ATA_PASS_THROUGH` (0x4D02C), команда `0xEC`, `DataBufferOffset`
     установлен как указатель (DIRECT) или смещение (buffered). Замена модели/серийника
     — в `PolariaHook.dll` на IAT-хуке, с корректным разбором ответа.
   - Строки IDENTIFY теперь пишутся с правильным байтовым порядком word (первый символ
     — старший байт), что совпадает с чтением в `AtaString`.

5. **Хуки** (`src/hookdll.cpp`) — переписан целиком.
   - Критическая исправка: IAT патчится в **целевом образе**, а не в самой DLL.
   - Поиск stage2 — ручной PE в приватной памяти по `SizeOfImage`, fallback на
     основной модуль процесса.
   - `FindManualPe` вынесен в `process.cpp` (`FindManualPe(proc, ...)`) для
     переиспользования в probe и в build-validation.

6. **Build-validation** (`src/process.cpp`) — теперь для stage2 ищет вручную
   отображённый PE по `SizeOfImage`, а не модуль `gffa.exe` (которого нет).

7. **HookConfig** (`include/hookdll.h`) — v2: добавлены `spoofDisks`, `diskModel`,
   `diskSerial`, `targetImageSize`, `structSize` (handshake).
   **Требуется пересборка EXE и DLL одновременно.**

8. **build.bat** — добавлены `/D_CRT_SECURE_NO_WARNINGS`, очистка старого `obj`,
   создание `bin`.

9. **README.md** — переписан, соответствует текущему поведению; явно указаны
   ограничения (external write диска невозможен, TPM только логируется, UEFI —
   реальная запись NVRAM, MAC требует reboot).

10. **my.cfg** — обновлён, добавлены комментарии и `target_image_size`.

## Что НЕ сделано

- **Сборка** (`build.bat`) в этой сессии не запускалась — Windows-шелл недоступен.
  Exit-код неизвестен. Нужно запустить локально.
- **Живая проверка** — не проводилась. `sarurn.exe` не запускался в этой сессии.
- **TPM** фабрикац��я ответов — только IAT-лог, без подмены (нет форматов TBS из реверса).
- **Виртуальный UEFI** — только запись NVRAM, а не перехват
  `GetFirmwareEnvironmentVariableW` в target.
- **`IOCTL 0x4D0000`** — серийник пишется по смещению +4 (формат из лога). Не проверено.

## Следующий шаг (проверка)

```
cd A:\revers\PolariaSpoofer
build.bat
echo %ERRORLEVEL%
```

Обязано быть `0` и созданы `bin\PolariaSpoofer.exe`, `bin\PolariaHook.dll`.
Затем `check_exports.bat`.

Дальше:

```
bin\PolariaSpoofer.exe --probe --out my.cfg
bin\PolariaSpoofer.exe --config my.cfg --dry
bin\PolariaSpoofer.exe --config my.cfg
```

Проверить в логе:
- `SMBIOS: table @0x... len=...` — таблица найдена;
- `disks: ... IDENTIFY via 0x4D030 model='...' serial='...'` — диск читается;
- `%TEMP%\polariahook.log` — `DeviceIoControl IAT patched in host`, а при вызовах
  в target — `[HOOK] DeviceIoControl 0x... IDENTIFY patched`.

Если `SMBIOS: scan done ... nothing found` — запускать после того, как `sarurn.exe`
прочитал SMBIOS (утверждать, что процесс держит таблицу).

Если `DeviceIoControl IAT not found in host` — эта сборка резолвит `DeviceIoControl`
не через статический IAT (тогда нужен inline-хук вместо IAT).
