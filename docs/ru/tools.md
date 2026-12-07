# Справочник инструментов — maintenance-mcp

Stdio MCP-сервер, протокол `2026-07-28` (минимальная версия `2025-11-25`). Rust только на std,
ноль крейтов. Построчный JSON-RPC 2.0 на stdin/stdout; stderr = только логи.
Без батчей JSON-RPC. Ошибки `-32700 -32600 -32601 -32602 -32603`.
Успех: `content[0].text` (строка JSON) + `structuredContent`; `outputSchema`
у каждого инструмента. Границы: `limit` по умолчанию 10, максимум 50 (`trash_list` по умолчанию/максимум 20); `maxOutputChars` 20000 — массивы
усекаются с `"truncated": true`, никогда не частичный JSON. Сбой обработчика =
ошибка JSON-RPC, никогда не частичный вывод.

Аннотации (подсказки MCP, честные, `openWorldHint:false` везде):
`readOnlyHint`, `destructiveHint`, `idempotentHint`. Легенда:
R=readOnlyHint, D=destructiveHint, I=idempotentHint.

13 зарегистрированных инструментов (отсортированы по имени в `tools/list`).

## `cleanup_apply` — **деструктивный**
R=0 D=1 I=0. Применяет `cleanup_plan`: `confirm=="YES"` (только проверка формата) +
артефакт одобрения оператора `<state>/approvals/<plan_id>.approved` +
блокировка `O_CREAT|O_EXCL` + атомарный `rename(plan->applied)` + повторная проверка TOCTOU `(dev,ino)`
+ `gio trash` + дописывание в `state/audit.jsonl`. Без `rm`. `freed_bytes`
не заявляется; `bytes_moved` = байты, перемещённые в Trash. Никогда не одобряет сам себя.
Deny list повторно прогоняется в момент применения с сохранённым в плане `allow_hidden`; ничему
сохранённому не доверяют. `allow_hidden=true` снимает ТОЛЬКО правило точечных каталогов;
явные запреты (`id_*`, `*.pem`, `*.key`, `*.kdbx`, `.git`, `*.db`,
`/etc`, `/usr`, `/boot`, `/var/lib`, ...) остаются заблокированными. Старые планы без
`allow_hidden` читаются как `false`.
- Вход: `{plan_id:string, confirm:string}` оба обязательны.
- Выход: `{trashed[], failed[], bytes_moved, log_path}`.

## `cleanup_plan` — запись (хранилище планов), не деструктивный
R=0 D=0 I=0. Канонизирует каждый путь; отвергает несуществующие; покомпонентный deny list
удаления; классифицирует риск; атомарно сохраняет план. Ничего не перемещается в Trash.
- Вход: `{paths:string[], reason:string}` оба обязательны;
  `allow_hidden?:bool=false` — разрешает пути под точечными каталогами
  (строгий boolean; недопустимое значение -> `-32602`). Снимает ТОЛЬКО
  правило точечных каталогов; явные запреты по-прежнему блокируют. Сохраняется в плане
  и повторно применяется в `cleanup_apply`.
- Выход: `{plan_id, items[], total_bytes, blocked[]}`.

## `collect_diagnostics` — только чтение
R=1 D=0 I=1. Диагностика хоста ТОЛЬКО НА ЧТЕНИЕ; без записей; без сети; `LC_ALL=C`.
Ни один раздел не роняет весь вызов; отсутствующий инструмент/корень -> `ok:false`. Определение
инструментов в runtime; ограниченные по размеру выходы. Разделы (по умолчанию все): `disk`, `smart`,
`failed_services`, `orphan_packages`, `pacnew`, `audit`, `journal_errors`,
`trim`, `zram`, `load`. Неизвестный раздел -> `-32602`.
- Вход: `{sections?: string[]}`.
- Выход: `{ <section>: { ok, error?, exit?, data } }`.

## `echo` — только чтение
R=1 D=0 I=1. Демонстрационное доказательство конвейера. Вход `{text}` обязателен. Выход `{text}`.

## `find_duplicates` — только чтение
R=1 D=0 I=1. Поиск дубликатов файлов (одинаковый кажущийся размер -> частичный хеш
FNV-1a-64 -> полное побайтовое сравнение); без перехода по симлинкам; только чтение.
- Вход: `{root}` обязателен; `min_size` (по умолчанию 4096); `max_groups?`; `limit`
  (10/50); `cursor?` (непрозрачный keyset).
- Выход: `{groups:[{size,hash,files[]}], wasted_bytes, truncated,
  next_cursor?}`.

## `index_build` — запись, не деструктивный
R=0 D=0 I=0. Загружает JSON-снимок в SQLite (системный CLI `sqlite3`; WAL;
`busy_timeout=5000`; `foreign_keys=ON`; один `BEGIN IMMEDIATE`; экранирование
`CAST(X'..' AS TEXT)`, безопасное от инъекций). Хранит новейшие `retain` снимков на корень
(по умолчанию 5; удержание удаляет только строки нашего индекса, не пользовательские данные).
`scan_complete=false` отклоняется, если не задан `allow_incomplete=true`. `sqlite3`
отсутствует -> `-32603` с подсказкой.
- Вход: `{snapshot_path}` обязателен; `db?` (по умолчанию `<snapshot_dir>/maintenance-index.db`);
  `retain` (1); `allow_incomplete` (false).
- Выход: `{db_path, rows, total_bytes}`.

## `index_query` — только чтение
R=1 D=0 I=1. Keyset-пагинированный запрос по БД `index_build`. Курсор непрозрачен;
неверный курсор -> `-32602`.
- Вход: `{db}` обязателен; `min_size?`; `older_than_days?`; `path_glob?` (`*` без
  `/`, `**` любой, `?` один символ кроме `/`); `kind?`; `sort?`; `limit` (10/50); `cursor?`.
- Выход: `{items[], next_cursor?}`.

## `journal_vacuum` — деструктивный при `apply`
R=0 D=1 I=0. Сообщает `journalctl --disk-usage`; по умолчанию пробный запуск (dry-run). `apply=true`
запускает `journalctl --vacuum-size=<max_size>` (root; необратимо) только после
одноразового артефакта одобрения оператора
`<state>/approvals/op-journal_vacuum.approved` (JSON
`{operation, params:{max_size}, approved_at, pid}`), созданного из TTY командой
`maintenance-mcp approve-op journal_vacuum max_size=100M`. Сервер проверяет
равенство operation+params, переименовывает артефакт в
`...approved.claimed.<unix_nanos>.<pid>`, дописывает `irreversible_apply` в
`state/audit.jsonl` и только затем запускает команду. Отсутствующий/испорченный/несовпадающий
артефакт -> `-32603`. Пробному запуску одобрение не нужно.
- Вход: `{max_size?:string="100M", apply?:bool=false}`.
- Выход: `{dry_run, before, after}`.

## `pkg_cache_prune` — деструктивный при `apply`
R=0 D=1 I=0. Очищает кэш pacman, сохраняя `keep` версий на пакет. По умолчанию
пробный запуск (dry-run). `apply=true` запускает `paccache -k keep -r` (необратимо; НЕ через Trash) только
после одноразового артефакта одобрения оператора
`<state>/approvals/op-pkg_cache_prune.approved` (JSON
`{operation, params:{cache_dir, keep}, approved_at, pid}`), созданного из TTY командой
`maintenance-mcp approve-op pkg_cache_prune keep=3` (опционально
`cache_dir=/var/cache/pacman/pkg`). Та же последовательность проверка -> rename-захват ->
аудит `irreversible_apply` -> запуск; `cache_dir` должен быть UTF-8 для
`apply=true` (иначе `-32602`). `reflector` не используется.
- Вход: `{keep?:integer=3, apply?:bool=false}`.
- Выход: `{dry_run, candidates, bytes}`.

## `report_export` — запись, **не деструктивная**
R=0 D=0 I=0. Записывает отчёт обслуживания ограниченного размера. Формат `json` (по умолчанию) |
`markdown`. Выход `{path, bytes}`. Атомарно через temp+rename; без удаления пользовательских данных.
- Вход: `{format?:"json"|"markdown", out:string (обязателен), overwrite?:bool=false,
  include?: ("snapshots"|"audit_tail"|"diagnostics")[]}`.
- Данные: `{snapshots[], audit_tail[], diagnostics_note, audit_log_path,
  generated_at}`. `snapshots` = недавние JSON-снимки `scan_disk` +
  SQLite index DB, найденные неглубоко в ограниченных областях; `audit_tail` = последние 10
  разобранных строк `<state>/audit.jsonl`; `diagnostics_note` = дешёвая std-only
  заметка о `/proc` в стиле `collect_diagnostics`. `include` по умолчанию все; неизвестное ->
  `-32602`.
- Политика `out` (НЕ deny list удаления): родительский каталог должен существовать; родитель
  канонизируется; имя файла санитизируется до `[A-Za-z0-9._-]`; без `..`/`.`/пустого имени;
  без NUL; без компонента `.git`; не внутри `/etc /usr /boot /var /root /proc
  /sys /dev` (покомпонентно, `/bootevil` допустим); разрешённая область = каталог проекта,
  `~/.local/share`, `/tmp/opencode` или существующий каталог, заданный оператором; `out`
  не должен существовать, если не задан `overwrite=true`; существующая цель должна быть обычным
  файлом (не симлинком/каталогом); повторная проверка перед rename; остаточный TOCTOU (в std нет
  `renameat2`). Неизвестный `format` -> `-32602`. Имена `.db`/`id_*`/`*.pem`
  разрешены (это не список удаления).
- Аннотация: `write`, НЕ `destructive`, `openWorldHint:false`.

## `scan_disk` — запись при `out`, не деструктивный
R=0 D=0 I=0. Рекурсивный обход без перехода по симлинкам; выделенное `st_blocks*512` +
кажущееся `st_size`, mtime, kind, nlink; ограниченная выборка; опциональный полный
снимок JSON `out`. `/proc /sys /dev` + виртуальные монтирования отклоняются; корень должен
быть существующим АБСОЛЮТНЫМ каталогом; `out` использует политику выходных путей + атомарную запись;
`truncated` = только усечение вывода; `scan_complete`; `skipped`/`errors`.
- Вход: `{root}` обязателен; `max_depth?`; `exclude?:string[]` глобы; `out?`;
  `limit` (10/50).
- Выход: `{snapshot_path, entries, total_bytes, elapsed_ms, truncated,
  scan_complete, skipped, errors}`.

## `trash_list` — только чтение
R=1 D=0 I=0. Перечисляет freedesktop Trash `~/.local/share/Trash/info/*.trashinfo`.
- Вход: `{limit?:integer=20}` (отсутствует/null -> 20; максимум 20; должен быть целым
  `0..=20`; не число, не целое или вне диапазона -> `-32602`). Выход:
  `{items:[{original,trashed_at,size,name}]}`.

## `trash_restore` — запись, не деструктивный
R=0 D=0 I=0. Восстанавливает перемещённое в Trash; идентификаторы должны быть одним обычным компонентом
(без абсолютного пути, `.`, `..`, разделителя), а trashinfo должны действительно лежать под
`<trash>/info`; повторная проверка deny list удаления для цели + no-clobber + существование родителя;
удаление `.trashinfo` после успеха. Без удаления пользовательских данных посторонних файлов.
- Вход: `{paths:string[]}` обязателен; `allow_hidden?:bool=false` (строгий boolean;
  снимает ТОЛЬКО правило точечных каталогов, явные запреты по-прежнему блокируют; недопустимое
  значение -> `-32602`). Выход: `{restored[], failed[]}`.

---

Схема снимка: `root`, `created_at`, `entries[]` (`path`, `size`,
`mtime`, `kind`, `nlink`, `path_b64?`), `total_bytes`, `scan_complete`.
Deny list удаления (инструменты удаления/сканирования; **не** `out` у `report_export`):
`/boot /etc /usr /opt /var/lib /var/log /var/cache /root /proc /sys /dev
/run /mnt /media /srv`, любой `.git`, `*.db`, `*.sqlite*`, `*-wal`, `*-shm`,
`id_*`, `*.pem`, `*.key`, `*.kdbx`, домашние точечные файлы, если не `allow_hidden`.
`allow_hidden` снимает ТОЛЬКО правило точечных каталогов; явные запреты
блокируют всегда, даже при `allow_hidden=true`.
Каталог состояния `<project>/state`, переопределяется `MAINTENANCE_MCP_STATE_DIR`;
`state/audit.jsonl`, `state/plans`, `state/approvals`.
