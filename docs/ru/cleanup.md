# Конвейер очистки (`src/tools/cleanup.rs`, `src/plan.rs`)

Конвейер очистки для maintenance-mcp. Rust только на std, **ноль крейтов**, без `unsafe`.
**Никакого `rm` нигде**: никогда `Command::new("rm")`, никакого `rm -rf`, никакого `remove_dir_all`, никакого `remove_dir`,
никакого удаления пользовательских данных. `std::fs::remove_file` удаляет только служебные файлы Trash (`.trashinfo` после
успешного восстановления) и файлы, созданные этим модулем (собственные temp/lock). Пользовательские данные удаляются только
обратимо через системный `gio trash` или необратимо через `paccache -r` / `journalctl --vacuum-size`,
когда `apply=true` (никогда в тестах). Блокировка dcg — окончательный ввод оператора; никогда не обходится.

## Инструменты (`registry_entries() -> Vec<crate::tools::Tool>`, обработчики `handle_*`)

| Инструмент | Вход | Выход | Аннотация |
|------|-------|--------|------------|
| `cleanup_plan` | `paths[]`, `reason`, `allow_hidden=false` | `{plan_id, items[{path,size,kind,risk,allowed,reason}], total_bytes, blocked[{path,why}]}` | запись (хранилище планов) |
| `cleanup_apply` | `plan_id`, `confirm` | `{trashed[], failed[], bytes_moved, bytes_moved_note, warnings, log_path}` | **деструктивный** |
| `trash_list` | `limit?` (по умолчанию/максимум 20) | `{items[{original,trashed_at,size,name}]}` | только чтение |
| `trash_restore` | `paths[]`, `allow_hidden=false` | `{restored[], failed[]}` | запись |
| `pkg_cache_prune` | `keep=3`, `apply=false` | `{dry_run, apply, keep, candidates, bytes, paccache_dry_run_listing, note}` | запись+деструктивный при `apply` |
| `journal_vacuum` | `max_size="100M"`, `apply=false` | `{dry_run, apply, max_size, before, after, note}` | запись+деструктивный при `apply` |

`openWorldHint:false` везде. Эти записи **подключены к `tools::registry`** через `cleanup::registry_entries()`;
также доступны отдельно через `registry_entries()`.

## Модель безопасности очистки (`cleanup_apply`, точно)

1. **`confirm == "YES"` — только проверка формата.** Подлинность одобрения обеспечивает отдельный артефакт
   оператора `<state>/approvals/<plan_id>.approved`; **сервер никогда не создаёт его в ходе применения**.
2. **Пересчёт в момент применения** из канонического пути: повторно прогоняется deny list удаления; повторно читаются `(dev,ino)`,
   `nlink`, `size`, `mtime`; элемент прерывается, если что-то изменилось; **сохранённому `allowed` никогда не доверяют**.
3. `<state>/plans/<id>.lock` через `O_CREAT|O_EXCL`. При конфликте блокировка старше `STALE_LOCK_SECS`
   (300 с) → **`stale lock`, не удаляется автоматически, требуется ручная очистка**; свежая блокировка → жёсткая ошибка.
4. **Атомарный переход** `rename(plan -> plan.applied)` **до** работы; параллельное второе применение
   падает (источник исчез). В сочетании с блокировкой.
5. **TOCTOU**: открытие `O_NOFOLLOW` (`OpenOptionsExt::custom_flags`, Linux `0o400000`, без `libc`);
   повторный stat открытого fd; повторная проверка `(dev,ino)`; повторная проверка deny на разрешённом пути; затем **перемещение в Trash по пути
   после повторной проверки**. **Остаточное окно остаётся** (в std нет `renameat2`/`openat2`; `gio trash`
   принимает путь). `nlink > 1` влечёт предупреждение. Вывод `gio trash` игнорируется; **`!path.exists()` проверяется
   после этого**; без `rm`.
6. **Аудит**: строка JSON на элемент + сводка дописываются в `<state>/audit.jsonl`, `sync_all` после каждой;
   **без секретов**; отмечено, что лог доступен агенту на запись; только дозапись. `bytes_moved` = байты, перемещённые в Trash,
   **не** `freed_bytes` (пространство освобождается только при очистке Trash).

### Deny list удаления (покомпонентно после `realpath`, переиспользуется `fsutil`, перепроверяется)
`/boot /etc /usr /opt /var/lib /var/log /var/cache /root /proc /sys /dev /run /mnt /media /srv`,
любой `.git`, `*.db`, `*.sqlite*`, `*-wal`, `*-shm`, `id_*`, `*.pem`, `*.key`, `*.kdbx`, домашние
точечные файлы (если не `allow_hidden`; `allow_hidden` очистки берётся из входа `cleanup_plan`, по умолчанию
`false`, строгий boolean, хранится в `Plan`, повторно применяется при apply; `allow_hidden=true` снимает ТОЛЬКО
правило точечных каталогов, явные запреты блокируют всегда). Несуществующие отвергаются; `fs::canonicalize`
разрешает симлинки → **побег через симлинк отвергается**. Покомпонентно: `/bootevil` **не** блокируется.
Не-UTF-8 пути обрабатываются с потерями (lossy). (Элементы плана хранят канонический путь + `(dev,ino)`,`nlink`,`size`,`mtime`.)

### Риск (`low/medium/high`)
кэши=`low`; `large` (≥50 MiB)=`medium`; `config` (`.toml/.yaml/.yml/.json/.conf/.cfg/.ini/...`,
`Makefile`,`Dockerfile`)=`high`; каталоги=`high`; иначе `low`.

## CLIs одобрения
Одобрение плана (хелперы на стороне оператора):
- `plan::create_approval(state_dir, plan_id) -> Result<PathBuf,String>` создаёт `<id>.approved`.
- `plan::approve_cli(plan_id, state_dir, interactive_tty_check: bool) -> Result<PathBuf,String>`
  = эквивалент `maintenance-mcp approve <plan_id>`. **Отказывает, если не выполнено `interactive_tty_check==true`.**
  Реальное подключение передаёт `std::io::IsTerminal::is_terminal(&std::io::stdin())`. **Оболочки агентов —
  каналы (pipe) → агент не может одобрить сам себя.** Не вызывается `cleanup_apply`.

Одобрение необратимой операции (`pkg_cache_prune`/`journal_vacuum`, `apply=true`):
- Артефакт `<state>/approvals/op-<operation>.approved`; operation — фиксированная строка
  (`pkg_cache_prune`, `journal_vacuum`), никогда не пользовательский ввод.
- Содержимое JSON `{operation, params, approved_at, pid}`. `params` берутся из ОДНОГО хелпера
  (`IrreversibleOp::params`), общего для создателя и проверяющего: pkg
  `{cache_dir:<UTF-8 path>, keep:<decimal string>}`, journal `{max_size:<string>}`.
- `maintenance-mcp approve-op <operation> [key=value ...]` из TTY (точное `YES`) — это
  предоставляемый создатель для оператора; значения по умолчанию `PACMAN_CACHE_DIR`, `DEFAULT_KEEP`,
  `DEFAULT_MAX_SIZE`. Не-TTY завершается с кодом 2. Сервер никогда не создаёт артефакт или его содержимое.
- **Граница доверия (честно):** артефакт — обычный JSON того же uid. Любой процесс, работающий
  от того же пользователя (включая оболочку агента), может создать или изменить его; TTY-шлюз привязан к
  CLI `approve-op`, а не к файлу. Это шлюз человеческого процесса против случайных или
  запущенных агентом применений, **не криптографическая граница**. Для жёсткой границы нужен отдельный
  uid (например, каталог, принадлежащий root) или подпись, хранимая у оператора.
- Применение проверяет равенство operation И params (порядок ключей канонизируется; `-32603` при
  отсутствии/порче/несовпадении; сообщение называет точный путь и `approve-op`). Оно требует,
  чтобы артефакт был обычным файлом (симлинк/FIFO/устройство отвергаются; остаточное окно TOCTOU
  остаётся), затем `fs::rename` его в
  `op-<operation>.approved.claimed.<unix_nanos>.<pid>` и дописывает строку аудита
  `irreversible_apply`. Сбой rename или аудита ведёт к отказу. `paccache`/
  `journalctl` разрешается ДО захвата, поэтому отсутствующий бинарник не сжигает одобрение.

Применение использует `cleanup_apply_in_with_gio(..., gio)` в тестах (фальшивый `gio`); в runtime `cleanup_apply_in`
разрешает `gio`. Тесты необратимых операций внедряют фальшивые `paccache`/`journalctl` через
`pkg_cache_prune_in_with` / `journal_vacuum_in_with`.

## Бэкенд Trash
Runtime-обнаруженный системный **`gio trash <path>`** (`GIO` env → `PATH` → `/usr/bin/gio`); отсутствующий `gio`
→ **`-32603`**; **никакого запасного `rm`**. `trash_list` читает `~/.local/share/Trash/info/*.trashinfo`
(`[Trash Info]`, `Path=` с percent-декодированием, `DeletionDate=`); `original`/`trashed_at`/`size`;
полезная нагрузка `~/.local/share/Trash/files/<name>`; `limit` — строгое целое `0..=20`
(по умолчанию 20, вне диапазона/не целое/не число → `-32602`).
`trash_restore` = вручную (у gio нет стабильного восстановления). Сдерживание: идентификатор должен быть
**одним обычным компонентом** (без абсолютного пути, `.`, `..`, разделителя); кандидаты рассматриваются
**только под `<trash>/info`**, причём каталог info и выбранный файл канонизируются, а
realpath родителя кандидата должен совпадать с realpath info. Декодированное имя полезной нагрузки должно
быть одним обычным компонентом, realpath `files/<name>` должен оставаться под `files`, а `Path=` должен быть
абсолютным и без `..`. Перемещение `files/<name>` в **канонический родитель + имя файла** только после
повторной проверки deny list цели (`allow_hidden` из входа, по умолчанию false) + no-clobber + существования
родителя цели; **повторная проверка + повторное утверждение no-clobber перед rename**; `.trashinfo` удаляется только
после успеха и только если его проверенный realpath всё ещё под `info`. Ничему в
trashinfo не доверяют; сбои отдельных элементов попадают в `failed[]` без новых кодов RPC.

## pkg_cache_prune (`keep=3`, `apply=false`)
По умолчанию **пробный запуск (dry-run)**. Кандидаты в `/var/cache/pacman/pkg` `*.pkg.tar.*` — старые версии сверх `keep`
на пакет; **имя/версия разбираются из имени файла** (`name-version-pkgrel-arch`, разбиение справа);
`.sig` исключается. **Предпочитает вызов `paccache -k keep -d`** для dry-run-листинга, когда `pacman-contrib`
присутствует (сырой вывод в `paccache_dry_run_listing`); упорядочение `candidates` на чистом stdlib использует
**`vercmp` в стиле alpm/rpm** (epoch, числовые/буквенные сегменты, pkgrel; числовое новее буквенного,
буквенный суффикс = pre-release), а не лексикографическое. `apply=true` запускает **`paccache -k keep -r`**
(+ `--cachedir`) только после шлюза `op-pkg_cache_prune.approved` (см. CLIs одобрения),
**необратимо, НЕ через Trash**, **в тестах не выполняется против реального кэша** (внедряется фальшивый
`paccache`). Без `reflector`. (`/var/cache` сам в deny list для очистки через Trash; здесь используется собственный инструмент pacman.)

## journal_vacuum (`max_size="100M"`, `apply=false`)
По умолчанию **пробный запуск (dry-run)**: сообщает `journalctl --disk-usage` **до** (`before`), `after=null`.
`apply=true` запускает **`journalctl --vacuum-size=<max_size>`** (root, **деструктивно**) только
после шлюза `op-journal_vacuum.approved`; `after` перечитывается; **в тестах не выполняется против
реального журнала** (внедряется фальшивый `journalctl`). `max_size` валидируется
`^[0-9]+[KMGTkmgt]?$`. `journalctl` обнаруживается в runtime → `-32603`, если отсутствует.

## Хранилище планов
`<project>/state/` (переопределение `MAINTENANCE_MCP_STATE_DIR`; проект = ближайший предок с `Cargo.toml`).
`plans/<id>.json`, `plans/<id>.json.applied`, `plans/<id>.lock`, `approvals/<id>.approved`,
`approvals/op-<operation>.approved[.claimed.<unix_nanos>.<pid>]`, `audit.jsonl`. План записывается **атомарно**: уникальный `O_EXCL` temp + `rename`, `fsync`.
`plan_id` = время + pid + счётчик (без внешнего крейта); **валидируется `[A-Za-z0-9._-]`, без `..`, без
разделителей** (без обхода путей). Имена одобрений/планов/блокировок выводятся только после валидации.
Блокировка (`plans/<id>.lock`, `O_CREAT|O_EXCL`): открытый дескриптор файла удерживается, пока держится блокировка, поэтому
inode отвязанной блокировки остаётся выделенным и не может быть переиспользован повторно захваченной блокировкой. На Unix `Drop`
удаляет путь только если `symlink_metadata(path)` всё ещё совпадает с `(dev, ino)`, записанными при
захвате; поэтому вручную очищенная и повторно захваченная блокировка переживает drop старого держателя.
Non-unix сохраняет безусловное удаление пути.

## Тесты
Юнит-тесты внутри `src/plan.rs` + `src/tools/cleanup.rs`. `tests/e2e_p6.rs` использует `#[path] mod`
(реальные `json/rpc/fsutil/base64/db/tools/plan`, без общих правок). tempdir; **без сети**;
**без реального Trash**: внедряется **фальшивый `gio`** — shell-скрипт (`mv` во временный trash, никогда `rm`);
`apply=true` (pkg/journal) проверяется только с внедрёнными фальшивыми
`paccache`/`journalctl` (применение на реальной системе UNVERIFIED). Покрытие: deny `/boot /etc /usr /var/lib .git id_*
*.pem *.key *.db`, домашний точечный файл; `/bootevil` ok; побег через симлинк; несуществующий; записанная идентичность;
неверный `confirm`; apply отказывает без одобрения; принудительный TTY; пропуск TOCTOU; двойное применение;
stale lock; атомарный rename; аудит jsonl + без секретов; разбор trash_list; trash_restore no-clobber +
deny + родитель + удаление trashinfo; разбор pkg + dry-run; dry-run journal; registry + отсутствие `rm`.
Добавлено: строгий лимит `trash_list` (`-1`, `21`, `"1.5"`, не число → `-32602`) и потолок в 20 записей;
сдерживание trash_restore (внешний trashinfo, идентификаторы `..`/абсолютный/симлинк, обход полезной нагрузки,
побег через симлинк полезной нагрузки) + восстановление точечного каталога с `allow_hidden`; порядок `vercmp` alpm
(`1.10-1 > 1.9-1`, `1.0a < 1.0`, `1.0 < 1.0.1`, pkgrel, epoch) и прунинг с keep=1;
идентичность `(dev,ino)` у `PlanLock` при drop; валидация `-32602` для пустых/нестроковых путей и
`string_array` null/object.
Добавлено (одобрение необратимых операций): артефакты отсутствующие/испорченные/с неверной операцией/с неверными параметрами
отвергаются с указанием точного пути и подсказки `approve-op`; одноразовое потребление (второй вызов отвергается);
изоляция по операциям; у одновременного захвата ровно один победитель; хелпер канонических параметров
(порядок аргументов не важен); форма артефакта; не-UTF-8 `cache_dir` → `-32602`; `apply=true`
без одобрения не запускает фальшивую команду; `apply=true` с одобрением запускает внедрённый фальшивый
`paccache`/`journalctl` с ожидаемым argv, расходует артефакт и пишет аудит; stdio
`tools/call` без одобрения → `-32603` без побочных эффектов одобрения/захвата/аудита.
