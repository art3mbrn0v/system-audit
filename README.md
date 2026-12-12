# system-audit

Проверка безопасности и состояния Linux-машины одним запуском: 25 разделов, около 80 проверок, итоговая оценка от 0 до 100 и отчёт в Markdown. Скрипт по умолчанию ничего не меняет в системе, он только смотрит и пишет отчёт.

Рассчитан на Debian и Ubuntu, в основном работает и на Fedora. Нужен bash 4.4 или новее.

## Запуск

```bash
sudo bash ~/Labolatory/system-audit/system-audit.sh            # full audit, about 8 minutes
sudo bash ~/Labolatory/system-audit/system-audit.sh --quick    # without slow scanners, under a minute
sudo bash ~/Labolatory/system-audit/system-audit.sh --list     # section ids for --only / --skip
sudo bash ~/Labolatory/system-audit/system-audit.sh --only network,desktop
```

Без прав root часть проверок не работает: не читается `/etc/shadow`, не видны чужие процессы и правила файрвола.

Полный список ключей выводит `--help`. Главные:

| Ключ | Что делает |
|---|---|
| `--quick` | пропускает ClamAV, chkrootkit, debsums, Lynis, Trivy, unhide, nmap и проверку слабых паролей |
| `--fix` | применяет безопасные исправления прав и настроек |
| `--install` | ставит недостающие сканеры через apt или dnf |
| `--update-db` | обновляет базы APT, ClamAV, Trivy и метаданные прошивок (fwupd) |
| `--report-dir DIR` | куда писать отчёты (по умолчанию `./reports`) |
| `--no-color` | вывод без цветов |

Код выхода: 0, если критичных находок нет; 1, если есть; 2 при ошибке в ключах или если аудит уже запущен.

## Что получается на выходе

В каталоге отчётов на каждый запуск появляются три файла:

- `audit-<дата>.md` — сводка: оценка, таблица разделов, все предупреждения и критичные находки с командой исправления;
- `audit-<дата>.log` — полный вывод без цветов;
- `audit-<дата>.findings` — машинный список находок. По нему следующий запуск того же режима показывает, что появилось нового и что исчезло.

Оценка считается так: 100 минус 12 за каждую критичную находку и минус 1 за каждое предупреждение (не больше 25 за все предупреждения). Заметки (`[INFO]`) на оценку не влияют. Буква: A от 90, B от 80, C от 65, D от 50, ниже F.

Если у находки есть готовое исправление, под ней стоит строка `↳ fix:` с командой. Команды не выполняются сами, их нужно проверить и запустить вручную.

## Как устроен код

```text
system-audit.sh            entry point: loads lib/*.sh, then checks/*.sh, calls main
system-audit/lib/
  10-config.sh             defaults, tool list, global state
  20-output.sh             colors, sections, findings, spinner, scorecard, report files
  30-helpers.sh            shared helpers (filesystem scans, background jobs, network scope)
  40-packages.sh           apt / dnf abstraction
  50-setup.sh              arguments, lock, banner, --fix, --update-db
  90-main.sh               run order
  weak_passwords.py        dictionary check of /etc/shadow hashes
system-audit/checks/NN-*.sh  one section per file; the number sets the order
tests/run-tests.sh         unit tests of the pure functions + shellcheck
```

Каждый файл в `checks/` регистрирует свой раздел одной строкой:

```bash
register_section desktop "Desktop Session: Automatic Login & Screen Lock" section_desktop "Desktop session"
```

Одна проверка даёт одну находку: `log_pass`, `log_warn`, `log_crit` или `log_info`. Первым аргументом можно передать команду исправления, остальные аргументы попадают в подробности:

```bash
log_warn --fix "chmod 700 /home/user/.kube" "Sensitive dot-folders accessible to group/others:" "/home/user/.kube (mode 750)"
```

Долгие проверки (unhide, словарь паролей) стартуют в фоне до первого раздела через `register_prestart`, а их раздел потом ждёт результат через `bg_wait`.

## Тесты

```bash
bash tests/run-tests.sh
```

Тесты не требуют root и ничего не меняют. Если shellcheck не установлен, статическая проверка пропускается; путь к нему можно задать переменной `SHELLCHECK`.

Весь скрипт целиком без настоящего root можно прогнать так:

```bash
unshare -r bash system-audit.sh --quick --report-dir /path/to/test-reports
```

В таком режиме файлы root показываются владельцем `nobody`, systemctl и файрвол недоступны, поэтому часть находок ложная. Для проверки вывода и поиска ошибок bash этого достаточно, для оценки системы нет.
