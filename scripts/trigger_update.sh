#!/usr/bin/env bash
# Внешний ежечасный триггер для GitHub Actions.
#
# Почему он нужен: встроенный schedule GitHub может задерживаться на часы
# и фактически срабатывает лишь несколько раз в сутки. Этот скрипт можно
# запускать с любого всегда включённого сервера/cron-сервиса.
#
# Требуется GitHub CLI (https://cli.github.com/) и авторизация:
#   gh auth login
# Для токена: fine-grained PAT с правом Actions: Read and write
# на целевой репозиторий.
#
# Пример crontab (каждый час в :47, чтобы не совпадать со встроенным :17):
#   47 * * * * /path/to/scripts/trigger_update.sh owner/repo >> /tmp/my-tg-proxies.log 2>&1

set -euo pipefail

if ! command -v gh >/dev/null 2>&1; then
  echo "Ошибка: не найден GitHub CLI (gh). Установите https://cli.github.com/" >&2
  exit 1
fi

# Репозиторий: аргумент → GH_REPO → текущий репозиторий через gh.
REPO="${1:-${GH_REPO:-}}"
if [[ -z "$REPO" ]]; then
  REPO="$(gh repo view --json nameWithOwner --jq '.nameWithOwner' 2>/dev/null || true)"
fi
if [[ -z "$REPO" ]]; then
  echo "Ошибка: укажите репозиторий: $0 owner/repo" >&2
  exit 2
fi

gh workflow run auto_parse.yml --repo "$REPO" --ref main
echo "[$(date -u '+%Y-%m-%d %H:%M:%S UTC')] Запущен workflow auto_parse.yml в $REPO"
