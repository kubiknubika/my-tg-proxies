#!/usr/bin/env bash
# Ручной запуск GitHub Actions workflow через GitHub CLI.
#
# Это НЕ планировщик. Не добавляйте скрипт в crontab и не используйте
# внешний cron: в проекте разрешён только встроенный schedule GitHub Actions.
#
# Требуется GitHub CLI (https://cli.github.com/) и авторизация:
#   gh auth login
# Для токена: fine-grained PAT с правом Actions: Read and write
# на целевой репозиторий.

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
