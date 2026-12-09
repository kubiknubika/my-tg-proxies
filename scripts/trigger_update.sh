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
# на репозиторий kubiknubika/my-tg-proxies.
#
# Пример crontab (каждый час в :17):
#   17 * * * * /path/to/scripts/trigger_update.sh >> /tmp/my-tg-proxies.log 2>&1

set -euo pipefail

REPO="${1:-kubiknubika/my-tg-proxies}"

if ! command -v gh >/dev/null 2>&1; then
  echo "Ошибка: не найден GitHub CLI (gh). Установите https://cli.github.com/" >&2
  exit 1
fi

gh workflow run auto_parse.yml --repo "$REPO" --ref main
echo "[$(date -u '+%Y-%m-%d %H:%M:%S UTC')] Запущен workflow auto_parse.yml в $REPO"
