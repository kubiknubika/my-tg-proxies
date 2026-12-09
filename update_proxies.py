"""
update_proxies.py — парсинг → TCP-проверка → кеш → HTML.
Запускается GitHub Actions по расписанию.
"""

import datetime
import html
import ipaddress
import json
import os
import re
import socket
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor, as_completed

import requests
from bs4 import BeautifulSoup

# ═══════════════════════════════════════════════════════════
#  НАСТРОЙКИ
# ═══════════════════════════════════════════════════════════

CHANNELS = [
    "https://t.me/s/ProxyMTProto",
    "https://t.me/s/MTProtoProxies",
    "https://t.me/s/mtproto_proxy",
]

HISTORY_DAYS    = 7    # сколько дней хранить прокси в кеше
FRESH_HOURS     = 24   # прокси считаются свежими по дате публикации
FALLBACK_DAYS   = HISTORY_DAYS  # сколько дней искать живые, если свежих нет
TCP_TIMEOUT     = 3    # секунды на TCP-проверку одного адреса
CHECKER_WORKERS = 30   # потоков для параллельной проверки
MAX_FRESH       = 15   # карточек на главной странице
MAX_PER_SERVER  = 2    # не больше карточек одного сервера на главной
MAX_ARCHIVE     = 500  # защитный лимит карточек в архиве (обычно хватает на 7 дней)
CACHE_FILE      = "data/proxies.json"

# ═══════════════════════════════════════════════════════════
#  ВАЛИДАЦИЯ И ОБЩИЕ ХЕЛПЕРЫ
# ═══════════════════════════════════════════════════════════

_IP_RE     = r'\d{1,3}(?:\.\d{1,3}){3}'
_LABEL_RE  = r'[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?'
_TLD_RE    = r'(?:[a-zA-Z]{2,63}|xn--[a-zA-Z0-9-]{2,59})'
_DOMAIN_RE = rf'{_LABEL_RE}(?:\.{_LABEL_RE})*\.{_TLD_RE}'
_SECRET_PATTERN = r'[A-Za-z0-9+/=_-]{10,512}'  # nosec B105 — шаблон, не пароль
_VALUE_PREFIX = "[\\s`\"']*"  # пробелы/кавычки/backticks вокруг значения
_HEADERS   = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/120.0.0.0 Safari/537.36"
    )
}


def _today() -> str:
    return datetime.datetime.now(datetime.UTC).date().isoformat()


def _parse_datetime(value):
    """ISO-дата/время → aware datetime в UTC, иначе None."""
    if not isinstance(value, str) or not value.strip():
        return None
    raw = value.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        dt = datetime.datetime.fromisoformat(raw)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.UTC)
    return dt.astimezone(datetime.UTC)


def _normalize_datetime(value):
    dt = _parse_datetime(value)
    return dt.isoformat() if dt else None


def _normalize_server(value) -> str:
    """Убирает пробелы и корневую точку FQDN: example.com. → example.com."""
    if not isinstance(value, str):
        return ""
    return value.strip().rstrip(".")


def _is_valid_server(s) -> bool:
    v = _normalize_server(s)
    if not v or len(v) > 253:
        return False
    if re.fullmatch(_IP_RE, v):
        try:
            return ipaddress.ip_address(v).version == 4
        except ValueError:
            return False
    return bool(re.fullmatch(_DOMAIN_RE, v))


def _is_valid_port(value) -> bool:
    text = str(value).strip()
    if not text.isascii() or not text.isdigit():
        return False
    return 1 <= int(text) <= 65535


def _is_valid_secret(value) -> bool:
    return isinstance(value, str) and bool(re.fullmatch(_SECRET_PATTERN, value))


def _proxy_link(server: str, port: str, secret: str) -> str:
    query = urllib.parse.urlencode({
        "server": _normalize_server(server),
        "port": str(port).strip(),
        "secret": secret,
    })
    return f"tg://proxy?{query}"


def _ckey(p: dict) -> tuple:
    return (
        _normalize_server(p.get("server", "")).lower(),
        str(p.get("port", "")),
        p.get("secret", ""),
    )


def _latency_key(p: dict):
    latency = p.get("latency")
    if isinstance(latency, (int, float)) and not isinstance(latency, bool):
        return latency
    return 9999


def _proxy_sort_key(p: dict):
    return (
        _parse_datetime(p.get("posted_at"))
        or _parse_datetime(p.get("last_seen"))
        or datetime.datetime.min.replace(tzinfo=datetime.UTC)
    )


def _remember_proxy(mapping: dict, proxy: dict) -> bool:
    """Добавляет прокси; при повторе оставляет самую свежую дату публикации."""
    key = _ckey(proxy)
    old = mapping.get(key)
    if old is None:
        mapping[key] = proxy
        return True

    new_posted = _parse_datetime(proxy.get("posted_at"))
    old_posted = _parse_datetime(old.get("posted_at"))
    if new_posted and (old_posted is None or new_posted > old_posted):
        old["posted_at"] = proxy["posted_at"]
        old["source"] = proxy.get("source", old.get("source"))
    return False


def _message_posted_at(node) -> str | None:
    """Достаёт дату публикации из контейнера сообщения Telegram."""
    msg = node.find_parent(attrs={"data-post": True})
    if msg is None:
        msg = node.find_parent("div", class_="tgme_widget_message")
    if msg is None:
        return None
    time_tag = msg.find("time", attrs={"datetime": True})
    if time_tag is None:
        return None
    return _normalize_datetime(time_tag.get("datetime"))

# ═══════════════════════════════════════════════════════════
#  ПАРСЕР
# ═══════════════════════════════════════════════════════════


def _parse_channel(url: str) -> list:
    r = requests.get(url, headers=_HEADERS, timeout=15)
    if r.status_code != 200:
        raise RuntimeError(f"HTTP {r.status_code}")

    soup = BeautifulSoup(r.text, "html.parser")
    proxies = {}

    # Стратегия 1: готовые tg:// и https://t.me/proxy? ссылки в кнопках.
    for a in soup.find_all("a", href=True):
        href = a["href"]
        if "server=" not in href:
            continue
        norm = href.replace("https://t.me/proxy?", "s://x?") \
                   .replace("tg://proxy?",          "s://x?")
        try:
            query = urllib.parse.urlparse(norm).query
            # parse_qs превращает '+' в пробел, а '+' в MTProto-секрете значим.
            params = urllib.parse.parse_qs(query.replace("+", "%2B"))
        except (TypeError, ValueError, UnicodeError):
            params = {}
        server = _normalize_server(params.get("server", [None])[0])
        port = str(params.get("port", [None])[0]).strip()
        secret = params.get("secret", [None])[0]
        if not (server and port and secret):
            continue
        if not (_is_valid_server(server) and _is_valid_port(port)
                and _is_valid_secret(secret)):
            continue
        _remember_proxy(proxies, {
            "server": server,
            "port": str(port),
            "secret": secret,
            "link": _proxy_link(server, port, secret),
            "source": url,
            "posted_at": _message_posted_at(a),
        })

    # Стратегия 2: текст сообщений. В одном сообщении может быть несколько
    # прокси, поэтому поля ищем внутри блока от Server до следующего Server.
    server_re = re.compile(
        r'(?:Server|Сервер|IP)\s*:\s*' + _VALUE_PREFIX
        + rf'({_IP_RE}|{_DOMAIN_RE})',
        re.IGNORECASE)
    port_re = re.compile(
        r'(?:Port|Порт)\s*:\s*' + _VALUE_PREFIX + r'(\d{1,5})',
        re.IGNORECASE)
    secret_re = re.compile(
        r'(?:Secret|Секрет)\s*:\s*' + _VALUE_PREFIX
        + rf'({_SECRET_PATTERN})',
        re.IGNORECASE)

    for msg in soup.find_all("div", class_="tgme_widget_message_text"):
        text = msg.get_text(separator="\n")
        matches = list(server_re.finditer(text))
        for index, sm in enumerate(matches):
            end = matches[index + 1].start() if index + 1 < len(matches) else len(text)
            block = text[sm.start():end]
            pm = port_re.search(block)
            km = secret_re.search(block)
            if not (pm and km):
                continue
            server = _normalize_server(sm.group(1))
            port = pm.group(1).strip()
            secret = km.group(1).strip()
            if not (_is_valid_server(server) and _is_valid_port(port)
                    and _is_valid_secret(secret)):
                continue
            _remember_proxy(proxies, {
                "server": server,
                "port": port,
                "secret": secret,
                "link": _proxy_link(server, port, secret),
                "source": url,
                "posted_at": _message_posted_at(msg),
            })

    return list(proxies.values())


def parse_all(channels: list) -> tuple:
    """Возвращает (список прокси, число каналов, которые не удалось загрузить)."""
    all_proxies = {}
    failed = 0
    for url in channels:
        try:
            found = _parse_channel(url)
        except Exception as e:  # noqa: BLE001 — ошибка одного канала не должна ронять остальные
            failed += 1
            print(f"[parser] {url} → ОШИБКА: {e}")
            continue
        added = 0
        for p in found:
            if _remember_proxy(all_proxies, p):
                added += 1
        print(f"[parser] {url} → {len(found)} найдено, +{added} уникальных")

    if failed:
        print(f"::warning::Не удалось загрузить каналов: {failed} из {len(channels)}")
    no_date = sum(1 for p in all_proxies.values() if not p.get("posted_at"))
    if no_date:
        print(f"::warning::Не удалось определить дату публикации у {no_date} прокси")
    return list(all_proxies.values()), failed

# ═══════════════════════════════════════════════════════════
#  TCP-ПРОВЕРКА
#  ⚠️ Показывает только что порт открыт — не гарантирует
#  работу MTProto. Проверяем только публичные IP, без доступа
#  к loopback/private/link-local адресам.
# ═══════════════════════════════════════════════════════════


def _resolve_public_ips(server: str, port: int) -> list:
    """Возвращает публичные IP либо [], если адрес не публичный."""
    server = _normalize_server(server)
    if not server:
        return []
    if re.fullmatch(_IP_RE, server):
        candidates = [server]
    else:
        try:
            infos = socket.getaddrinfo(server, port, type=socket.SOCK_STREAM)
        except OSError:
            return []
        candidates = [info[4][0] for info in infos]

    if not candidates:
        return []

    result = []
    for ip in candidates:
        try:
            addr = ipaddress.ip_address(ip.split("%", 1)[0])
        except ValueError:
            return []
        if addr.version == 6 and addr.ipv4_mapped:
            addr = addr.ipv4_mapped
        if not addr.is_global or addr.is_multicast or addr.is_reserved:
            return []
        if ip not in result:
            result.append(ip)
    return result


def _tcp_check(proxy: dict) -> dict:
    server = proxy.get("server", "")
    try:
        port = int(proxy.get("port", 0))
    except (ValueError, TypeError):
        return {**proxy, "alive": False, "latency": None}
    if not _is_valid_port(port):
        return {**proxy, "alive": False, "latency": None}

    # Подключаемся только к уже разрешённому публичному IP,
    # чтобы исключить DNS-rebinding между проверкой и connect.
    for ip in _resolve_public_ips(server, port):
        start = time.monotonic()
        try:
            with socket.create_connection((ip, port), timeout=TCP_TIMEOUT):
                latency = round((time.monotonic() - start) * 1000)
            return {**proxy, "alive": True, "latency": latency}
        except OSError:
            continue
    return {**proxy, "alive": False, "latency": None}


def check_all(proxies: list) -> list:
    if not proxies:
        return []
    results = []
    with ThreadPoolExecutor(max_workers=min(CHECKER_WORKERS, len(proxies))) as ex:
        futures = {ex.submit(_tcp_check, p): p for p in proxies}
        for f in as_completed(futures):
            try:
                results.append(f.result())
            except Exception as e:  # noqa: BLE001 — один сбой не должен ронять пул
                print(f"[checker] Ошибка проверки {futures[f].get('server', '?')}: {e}")
                results.append({**futures[f], "alive": False, "latency": None})
    alive = sorted((p for p in results if p["alive"]), key=_latency_key)
    dead = [p for p in results if not p["alive"]]
    print(f"[checker] Проверено: {len(proxies)} | Живых: {len(alive)} | Мёртвых: {len(dead)}")
    return alive + dead

# ═══════════════════════════════════════════════════════════
#  КЕШ  (data/proxies.json)
# ═══════════════════════════════════════════════════════════


def _normalize_cache_item(item):
    if not isinstance(item, dict):
        return None
    server = _normalize_server(item.get("server"))
    port = item.get("port")
    secret = item.get("secret")
    if not (_is_valid_server(server) and _is_valid_port(port)
            and _is_valid_secret(secret)):
        return None

    last_seen = item.get("last_seen")
    if not _parse_datetime(last_seen):
        return None
    first_seen = item.get("first_seen")
    if not _parse_datetime(first_seen):
        first_seen = last_seen

    latency = item.get("latency")
    if (not isinstance(latency, (int, float)) or isinstance(latency, bool)
            or latency < 0):
        latency = None

    p = dict(item)
    p.update({
        "server": server,
        "port": str(port).strip(),
        "secret": secret,
        "link": _proxy_link(server, port, secret),
        "first_seen": first_seen,
        "last_seen": last_seen,
        "alive": item.get("alive") if isinstance(item.get("alive"), bool) else False,
        "latency": latency,
    })
    posted_at = _normalize_datetime(item.get("posted_at"))
    if posted_at:
        p["posted_at"] = posted_at
    else:
        p.pop("posted_at", None)
    return p


def cache_load() -> list:
    if not os.path.exists(CACHE_FILE):
        return []
    try:
        with open(CACHE_FILE, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, UnicodeError, json.JSONDecodeError) as e:
        print(f"::warning::Не удалось прочитать {CACHE_FILE}: {e}. Кеш будет пересоздан.")
        return []
    if not isinstance(data, list):
        print(f"::warning::{CACHE_FILE} имеет неверный формат. Кеш будет пересоздан.")
        return []

    valid = [p for p in (_normalize_cache_item(item) for item in data)
             if p is not None]
    if len(valid) != len(data):
        print(f"::warning::Отброшено повреждённых записей кеша: {len(data) - len(valid)}")
    return valid


def cache_save(proxies: list) -> None:
    directory = os.path.dirname(CACHE_FILE)
    if directory:
        os.makedirs(directory, exist_ok=True)
    tmp = f"{CACHE_FILE}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(proxies, f, ensure_ascii=False, indent=2)
    os.replace(tmp, CACHE_FILE)


def cache_merge(cached: list, fresh: list) -> list:
    today = _today()
    cutoff = (datetime.datetime.now(datetime.UTC).date()
              - datetime.timedelta(days=HISTORY_DAYS))
    index = {_ckey(p): dict(p) for p in cached}

    for p in fresh:
        k = _ckey(p)
        if k in index:
            old = index[k]
            old.update({
                "last_seen": today,
                "alive": p.get("alive", old.get("alive")),
                "latency": p.get("latency", old.get("latency")),
                "source": p.get("source", old.get("source")),
            })
            new_posted = _normalize_datetime(p.get("posted_at"))
            old_posted = _normalize_datetime(old.get("posted_at"))
            if new_posted and (old_posted is None
                               or _parse_datetime(new_posted) > _parse_datetime(old_posted)):
                old["posted_at"] = new_posted
        else:
            index[k] = {
                **p,
                "posted_at": _normalize_datetime(p.get("posted_at")),
                "first_seen": today,
                "last_seen": today,
                "alive": p.get("alive"),
                "latency": p.get("latency"),
            }

    result = []
    for value in index.values():
        last_seen = _parse_datetime(value.get("last_seen"))
        if last_seen and last_seen.date() >= cutoff:
            result.append(value)
    print(f"[cache] В кеше: {len(result)} (удалено устаревших: {len(index) - len(result)})")
    return result


def cache_get_fresh(cached: list) -> list:
    """Прокси, опубликованные за последние FRESH_HOURS часов."""
    cutoff = datetime.datetime.now(datetime.UTC) - datetime.timedelta(hours=FRESH_HOURS)
    fresh = []
    for p in cached:
        posted = _parse_datetime(p.get("posted_at"))
        if posted and posted >= cutoff:
            fresh.append(p)
    alive = sorted((p for p in fresh if p.get("alive")), key=_latency_key)
    other = [p for p in fresh if not p.get("alive")]
    return alive + other


def cache_get_recent_alive(cached: list) -> list:
    """Живые по последней проверке за последние FALLBACK_DAYS дней.

    Нужны, если свежих публикаций нет или GitHub пропустил запуск.
    Перед показом они обязательно перепроверяются через TCP.
    """
    cutoff = datetime.datetime.now(datetime.UTC) - datetime.timedelta(days=FALLBACK_DAYS)
    recent = []
    for p in cached:
        last_seen = _parse_datetime(p.get("last_seen"))
        if p.get("alive") and last_seen and last_seen >= cutoff:
            recent.append(p)
    return sorted(recent, key=_latency_key)


def cache_get_archive(cached: list, displayed: list) -> list:
    """Всё, что не попало на главную, включая свежие мёртвые.

    displayed — фактически показанные карточки. Свежие живые сверх лимита
    главной не должны исчезать с сайта, поэтому тоже остаются в архиве.
    """
    displayed_keys = {_ckey(p) for p in displayed}
    old = [p for p in cached if _ckey(p) not in displayed_keys]
    return sorted(old, key=_proxy_sort_key, reverse=True)


def update_check_status(cached: list, checked: list) -> None:
    """Обновляет alive/latency в кеше, не меняя даты last_seen."""
    index = {_ckey(p): p for p in cached}
    for p in checked:
        item = index.get(_ckey(p))
        if item is not None:
            item["alive"] = p.get("alive")
            item["latency"] = p.get("latency")

# ═══════════════════════════════════════════════════════════
#  ГЕНЕРАТОР HTML
# ═══════════════════════════════════════════════════════════

_CSS = """
*, *::before, *::after { box-sizing: border-box; }
body {
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Arial, sans-serif;
    max-width: 540px; margin: 24px auto; padding: 0 15px 50px;
    background: #e7ebf0; color: #111;
}
h2 { text-align: center; color: #2481cc; margin-bottom: 4px; }
.subtitle { text-align: center; color: #666; font-size: 13px; margin-bottom: 6px; }
.nav { text-align: center; margin-bottom: 22px; font-size: 14px; }
.nav a { color: #2481cc; text-decoration: none; margin: 0 8px; font-weight: 600; }
.nav a:hover { text-decoration: underline; }
.proxy-card {
    background: #fff; padding: 18px 20px; margin-bottom: 13px;
    border-radius: 12px; box-shadow: 0 3px 10px rgba(0,0,0,.08);
    border-left: 4px solid #ccc;
}
.proxy-card.alive  { border-left-color: #27ae60; }
.proxy-card.dead   { border-left-color: #e74c3c; opacity: .75; }
.proxy-card.unknown{ border-left-color: #95a5a6; }
.proxy-info { font-size: 14px; line-height: 1.75; margin-bottom: 11px; word-break: break-all; }
.badge {
    display: inline-block; font-size: 11px; font-weight: 700;
    padding: 2px 7px; border-radius: 5px; margin-left: 5px; vertical-align: middle;
}
.badge-new   { background: #ff6b35; color: #fff; }
.badge-alive { background: #27ae60; color: #fff; }
.badge-dead  { background: #e74c3c; color: #fff; }
.badge-warn  { background: #f39c12; color: #fff; }
.meta { font-size: 12px; color: #999; margin-bottom: 8px; }
.btn {
    display: block; background: #2481cc; color: #fff; padding: 11px;
    text-decoration: none; border-radius: 8px; text-align: center;
    font-weight: 700; font-size: 15px;
}
.btn:hover { background: #1a6aaa; }
.empty { text-align: center; padding: 40px 20px; color: #666; font-size: 15px; }
.tcp-note {
    background: #fff8e1; border: 1px solid #ffe082; border-radius: 8px;
    padding: 10px 14px; margin-bottom: 18px; font-size: 12px; color: #666;
}
.fallback-note { background: #e8f4fd; border-color: #90caf9; color: #345; }
"""


def _card(p: dict, idx: int, show_date: bool = False) -> str:
    alive = p.get("alive")
    latency = p.get("latency")
    latency_text = html.escape(str(latency)) if isinstance(latency, (int, float)) else "—"
    if alive is True:
        cls = "alive"
        sbadge = f'<span class="badge badge-alive">&#9989; {latency_text} ms</span>'
    elif alive is False:
        cls = "dead"
        sbadge = '<span class="badge badge-dead">&#10060; недоступен</span>'
    else:
        cls = "unknown"
        sbadge = '<span class="badge badge-warn">&#10067; не проверен</span>'

    new_badge = (
        '<span class="badge badge-new">&#128293; Новый</span>'
        if not show_date and p.get("first_seen") == _today() else ""
    )
    date_line = ""
    if show_date:
        last_seen = html.escape(str(p.get("last_seen", "")))
        first_seen = html.escape(str(p.get("first_seen", "")))
        date_line = f'<div class="meta">Обновлён: {last_seen} | Впервые: {first_seen}</div>'

    server = html.escape(str(p.get("server", "")))
    port = html.escape(str(p.get("port", "")))
    secret = html.escape(str(p.get("secret", "")))
    link = html.escape(str(p.get("link", "")), quote=True)

    return f"""
    <div class="proxy-card {cls}">
        {date_line}
        <div class="proxy-info">
            <b>#{idx}</b>{new_badge}{sbadge}<br>
            &#128205; <b>Сервер:</b> {server}<br>
            &#128299; <b>Порт:</b> {port}<br>
            &#128273; <b>Секрет:</b> <small style="color:#666;">{secret}</small>
        </div>
        <a class="btn" href="{link}">Подключить в Telegram</a>
    </div>"""


def _page(title: str, heading: str, subtitle: str, cards_html: str,
         updated: str, notice: str = "") -> str:
    updated = html.escape(str(updated))
    nav = (
        '<div class="nav">'
        '<a href="index.html">&#128640; Свежие</a> &bull; '
        '<a href="archive.html">&#128196; Архив 7 дней</a>'
        '</div>'
    )
    csp = (
        "default-src 'none'; style-src 'unsafe-inline'; script-src 'none'; "
        "base-uri 'none'; form-action 'none'"
    )
    tcp_note = (
        '<div class="tcp-note">'
        '&#9888;&#65039; <b>Про пинг:</b> скорость измеряется от сервера GitHub (США) до прокси, '
        'а не от вас. Европейские прокси (~100&thinsp;ms) обычно быстрее для пользователей '
        'из России и СНГ, чем американские (~30&thinsp;ms). '
        'Зелёный значок ✅ означает что порт отвечает — '
        'итоговую работу проверяет сам Telegram при подключении.'
        '</div>'
    )
    notice_html = (
        f'<div class="tcp-note fallback-note">{notice}</div>' if notice else ""
    )
    return f"""<!DOCTYPE html>
<html lang="ru">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta http-equiv="Content-Security-Policy" content="{csp}">
    <title>{title}</title>
    <style>{_CSS}</style>
</head>
<body>
    <h2>{heading}</h2>
    <div class="subtitle">{subtitle}</div>
    {nav}
    {tcp_note}
    {notice_html}
    {cards_html}
    <div class="subtitle" style="margin-top:24px;">&#128337; Обновлено: {updated}</div>
</body>
</html>
"""


def _diversify(proxies: list, limit: int) -> list:
    """Возвращает не больше limit карточек и не больше MAX_PER_SERVER с сервера.

    Если уникальных серверов мало, возвращает меньше limit, а не нарушает
    лимит повторов.
    """
    if limit <= 0:
        return []
    selected = []
    counts = {}
    for p in proxies:
        server = str(p.get("server", "")).lower()
        if counts.get(server, 0) >= MAX_PER_SERVER:
            continue
        selected.append(p)
        counts[server] = counts.get(server, 0) + 1
        if len(selected) >= limit:
            break
    return selected


def generate_html(display: list, archive: list, updated: str,
                  fallback_used: bool = False,
                  channels_failed: int = 0) -> None:
    os.makedirs("docs", exist_ok=True)

    # --- index.html ---
    if display:
        cards = "".join(_card(p, i, False) for i, p in enumerate(display, 1))
    else:
        cards = (
            '<div class="proxy-card unknown empty"><p>'
            'Нет доступных прокси по последней проверке.<br>'
            'Страница обновится после следующего запуска.'
            '</p></div>'
        )

    notices = []
    if fallback_used:
        subtitle = f"Свежих за {FRESH_HOURS} ч нет — показаны недавние живые"
        notices.append(
            '&#9851;&#65039; <b>Резервный список:</b> свежих живых прокси '
            f'за последние {FRESH_HOURS} часов нет. '
            'Недавние прокси ниже только что перепроверены по TCP.'
        )
    else:
        subtitle = f"Живые прокси из постов за последние {FRESH_HOURS} часов"

    if channels_failed and channels_failed >= len(CHANNELS):
        notices.append(
            '&#9888;&#65039; <b>Telegram-каналы сейчас не загрузились.</b> '
            'Список мог не обновиться.'
        )
        if not fallback_used:
            subtitle = "Каналы временно недоступны — показан последний список"
    elif channels_failed:
        notices.append(
            f'&#9888;&#65039; Не загрузилось каналов: {channels_failed} '
            f'из {len(CHANNELS)}. Список может быть неполным.'
        )

    notice = "<br>".join(notices)

    with open("docs/index.html", "w", encoding="utf-8") as f:
        f.write(_page(
            "Свежие MTProto Прокси",
            "&#128640; Свежие MTProto Прокси",
            subtitle,
            cards, updated, notice
        ))

    # --- archive.html ---
    display_a = archive[:MAX_ARCHIVE]
    if display_a:
        cards_a = "".join(_card(p, i, True) for i, p in enumerate(display_a, 1))
    else:
        cards_a = '<div class="proxy-card unknown empty"><p>Архив пуст. Появится после нескольких запусков.</p></div>'
    with open("docs/archive.html", "w", encoding="utf-8") as f:
        f.write(_page(
            "Архив MTProto Прокси",
            "&#128196; Архив прокси (7 дней)",
            "Прокси из прошлых запусков — могут быть устаревшими",
            cards_a, updated
        ))

    mode = " (резервный список)" if fallback_used else ""
    print(f"[html] index.html: {len(display)} живых{mode}")
    print(f"[html] archive.html: {len(archive)} прокси")

# ═══════════════════════════════════════════════════════════
#  MAIN
# ═══════════════════════════════════════════════════════════


def main():
    started = datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%d %H:%M UTC")
    print(f"\n{'='*55}\n  Запуск: {started}\n{'='*55}\n")

    # 1. Кеш
    cached = cache_load()
    print(f"[main] Кеш: {len(cached)} записей\n")

    # 2. Парсинг
    print("[main] ── Парсинг ──")
    fresh_raw, failed_channels = parse_all(CHANNELS)
    print(f"[main] Итого уникальных: {len(fresh_raw)}"
          f" (не загрузилось каналов: {failed_channels})\n")

    # 3. TCP-проверка
    print("[main] ── TCP-проверка ──")
    fresh_checked = check_all(fresh_raw)
    print()

    # 4. Обновление кеша
    print("[main] ── Кеш ──")
    merged = cache_merge(cached, fresh_checked)

    # Свежие записи из кеша, которых уже нет на странице канала, тоже
    # перепроверяем: иначе главная может показывать устаревший alive.
    fresh_recent = cache_get_fresh(merged)
    checked_keys = {_ckey(p) for p in fresh_checked}
    needs_check = [p for p in fresh_recent if _ckey(p) not in checked_keys]
    if needs_check:
        print(f"[main] Допроверка свежих из кеша: {len(needs_check)}")
        rechecked = check_all(needs_check)
        update_check_status(merged, rechecked)
        fresh_recent = cache_get_fresh(merged)

    fresh_alive = [p for p in fresh_recent if p.get("alive")]
    candidates = fresh_alive
    fallback_used = False
    cache_save(merged)
    print()

    # 5. Если свежих живых нет, перепроверяем недавние живые
    # и не оставляем главную пустой.
    if not candidates:
        reserve = cache_get_recent_alive(merged)
        if reserve:
            print("[main] ── Резервная проверка ──")
            print(f"[main] Свежих живых нет, перепроверяю недавние: {len(reserve)}")
            rechecked = check_all(reserve)
            update_check_status(merged, rechecked)
            candidates = [p for p in rechecked if p.get("alive")]
            fallback_used = bool(candidates)
            cache_save(merged)
            print()

    # На главной показываем не больше MAX_FRESH и MAX_PER_SERVER.
    # Всё остальное остаётся доступным в архиве.
    display = _diversify(candidates, MAX_FRESH)
    archive = cache_get_archive(merged, display)
    shown_count = len(display)

    # 6. HTML
    print("[main] ── HTML ──")
    generate_html(display, archive, started, fallback_used=fallback_used,
                  channels_failed=failed_channels)
    print()

    # 7. Лог
    with open("last_run.txt", "w", encoding="utf-8") as f:
        f.write(
            f"Запуск: {started}\n"
            f"Каналов: {len(CHANNELS)} (не загрузилось: {failed_channels})\n"
            f"Свежих за {FRESH_HOURS} ч: {len(fresh_recent)} "
            f"(живых TCP: {len(fresh_alive)})\n"
            f"На главной: {shown_count}"
            f"{' (резервный список)' if fallback_used else ''}\n"
            f"В архиве: {len(archive)}\n"
            f"Всего в кеше: {len(merged)}\n"
        )

    print(f"[main] ✅ Готово. На главной: {shown_count}, архив: {len(archive)}")
    print(f"{'='*55}\n")


if __name__ == "__main__":
    main()
