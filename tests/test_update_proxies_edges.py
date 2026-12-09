import contextlib
import datetime
import io
import os
import socket
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from bs4 import BeautifulSoup

import update_proxies as up

NOW = datetime.datetime.now(datetime.UTC)


def iso_hours_ago(hours):
    return (NOW - datetime.timedelta(hours=hours)).isoformat()


def make_proxy(**overrides):
    secret = overrides.get("secret", "abcdef1234567890")
    server = overrides.get("server", "proxy.example.com")
    port = overrides.get("port", "443")
    base = {
        "server": server,
        "port": port,
        "secret": secret,
        "link": up._proxy_link(server, port, secret),
        "source": "https://t.me/s/test",
        "alive": True,
        "latency": 50,
        "first_seen": up._today(),
        "last_seen": up._today(),
        "posted_at": iso_hours_ago(1),
    }
    base.update(overrides)
    return base


class FakeResponse:
    def __init__(self, text, status_code=200):
        self.text = text
        self.status_code = status_code


class TempWorkdir:
    def __enter__(self):
        self.old_cwd = os.getcwd()
        self.old_cache = up.CACHE_FILE
        self.tmp = tempfile.TemporaryDirectory()
        os.chdir(self.tmp.name)
        up.CACHE_FILE = "data/proxies.json"
        return Path(self.tmp.name)

    def __exit__(self, exc_type, exc, tb):
        up.CACHE_FILE = self.old_cache
        os.chdir(self.old_cwd)
        self.tmp.cleanup()


class DateTimeAndValidationTests(unittest.TestCase):
    def test_parse_datetime_accepts_z_and_naive_and_rejects_invalid(self):
        self.assertEqual(
            up._parse_datetime("2026-12-09T10:00:00Z"),
            datetime.datetime(2026, 12, 9, 10, tzinfo=datetime.UTC),
        )
        self.assertEqual(
            up._parse_datetime("2026-12-09T10:00:00"),
            datetime.datetime(2026, 12, 9, 10, tzinfo=datetime.UTC),
        )
        self.assertIsNone(up._parse_datetime("not-a-date"))
        self.assertIsNone(up._parse_datetime(None))
        self.assertIsNone(up._parse_datetime("  "))

    def test_normalize_server_rejects_non_string_and_trailing_dots(self):
        self.assertEqual(up._normalize_server(None), "")
        self.assertEqual(up._normalize_server(" Example.COM.. "), "Example.COM")
        self.assertFalse(up._is_valid_server(""))
        self.assertFalse(up._is_valid_server(None))
        self.assertFalse(up._is_valid_server("a" * 254))

    def test_port_rejects_non_ascii_and_bad_values(self):
        self.assertFalse(up._is_valid_port("٤٤٣"))
        self.assertFalse(up._is_valid_port(""))
        self.assertFalse(up._is_valid_port("65536"))
        self.assertTrue(up._is_valid_port(" 443 "))

    def test_latency_key_falls_back_for_non_numeric(self):
        self.assertEqual(up._latency_key({"latency": 12}), 12)
        self.assertEqual(up._latency_key({"latency": True}), 9999)
        self.assertEqual(up._latency_key({"latency": None}), 9999)
        self.assertEqual(up._latency_key({}), 9999)

    def test_remember_proxy_prefers_newer_post_only(self):
        base = make_proxy(posted_at=iso_hours_ago(5), source="old")
        mapping = {up._ckey(base): dict(base)}
        newer = {**base, "posted_at": iso_hours_ago(1), "source": "new"}
        older = {**base, "posted_at": iso_hours_ago(10), "source": "older"}

        self.assertFalse(up._remember_proxy(mapping, newer))
        self.assertEqual(mapping[up._ckey(base)]["source"], "new")
        self.assertFalse(up._remember_proxy(mapping, older))
        self.assertEqual(mapping[up._ckey(base)]["source"], "new")

    def test_message_posted_at_fallback_and_missing_time(self):
        soup = BeautifulSoup(
            '<div class="tgme_widget_message"><span id="node"></span>'
            '<time datetime="2026-12-09T10:00:00Z"></time></div>',
            "html.parser",
        )
        self.assertEqual(
            up._message_posted_at(soup.find(id="node")),
            "2026-12-09T10:00:00+00:00",
        )

        no_time = BeautifulSoup(
            '<div class="tgme_widget_message"><span id="node"></span></div>',
            "html.parser",
        )
        self.assertIsNone(up._message_posted_at(no_time.find(id="node")))

        orphan = BeautifulSoup('<span id="node"></span>', "html.parser")
        self.assertIsNone(up._message_posted_at(orphan.find(id="node")))


class ParserEdgeTests(unittest.TestCase):
    def test_http_error_raises(self):
        with mock.patch.object(
                up.requests, "get", return_value=FakeResponse("", status_code=503)), \
                self.assertRaises(RuntimeError):
            up._parse_channel("https://t.me/s/test")

    def test_ignores_non_proxy_and_incomplete_links(self):
        html_doc = (
            '<a href="https://example.com/?server=example.com&port=443">external</a>'
            '<a href="https://t.me/proxy?server=example.com&port=443">no secret</a>'
            '<a href="https://t.me/proxy?port=443&secret=abcdef1234567890">no server</a>'
        )
        with mock.patch.object(up.requests, "get", return_value=FakeResponse(html_doc)):
            self.assertEqual(up._parse_channel("https://t.me/s/test"), [])

    def test_url_parse_error_is_ignored(self):
        html_doc = (
            '<a href="https://t.me/proxy?server=example.com&port=443'
            '&secret=abcdef1234567890">proxy</a>'
        )
        with mock.patch.object(up.requests, "get", return_value=FakeResponse(html_doc)), \
                mock.patch.object(up.urllib.parse, "urlparse", side_effect=ValueError("bad")):
            self.assertEqual(up._parse_channel("https://t.me/s/test"), [])

    def test_strategy2_skips_incomplete_and_invalid_blocks(self):
        html_doc = (
            '<div class="tgme_widget_message" data-post="test/1">'
            '<div class="tgme_widget_message_text">'
            'Server: first.example.com<br>Port: 443<br>'
            'Server: second.example.com<br>Port: 443<br>Secret: short<br>'
            'Server: third.example.com<br>Port: 99999<br>Secret: abcdef1234567890<br>'
            'Server: fourth.example.com<br>Port: 8443<br>Secret: abcdef1234567890'
            '</div></div>'
        )
        with mock.patch.object(up.requests, "get", return_value=FakeResponse(html_doc)):
            found = up._parse_channel("https://t.me/s/test")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["server"], "fourth.example.com")
        self.assertEqual(found[0]["port"], "8443")

    def test_parse_all_dedupes_and_warns_about_missing_dates(self):
        first = make_proxy(server="same.example.com", posted_at=None)
        second = make_proxy(server="other.example.com", secret="b" * 16)

        def fake_channel(url):
            return [first] if url == "one" else [first, second]

        output = io.StringIO()
        with mock.patch.object(up, "_parse_channel", side_effect=fake_channel), \
                contextlib.redirect_stdout(output):
            proxies, failed = up.parse_all(["one", "two"])
        self.assertEqual(failed, 0)
        self.assertEqual(len(proxies), 2)
        self.assertIn("дату публикации у 1 прокси", output.getvalue())


class NetworkEdgeTests(unittest.TestCase):
    def test_resolve_public_ips_empty_and_dns_failure(self):
        self.assertEqual(up._resolve_public_ips("", 443), [])
        with mock.patch.object(up.socket, "getaddrinfo", side_effect=OSError("dns")):
            self.assertEqual(up._resolve_public_ips("example.com", 443), [])
        with mock.patch.object(up.socket, "getaddrinfo", return_value=[]):
            self.assertEqual(up._resolve_public_ips("example.com", 443), [])

    def test_resolve_public_ips_rejects_invalid_dns_answer(self):
        infos = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("bad-ip", 443))]
        with mock.patch.object(up.socket, "getaddrinfo", return_value=infos):
            self.assertEqual(up._resolve_public_ips("example.com", 443), [])

    def test_resolve_public_ips_dedupes_and_accepts_ipv4_mapped(self):
        infos = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),
        ]
        with mock.patch.object(up.socket, "getaddrinfo", return_value=infos):
            self.assertEqual(
                up._resolve_public_ips("example.com", 443), ["93.184.216.34"])

        mapped = "::ffff:93.184.216.34"
        infos = [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", (mapped, 443, 0, 0))]
        with mock.patch.object(up.socket, "getaddrinfo", return_value=infos):
            self.assertEqual(up._resolve_public_ips("example.com", 443), [mapped])

    def test_tcp_check_invalid_port_and_connection_failure(self):
        result = up._tcp_check({"server": "example.com", "port": "bad"})
        self.assertFalse(result["alive"])
        self.assertIsNone(result["latency"])

        with mock.patch.object(up, "_resolve_public_ips", return_value=["93.184.216.34"]), \
                mock.patch.object(up.socket, "create_connection", side_effect=OSError("down")):
            result = up._tcp_check({"server": "example.com", "port": "443"})
        self.assertFalse(result["alive"])
        self.assertIsNone(result["latency"])

    def test_check_all_empty(self):
        self.assertEqual(up.check_all([]), [])

    def test_check_all_sorts_alive_and_survives_worker_error(self):
        proxies = [
            make_proxy(server="slow.example.com", latency=100),
            make_proxy(server="fast.example.com", latency=10),
            make_proxy(server="dead.example.com", latency=None, alive=False),
            make_proxy(server="boom.example.com", latency=None),
        ]

        def fake_check(proxy):
            if proxy["server"] == "boom.example.com":
                raise RuntimeError("boom")
            if proxy["server"] == "dead.example.com":
                return {**proxy, "alive": False, "latency": None}
            return {**proxy, "alive": True}

        output = io.StringIO()
        with mock.patch.object(up, "_tcp_check", side_effect=fake_check), \
                contextlib.redirect_stdout(output):
            result = up.check_all(proxies)
        self.assertEqual(
            [p["server"] for p in result[:2]],
            ["fast.example.com", "slow.example.com"],
        )
        self.assertEqual(
            {p["server"] for p in result[2:]},
            {"dead.example.com", "boom.example.com"},
        )
        self.assertIn("Ошибка проверки", output.getvalue())


class CacheEdgeTests(unittest.TestCase):
    def test_cache_load_missing_file(self):
        with TempWorkdir():
            self.assertEqual(up.cache_load(), [])

    def test_cache_load_non_list(self):
        with TempWorkdir() as root:
            path = root / "data/proxies.json"
            path.parent.mkdir(parents=True)
            path.write_text('{"not": "a list"}', encoding="utf-8")
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertEqual(up.cache_load(), [])
            self.assertIn("неверный формат", output.getvalue())

    def test_normalize_cache_item_edge_cases(self):
        self.assertIsNone(up._normalize_cache_item("not-a-dict"))
        item = make_proxy(
            first_seen="bad-date",
            last_seen=up._today(),
            latency=True,
            alive="yes",
            posted_at="bad-date",
        )
        normalized = up._normalize_cache_item(item)
        self.assertEqual(normalized["first_seen"], item["last_seen"])
        self.assertIsNone(normalized["latency"])
        self.assertIs(normalized["alive"], False)
        self.assertNotIn("posted_at", normalized)

    def test_cache_merge_updates_and_prunes(self):
        old_date = (
            datetime.datetime.now(datetime.UTC).date()
            - datetime.timedelta(days=10)
        ).isoformat()
        old = make_proxy(server="old.example.com", last_seen=old_date)
        keep = make_proxy(
            server="keep.example.com",
            first_seen="2026-01-01",
            last_seen=old_date,
            alive=False,
            latency=None,
            posted_at=iso_hours_ago(5),
        )
        fresh = make_proxy(
            server="keep.example.com",
            alive=True,
            latency=7,
            posted_at=iso_hours_ago(1),
            source="new-source",
        )
        with contextlib.redirect_stdout(io.StringIO()):
            merged = up.cache_merge([old, keep], [fresh])
        self.assertEqual([p["server"] for p in merged], ["keep.example.com"])
        self.assertEqual(merged[0]["first_seen"], "2026-01-01")
        self.assertEqual(merged[0]["last_seen"], up._today())
        self.assertTrue(merged[0]["alive"])
        self.assertEqual(merged[0]["latency"], 7)
        self.assertEqual(merged[0]["source"], "new-source")

    def test_recent_alive_and_update_check_status(self):
        old_date = (
            datetime.datetime.now(datetime.UTC).date()
            - datetime.timedelta(days=10)
        ).isoformat()
        alive = make_proxy(server="alive.example.com", alive=True, latency=20)
        dead = make_proxy(server="dead.example.com", alive=False, latency=None)
        old_alive = make_proxy(
            server="old-alive.example.com", alive=True, last_seen=old_date)

        recent = up.cache_get_recent_alive([alive, dead, old_alive])
        self.assertEqual([p["server"] for p in recent], ["alive.example.com"])

        up.update_check_status(
            [alive], [{**alive, "alive": False, "latency": None}])
        self.assertFalse(alive["alive"])
        self.assertIsNone(alive["latency"])

        up.update_check_status(
            [alive], [make_proxy(server="missing.example.com")])
        self.assertFalse(alive["alive"])


class HtmlEdgeTests(unittest.TestCase):
    def test_card_dead_unknown_and_date_line(self):
        dead = make_proxy(alive=False, latency=None, first_seen="2026-01-01")
        card = up._card(dead, 1, show_date=True)
        self.assertIn("badge-dead", card)
        self.assertIn("Обновлён:", card)
        self.assertNotIn("badge-new", card)

        unknown = make_proxy(alive=None, latency=None)
        card = up._card(unknown, 1)
        self.assertIn("badge-warn", card)
        self.assertIn("не проверен", card)

    def test_page_renders_notice(self):
        page = up._page("title", "heading", "subtitle", "", "now", "notice")
        self.assertIn("fallback-note", page)
        self.assertIn("notice", page)

    def test_diversify_zero_limit_and_case_insensitive_server(self):
        proxies = [
            make_proxy(server="Same.Example.com", secret="a" * 16),
            make_proxy(server="same.example.com", secret="b" * 16),
            make_proxy(server="SAME.EXAMPLE.COM", secret="c" * 16),
            make_proxy(server="other.example.com", secret="d" * 16),
        ]
        self.assertEqual(up._diversify(proxies, 0), [])
        selected = up._diversify(proxies, 15)
        self.assertEqual(len(selected), 3)
        self.assertEqual(selected[-1]["server"], "other.example.com")

    def test_generate_html_empty_and_all_channels_failed(self):
        with TempWorkdir() as root:
            up.generate_html([], [], "now", channels_failed=len(up.CHANNELS))
            index = (root / "docs/index.html").read_text(encoding="utf-8")
            archive = (root / "docs/archive.html").read_text(encoding="utf-8")
        self.assertIn("Нет доступных прокси", index)
        self.assertIn("Каналы временно недоступны", index)
        self.assertIn("Архив пуст", archive)

    def test_generate_html_fallback_and_partial_failure(self):
        proxy = make_proxy()
        with TempWorkdir() as root:
            up.generate_html(
                [proxy], [proxy], "now",
                fallback_used=True, channels_failed=1,
            )
            index = (root / "docs/index.html").read_text(encoding="utf-8")
        self.assertIn("Резервный список", index)
        self.assertIn("Не загрузилось каналов: 1", index)
        self.assertIn("proxy.example.com", index)


if __name__ == "__main__":
    unittest.main()