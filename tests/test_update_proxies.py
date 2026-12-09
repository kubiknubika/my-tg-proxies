import contextlib
import datetime
import io
import json
import os
import socket
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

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


class ParserSecurityTests(unittest.TestCase):
    def test_strategy1_rejects_html_injection_in_secret(self):
        html_doc = (
            '<div class="tgme_widget_message" data-post="test/1">'
            '<a href="https://t.me/proxy?server=example.com&amp;port=443'
            '&amp;secret=%22%3E%3Cscript%3Ealert(1)%3C%2Fscript%3E">proxy</a>'
            '<time datetime="2026-12-09T00:00:00+00:00"></time></div>'
        )
        with mock.patch.object(up.requests, "get", return_value=FakeResponse(html_doc)):
            self.assertEqual(up._parse_channel("https://t.me/s/test"), [])

    def test_strategy1_rejects_bad_port_and_secret(self):
        for port, secret in (("99999", "abcdef1234567890"),
                             ("443", "bad secret!"),
                             ("443", "short")):
            html_doc = (
                '<div class="tgme_widget_message" data-post="test/1">'
                f'<a href="https://t.me/proxy?server=example.com&amp;port={port}'
                f'&amp;secret={secret}">proxy</a></div>'
            )
            with self.subTest(port=port, secret=secret), \
                    mock.patch.object(up.requests, "get", return_value=FakeResponse(html_doc)):
                self.assertEqual(up._parse_channel("https://t.me/s/test"), [])

    def test_strategy1_valid_proxy_gets_post_date_and_encoded_link(self):
        html_doc = (
            '<div class="tgme_widget_message" data-post="test/1">'
            '<a href="https://t.me/proxy?server=example.com&amp;port=443'
            '&amp;secret=abc%2Bdef%2Fghi%3D%3D">proxy</a>'
            '<time datetime="2026-12-09T01:02:03+00:00"></time></div>'
        )
        with mock.patch.object(up.requests, "get", return_value=FakeResponse(html_doc)):
            found = up._parse_channel("https://t.me/s/test")
        self.assertEqual(len(found), 1)
        proxy = found[0]
        self.assertEqual(proxy["secret"], "abc+def/ghi==")
        self.assertEqual(proxy["posted_at"], "2026-12-09T01:02:03+00:00")
        self.assertIn("secret=abc%2Bdef%2Fghi%3D%3D", proxy["link"])

    def test_strategy1_preserves_plus_in_secret(self):
        html_doc = (
            '<div class="tgme_widget_message" data-post="test/1">'
            '<a href="https://t.me/proxy?server=example.com&amp;port=443'
            '&amp;secret=abc+def/ghi==">proxy</a></div>'
        )
        with mock.patch.object(up.requests, "get", return_value=FakeResponse(html_doc)):
            found = up._parse_channel("https://t.me/s/test")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["secret"], "abc+def/ghi==")

    def test_trailing_dot_domain_is_normalized_and_deduped(self):
        html_doc = (
            '<div class="tgme_widget_message" data-post="test/1">'
            '<div class="tgme_widget_message_text">'
            'Server: bimeh.my-moon.co.uk.<br>Port: 8443<br>'
            'Secret: eeNEgYdJvXrFGRMCIMJdCQ</div>'
            '<a href="https://t.me/proxy?server=bimeh.my-moon.co.uk.&amp;'
            'port=8443&amp;secret=eeNEgYdJvXrFGRMCIMJdCQ">Connect</a>'
            '<time datetime="2026-12-08T07:59:00+00:00"></time></div>'
        )
        with mock.patch.object(up.requests, "get", return_value=FakeResponse(html_doc)):
            found = up._parse_channel("https://t.me/s/test")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["server"], "bimeh.my-moon.co.uk")
        self.assertEqual(found[0]["posted_at"], "2026-12-08T07:59:00+00:00")

    def test_unknown_text_still_uses_connect_link(self):
        html_doc = (
            '<div class="tgme_widget_message" data-post="test/1">'
            '<div class="tgme_widget_message_text">'
            'Server: Unknown<br>Port: 8443<br>Secret: EERighJJvXrFGRMCIMJdCQ'
            '</div>'
            '<a href="https://t.me/proxy?server=85.133.196.11&amp;port=8443'
            '&amp;secret=EERighJJvXrFGRMCIMJdCQ">Connect</a>'
            '<time datetime="2026-12-09T09:29:00+00:00"></time></div>'
        )
        with mock.patch.object(up.requests, "get", return_value=FakeResponse(html_doc)):
            found = up._parse_channel("https://t.me/s/test")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["server"], "85.133.196.11")

    def test_strategy2_reads_message_date(self):
        html_doc = (
            '<div class="tgme_widget_message" data-post="test/2">'
            '<div class="tgme_widget_message_text">'
            'Server: proxy.example.com\nPort: 443\nSecret: abcdef1234567890'
            '</div><time datetime="2026-12-09T02:00:00+00:00"></time></div>'
        )
        with mock.patch.object(up.requests, "get", return_value=FakeResponse(html_doc)):
            found = up._parse_channel("https://t.me/s/test")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["posted_at"], "2026-12-09T02:00:00+00:00")

    def test_strategy2_parses_long_tld_domain(self):
        html_doc = (
            '<div class="tgme_widget_message" data-post="test/3">'
            '<div class="tgme_widget_message_text">'
            'Server: proxy.example.technology\nPort: 443\n'
            'Secret: abcdef1234567890</div></div>'
        )
        with mock.patch.object(up.requests, "get", return_value=FakeResponse(html_doc)):
            found = up._parse_channel("https://t.me/s/test")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["server"], "proxy.example.technology")

    def test_strategy2_parses_multiple_proxies_without_mixing_fields(self):
        html_doc = (
            '<div class="tgme_widget_message" data-post="test/4">'
            '<div class="tgme_widget_message_text">'
            'Server: first.example.com<br>Port: 443<br>Secret: aaaaaaaaaaaaaaaa<br>'
            'Server: second.example.com<br>Port: 8443<br>Secret: bbbbbbbbbbbbbbbb'
            '</div></div>'
        )
        with mock.patch.object(up.requests, "get", return_value=FakeResponse(html_doc)):
            found = up._parse_channel("https://t.me/s/test")
        self.assertEqual(len(found), 2)
        by_server = {p["server"]: p for p in found}
        self.assertEqual(by_server["first.example.com"]["port"], "443")
        self.assertEqual(by_server["first.example.com"]["secret"], "aaaaaaaaaaaaaaaa")
        self.assertEqual(by_server["second.example.com"]["port"], "8443")
        self.assertEqual(by_server["second.example.com"]["secret"], "bbbbbbbbbbbbbbbb")

    def test_invalid_ip_and_domain_labels_are_rejected(self):
        invalid = (
            "999.999.999.999",
            "256.1.1.1",
            "-bad.example.com",
            "bad-.example.com",
            "foo_bar.example.com",
            "example.c",
            "1.2.3.4.5",
        )
        for server in invalid:
            with self.subTest(server=server):
                self.assertFalse(up._is_valid_server(server))

    def test_long_tld_and_punycode_domains_are_accepted(self):
        for server in ("example.technology", "example.xn--p1ai"):
            with self.subTest(server=server):
                self.assertTrue(up._is_valid_server(server))

    def test_parse_all_counts_failed_channels(self):
        def fake_channel(url):
            if "bad" in url:
                raise up.requests.ConnectionError("boom")
            return []

        with mock.patch.object(up, "_parse_channel", side_effect=fake_channel), \
                contextlib.redirect_stdout(io.StringIO()):
            proxies, failed = up.parse_all(["https://good", "https://bad"])
        self.assertEqual(proxies, [])
        self.assertEqual(failed, 1)


class HtmlSecurityTests(unittest.TestCase):
    def test_card_escapes_legacy_malicious_cache(self):
        proxy = make_proxy(
            server='bad"><script>alert(1)</script>',
            secret='"><script>alert(2)</script>',
            link='tg://proxy?server=x&secret="><script>alert(3)</script>',
        )
        card = up._card(proxy, 1)
        self.assertNotIn("<script>", card)
        self.assertIn("&lt;script&gt;", card)
        self.assertIn("&quot;&gt;", card)

    def test_page_has_csp_without_scripts(self):
        page = up._page("title", "heading", "subtitle", "", "now")
        self.assertIn("Content-Security-Policy", page)
        self.assertIn("script-src 'none'", page)


class NetworkSecurityTests(unittest.TestCase):
    def test_loopback_is_never_connected(self):
        with mock.patch.object(up.socket, "create_connection",
                               side_effect=AssertionError("must not connect")):
            result = up._tcp_check({"server": "127.0.0.1", "port": "443"})
        self.assertFalse(result["alive"])

    def test_private_dns_result_is_never_connected(self):
        infos = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", 443))]
        with mock.patch.object(up.socket, "getaddrinfo", return_value=infos), \
                mock.patch.object(up.socket, "create_connection",
                                  side_effect=AssertionError("must not connect")):
            result = up._tcp_check({"server": "proxy.example.com", "port": "443"})
        self.assertFalse(result["alive"])

    def test_multicast_is_never_connected(self):
        with mock.patch.object(up.socket, "create_connection",
                               side_effect=AssertionError("must not connect")):
            result = up._tcp_check({"server": "224.0.0.1", "port": "443"})
        self.assertFalse(result["alive"])

    def test_public_dns_connects_to_resolved_ip(self):
        infos = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]
        calls = []

        class FakeConnection:
            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb):
                return False

        def fake_create(address, timeout):
            calls.append(address)
            return FakeConnection()

        with mock.patch.object(up.socket, "getaddrinfo", return_value=infos), \
                mock.patch.object(up.socket, "create_connection", side_effect=fake_create):
            result = up._tcp_check({"server": "proxy.example.com", "port": "443"})
        self.assertTrue(result["alive"])
        self.assertEqual(calls[0][0], "93.184.216.34")

    def test_invalid_port_is_rejected(self):
        with mock.patch.object(up.socket, "create_connection",
                               side_effect=AssertionError("must not connect")):
            result = up._tcp_check({"server": "example.com", "port": "99999"})
        self.assertFalse(result["alive"])


class FreshnessTests(unittest.TestCase):
    def test_fresh_uses_post_date_not_parse_date(self):
        old = make_proxy(server="old.example.com", posted_at=iso_hours_ago(48))
        recent = make_proxy(server="new.example.com", posted_at=iso_hours_ago(1))
        fresh = up.cache_get_fresh([old, recent])
        self.assertEqual([p["server"] for p in fresh], ["new.example.com"])

    def test_archive_contains_old_and_dead_but_not_fresh_alive(self):
        old = make_proxy(server="old.example.com", posted_at=iso_hours_ago(48))
        fresh_alive = make_proxy(server="alive.example.com", posted_at=iso_hours_ago(1))
        fresh_dead = make_proxy(
            server="dead.example.com", posted_at=iso_hours_ago(1),
            alive=False, latency=None,
        )
        archive = up.cache_get_archive([old, fresh_alive, fresh_dead], [fresh_alive])
        servers = {p["server"] for p in archive}
        self.assertIn("old.example.com", servers)
        self.assertIn("dead.example.com", servers)
        self.assertNotIn("alive.example.com", servers)

    def test_merge_keeps_latest_post_date(self):
        cached = [make_proxy(posted_at=iso_hours_ago(72))]
        fresh = [make_proxy(posted_at=iso_hours_ago(2), alive=True, latency=10)]
        merged = up.cache_merge(cached, fresh)
        self.assertEqual(merged[0]["posted_at"], fresh[0]["posted_at"])
        self.assertEqual(merged[0]["latency"], 10)

    def test_fresh_alive_beyond_main_limit_remains_in_archive(self):
        fresh = [
            make_proxy(
                server=f"host{i}.example.com",
                secret=f"secret{i:012d}",
                posted_at=iso_hours_ago(1),
                latency=i,
            )
            for i in range(20)
        ]
        displayed = up._diversify(fresh, 15)
        archive = up.cache_get_archive(fresh, displayed)
        self.assertEqual(len(displayed), 15)
        self.assertEqual(len(archive), 5)
        self.assertTrue({p["server"] for p in archive}.isdisjoint(
            p["server"] for p in displayed))


class CacheTests(unittest.TestCase):
    def test_corrupt_cache_warns_and_returns_empty(self):
        with TempWorkdir() as root:
            path = root / "data/proxies.json"
            path.parent.mkdir(parents=True)
            path.write_text("{broken", encoding="utf-8")
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertEqual(up.cache_load(), [])
            self.assertIn("Кеш будет пересоздан", output.getvalue())

    def test_cache_skips_invalid_records_and_rebuilds_links(self):
        valid = make_proxy(secret="abc+def/ghi==")
        bad_date = make_proxy(server="bad-date.example.com", last_seen=None)
        bad_secret = make_proxy(server="bad-secret.example.com", secret='<script>')
        with TempWorkdir() as root:
            path = root / "data/proxies.json"
            path.parent.mkdir(parents=True)
            path.write_text(json.dumps([valid, bad_date, bad_secret]), encoding="utf-8")
            with contextlib.redirect_stdout(io.StringIO()):
                loaded = up.cache_load()
        self.assertEqual(len(loaded), 1)
        self.assertEqual(loaded[0]["server"], "proxy.example.com")
        self.assertIn("secret=abc%2Bdef%2Fghi%3D%3D", loaded[0]["link"])

    def test_cache_save_is_atomic(self):
        with TempWorkdir() as root:
            up.cache_save([make_proxy()])
            self.assertFalse((root / "data/proxies.json.tmp").exists())
            data = json.loads((root / "data/proxies.json").read_text(encoding="utf-8"))
            self.assertEqual(len(data), 1)


class DiversityTests(unittest.TestCase):
    def test_main_list_limits_cards_per_server(self):
        proxies = []
        for i in range(20):
            proxies.append(make_proxy(server=f"host{i}.example.com", latency=i * 2))
            proxies.append(make_proxy(
                server=f"host{i}.example.com", latency=i * 2 + 1,
                secret=f"secret{i:012d}",
            ))
        display = up._diversify(proxies, 15)
        self.assertEqual(len(display), 15)
        counts = {}
        for p in display:
            counts[p["server"]] = counts.get(p["server"], 0) + 1
        self.assertLessEqual(max(counts.values()), up.MAX_PER_SERVER)

    def test_main_list_does_not_backfill_same_server_over_limit(self):
        proxies = [
            make_proxy(
                server="same.example.com",
                secret=f"secret{i:012d}",
                latency=i,
            )
            for i in range(20)
        ]
        display = up._diversify(proxies, 15)
        self.assertEqual(len(display), up.MAX_PER_SERVER)
        self.assertTrue(all(p["server"] == "same.example.com" for p in display))


class MainScenarioTests(unittest.TestCase):
    def test_cached_fresh_status_is_rechecked_before_main(self):
        stale = make_proxy(
            server="stale.example.com", posted_at=iso_hours_ago(1),
            alive=True, latency=10,
        )
        calls = []

        def fake_check(items):
            calls.append([p["server"] for p in items])
            return [{**p, "alive": False, "latency": None} for p in items]

        with TempWorkdir() as root, \
                mock.patch.object(up, "parse_all", return_value=([], 0)), \
                mock.patch.object(up, "check_all", side_effect=fake_check), \
                contextlib.redirect_stdout(io.StringIO()):
            (root / "data").mkdir()
            (root / "data/proxies.json").write_text(
                json.dumps([stale]), encoding="utf-8")
            up.main()
            index = (root / "docs/index.html").read_text(encoding="utf-8")
            log = (root / "last_run.txt").read_text(encoding="utf-8")

        self.assertIn(["stale.example.com"], calls)
        self.assertNotIn("stale.example.com", index)
        self.assertIn("живых TCP: 0", log)

    def test_empty_fresh_and_failed_channels_uses_reserve(self):
        old_alive = make_proxy(
            server="old-alive.example.com", posted_at=iso_hours_ago(72),
            alive=True, latency=20,
        )
        old_dead = make_proxy(
            server="old-dead.example.com", posted_at=iso_hours_ago(72),
            alive=False, latency=None,
        )

        def fake_check(proxies):
            return [
                {**p, "alive": p["server"] == "old-alive.example.com",
                 "latency": 42 if p["server"] == "old-alive.example.com" else None}
                for p in proxies
            ]

        with TempWorkdir() as root, \
                mock.patch.object(up, "parse_all", return_value=([], 3)), \
                mock.patch.object(up, "check_all", side_effect=fake_check), \
                contextlib.redirect_stdout(io.StringIO()):
            (root / "data").mkdir()
            (root / "data/proxies.json").write_text(
                json.dumps([old_alive, old_dead]), encoding="utf-8")
            up.main()
            index = (root / "docs/index.html").read_text(encoding="utf-8")
            log = (root / "last_run.txt").read_text(encoding="utf-8")

        self.assertIn("Резервный список", index)
        self.assertIn("Telegram-каналы сейчас не загрузились", index)
        self.assertIn("old-alive.example.com", index)
        self.assertNotIn("old-dead.example.com", index)
        self.assertIn("не загрузилось: 3", log)
        self.assertIn("На главной: 1 (резервный список)", log)

    def test_recent_dead_goes_to_archive_not_main(self):
        alive = make_proxy(server="alive.example.com", posted_at=iso_hours_ago(1))
        dead = make_proxy(
            server="dead.example.com", posted_at=iso_hours_ago(2),
            alive=False, latency=None,
        )
        with TempWorkdir() as root, \
                mock.patch.object(up, "parse_all", return_value=([alive, dead], 0)), \
                mock.patch.object(up, "check_all", side_effect=lambda items: items), \
                contextlib.redirect_stdout(io.StringIO()):
            (root / "data").mkdir()
            (root / "data/proxies.json").write_text("[]", encoding="utf-8")
            up.main()
            index = (root / "docs/index.html").read_text(encoding="utf-8")
            archive = (root / "docs/archive.html").read_text(encoding="utf-8")

        self.assertIn("alive.example.com", index)
        self.assertNotIn("dead.example.com", index)
        self.assertIn("dead.example.com", archive)


if __name__ == "__main__":
    unittest.main()
