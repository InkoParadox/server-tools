"""Exercise one pinned download and the actual child interpreter without the network."""

from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from http.client import IncompleteRead
import importlib.util
from io import BytesIO, StringIO
import json
from pathlib import Path
import re
import runpy
import shlex
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlsplit


DIAGNOSTICS = Path(__file__).resolve().parents[1] / "diagnostics"
LOADER = DIAGNOSTICS / "ip-assess-loader.py"
SPEC = importlib.util.spec_from_file_location("ip_assess_loader", LOADER)
loader = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(loader)

COMMIT = "123456789abcdef0123456789abcdef012345678"
PAYLOAD = (DIAGNOSTICS / loader.SCRIPT).read_bytes()
MANIFEST = (DIAGNOSTICS / loader.SUMS).read_bytes()
API = "https://api.github.com/repos/InkoParadox/server-tools/git/ref/heads/main"
PIN = f"https://raw.githubusercontent.com/InkoParadox/server-tools/{COMMIT}/diagnostics"


def ref(sha=COMMIT):
    return json.dumps({"ref": "refs/heads/main", "object": {"type": "commit", "sha": sha}}).encode()


class Response(BytesIO):
    def __init__(self, data, url="", length=None):
        super().__init__(data)
        self.url = url
        self.headers = {"Content-Length": str(len(data) if length is None else length)}

    def geturl(self):
        return self.url


class IPLoaderTests(unittest.TestCase):
    def setUp(self):
        self.urls = []
        self.files = {
            API: ref(),
            f"{PIN}/ip-assess.py": PAYLOAD,
            f"{PIN}/ip-assess.sha256": MANIFEST,
        }
        opener = Mock(open=self.open_fixture)
        self.enter_patcher(patch.object(loader, "build_opener", return_value=opener))

    def enter_patcher(self, patcher):
        self.addCleanup(patcher.stop)
        return patcher.start()

    def open_fixture(self, request, timeout):
        self.assertEqual(timeout, 20)
        url = request.full_url
        self.urls.append(url)
        response = self.files[url]
        if isinstance(response, Exception):
            raise response
        if isinstance(response, Response):
            return response
        return Response(response, url)

    def capture_run(self, argv):
        real_run = self.real_run
        child = real_run(argv, check=False, capture_output=True, encoding="utf-8")
        self.children.append((argv, child))
        return child

    def verify_failure(self, match):
        stderr = StringIO()
        with patch.object(loader.subprocess, "run") as child, redirect_stderr(stderr):
            self.assertEqual(loader.main(["192.0.2.10"]), 1)
        child.assert_not_called()
        self.assertIn("\033[0;31mSTOP", stderr.getvalue())
        self.assertIn(match, stderr.getvalue())

    def test_success_pins_both_files_and_runs_verified_assessment(self):
        self.children = []
        self.real_run = subprocess.run
        stderr = StringIO()
        with patch.object(loader.subprocess, "run",
                          side_effect=lambda argv, check: self.capture_run(argv)), redirect_stderr(stderr):
            rc = loader.main(["192.0.2.10", "--json"])
        self.assertEqual(rc, 0)
        self.assertEqual(self.urls, list(self.files))
        self.assertEqual(len(self.children), 1)
        argv, child = self.children[0]
        self.assertEqual(argv[0:2], [sys.executable, "-I"])
        self.assertEqual(json.loads(child.stdout)["own"]["vpn_status"], "данных нет")
        self.assertIn(f"commit={COMMIT} SHA256={sha256(PAYLOAD).hexdigest()}", stderr.getvalue())
        self.assertFalse(Path(argv[2]).exists())

    def test_download_failure_is_closed_for_head_payload_and_digest(self):
        for url in self.files.copy():
            with self.subTest(url=url):
                original = self.files[url]
                self.files[url] = URLError("injected download failure")
                self.verify_failure("injected download failure")
                self.files[url] = original

    def test_bad_checksum_is_closed(self):
        self.files[f"{PIN}/ip-assess.sha256"] = ("0" * 64 + "  ip-assess.py\n").encode()
        self.verify_failure("SHA-256 mismatch")

    def test_invalid_or_duplicate_manifest_is_closed(self):
        self.files[f"{PIN}/ip-assess.sha256"] = MANIFEST + MANIFEST
        self.verify_failure("one exact")

    def test_advertised_truncation_and_incomplete_read_are_closed(self):
        for failed in (Response(PAYLOAD, length=len(PAYLOAD) + 1), IncompleteRead(b"", 1)):
            with self.subTest(failed=failed):
                self.files[f"{PIN}/ip-assess.py"] = failed
                self.verify_failure("download" if isinstance(failed, Response) else "IncompleteRead")

    def test_unexpected_main_object_is_closed(self):
        self.files[API] = ref("draft")
        self.verify_failure("invalid main commit SHA")
        self.assertEqual(self.urls, [API])

    def test_redirect_policy_refuses_alternative_endpoint(self):
        self.assertIsNone(loader.NoRedirect().redirect_request(None, None, 302, "", {}, "http://example.invalid"))

    def test_documented_xshell_bootstrap_rejects_redirect_and_http_failure(self):
        line, = (line for line in (DIAGNOSTICS / "ip-assess.md").read_text(encoding="utf-8").splitlines()
                 if line.startswith("python3 -I -c"))
        self.assertTrue(line.endswith("\\r"))
        self.assertNotIn("$", line)
        argv = shlex.split(line[:-2])
        self.assertEqual(argv[:3], ["python3", "-I", "-c"])
        permanent = "https://raw.githubusercontent.com/InkoParadox/server-tools/refs/heads/main/diagnostics/ip-assess-loader.py"
        with patch("urllib.request.urlopen", return_value=Response(b"raise RuntimeError", "http://example.invalid")):
            with self.assertRaises(AssertionError):
                exec(compile(argv[3], "<Xshell>", "exec"), {})
        with patch("urllib.request.urlopen", side_effect=HTTPError(permanent, 404, "missing", {}, None)):
            with self.assertRaises(HTTPError):
                exec(compile(argv[3], "<Xshell>", "exec"), {})

    def test_documented_bootstrap_success_and_exact_local_snapshot(self):
        doc = (DIAGNOSTICS / "ip-assess.md").read_text(encoding="utf-8").splitlines()
        line, = (line for line in doc if line.startswith("python3 -I -c"))
        argv = shlex.split(line[:-2])
        first = doc.index("```json")
        last = doc.index("```", first + 1)
        sample = "\n".join(doc[first + 1:last])
        permanent = "https://raw.githubusercontent.com/InkoParadox/server-tools/refs/heads/main/diagnostics/ip-assess-loader.py"
        self.children = []
        self.real_run = subprocess.run
        stderr = StringIO()
        with TemporaryDirectory(prefix="ip-doc-test-") as folder:
            snapshot = Path(folder) / "ip-snapshot.json"
            snapshot.write_text(sample, encoding="utf-8")
            args = ["192.0.2.10", "--snapshot", str(snapshot), "--as-of", "2026-11-29T12:15:00+03:00"]
            with (patch("urllib.request.urlopen", return_value=Response(LOADER.read_bytes(), permanent)) as bootstrap,
                  patch("urllib.request.build_opener", return_value=Mock(open=self.open_fixture)),
                  patch("subprocess.run", side_effect=lambda call, check: self.capture_run(call)),
                  patch.object(sys, "argv", ["-c", *args]), redirect_stderr(stderr)):
                with self.assertRaises(SystemExit) as finished:
                    exec(compile(argv[3], "<Xshell>", "exec"), {"__name__": "__main__"})
        self.assertEqual(finished.exception.code, 0)
        self.assertEqual(bootstrap.call_args.args[0].full_url, permanent)
        self.assertEqual(self.urls, list(self.files))
        self.assertEqual(len(self.children), 1)
        self.assertIn("наблюдался как VPN-выход", self.children[0][1].stdout)
        self.assertIn("VERIFIED", stderr.getvalue())

    def test_documented_auto_button_uses_exact_args_without_input(self):
        line, = (line for line in (DIAGNOSTICS / "ip-assess.md").read_text(encoding="utf-8").splitlines()
                 if line.startswith("python3 -I -c"))
        self.assertEqual(line.count("\\"), 1)
        argv = shlex.split(line[:-2])
        self.assertEqual(argv[4:], ["--auto"])
        permanent = "https://raw.githubusercontent.com/InkoParadox/server-tools/refs/heads/main/diagnostics/ip-assess-loader.py"
        kneta = "https://api.github.com/repos/koffecito/Kneta/actions"
        stamp = datetime.now(timezone.utc).isoformat()
        files = {
            "https://api.ipify.org": b"8.8.8.8",
            f"{kneta}/workflows/check-proxies.yml/runs?branch=main&status=success&per_page=1": json.dumps({
                "workflow_runs": [{"path": ".github/workflows/check-proxies.yml", "head_branch": "main",
                                   "status": "completed", "conclusion": "success", "id": 123}]
            }).encode(),
            f"{kneta}/runs/123/jobs": b'{"jobs":[{"name":"check","conclusion":"success","id":456}]}',
            f"{kneta}/jobs/456/logs": (
                f"{stamp} [xray 6] OK   (tcp ок) (429) vless://192.0.2.12:443 8.8.8.9 | US\n"
                f"{stamp} [xray 7] OK   vless://8.8.8.10:443 2001:db8::1 | US\n"
                f"{stamp} [xray 8] OK   vless://8.8.8.11:443 | ??\n"
            ).encode(),
        }
        source_urls = []
        stdout = StringIO()
        stderr = StringIO()

        def open_fixture(request, timeout):
            url = request.full_url
            if url in self.files:
                return self.open_fixture(request, timeout)
            self.assertEqual(timeout, 15)
            source_urls.append(url)
            return Response(files[url], url)

        def run_verified(call, check):
            self.assertEqual(call[:2], [sys.executable, "-I"])
            self.assertEqual(call[3:], ["--auto"])
            with patch.object(sys, "argv", call[2:]):
                runpy.run_path(call[2], run_name="__main__")
            return subprocess.CompletedProcess(call, 0)

        with (patch("urllib.request.urlopen", return_value=Response(LOADER.read_bytes(), permanent)),
              patch("urllib.request.build_opener", return_value=Mock(open=open_fixture)),
              patch("subprocess.run", side_effect=run_verified),
              patch.object(sys, "argv", ["-c", *argv[4:]]),
              patch("builtins.input", side_effect=AssertionError("unexpected input prompt")),
              redirect_stderr(stderr), redirect_stdout(stdout)):
            with self.assertRaises(SystemExit) as finished:
                exec(compile(argv[3], "<Xshell>", "exec"), {"__name__": "__main__"})

        self.assertEqual(finished.exception.code, 0)
        self.assertEqual(self.urls, list(self.files))
        self.assertEqual(source_urls, list(files))
        lines = stdout.getvalue().splitlines()
        self.assertEqual(len(lines), 15)
        self.assertEqual([index for index, line in enumerate(lines) if not line], [0, 2, 4, 12, 14])
        self.assertTrue(all(line.startswith("  ") for line in lines if line))
        self.assertEqual(lines[1], "  \033[1;96mVPN-соседи\033[0m")
        self.assertIn("\033[1;93m! Найдены совпадения у соседей", lines[3])
        self.assertTrue(lines[5].startswith("  ┌"))
        self.assertIn("\033[1;96mПроверка", lines[6])
        self.assertIn("\033[1;96mРезультат", lines[6])
        self.assertIn("Свой IP", lines[8])
        self.assertIn("Соседи /24", lines[10])
        self.assertIn("1 из 253 (0,4%)", lines[10])
        self.assertTrue(lines[13].startswith("  Источник: Kneta"))
        self.assertNotIn("\033[38;5;", stdout.getvalue())
        table = [re.sub(r"\x1b\[[0-9;]*m", "", line) for line in lines[5:12]]
        self.assertEqual(len({len(line) for line in table}), 1)
        divider_columns = {max(index for index, char in enumerate(line[:-1])
                               if char in "┬│┼┴") for line in table}
        self.assertEqual(len(divider_columns), 1)
        self.assertNotIn("8.8.8.9", stdout.getvalue())
        self.assertEqual(stderr.getvalue(), "")

    def test_auto_details_hides_verified_hash_but_json_keeps_it(self):
        stderr = StringIO()
        with patch.object(loader.subprocess, "run", return_value=Mock(returncode=0)), redirect_stderr(stderr):
            self.assertEqual(loader.main(["--auto", "--details"]), 0)
        self.assertEqual(stderr.getvalue(), "")
        with patch.object(loader.subprocess, "run", return_value=Mock(returncode=0)), redirect_stderr(stderr):
            self.assertEqual(loader.main(["--auto", "--details", "--json"]), 0)
        self.assertIn(f"commit={COMMIT} SHA256={sha256(PAYLOAD).hexdigest()}", stderr.getvalue())

    def test_auto_unavailable_source_does_not_report_zero_matches(self):
        script = DIAGNOSTICS / loader.SCRIPT
        ipify = "https://api.ipify.org"
        for failing_host in ("api.ipify.org", "api.github.com"):
            with self.subTest(failing_host=failing_host):
                stderr = StringIO()
                stdout = StringIO()

                def open_fixture(request, timeout):
                    url = request.full_url
                    if failing_host == "api.github.com" and url == ipify:
                        return Response(b"8.8.8.8", url)
                    raise HTTPError(url, 403, "unavailable", {}, None)

                with (patch("urllib.request.build_opener", return_value=Mock(open=open_fixture)),
                      patch.object(sys, "argv", [str(script), "--auto", "--details"]),
                      redirect_stdout(stdout), redirect_stderr(stderr)):
                    with self.assertRaises(SystemExit) as finished:
                        runpy.run_path(str(script), run_name="__main__")
                self.assertEqual(finished.exception.code, 2)
                self.assertIn("HTTP 403", stderr.getvalue())
                self.assertIn("\033[1;93m! Данных недостаточно", stdout.getvalue())
                self.assertNotIn("0 из", stdout.getvalue())

    def test_auto_stale_or_future_only_log_is_not_a_negative_match(self):
        script = DIAGNOSTICS / loader.SCRIPT
        run = runpy.run_path(str(script))["run"]
        address = run.__globals__["IPv4Address"]("8.8.8.8")
        for stamp in ("2000-01-01T00:00:00Z", "2099-01-01T00:00:00Z"):
            with self.subTest(stamp=stamp):
                observation = run.__globals__["kneta_observation"](123, 456, 1, stamp, "vless", "8.8.8.9")
                fixture = {
                    "detect_ipv4": lambda: address,
                    "public_kneta": lambda: ([observation], {"source": "Kneta", "last_observed_at": stamp}),
                    "public_vpn_gate": Mock(side_effect=ValueError("резерв недоступен")),
                }
                stderr = StringIO()
                stdout = StringIO()
                with (patch.dict(run.__globals__, fixture),
                      patch.object(sys, "argv", [str(script), "--auto", "--details"]),
                      redirect_stderr(stderr), redirect_stdout(stdout)):
                    with self.assertRaises(SystemExit) as finished:
                        run()
                self.assertEqual(finished.exception.code, 2)
                self.assertIn("нет свежих наблюдений Kneta", stderr.getvalue())
                self.assertIn("Данных недостаточно", stdout.getvalue())
                self.assertNotIn("0 из", stdout.getvalue())

    def test_auto_403_uses_pinned_vpn_gate_observations_and_rechecks_changed_ipv4(self):
        script = DIAGNOSTICS / loader.SCRIPT
        current = datetime.now(timezone.utc).isoformat()
        gate = "https://raw.githubusercontent.com/onlyactions/vpngate-monitor/" + COMMIT + "/data"
        api = "https://api.github.com/repos/koffecito/Kneta/actions"
        reflector = "https://api.ipify.org"
        snapshots = {
            reflector: b"8.8.8.8",
            f"{api}/workflows/check-proxies.yml/runs?branch=main&status=success&per_page=1": json.dumps({
                "workflow_runs": [{"path": ".github/workflows/check-proxies.yml", "head_branch": "main",
                                   "status": "completed", "conclusion": "success", "id": 123}]
            }).encode(),
            f"{api}/runs/123/jobs": b'{"jobs":[{"name":"check","conclusion":"success","id":456}]}',
            "https://api.github.com/repos/onlyactions/vpngate-monitor/git/ref/heads/main": ref(),
            f"{gate}/summary.json": json.dumps({"meta": {"fetched_at": current}, "run": {"generated_at": current},
                                                "tested": 6, "alive": 5, "untested": 0}).encode(),
            f"{gate}/latest.json": json.dumps([
                {"IP": "8.8.8.10", "test": {"alive": alive, "exit_ip": ip}}
                for alive, ip in ((True, "8.8.8.8"), (True, "8.8.8.9"), (True, "8.8.8.9"),
                                  (True, "8.8.8.12"), (True, "2606:4700:4700::1111"), (False, "8.8.8.13"))
            ]).encode(),
        }
        fetched = []

        def open_fixture(request, timeout):
            url = request.full_url
            fetched.append(url)
            if url == f"{api}/jobs/456/logs":
                raise HTTPError(url, 403, "unavailable", {"X-RateLimit-Remaining": "53"}, None)
            return Response(snapshots[url], url)

        def run_auto(*args, status=None):
            stdout = StringIO()
            with (patch("urllib.request.build_opener", return_value=Mock(open=open_fixture)),
                  patch.object(sys, "argv", [str(script), "--auto", *args]), redirect_stdout(stdout)):
                if status is None:
                    runpy.run_path(str(script), run_name="__main__")
                else:
                    with self.assertRaises(SystemExit) as failed:
                        runpy.run_path(str(script), run_name="__main__")
                    self.assertEqual(failed.exception.code, status)
            return stdout.getvalue()

        summary = run_auto()
        self.assertIn("\033[1;91m! Свой IP найден среди VPN-выходов", summary)
        self.assertIn("Наблюдался как VPN-выход", summary)
        self.assertIn("2 из 253 (0,8%)", summary)
        self.assertIn("VPN Gate Monitor", summary)

        snapshots[reflector] = b"8.8.8.11"
        summary = run_auto()
        self.assertIn("Совпадений нет", summary)
        self.assertIn("\033[1;93m! Найдены совпадения у соседей", summary)

        snapshots[reflector] = b"1.1.1.1"
        summary = run_auto()
        self.assertIn("0 из 253 (0,0%)", summary)
        self.assertIn("\033[1;92m✓ В снимке совпадений нет", summary)
        self.assertEqual(fetched.count(reflector), 3)

        result = json.loads(run_auto("--json"))
        self.assertEqual(result["ipv4"], "1.1.1.1")
        self.assertEqual(result["neighbors_cidr"], "1.1.1.0/24")
        self.assertEqual(result["input_rows"], 4)
        self.assertEqual(result["coverage"]["source_failures"], ["журнал Kneta недоступен: HTTP 403"])
        self.assertNotIn("vpn_gate_history", result)
        self.assertFalse(any("/commits?" in url for url in fetched))

        stale = json.loads(snapshots[f"{gate}/summary.json"])
        stale["meta"]["fetched_at"] = stale["run"]["generated_at"] = "2000-01-01T00:00:00Z"
        snapshots[f"{gate}/summary.json"] = json.dumps(stale).encode()
        failure = json.loads(run_auto("--json", status=2))
        self.assertEqual(failure["status"], "insufficient_data")
        self.assertIn("нет свежих наблюдений VPN Gate Monitor", failure["reason"])

        snapshots[f"{gate}/latest.json"] = b"[]"
        failure = json.loads(run_auto("--json", status=2))
        self.assertEqual(failure["message"], "Данных недостаточно")
        self.assertIn("не удалось получить и сверить снимок VPN Gate Monitor", failure["reason"])

    def test_auto_details_history_is_deduplicated_and_keeps_current_result_on_failure(self):
        run = runpy.run_path(str(DIAGNOSTICS / loader.SCRIPT))["run"]
        fixed_now = datetime(2026, 11, 30, 12, 35, tzinfo=timezone.utc)
        clock = Mock(wraps=datetime)
        clock.now.return_value = fixed_now
        commits = [f"{day + 1:040x}" for day in range(7)]
        archive = "https://api.github.com/repos/onlyactions/vpngate-monitor/commits"
        requested = []
        files = {}

        def add_snapshot(day, exits):
            when = (fixed_now - timedelta(days=day)).isoformat()
            base = f"https://raw.githubusercontent.com/onlyactions/vpngate-monitor/{commits[day]}/data"
            items = [{"IP": "8.8.8.14", "test": {"alive": True, "exit_ip": ip}} for ip in exits]
            items.append({"IP": "8.8.8.15", "test": {"alive": False, "exit_ip": "8.8.8.15"}})
            files[f"{base}/latest.json"] = json.dumps(items).encode()
            files[f"{base}/summary.json"] = json.dumps({
                "meta": {"fetched_at": when}, "run": {"generated_at": when},
                "tested": len(items), "alive": len(exits), "untested": 0,
            }).encode()
            return f"{base}/latest.json"

        today = add_snapshot(0, ["1.1.1.1"])
        failed_day = add_snapshot(1, ["8.8.8.12", "8.8.8.12", "8.8.8.255", "2606:4700:4700::1111"])
        add_snapshot(2, ["8.8.8.8", "8.8.8.12"])
        for day in range(3, 7):
            add_snapshot(day, ["1.1.1.1"])
        files[archive] = json.dumps([{"sha": commit} for commit in [*commits, commits[1]]]).encode()
        files["https://api.ipify.org"] = b"8.8.8.8"
        files["https://api.github.com/repos/onlyactions/vpngate-monitor/git/ref/heads/main"] = ref(commits[0])

        def open_fixture(request, timeout):
            url = urlsplit(request.full_url)
            endpoint = url._replace(query="").geturl()
            requested.append(request.full_url)
            if endpoint == archive:
                self.assertEqual(parse_qs(url.query), {
                    "sha": ["main"], "path": ["data/latest.json"], "since": ["2026-11-23T23:59:59Z"],
                    "per_page": ["22"],
                })
            if "/Kneta/" in endpoint or files[endpoint] is None:
                raise HTTPError(request.full_url, 403, "unavailable", {}, None)
            return Response(files[endpoint], request.full_url)

        def auto(*args):
            stdout = StringIO()
            with (patch.dict(run.__globals__, {"datetime": clock, "build_opener": Mock(
                      return_value=Mock(open=open_fixture))}),
                  patch.object(sys, "argv", ["ip-assess.py", "--auto", "--details", *args]),
                  redirect_stdout(stdout), redirect_stderr(StringIO())):
                run()
            return stdout.getvalue()

        result = json.loads(auto("--json"))
        self.assertEqual(result["own"]["vpn_exit"], [])
        self.assertEqual(result["neighbors"]["known_recent_unique"], 0)
        history = result["vpn_gate_history"]
        self.assertEqual(history["status"], "complete")
        self.assertEqual(history["dates_utc"], [f"2026-11-{day}" for day in range(24, 31)])
        self.assertEqual(history["own_last_seen_utc"], "2026-11-28")
        self.assertEqual(history["neighbors"], {"8.8.8.12": "2026-11-29"})
        self.assertEqual(requested.count(today), 1)
        self.assertEqual(requested.count(failed_day), 1)

        output = auto()
        self.assertIn("\033[1;91m! Свой IP найден среди VPN-выходов", output)
        self.assertIn("Последний снимок", output)
        self.assertIn("За 7 дней", output)
        self.assertIn("История: 7 из 7 дней UTC", output)
        self.assertIn("Свой IP · последнее наблюдение 2026-11-28 UTC", output)
        clean_lines = re.sub(r"\x1b\[[0-9;]*m", "", output).splitlines()
        table_lines = [line for line in clean_lines if line.startswith(("  ┌", "  │", "  ├", "  └"))]
        self.assertEqual(len(table_lines), 7)
        self.assertEqual(len({len(line) for line in table_lines}), 1)
        own_line, peers_line = table_lines[3], table_lines[5]
        self.assertLess(own_line.index("Совпадений нет"), own_line.index("Найден"))
        self.assertLess(peers_line.index("0 из 253"), peers_line.index("1 из 253"))
        self.assertEqual(table_lines[0].count("┌"), 2)
        self.assertNotIn(commits[0], output)
        self.assertNotIn("Входных строк", output)
        self.assertNotIn("Доступность V27", output)

        summary_url = failed_day.replace("latest.json", "summary.json")
        valid_summary = files[summary_url]
        with self.subTest("archived timestamp overflows when converted to UTC"):
            invalid_summary = json.loads(valid_summary)
            invalid_summary["meta"]["fetched_at"] = "0001-01-01T00:00:00+01:00"
            files[summary_url] = json.dumps(invalid_summary).encode()
            partial_result = json.loads(auto("--json"))
            partial_history = partial_result.pop("vpn_gate_history")
            current_result = {key: value for key, value in result.items() if key != "vpn_gate_history"}
            self.assertEqual(partial_result, current_result)
            self.assertEqual(partial_history["status"], "partial")
            self.assertEqual(partial_history["dates_utc"], sorted(set(history["dates_utc"]) - {"2026-11-29"}))
            self.assertEqual(partial_history["neighbors"], {"8.8.8.12": "2026-11-28"})
        files[summary_url] = valid_summary

        files[failed_day] = None
        output = auto()
        self.assertLess(output.index("0 из 253"), output.index("История: 6 из 7 дней UTC"))
        self.assertIn("История неполная", output)
        self.assertIn("8.8.8.12 · последнее наблюдение 2026-11-28 UTC", output)

        for index in (None, b"[]", b"{}", json.dumps([{"sha": commits[1]}]).encode()):
            with self.subTest(index=index):
                files[archive] = index
                output = auto()
                self.assertIn("0 из 253", output)
                self.assertIn("История недоступна", output)
                self.assertIn("Данных нет", output)
                self.assertNotIn("\033[1;92m", output)
                self.assertNotIn("Уникальных совпадений среди соседей /24", output)

    def test_two_tables_keep_periods_and_sources_separate(self):
        namespace = runpy.run_path(str(DIAGNOSTICS / loader.SCRIPT))
        render = namespace["print_auto_details"]
        result = {
            "ipv4": "192.0.2.10", "own": {"vpn_exit": []},
            "neighbors": {"known_recent_unique": 0},
            "coverage": {"source": "Kneta", "last_observed_at": "2026-11-30T12:00:00Z"},
        }
        for status, own, peers, expected_color in (
            ("complete", None, {}, "1;92"),
            ("partial", None, {}, "1;93"),
            ("complete", None, {"192.0.2.12": "2026-11-29"}, "1;93"),
            ("complete", "2026-11-29", {}, "1;91"),
        ):
            with self.subTest(status=status, own=own, peers=peers):
                result["vpn_gate_history"] = {
                    "status": status, "dates_utc": ["2026-11-30"],
                    "own_last_seen_utc": own, "neighbors": peers,
                }
                output = StringIO()
                with redirect_stdout(output):
                    render(result, namespace["IPv4Network"]("192.0.2.0/24"))
                text = output.getvalue()
                self.assertIn(f"\033[{expected_color}m", text)
                self.assertIn("Kneta · Снимок 30.11.2026 UTC", text)
                self.assertIn("VPN Gate Monitor · История:", text)
                self.assertEqual("История неполная" in text, status == "partial")


if __name__ == "__main__":
    unittest.main()
