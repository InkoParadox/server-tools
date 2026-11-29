"""Exercise one pinned download and the actual child interpreter without the network."""

from contextlib import redirect_stderr
from hashlib import sha256
from http.client import IncompleteRead
import importlib.util
from io import BytesIO, StringIO
import json
from pathlib import Path
import shlex
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch
from urllib.error import HTTPError, URLError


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
            args = [str(snapshot) if x == snapshot.name else x for x in argv[4:]]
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


if __name__ == "__main__":
    unittest.main()
