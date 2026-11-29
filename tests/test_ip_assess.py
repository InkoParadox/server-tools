"""Offline CLI regressions with documentation-range addresses only."""

import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "diagnostics" / "ip-assess.py"
TARGET = "192.0.2.10"
PEER = "192.0.2.12"
AS_OF = "2026-11-29T12:15:00+03:00"
RECENT = "2026-11-28T15:04:30Z"
OLD = "2026-09-01T23:27:20Z"
ABSENT = "данных нет"
NO_MATCH = "в проверенных снимках совпадений нет"


def exit_row(ip, when=RECENT):
    return {"ip": ip, "kind": "vpn_exit", "observed_at": when,
            "protocol": "vless", "evidence": "post_tunnel"}


class IPAssessmentTests(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory(prefix="ip-assess-test-")
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)

    def save(self, name, data):
        path = self.folder / name
        path.write_text(json.dumps(data), encoding="utf-8")
        return path

    def snapshot(self, rows):
        return self.save("ip-snapshot.json", {"schema": "mist-ip-observations/v1", "source": "Synthetic",
                                             "snapshot_at": AS_OF, "observations": rows})

    def cli(self, *args, target=TARGET):
        return subprocess.run(
            [sys.executable, "-I", str(SCRIPT), target, "--as-of", AS_OF, *map(str, args)],
            check=False, capture_output=True, encoding="utf-8",
        )

    def result(self, *args):
        result = self.cli("--json", *args)
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def test_no_inputs_empty_snapshot_and_empty_kneta(self):
        kneta = self.folder / "empty.tsv"
        kneta.write_text("run_id\tjob_id\tchecker_index\tobserved_at_utc\tprotocol\texit_ipv4\n", encoding="utf-8")
        for args in ((), ("--snapshot", self.snapshot([])), ("--kneta", kneta)):
            with self.subTest(args=args):
                result = self.result(*args)
                self.assertEqual(result["input_rows"], 0)
                self.assertEqual(result["own"]["vpn_status"], ABSENT)
                self.assertEqual(result["neighbors"]["status"], ABSENT)
                self.assertEqual(result["registry"]["status"], ABSENT)

    def test_unrelated_typed_records_are_checked_without_a_match(self):
        result = self.result("--snapshot", self.snapshot([exit_row("198.51.100.10")]))
        self.assertIn(NO_MATCH, result["own"]["vpn_status"])
        self.assertIn(NO_MATCH, result["neighbors"]["status"])
        self.assertEqual(result["registry"]["status"], ABSENT)

    def test_registry_only_does_not_imply_vpn_coverage(self):
        result = self.result("--snapshot", self.snapshot([
            {"kind": "registry", "cidr": "198.51.100.0/24", "observed_at": RECENT},
        ]))
        self.assertEqual(result["registry"]["status"], NO_MATCH)
        self.assertEqual(result["own"]["vpn_status"], ABSENT)
        self.assertEqual(result["neighbors"]["status"], ABSENT)

    def test_stale_only_has_history_and_no_recent_match(self):
        snapshot = self.snapshot([exit_row(TARGET, OLD), exit_row(PEER, OLD)])
        result = self.result("--snapshot", snapshot)
        self.assertIn(NO_MATCH, result["own"]["vpn_status"])
        self.assertIn(NO_MATCH, result["neighbors"]["status"])
        self.assertEqual(len(result["own"]["historical_vpn_exit"]), 1)
        self.assertEqual(result["neighbors"]["known_recent_unique"], 0)
        self.assertIn(f"{PEER} · только исторические", self.cli("--snapshot", snapshot).stdout)

    def test_exact_neighbors_deduplication_and_mixed_peer_history(self):
        exact, peer = exit_row(TARGET), exit_row(PEER)
        entry = {**exit_row("192.0.2.13"), "kind": "vpn_entry"}
        snapshot = self.snapshot([exact, exact, peer, peer, exit_row(PEER, OLD), entry,
                                  exit_row("192.0.2.0"), exit_row("192.0.2.40")])
        args = ("--snapshot", snapshot, "--neighbors", "192.0.2.0/28")
        result = self.result(*args)
        self.assertEqual(len(result["own"]["vpn_exit"]), 1)
        self.assertEqual(result["neighbors"]["known_recent_unique"], 1)
        self.assertEqual(list(result["neighbors"]["vpn_exits"]), [PEER])
        self.assertEqual(len(result["neighbors"]["vpn_exits"][PEER]), 1)
        self.assertEqual(len(result["neighbors"]["historical_vpn_exits"][PEER]), 1)
        human = self.cli(*args).stdout
        self.assertIn(f"{PEER} · 1", human)
        self.assertNotIn(f"{PEER} · только исторические", human)

    def test_future_only_is_no_data(self):
        snapshot = self.save("future.json", {"schema": "mist-ip-observations/v1", "source": "Synthetic",
                                             "snapshot_at": "2026-11-30T00:00:00Z", "observations": [
                                                 exit_row(TARGET, "2026-11-29T09:15:00.000000001Z"),
                                             ]})
        result = self.result("--snapshot", snapshot)
        self.assertEqual(result["future_rows_skipped"], 1)
        self.assertEqual(result["own"]["vpn_status"], ABSENT)

    def test_v27_dates_ages_per_check_status_and_duplicates(self):
        row = {"protocol": "UDP", "port": 443, "status": "SENT", "vantage": "TEST",
               "observed_at": "2026-11-29T09:10:35Z"}
        stale = {**row, "status": "CAPTURED", "observed_at": OLD}
        precise = {**row, "protocol": "TCP", "status": "CONNECTED",
                   "observed_at": "2026-11-29T09:14:59.000000001Z"}
        v27 = self.save("v27.json", {"schema": "mist-v27-result/v1", "ip": TARGET, "family": "IPv4",
                                    "checks": [row, row, stale, precise]})
        result = self.result("--v27", v27)["availability"]
        self.assertEqual(result["status"], "RECORDED")
        self.assertEqual(len(result["checks"]), 3)
        sent, captured, connected = result["checks"]
        self.assertEqual((sent["observed_at"], sent["age_seconds"], sent["fresh"]),
                         ("2026-11-29T09:10:35Z", 265, True))
        self.assertIn("неизвестно", sent["meaning"])
        self.assertFalse(captured["fresh"])
        self.assertIn("привязка", captured["meaning"])
        self.assertEqual(connected["age_seconds"], 0)
        human = self.cli("--v27", v27).stdout
        self.assertIn("давность 0 дн. 00:04:25", human)
        self.assertIn("старше окна", human)

    def test_v27_stale_or_wrong_family(self):
        raw = {"schema": "mist-v27-result/v1", "ip": TARGET, "family": "IPv4", "checks": [
            {"protocol": "TCP", "port": 443, "status": "FAILED", "vantage": "TEST", "observed_at": OLD},
        ]}
        stale = self.save("stale-v27.json", raw)
        ipv6 = self.save("other-v27.json", {**raw, "ip": "2001:db8::1", "family": "IPv6"})
        self.assertEqual(self.result("--v27", stale)["availability"]["status"], "STALE")
        self.assertEqual(self.result("--v27", ipv6)["availability"]["status"], "NOT_RUN")

    def test_iso_dates_with_short_fractions_and_compact_offsets(self):
        row = dict(exit_row("192.0.2.10", "2026-11-29T11:04:30.1+0300"))
        snapshot = self.snapshot([row])
        result = self.result("--snapshot", snapshot)
        self.assertEqual(result["own"]["vpn_exit"][0]["observed_at"],
                         "2026-11-29T08:04:30.100000Z")

    def test_bad_input_exits_cleanly(self):
        broken = self.snapshot({})
        v27 = self.save("broken-v27.json", {"schema": "mist-v27-result/v1", "ip": TARGET, "family": "IPv4",
                                          "checks": [{"protocol": "TCP", "port": True, "status": "CONNECTED",
                                                      "vantage": "TEST", "observed_at": RECENT}]})
        for run in (self.cli(target="192.0.2.999"), self.cli("--neighbors", "198.51.100.0/24"),
                    self.cli("--snapshot", broken), self.cli("--v27", v27)):
            self.assertEqual(run.returncode, 2)
            self.assertNotIn("Traceback", run.stderr)


if __name__ == "__main__":
    unittest.main()
