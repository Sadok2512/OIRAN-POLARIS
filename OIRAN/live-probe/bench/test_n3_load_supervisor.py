"""Superviseur du trafic de test : décisions, sans root, sans lab, sans réseau.

  python3 -m unittest -v test_n3_load_supervisor
"""
import io
import json
import subprocess
import sys
import types
import unittest
from contextlib import redirect_stdout
from unittest import mock

import n3_load_supervisor as sup

LIMITS = {"executable": "/x", "psi_io": 1.0, "psi_memory": 0.5, "deadline": 1e12}
SOUND = {
    "state": "CAPTURING", "dumpcap": 13, "executable": "/x",
    "memory_kib": 8 * 1024 * 1024, "free_bytes": 50_000_000_000,
    "psi_io": 1.0, "psi_memory": 0.5,
}
GEN = {"tool": "n3_load_gen", "sent_packets": 1_000}
BENCH = {"tool": "n3_load_bench", "packets": 1_000, "foreign": 0, "kernel_drops": 0}


class Decisions(unittest.TestCase):
    def test_gap(self):
        self.assertIsNone(sup.gap(SOUND, LIMITS))
        for key, value in {
            "state": "IDLE", "dumpcap": 12, "executable": "/y", "memory_kib": 1,
            "free_bytes": 1, "psi_io": 1.01, "psi_memory": 0.51,
        }.items():
            self.assertTrue(sup.gap({**SOUND, key: value}, LIMITS), key)

    def test_cycle(self):
        # Commencé avant le palier : non jugé.
        self.assertEqual(sup.cycle_gap([(110, 90_000)], 100, 50_000), (None, 0))
        self.assertEqual(sup.cycle_gap([(200, 59_000)], 100, 50_000), (None, 1))
        for ms in (61_000, 39_000):
            self.assertTrue(sup.cycle_gap([(200, ms)], 100, 50_000)[0])

    def test_losses(self):
        self.assertEqual(sup.losses(GEN, BENCH), (0, 0))
        self.assertEqual(sup.losses(GEN, {**BENCH, "packets": 980})[1], 0.02)
        self.assertEqual(sup.losses(GEN, {**BENCH, "foreign": 20})[1], 0.02)
        with self.assertRaises(sup.Refused):
            sup.losses({**GEN, "sent_packets": 0}, BENCH)

    def test_cpus_are_numbers(self):
        self.assertEqual(sup.cpu_list("8,9"), "8,9")
        for text in ("", "8,", "8-9", "all", "1,2,3,4,5", "8;9"):
            with self.assertRaises(sup.argparse.ArgumentTypeError):
                sup.cpu_list(text)

    def test_numbers_are_numbers(self):
        for text in ("", "-1", "x", "1 2"):
            with self.assertRaises(sup.Refused):
                sup.number(text)

    def test_a_failed_command_is_refused(self):
        with self.assertRaises(sup.Refused):
            sup.command("false")

    def test_cycles(self):
        def line(**fields):
            cycle = {
                "event": "CONTINUOUS_CYCLE", "phase": "end", "duration_ms": 5,
                "capture_id": "continuous-lab-import", "publication_completed": True,
            }
            message = json.dumps({**cycle, **fields}, separators=(",", ":"))
            return entry(message, "c1")

        def entry(message, cursor):
            return json.dumps({
                "MESSAGE": message, "__REALTIME_TIMESTAMP": "2000000", "__CURSOR": cursor})
        lines = [line(), line(phase="begin"), line(capture_id="x"),
                 line(publication_completed=False), entry([1], "c2")]
        asked = []

        def command(*words, **_):
            asked.append(words)
            return "\n".join(lines) if len(asked) == 1 else ""
        with mock.patch.object(sup, "command", command):
            reader = sup.Cycles(0)
            # Le curseur va au dernier message lu, retenu ou non ; une lecture
            # vide ne le perd pas.
            for _ in range(3):
                self.assertEqual(reader.read(), [(2.0, 5)])
        self.assertIn("@0", asked[0])
        for words in asked[1:]:
            self.assertIn("c2", words)
            self.assertNotIn("--since", words)


class Run(unittest.TestCase):
    """`run` en entier, avec un banc factice."""

    def launch(self, script, seen=None, links=("a", "a"), absent=(True, True), sha="h", cycles=(),
               stop=None, first_read=1):
        options = types.SimpleNamespace(
            gen="gen", bench="bench", gen_sha="h", bench_sha="h", mbps=1, seconds=1,
            payload=1, psi_io=1.0, psi_memory=0.5, cycle_ms=50_000, epochs=False,
            cpus="8,9")
        real = subprocess.Popen
        self.process = None

        def popen(words, **kwargs):
            if words[0] == "systemd-run":
                self.words = words
                self.process = real([sys.executable, "-c", script], **kwargs)
                return self.process
            return real(words, **kwargs)
        observed = iter(seen or [])

        def observe():
            value = next(observed, SOUND)
            if isinstance(value, Exception):
                raise value
            return value
        def command(*words, **_):
            self.assertEqual(words[:2], ("systemctl", "stop"))
            if stop:
                raise stop
            return ""
        self.reads = 0

        def journal(*_):
            self.reads += 1
            return list(cycles) if self.reads >= first_read else [], None
        out = io.StringIO()
        with mock.patch.object(sup, "sha256", return_value=sha), \
                mock.patch.object(sup, "unit_absent", side_effect=list(absent)), \
                mock.patch.object(sup, "links", side_effect=list(links)), \
                mock.patch.object(sup, "executable", return_value="/x"), \
                mock.patch.object(sup, "observe", observe), \
                mock.patch.object(sup, "journal", journal), \
                mock.patch.object(sup, "PERIOD", 0.1), \
                mock.patch.object(sup.subprocess, "Popen", popen), \
                mock.patch.object(sup, "command", command), \
                redirect_stdout(out):
            code = sup.run(options)
        return code, json.loads(out.getvalue())

    def lines(self, **bench):
        return f"print({json.dumps(GEN)!r}); print({json.dumps({**BENCH, **bench})!r})"

    def test_a_sound_step(self):
        code, result = self.launch(self.lines())
        self.assertEqual((code, result["reason"], result["cycle_judged"]), (0, None, False))
        for word in ("--kill-child", "--net", "--pid", "--mount", "MemoryMax=2G", "TasksMax=64",
                     "RuntimeMaxSec=121", "AllowedCPUs=8,9"):
            self.assertIn(word, self.words)
        at = self.words.index("taskset")
        self.assertEqual(self.words[at:at + 3], ["taskset", "--cpu-list", "8,9"])
        self.assertLess(at, self.words.index("unshare"))

    def test_a_loss(self):
        self.assertEqual(self.launch(self.lines(packets=900))[0], 3)
        self.assertEqual(self.launch(self.lines(kernel_drops=20))[0], 3)

    def test_a_gap_stops_the_bench(self):
        hang = "import time; time.sleep(60)"
        for bad in ({**SOUND, "dumpcap": 12}, sup.Refused("curl"), subprocess.TimeoutExpired("curl", 1)):
            code, result = self.launch(hang, seen=[SOUND, SOUND, bad])
            self.assertEqual(code, 2)
            self.assertTrue(result["reason"])
            self.assertEqual(self.process.returncode, -9)

    def test_a_stop_that_fails_still_kills_the_bench(self):
        hang = "import time; time.sleep(60)"
        for failure in (subprocess.TimeoutExpired("systemctl", 30), sup.Refused("code 1")):
            code, _ = self.launch(
                hang, seen=[SOUND, {**SOUND, "dumpcap": 12}], stop=failure)
            self.assertEqual(code, 2)
            self.assertEqual(self.process.returncode, -9)

    def test_cycles_are_read_rarely(self):
        # Une seconde de palier, un relevé toutes les 0,1 s : deux lectures.
        self.launch("import time; time.sleep(1); " + self.lines())
        self.assertEqual(self.reads, 2)

    def test_a_cycle_ended_with_the_step_is_judged(self):
        code, result = self.launch(
            self.lines(), cycles=[(4e12, 90_000)], first_read=2)
        self.assertEqual(code, 2)
        self.assertIn("cycle local", result["reason"])
        self.assertEqual(result["gen"], GEN)

    def test_a_slow_cycle_stops_the_bench(self):
        code, _ = self.launch("import time; time.sleep(60)", cycles=[(4e12, 90_000)])
        self.assertEqual(code, 2)

    def test_refusals_start_nothing(self):
        for case in ({"sha": "other"}, {"absent": (False,)}, {"seen": [{**SOUND, "dumpcap": 12}]}):
            with self.assertRaises(sup.Refused):
                self.launch(self.lines(), **case)
            self.assertIsNone(self.process)

    def test_leftovers_are_reported(self):
        code, result = self.launch(self.lines(), links=("a", "b"))
        self.assertEqual(code, 2)
        self.assertEqual(result["gen"], GEN)
        self.assertEqual(result["reason"], "reste après le palier")
        self.assertEqual(self.launch(self.lines(), absent=(True, False))[0], 2)

    def test_a_failed_bench_is_refused(self):
        with self.assertRaises(sup.Refused):
            self.launch(self.lines() + "; raise SystemExit(1)")


if __name__ == "__main__":
    unittest.main()
