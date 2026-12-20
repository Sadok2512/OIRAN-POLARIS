"""Run only on the isolated CI checkout. Require named test failures, never build failures."""
import os
from pathlib import Path
import subprocess
import tempfile

if os.environ.get("GITHUB_ACTIONS") != "true":
    raise SystemExit("use the disposable CI checkout")
source = Path("live-probe/src/lib.rs")
original = source.read_text()
test = "unpaired_epoch_provenance_x4c"
command = ["cargo", "test", "--locked", "-p", "live-probe", "-j", "2", test]
mutants = [
    ("omit explicit source", "if inject {", "if false {"),
    ("copy without source", "if inject {", "if true {"),
    ("pair without declaration", 'x4c3d_bench("x4c-unpaired-source", false)', 'x4c3d_bench("x4c-unpaired-source", true)'),
    ("local N3 input", "x4c3d_first_cycle(&bench, false)", "x4c3d_first_cycle(&bench, true)"),
    ("wrong packet", "input.packets[index].data", "input.packets[index + 1].data"),
]


def run(expected):
    with tempfile.TemporaryFile() as log:
        proc = subprocess.run(command, stdout=log, stderr=subprocess.STDOUT)
        log.seek(0)
        lines = log.read().decode(errors="replace").splitlines()
        assert proc.returncode == (101 if expected == "FAILED" else 0)
        assert any(line.startswith("test ") and line.endswith(test + " ... " + expected) for line in lines)


run("ok")
start = original.index("fn " + test + "()")
end = original.index("    /// X4c-3d-2 (F1)", start)
try:
    for label, old, new in mutants:
        block = original[start:end]
        assert block.count(old) == 1
        source.write_text(original[:start] + block.replace(old, new) + original[end:])
        run("FAILED")
        print(label, "RED")
finally:
    source.write_text(original)
run("ok")
