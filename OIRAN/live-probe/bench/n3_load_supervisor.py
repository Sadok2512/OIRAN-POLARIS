#!/usr/bin/env python3
"""Trafic de test N3 (plan 7328677166, ordre #13 7329210550) : superviseur.

Un palier par lancement, dans un espace réseau, de montage et de processus
privé et sans nom, sous une portée systemd bornée. Surveille le lab toutes les
deux secondes et arrête au premier écart. N'écrit rien sur disque : tout est
imprimé. Les époques, si demandées, vont dans un tmpfs privé qui disparaît.

  n3_load_supervisor.py baseline <secondes>
  n3_load_supervisor.py run --gen F --gen-sha H --bench F --bench-sha H
      --mbps N --seconds N --payload N --psi-io X --psi-memory X
      --cycle-ms N --cpus 8,9 [--epochs]

`--cycle-ms` et les pressions viennent de `baseline`, jamais du gate de pose,
qui mesure la publication seule. Les binaires ne doivent pas être sous /mnt,
masqué par le tmpfs dans l'espace privé.

Codes : 0 palier mené, 1 refus ou erreur, 2 arrêt, 3 perte au-delà de 1 %.
"""
import argparse
import hashlib
import json
import os
import signal
import subprocess
import sys
import time

UNIT = "oiran-n3-load-bench"
HEALTH = "http://localhost:49152/api/v1/health"
SERVICE = "oiran-api"
DUMPCAPS = 13
MIN_FREE = 22_000_000_000
MIN_MEMORY_KIB = 4 * 1024 * 1024
CYCLE_MARGIN = 0.20
MAX_LOSS = 0.01
PERIOD = 2.0
CYCLE_PERIOD = 30.0
TMPFS = "/mnt"


class Refused(Exception):
    """Relevé impossible : jamais lu comme une absence d'écart."""


def command(*words, timeout=10):
    done = subprocess.run(words, capture_output=True, text=True, timeout=timeout)
    if done.returncode != 0:
        raise Refused(f"{words[0]} : code {done.returncode}")
    return done.stdout.strip()


def number(text):
    if not text.isascii() or not text.isdigit():
        raise Refused("nombre attendu")
    return int(text)


def pressure(kind):
    with open(f"/proc/pressure/{kind}", encoding="ascii") as file:
        for line in file:
            if line.startswith("full "):
                return float(line.split("avg10=")[1].split()[0])
    raise Refused(f"pression {kind}")


def memory_kib():
    with open("/proc/meminfo", encoding="ascii") as file:
        for line in file:
            if line.startswith("MemAvailable:"):
                return int(line.split()[1])
    raise Refused("MemAvailable")


def free_bytes():
    stats = os.statvfs("/")
    return stats.f_bavail * stats.f_frsize


def executable():
    pid = number(command("systemctl", "show", SERVICE, "-p", "MainPID", "--value"))
    if pid == 0:
        raise Refused("service sans processus")
    return os.readlink(f"/proc/{pid}/exe")


def capturing():
    body = json.loads(command("curl", "-fsS", "--max-time", "5", HEALTH))
    return body["data"]["continuous_import"]["state"]


def links():
    return hashlib.sha256(command("ip", "-o", "link").encode()).hexdigest()


def journal(*position):
    """(fin, durée en ms) des publications du jeu local, et curseur atteint."""
    lines = command(
        "journalctl", "-u", SERVICE, *position,
        "-o", "json", "--no-pager", "-q", timeout=10,
    )
    found, cursor = [], None
    for line in lines.splitlines():
        entry = json.loads(line)
        cursor = entry["__CURSOR"]
        message = entry.get("MESSAGE")
        if not isinstance(message, str) or '"CONTINUOUS_CYCLE"' not in message:
            continue
        cycle = json.loads(message)
        if (
            cycle.get("phase") == "end"
            and cycle.get("capture_id") == "continuous-lab-import"
            and cycle.get("publication_completed") is True
        ):
            ended = int(entry["__REALTIME_TIMESTAMP"]) / 1e6
            found.append((ended, cycle["duration_ms"]))
    return found, cursor


class Cycles:
    """Cycles finis depuis `since` ; chaque lecture reprend où la précédente
    s'est arrêtée."""

    def __init__(self, since):
        self.position = ("--since", f"@{int(since)}")
        self.found = []

    def read(self):
        new, cursor = journal(*self.position)
        if cursor:
            self.position = ("--after-cursor", cursor)
        self.found += new
        return self.found


def observe():
    return {
        "state": capturing(),
        "dumpcap": number(command("pgrep", "-cx", "dumpcap")),
        "executable": executable(),
        "memory_kib": memory_kib(),
        "free_bytes": free_bytes(),
        "psi_io": pressure("io"),
        "psi_memory": pressure("memory"),
    }


def gap(seen, limits):
    """Premier écart d'un relevé, ou None."""
    if seen["state"] != "CAPTURING":
        return "CAPTURING perdu"
    if seen["dumpcap"] != DUMPCAPS:
        return f"dumpcap {seen['dumpcap']}"
    if seen["executable"] != limits["executable"]:
        return "exécutable du service changé"
    if seen["memory_kib"] < MIN_MEMORY_KIB:
        return "mémoire disponible sous 4 Gio"
    if seen["free_bytes"] < MIN_FREE:
        return "moins de 22 Go libres"
    for kind in ("io", "memory"):
        if seen[f"psi_{kind}"] > limits[f"psi_{kind}"]:
            return f"pression {kind} au-delà de la base"
    return None


def cycle_gap(found, started, cycle_ms):
    """Écart d'un cycle commencé pendant le palier, ou None, et leur nombre."""
    inside = [ms for ended, ms in found if ended - ms / 1000 >= started]
    for ms in inside:
        if abs(ms - cycle_ms) > CYCLE_MARGIN * cycle_ms:
            return f"cycle local {ms} ms, base {cycle_ms}", len(inside)
    return None, len(inside)


def losses(gen, bench):
    """Parts perdues : noyau, et émis moins reçus. Aucun paquet émis : refus."""
    sent = gen["sent_packets"]
    if sent == 0:
        raise Refused("aucun paquet émis")
    received = bench["packets"] - bench["foreign"]
    return bench["kernel_drops"] / sent, max(0, sent - received) / sent


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as file:
        for block in iter(lambda: file.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def unit_absent():
    state = command("systemctl", "show", f"{UNIT}.scope", "-p", "ActiveState", "--value")
    return state in ("inactive", "failed")


def stop(process):
    """Processus d'abord (`--kill-child` emporte l'espace), puis la portée ; une
    portée qui tarde n'empêche rien, sa présence est contrôlée après."""
    if process.poll() is None:
        process.kill()
    try:
        command("systemctl", "stop", f"{UNIT}.scope", timeout=30)
    except (Refused, OSError, subprocess.SubprocessError):
        pass
    process.wait(timeout=10)


def watch(process, limits, started, cycle_ms, reader):
    """Motif d'arrêt, ou None si le palier va à son terme."""
    next_cycles = 0.0
    while process.poll() is None:
        try:
            reason = gap(observe(), limits)
            if reason is None and time.monotonic() >= next_cycles:
                reason, _ = cycle_gap(reader.read(), started, cycle_ms)
                next_cycles = time.monotonic() + CYCLE_PERIOD
        except (Refused, OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
            reason = f"relevé impossible : {error}"
        if reason:
            return reason
        if time.time() > limits["deadline"]:
            return "durée dépassée"
        try:
            process.wait(timeout=PERIOD)
        except subprocess.TimeoutExpired:
            pass
    return None


def baseline(seconds):
    end = time.time() + seconds
    peaks = {"io": 0.0, "memory": 0.0}
    while time.time() < end:
        for kind in peaks:
            peaks[kind] = max(peaks[kind], pressure(kind))
        time.sleep(PERIOD)
    recent = [ms for _, ms in Cycles(time.time() - 4 * 3600).read()][-3:]
    print(json.dumps({"psi": peaks, "last_cycles_ms": recent}))
    return 0


def run(options):
    for path, wanted in ((options.gen, options.gen_sha), (options.bench, options.bench_sha)):
        if sha256(path) != wanted:
            raise Refused(f"empreinte de {os.path.basename(path)}")
    if not unit_absent():
        raise Refused("portée déjà présente")
    limits = {
        "executable": executable(),
        "psi_io": options.psi_io,
        "psi_memory": options.psi_memory,
        "deadline": time.time() + options.seconds + 60,
    }
    before = links()
    reason = gap(observe(), limits)
    if reason:
        raise Refused(f"avant : {reason}")
    inside = [
        sys.executable, "-I", os.path.abspath(__file__), "inside",
        "--outer-net", os.readlink("/proc/self/ns/net"),
        "--gen", os.path.abspath(options.gen), "--bench", os.path.abspath(options.bench),
        "--mbps", str(options.mbps), "--seconds", str(options.seconds),
        "--payload", str(options.payload),
    ] + (["--epochs"] if options.epochs else [])
    started = time.time()
    reader = Cycles(started)
    process = subprocess.Popen(
        [
            "systemd-run", "--scope", "--quiet", "--collect", f"--unit={UNIT}",
            "-p", "MemoryMax=2G", "-p", "MemorySwapMax=0",
            "-p", "CPUQuota=200%", "-p", "TasksMax=64",
            # Borne du cgroup : tous les fils du banc, pas seulement le premier.
            "-p", f"AllowedCPUs={options.cpus}",
            # Borne un superviseur tué sans avoir pu arrêter.
            "-p", f"RuntimeMaxSec={options.seconds + 120}",
            "taskset", "--cpu-list", options.cpus,
            "nice", "-n", "19",
            "unshare", "--net", "--mount", "--pid", "--fork", "--kill-child",
            "--mount-proc", "--propagation", "private",
        ] + inside,
        stdout=subprocess.PIPE, text=True, stdin=subprocess.DEVNULL,
    )
    try:
        reason = watch(process, limits, started, options.cycle_ms, reader)
        output = "" if reason else process.communicate(timeout=10)[0]
    finally:
        # Quoi qu'il arrive, y compris une interruption.
        stop(process)
    late, judged = cycle_gap(reader.read(), started, options.cycle_ms)
    after = {"links_same": links() == before, "unit_absent": unit_absent()}
    if not all(after.values()):
        reason = reason or "reste après le palier"
    result = {"reason": reason or late, "cycles_judged": judged, "after": after}
    if reason and not output:
        print(json.dumps(result))
        return 2
    if process.returncode != 0:
        raise Refused(f"banc : code {process.returncode}")
    tools = {line["tool"]: line for line in map(json.loads, output.splitlines())}
    gen, bench = tools["n3_load_gen"], tools["n3_load_bench"]
    kernel, missing = losses(gen, bench)
    result.update(gen=gen, bench=bench, loss_kernel=kernel, loss_missing=missing)
    result["cycle_judged"] = judged > 0
    print(json.dumps(result))
    # La mesure est publiée avec son motif : un reste ne l'efface pas.
    if result["reason"]:
        return 2
    return 3 if max(kernel, missing) > MAX_LOSS else 0


def inside(options):
    """Premier processus de l'espace privé."""
    if os.getpid() != 1 or os.readlink("/proc/self/ns/net") == options.outer_net:
        raise Refused("espace non privé")
    for scope in ("all", "default"):
        with open(f"/proc/sys/net/ipv6/conf/{scope}/disable_ipv6", "w", encoding="ascii") as file:
            file.write("1")
    command("ip", "link", "add", "g0", "type", "veth", "peer", "name", "r0")
    for link in ("g0", "r0"):
        command("ip", "link", "set", link, "arp", "off", "up")
    target = []
    if options.epochs:
        command("mount", "-t", "tmpfs", "-o", "size=256m,mode=0700,nosuid,nodev,noexec", "tmpfs", TMPFS)
        target = [TMPFS]
    bench = subprocess.Popen([options.bench, str(options.seconds + 3), *target])
    time.sleep(1)
    gen = subprocess.Popen([options.gen, str(options.mbps), str(options.seconds), str(options.payload)])
    codes = [gen.wait(), bench.wait()]
    return 0 if codes == [0, 0] else 1


def cpu_list(text):
    """Liste de cœurs, chiffres et virgules seulement (ordre 7329992018 : 8,9)."""
    cpus = text.split(",")
    if not all(cpu.isascii() and cpu.isdigit() for cpu in cpus) or len(cpus) > 4:
        raise argparse.ArgumentTypeError("cœurs : liste courte de numéros")
    return text


def parser():
    root = argparse.ArgumentParser(allow_abbrev=False)
    modes = root.add_subparsers(dest="mode", required=True)
    base = modes.add_parser("baseline")
    base.add_argument("seconds", type=int)
    for mode in ("run", "inside"):
        one = modes.add_parser(mode)
        one.add_argument("--gen", required=True)
        one.add_argument("--bench", required=True)
        for name in ("mbps", "seconds", "payload"):
            one.add_argument(f"--{name}", type=int, required=True)
        one.add_argument("--epochs", action="store_true")
        if mode == "inside":
            one.add_argument("--outer-net", required=True)
            continue
        one.add_argument("--gen-sha", required=True)
        one.add_argument("--bench-sha", required=True)
        one.add_argument("--psi-io", type=float, required=True)
        one.add_argument("--psi-memory", type=float, required=True)
        one.add_argument("--cycle-ms", type=int, required=True)
        one.add_argument("--cpus", type=cpu_list, required=True)
    return root


def main():
    options = parser().parse_args()
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(130))
    try:
        if options.mode == "baseline":
            return baseline(options.seconds)
        return run(options) if options.mode == "run" else inside(options)
    except (Refused, OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        print(json.dumps({"refused": f"{type(error).__name__} : {error}"}))
        return 1


if __name__ == "__main__":
    sys.exit(main())
