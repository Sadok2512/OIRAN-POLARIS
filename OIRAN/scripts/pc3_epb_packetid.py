#!/usr/bin/env python3
"""P-C3 (ordre #10 7324806286) : tshark et l'option pcapng `epb_packetid`.

    pc3_epb_packetid.py write DIR          # DIR existe et est vide
    pc3_epb_packetid.py check DIR [TSHARK]

Fichiers synthétiques, linktype 147 (USER0), charges fixes non IP : aucune
adresse, aucune clé. Chaque paquet a une longueur unique, qui dit quel bloc
tshark a lu. `check` n'affiche que : code tshark, nombre de trames,
`frame.number` contre l'ordre des blocs paquets, ordre des horodatages.
"""
import os
import struct
import subprocess
import sys

LINKTYPE_USER0 = 147
BASE_US = 1_700_000_000_000_000
# Rang de chaque paquet par horodatage : non croissant dans le fichier.
TIME_ORDER = [3, 1, 2, 5, 4]
PACKET_IDS = [10, 11, 12, 13, 14]
BASE_LENGTH = 16


def option(code, value):
    return struct.pack("<HH", code, len(value)) + value + bytes(-len(value) % 4)


def block(kind, body):
    total = len(body) + 12
    return struct.pack("<II", kind, total) + body + struct.pack("<I", total)


def section():
    return block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))


def interface():
    return block(1, struct.pack("<HHI", LINKTYPE_USER0, 0, 128))


def packet(position, packet_id, interface_id):
    payload = (b"x2b2c-%04d" % (position + 1)).ljust(BASE_LENGTH + position, b".")
    stamp = BASE_US + TIME_ORDER[position] * 1_000_000
    body = struct.pack(
        "<IIIII",
        interface_id,
        stamp >> 32,
        stamp & 0xFFFFFFFF,
        len(payload),
        len(payload),
    )
    body += payload + bytes(-len(payload) % 4)
    # epb_packetid = option 5, 8 octets ; puis opt_endofopt.
    body += option(5, struct.pack("<Q", packet_id)) + struct.pack("<HH", 0, 0)
    return block(6, body)


def empty_name_resolution():
    # Seul enregistrement : nrb_record_end. Aucun nom, aucune adresse.
    return block(4, struct.pack("<HH", 0, 0))


def interface_statistics():
    return block(5, struct.pack("<III", 0, BASE_US >> 32, BASE_US & 0xFFFFFFFF))


def custom():
    # Bloc personnalisé, PEN 32473 (réservé à la documentation).
    return block(0x00000BAD, struct.pack("<I", 32473) + b"x2b2c-cb")


def contents():
    def packets(ids, interfaces=(0, 0, 0, 0, 0)):
        return [packet(i, ids[i], interfaces[i]) for i in range(5)]

    one = section() + interface()
    two = one + interface()
    mixed = packets(PACKET_IDS, (0, 1, 0, 1, 1))
    plain = packets(PACKET_IDS)
    return {
        "ids": one + b"".join(plain),
        "duplicate": one + b"".join(packets([10, 11, 11, 13, 14])),
        "two-interfaces": two
        + mixed[0]
        + empty_name_resolution()
        + mixed[1]
        + interface_statistics()
        + b"".join(mixed[2:]),
        "custom-block": one + plain[0] + custom() + b"".join(plain[1:]),
    }


def write(directory):
    if os.listdir(directory):
        sys.exit("répertoire non vide")
    for name, data in contents().items():
        path = os.path.join(directory, name + ".pcapng")
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "wb") as out:
            out.write(data)


def read(tshark, directory, path, rank=None):
    command = [tshark, "-n", "-r", path]
    if rank is not None:
        command += ["-Y", "frame.number == %d" % rank]
    command += ["-T", "fields", "-E", "separator=,"]
    for field in ("frame.number", "frame.len", "frame.time_epoch"):
        command += ["-e", field]
    # Environnement réduit : aucune préférence d'utilisateur.
    environment = {"PATH": "/usr/bin:/bin", "HOME": directory, "LC_ALL": "C"}
    done = subprocess.run(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env=environment,
        timeout=60,
        check=False,
    )
    rows = [line.split(",") for line in done.stdout.decode("ascii").splitlines()]
    return done.returncode, rows


def check(directory, tshark):
    lengths = [BASE_LENGTH + i for i in range(5)]
    passed = True
    for name in contents():
        path = os.path.join(directory, name + ".pcapng")
        code, rows = read(tshark, directory, path)
        # Le fichier entier, puis chaque rang demandé seul, comme l'API.
        follows = [row[:2] for row in rows] == [
            [str(i + 1), str(length)] for i, length in enumerate(lengths)
        ]
        for i, length in enumerate(lengths):
            alone, found = read(tshark, directory, path, i + 1)
            expected = [[str(i + 1), str(length)]]
            follows &= alone == 0 and [row[:2] for row in found] == expected
        stamps = [row[2] for row in rows]
        order = [sorted(stamps).index(stamp) + 1 for stamp in stamps]
        print(
            "%s code=%d trames=%d suit_les_blocs=%s ordre_horodatages=%s"
            % (name, code, len(rows), str(follows).lower(), order)
        )
        # Le bloc personnalisé est un relevé, pas un critère.
        if name != "custom-block":
            passed &= code == 0 and follows and order == TIME_ORDER
    print("P-C3=%s" % ("PASS" if passed else "FAIL"))
    return 0 if passed else 1


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "write":
        write(sys.argv[2])
    elif len(sys.argv) in (3, 4) and sys.argv[1] == "check":
        sys.exit(check(sys.argv[2], (sys.argv + ["/usr/bin/tshark"])[3]))
    else:
        sys.exit(__doc__)
