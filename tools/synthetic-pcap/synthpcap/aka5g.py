"""0.8.0 (cœur OIRAN-POLARIS #16 r286) — sécurité 5G du banc NAS, sur les
SEULS jeux de test publics de 3GPP.

* Milenage (TS 35.206) avec le jeu de test 1 de TS 35.208 : K, OP/OPc,
  RAND, SQN, AMF publics. Aucune clé du lab, aucune clé tirée au hasard.
* Dérivations 5G (TS 33.501 annexe A) : K_AUSF, RES*, HXRES*, K_SEAF, K_AMF,
  K_NASenc, K_NASint.
* 128-NEA2 (AES-CTR) et 128-NIA2 (AES-CMAC), TS 33.501 annexe D.
* Protection d'un message NAS 5GMM (TS 24.501 §9.1.1, en-têtes 1 à 4).

Les valeurs du jeu de test vivent ici seulement (outil du banc, hors
service) : rien n'est lu d'un fichier, rien n'est écrit en dehors du pcap
généré, où seule la réponse SBI de confirmation porte K_SEAF, comme sur le
réseau réel. Tout est déterministe.
"""
import hashlib
import hmac

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import cmac
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

# TS 35.208 V17 §4.3 « Test Set 1 » (publié par 3GPP).
TEST_SET_1 = {
    'K': bytes.fromhex('465b5ce8b199b49faa5f0a2ee238a6bc'),
    'RAND': bytes.fromhex('23553cbe9637a89d218ae64dae47bf35'),
    'SQN': bytes.fromhex('ff9bb4d0b607'),
    'AMF': bytes.fromhex('b9b9'),
    'OP': bytes.fromhex('cdc202d5123e20f62b6d676ac72cb318'),
    'OPc': bytes.fromhex('cd63cb71954a9f4e48a5994e37a02baf'),
    # Sorties attendues, vérifiées par les gardes.
    'f1': bytes.fromhex('4a9ffac354dfafb3'),
    'f1*': bytes.fromhex('01cfaf9ec4e871e9'),
    'f2': bytes.fromhex('a54211d5e3ba50bf'),
    'f3': bytes.fromhex('b40ba9a3c58b2a05bbf0d987b21bf8cb'),
    'f4': bytes.fromhex('f769bcd751044604127672711c6d3441'),
    'f5': bytes.fromhex('aa689c648370'),
    'f5*': bytes.fromhex('451e8beca43b'),
}

# Nom du réseau de service du PLMN de test 001/01 (TS 24.501 §9.12.1).
SERVING_NETWORK_NAME = b'5G:mnc001.mcc001.3gppnetwork.org'
NEA2 = 2
NIA2 = 2
# NAS connection identifier de l'accès 3GPP tel qu'Open5GS et UERANSIM le
# prennent (l'Analyzer essaie 1 puis 0).
NAS_BEARER = 1


def _aes(key: bytes, block: bytes) -> bytes:
    encryptor = Cipher(algorithms.AES(key), modes.ECB(), backend=default_backend()).encryptor()
    return encryptor.update(block) + encryptor.finalize()


def _xor(left: bytes, right: bytes) -> bytes:
    return bytes(a ^ b for a, b in zip(left, right))


def _rot(value: bytes, bits: int) -> bytes:
    shift = bits // 8
    return value[shift:] + value[:shift]


def _const(last: int) -> bytes:
    return bytes(15) + bytes([last])


def opc_from_op(k: bytes, op: bytes) -> bytes:
    return _xor(_aes(k, op), op)


def milenage(k: bytes, opc: bytes, rand: bytes, sqn: bytes, amf: bytes) -> dict:
    """f1, f1*, f2 (RES), f3 (CK), f4 (IK), f5 (AK), f5* — TS 35.206 §4.1."""
    temp = _aes(k, _xor(rand, opc))
    in1 = sqn + amf + sqn + amf
    out1 = _xor(_aes(k, _xor(_xor(temp, _rot(_xor(in1, opc), 64)), _const(0))), opc)

    def out(rotation: int, constant: int) -> bytes:
        return _xor(_aes(k, _xor(_rot(_xor(temp, opc), rotation), _const(constant))), opc)

    out2, out3, out4, out5 = out(0, 1), out(32, 2), out(64, 4), out(96, 8)
    return {
        'f1': out1[:8], 'f1*': out1[8:], 'f2': out2[8:], 'f5': out2[:6],
        'f3': out3, 'f4': out4, 'f5*': out5[:6],
    }


def kdf(key: bytes, fc: int, *parameters: bytes) -> bytes:
    """KDF générique, TS 33.220 annexe B.2 : HMAC-SHA-256(clé, FC || P0 || L0 …)."""
    data = bytes([fc])
    for parameter in parameters:
        data += parameter + len(parameter).to_bytes(2, 'big')
    return hmac.new(key, data, hashlib.sha256).digest()


def authentication_vector(supi_digits: str, abba: bytes = b'\x00\x00') -> dict:
    """Le vecteur 5G-AKA et les clés du jeu de test 1, pour le SUPI fictif
    `supi_digits` (préfixe 00101)."""
    t = TEST_SET_1
    m = milenage(t['K'], t['OPc'], t['RAND'], t['SQN'], t['AMF'])
    ck_ik = m['f3'] + m['f4']
    sqn_xor_ak = _xor(t['SQN'], m['f5'])
    autn = sqn_xor_ak + t['AMF'] + m['f1']
    res_star = kdf(ck_ik, 0x6B, SERVING_NETWORK_NAME, t['RAND'], m['f2'])[16:]
    hxres_star = hashlib.sha256(t['RAND'] + res_star).digest()[16:]
    k_ausf = kdf(ck_ik, 0x6A, SERVING_NETWORK_NAME, sqn_xor_ak)
    k_seaf = kdf(k_ausf, 0x6C, SERVING_NETWORK_NAME)
    k_amf = kdf(k_seaf, 0x6D, supi_digits.encode(), abba)
    return {
        'rand': t['RAND'], 'autn': autn, 'res_star': res_star, 'hxres_star': hxres_star,
        'k_ausf': k_ausf, 'k_seaf': k_seaf, 'k_amf': k_amf, 'abba': abba,
        'k_nas_enc': kdf(k_amf, 0x69, b'\x01', bytes([NEA2]))[16:],
        'k_nas_int': kdf(k_amf, 0x69, b'\x02', bytes([NIA2]))[16:],
    }


def nea2(key: bytes, count: int, bearer: int, direction: int, data: bytes) -> bytes:
    """128-NEA2 : AES-128 en mode CTR, bloc initial COUNT || BEARER || DIR || 0."""
    iv = count.to_bytes(4, 'big') + bytes([((bearer & 0x1F) << 3) | ((direction & 1) << 2)]) + bytes(11)
    encryptor = Cipher(algorithms.AES(key), modes.CTR(iv), backend=default_backend()).encryptor()
    return encryptor.update(data) + encryptor.finalize()


def nia2(key: bytes, count: int, bearer: int, direction: int, data: bytes) -> bytes:
    """128-NIA2 : AES-CMAC sur COUNT || BEARER || DIR || 0^26 || message, 32 bits."""
    header = count.to_bytes(4, 'big') + bytes([((bearer & 0x1F) << 3) | ((direction & 1) << 2)]) + bytes(3)
    mac = cmac.CMAC(algorithms.AES(key), backend=default_backend())
    mac.update(header + data)
    return mac.finalize()[:4]


class NasSecurity:
    """Contexte NAS 5G d'un UE après le Security Mode Command : NAS COUNT
    montant et descendant (TS 24.501 §4.4.3.1), protection des messages."""

    def __init__(self, vector: dict):
        self.k_enc = vector['k_nas_enc']
        self.k_int = vector['k_nas_int']
        self.count = {0: 0, 1: 0}

    def protect(self, plain: bytes, header: int, downlink: bool) -> bytes:
        """En-tête 1/3 : intégrité seule ; 2/4 : intégrité et chiffrement.
        Rend 7E | en-tête | MAC (4) | SN (1) | message."""
        direction = 1 if downlink else 0
        count = self.count[direction]
        self.count[direction] = count + 1
        body = plain
        if header in (2, 4):
            body = nea2(self.k_enc, count, NAS_BEARER, direction, plain)
        sequenced = bytes([count & 0xFF]) + body
        mac = nia2(self.k_int, count, NAS_BEARER, direction, sequenced)
        return bytes([0x7E, header]) + mac + sequenced
