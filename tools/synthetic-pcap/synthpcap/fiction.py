"""Identités et adresses FICTIVES uniquement (ordre cœur OIRAN-POLARIS #14
7556109550) : PLMN de test 001/01, IMSI « 00101 » + 10 chiffres, IPv4 dans
les seules plages de documentation RFC 5737, aucun IMEI, aucune clé.
"""
import ipaddress
import random
import re

TEST_PLMN_MCC = '001'
TEST_PLMN_MNC = '01'
TEST_PLMN_BYTES = b'\x00\xf1\x10'  # 001/01 encodé TS 24.008 §10.5.1.13
IMSI_PREFIX = TEST_PLMN_MCC + TEST_PLMN_MNC

DOC_NETWORKS = [ipaddress.ip_network(n) for n in ('192.0.2.0/24', '198.51.100.0/24', '203.0.113.0/24')]

# Plan d'adressage : nœuds de contrôle en TEST-NET-1, plan usager N3 en
# TEST-NET-2, adresses UE et serveurs N6 en TEST-NET-3.
AMF_IP = '192.0.2.10'
GNB_IPS = ['192.0.2.21', '192.0.2.22']
UPF_N3_IP = '198.51.100.30'
GNB_N3_IPS = ['198.51.100.21', '198.51.100.22']
N6_SERVER_IP = '203.0.113.200'
PCSCF_IP = '192.0.2.50'
# LTE : S1-MME et S11 en TEST-NET-1, S1-U en TEST-NET-2.
MME_IP = '192.0.2.30'
ENB_IPS = ['192.0.2.31', '192.0.2.32', '192.0.2.33']
SGW_C_IP = '192.0.2.40'
ENB_S1U_IPS = ['198.51.100.31', '198.51.100.32', '198.51.100.33']
SGW_U_IP = '198.51.100.40'
# 0.7.4 — N4 (PFCP) en TEST-NET-1.
SMF_N4_IP = '192.0.2.60'
UPF_N4_IP = '192.0.2.61'


def is_documentation_ip(address: str) -> bool:
    ip = ipaddress.ip_address(address)
    return any(ip in net for net in DOC_NETWORKS)


class Fiction:
    """Générateur déterministe d'identités fictives (graine imposée)."""

    def __init__(self, seed: int):
        self.rng = random.Random(seed)
        self.used_msin = set()

    def imsi(self) -> str:
        while True:
            msin = ''.join(str(self.rng.randrange(10)) for _ in range(10))
            if msin not in self.used_msin:
                self.used_msin.add(msin)
                return IMSI_PREFIX + msin

    def ue_ip(self, index: int) -> str:
        # 203.0.113.1 … 203.0.113.199 ; .200 est le serveur N6.
        if not 0 <= index < 199:
            raise ValueError('at most 199 UEs per scenario')
        return f'203.0.113.{index + 1}'

    def teid(self) -> int:
        return self.rng.randrange(0x00010000, 0x7FFFFFFF)

    def hex_token(self, nbytes: int) -> str:
        """Jeton hexadécimal (nonce, branche, Call-ID). Retiré tant qu'il
        contient 10 chiffres consécutifs ou plus : une telle suite ressemble à
        une identité, et le contrôle refuse toute suite de 14 chiffres qui
        n'est pas un IMSI `00101`."""
        while True:
            token = ''.join(f'{self.rng.randrange(256):02x}' for _ in range(nbytes))
            if not re.search(r'\d{10,}', token):
                return token

    def tmsi(self) -> int:
        return self.rng.randrange(0x01000000, 0xFFFFFFFE)
