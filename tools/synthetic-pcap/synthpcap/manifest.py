"""Manifeste d'attendus `<scénario>.expected.json`
(schéma `urn:oiran:synthetic-scenario-manifest:1.0.0`, fichier
`schema/synthetic-scenario-manifest.schema.json`). Calculé par le même
script que le pcap, depuis le journal de ce qui a été écrit."""
import hashlib

from .scenarios import BASE_EPOCH_US

GENERATOR_VERSION = '0.1.1'
SCHEMA_ID = 'urn:oiran:synthetic-scenario-manifest:1.0.0'


def _iso(us: int) -> str:
    import datetime
    dt = datetime.datetime.fromtimestamp(us / 1_000_000, tz=datetime.timezone.utc)
    return dt.strftime('%Y-%m-%dT%H:%M:%S.') + f'{us % 1_000_000:06d}Z'


def _rate(ok: int, total: int):
    return None if total == 0 else round(ok / total, 6)


def build(scenario_id: str, seed: int, pcap_name: str, pcap: bytes, trace, expected: dict) -> dict:
    frames = sorted(trace.pcap.frames)
    procedures = expected['procedures']
    ues = expected['ue_count']
    kpi = {
        'registration_success_rate': _rate(procedures.get('registration', 0), ues),
        'pdu_session_success_rate': _rate(procedures.get('pdu_session_establishment', 0), ues),
        'service_request_success_rate': _rate(procedures.get('service_request', 0),
                                              procedures.get('service_request', 0)),
        'handover_success_rate': _rate(expected['handover_count']['n2'] + expected['handover_count']['xn'],
                                       expected['handover_count']['n2'] + expected['handover_count']['xn']),
        'mean_registration_setup_ms': expected['setup_ms']['registration_setup_ms'],
        'mean_pdu_setup_ms': expected['setup_ms']['pdu_setup_ms'],
    }
    return {
        '$schema': SCHEMA_ID,
        'schema_version': '1.0.0',
        'synthetic': True,
        'dataset_prefix': 'SYNTH-',
        'scenario_id': scenario_id,
        'seed': seed,
        'generator_version': GENERATOR_VERSION,
        'technology': '5G_SA',
        'identities': {'plmn': '001/01', 'imsi_prefix': '00101', 'ip_ranges': [
            '192.0.2.0/24', '198.51.100.0/24', '203.0.113.0/24'], 'imei_present': False,
            'nas_security': 'none (security header 0, null integrity)'},
        'files': [{
            'path': pcap_name,
            'sha256': hashlib.sha256(pcap).hexdigest(),
            'size_bytes': len(pcap),
            'packet_count': len(frames),
            'interfaces': ['N2'],
            'first_timestamp_utc': _iso(frames[0][0]),
            'last_timestamp_utc': _iso(frames[-1][0]),
        }],
        'expected': dict(expected, **{
            'sessions': ues,
            'ngap_messages': dict(sorted(trace.ngap.items())),
            'nas_messages': dict(sorted(trace.nas.items())),
        }),
        'kpi': kpi,
        'base_epoch_utc': _iso(BASE_EPOCH_US),
    }
