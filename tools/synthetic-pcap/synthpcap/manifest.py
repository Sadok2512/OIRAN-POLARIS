"""Manifeste d'attendus `<scénario>.expected.json`
(schéma `urn:oiran:synthetic-scenario-manifest:1.0.0`, fichier
`schema/synthetic-scenario-manifest.schema.json`). Calculé par le même
script que le pcap, depuis le journal de ce qui a été écrit."""
import hashlib

from .scenarios import BASE_EPOCH_US

GENERATOR_VERSION = '0.9.2'
SCHEMA_ID = 'urn:oiran:synthetic-scenario-manifest:1.0.0'


def _iso(us: int) -> str:
    import datetime
    dt = datetime.datetime.fromtimestamp(us / 1_000_000, tz=datetime.timezone.utc)
    return dt.strftime('%Y-%m-%dT%H:%M:%S.') + f'{us % 1_000_000:06d}Z'


def _rate(ok: int, total: int):
    return None if total == 0 else round(ok / total, 6)


def build(scenario_id: str, seed: int, files: dict, trace, expected: dict) -> dict:
    """`files` : interface -> (nom de fichier, octets du pcap)."""
    procedures = expected['procedures']
    ues = expected['ue_count']
    n6_ul = sum(v['ul_bytes'] for v in trace.n6.values())
    n6_dl = sum(v['dl_bytes'] for v in trace.n6.values())
    kpi = {
        'registration_success_rate': _rate(procedures.get('registration', 0), ues),
        'pdu_session_success_rate': _rate(procedures.get('pdu_session_establishment', 0), ues),
        'service_request_success_rate': _rate(procedures.get('service_request', 0),
                                              procedures.get('service_request', 0)),
        'handover_success_rate': _rate(sum(expected['handover_count'].values()),
                                       sum(expected['handover_count'].values())),
        'mean_registration_setup_ms': expected['setup_ms'].get('registration_setup_ms'),
        'mean_pdu_setup_ms': expected['setup_ms'].get('pdu_setup_ms'),
        'n6_ul_bytes': n6_ul,
        'n6_dl_bytes': n6_dl,
    }
    return {
        '$schema': SCHEMA_ID,
        'schema_version': '1.0.0',
        'synthetic': True,
        'dataset_prefix': 'SYNTH-',
        'scenario_id': scenario_id,
        'seed': seed,
        'generator_version': GENERATOR_VERSION,
        'technology': ('IMS' if trace.interfaces == {'IMS'}
                       else 'LTE' if trace.interfaces <= {'S1-MME', 'S11', 'S1-U'} else '5G_SA'),
        'identities': {'plmn': '001/01', 'imsi_prefix': '00101', 'ip_ranges': [
            '192.0.2.0/24', '198.51.100.0/24', '203.0.113.0/24'], 'imei_present': False,
            # 0.8.0 — le banc NAS (`5g-nas-ciphered-bench`) dit sa protection.
            'nas_security': getattr(trace, 'nas_security', 'none (security header 0, null integrity)'),
            # 0.9.0 — le banc IPsec (`ipsec-esp-bench`) dit la sienne.
            **({'ipsec': trace.ipsec} if getattr(trace, 'ipsec', None) else {})},
        'files': [{
            'path': name,
            'sha256': hashlib.sha256(pcap).hexdigest(),
            'size_bytes': len(pcap),
            'packet_count': len(trace.writers[interface].frames),
            # 0.9.0 — le plan du fichier : `N2-esp-gcm.pcap` porte du N2.
            'interfaces': [getattr(trace, 'plane_of', {}).get(interface, interface)],
            'first_timestamp_utc': _iso(min(trace.writers[interface].frames)[0]),
            'last_timestamp_utc': _iso(max(trace.writers[interface].frames)[0]),
        } for interface, (name, pcap) in sorted(files.items())],
        'expected': dict(expected, **{
            # 0.6.0 — `sessions` (= nombre d'UE) est retiré : il ne correspond pas au
            # découpage de l'Analyzer. `analyzer_sessions` suit sa règle (ou None).
            'procedure_groups': {group: sorted(messages) for group, messages in sorted(trace.groups.items())},
            'ngap_messages': dict(sorted(trace.ngap.items())),
            'nas_messages': dict(sorted(trace.nas.items())),
            'gtpu_packets': trace.gtpu_packets,
            'n6': {category: dict(values) for category, values in sorted(trace.n6.items())},
            'sip_messages': dict(sorted(trace.sip.items())),
            's1ap_messages': dict(sorted(trace.s1ap.items())),
            'gtpv2_messages': dict(sorted(trace.gtpv2.items())),
            'pfcp_messages': dict(sorted(trace.pfcp.items())),
        }, **({'sbi_messages': dict(sorted(trace.sbi.items()))} if getattr(trace, 'sbi', None) else {})),
        'kpi': kpi,
        'base_epoch_utc': _iso(BASE_EPOCH_US),
    }
