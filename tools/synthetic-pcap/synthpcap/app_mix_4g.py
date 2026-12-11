"""0.7.8 — `4g-app-mix` : les 18 flux de `n6-app-mix`, portés en G-PDU sur
S1-U, après un attach LTE (S1-MME et S11) — cœur OIRAN-POLARIS #14
7617382611 (Ordre 11, flux utilisateur LTE de l'Analyzer 2.67.2).

Par UE : attach réussi sur eNB-1 (`gaps._lte_attach` : Create Session avec la
F-TEID S1-U du SGW-U, Initial Context Setup Response et Modify Bearer Request
avec celle de l'eNB), puis un flux par cas de classification. Montant :
eNB -> SGW-U, TEID du SGW-U ; descendant : SGW-U -> eNB, TEID de l'eNB. Le
paquet IP interne est celui de `n6-app-mix` (mêmes noms `synth.`, mêmes
ports). Fichiers `S1-MME.pcap`, `S11.pcap`, `S1-U.pcap`.

Le manifeste `expected.classification.flows[]` donne, par flux, la catégorie,
la méthode et les octets visés (comme `n6-app-mix`, `target_2_67_0`) ;
`expected.lte_flows` = UE × 18."""
from .app_mix import DNS_RESOLVED_IP, FLOWS, FLOW_SPACING_MS, SERVER_IP_BASE, _Flow, _run
from .gaps import _lte_attach, _s1_setup
from .scenarios import LTE_CREATE_SESSION_MS, UE_SPACING_MS, Trace


def lte_app_mix(seed: int, ues: int) -> tuple:
    trace = Trace(seed)
    _s1_setup(trace, 1)
    seq = [1]
    per_flow = {}
    for i in range(ues):
        t = 100 + i * UE_SPACING_MS * 40
        ctx = _lte_attach(trace, i, t, seq)
        ue = ctx['ue']
        t += 500

        def send(at, uplink, category, inner, ctx=ctx):
            trace.s1u_user_plane(at, ctx, uplink, category, inner)

        for k, spec in enumerate(FLOWS):
            name, l4, port = spec[0], spec[1], spec[2]
            server_ip = DNS_RESOLVED_IP if name == 'dns_resolved_no_sni' else f'203.0.113.{SERVER_IP_BASE + k}'
            flow = _Flow(trace, ue, l4, 40_000 + 100 * ue['index'] + k, port, server_ip, send=send)
            _run(flow, name, t + k * FLOW_SPACING_MS, ue['index'])
            entry = per_flow.setdefault(name, {'flows': 0, 'ul_bytes': 0, 'dl_bytes': 0, 'active_ms': 0})
            entry['flows'] += 1
            entry['ul_bytes'] += flow.ul_bytes
            entry['dl_bytes'] += flow.dl_bytes
            entry['active_ms'] += flow.last - flow.first
    flows = [{'flow': name, 'l4': l4, 'server_port': port,
              'target_2_67_0': {'category': target, 'method': method}, **per_flow[name]}
             for name, l4, port, _current, _category, _source, _traffic, target, method, _line in FLOWS]
    expected = {
        'ue_count': ues,
        # Une session LTE par UE (un contexte eNB/MME par attach).
        'analyzer_sessions': ues,
        'lte_flows': ues * len(FLOWS),
        'procedures': {'attach': ues},
        'results': {'success': ues, 'failure': 0},
        'causes': [],
        'setup_ms': {'attach_setup_ms': 50, 'create_session_ms': LTE_CREATE_SESSION_MS},
        'handover_count': {'n2': 0, 'xn': 0},
        'classification': {
            'table': 'OIRAN/oiran-decode/src/n6_traffic.rs APP_TABLE, APP_CATEGORY_TABLE_VERSION 2',
            'flows': flows,
            'notes': ['same inner packets as n6-app-mix, carried in LTE G-PDUs (no PDU Session Container) on S1-U',
                      'technology LTE: every flow belongs to the LTE session of its UE, joined by the S1-U TEID'],
        },
    }
    return trace, expected
