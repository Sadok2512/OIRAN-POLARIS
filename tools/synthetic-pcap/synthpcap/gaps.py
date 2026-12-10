"""0.7.0 — un scénario par écart du registre des procédures de l'Analyzer
(huit écarts relus par CLAUDE1, OIRAN-POLARIS #14 7566312158 ; ordre du cœur
7583673756 §3 ; lot 2.66.2 de CLAUDE2 pour les écarts 1 à 5 et 8).

Le registre est calculé PAR SESSION (contexte UE, PDU) : chaque écart est
placé dans un contexte qui porte une session (une PDU en 5G, un bearer par
défaut en LTE), sinon il serait invisible.

Chaque manifeste porte, en plus des attendus habituels :
- `gap` : le numéro de l'écart et la règle visée ;
- `ledger` : l'issue JUSTE des tentatives visées (TS 24.501, 24.301,
  29.274, 36.413, 38.413), par libellé du critère Procédure (2.64.0) ;
- `ledger_with_defect` : ce que donne la règle de l'Analyzer `ad5a4e4`
  (`procedure_kpis::build_ledger`), relue ligne à ligne. C'est la preuve
  rouge attendue du lot 2.66.2 : avant le correctif, l'Analyzer doit donner
  `ledger_with_defect` ; après, `ledger`.

Certaines séquences sont rares sur un vrai réseau (un Attach Request dans un
contexte établi, une ICS Response avant un Registration Reject) : elles sont
valides sur le fil et isolent la règle d'appariement testée.
"""
from . import gtpv2 as V2
from . import nas4g as E
from . import nas5g as N
from . import ngap as G
from . import s1ap as A
from .fiction import ENB_S1U_IPS, GNB_N3_IPS, MME_IP, SGW_C_IP, SGW_U_IP, UPF_N3_IP
from .pcapw import PcapWriter
from .scenarios import (DNN, IMS_DNN, LTE_APN, LTE_CREATE_SESSION_MS, LTE_EBI, LTE_QCI, PDU_ACCEPT_MS,
                        PDU_RESPONSE_MS, PSI, REG_ACCEPT_MS, SST, UE_SPACING_MS, Trace, _new_ue, _ng_setup,
                        _register_and_pdu, _release_inactivity)

LTE_UE_SPACING_MS = 10_000


def _ledger(**kinds) -> dict:
    """`label=(succès, échec, en attente)` -> {label: {...}}."""
    return {label.replace('_', '-'): {'success': ok, 'failure': ko, 'pending': wait}
            for label, (ok, ko, wait) in kinds.items()}


# ---------------------------------------------------------------------------
# Outils LTE : S1 Setup et attach réussi (bearer par défaut), qui crée la
# session LTE dans laquelle l'écart est placé.

def _s1_setup(trace: Trace, enbs: int):
    for enb in range(enbs):
        trace.s1(enb * 5, enb, True, 'S1SetupRequest', A.s1_setup_request(enb + 1, f'SYNTH-eNB-{enb + 1}'), stream=0)
        trace.s1(enb * 5 + 3, enb, False, 'S1SetupResponse', A.s1_setup_response(), stream=0)


def _lte_attach(trace: Trace, i: int, t: int, seq: list, mme_id: int = None, enb_id: int = None) -> dict:
    """Attach réussi sur eNB-1 (Create Session `seq[0]`). Rend le contexte.
    0.7.6 — `mme_id` et `enb_id` imposables (par défaut 5000 + i et 100 + i)."""
    ue = _new_ue(trace, i, 0)
    ctx = {'ue': ue, 'mme_id': 5000 + i if mme_id is None else mme_id,
           'enb_id': 100 + i if enb_id is None else enb_id, 'eci': [((enb + 1) << 8) | 1 for enb in range(3)],
           'mme_cp': 0x10000 + i, 'sgw_cp': 0x20000 + i, 'sgw_u': trace.fiction.teid(),
           'enb_u': trace.fiction.teid(), 'guti': E.eps_guti(A.MMEGI, A.MMEC, ue['tmsi'])}
    mme_id, enb_id, eci = ctx['mme_id'], ctx['enb_id'], ctx['eci'][0]
    trace.s1(t, 0, True, 'InitialUEMessage', A.initial_ue_message(enb_id, E.attach_request(ue['imsi'], 1), eci),
             nas=['Attach Request', 'PDN Connectivity Request'])
    trace.s11(t + 10, True, V2.create_session_request(seq[0], ue['imsi'], ctx['mme_cp'], MME_IP, LTE_APN, LTE_EBI,
                                                      LTE_QCI))
    trace.s11(t + 10 + LTE_CREATE_SESSION_MS, False,
              V2.create_session_response(seq[0], ctx['mme_cp'], ctx['sgw_cp'], SGW_C_IP, ue['ue_ip'], LTE_EBI,
                                         ctx['sgw_u'], SGW_U_IP))
    seq[0] += 1
    accept = E.attach_accept(1, E.activate_default_bearer_request(LTE_EBI, 1, LTE_APN, ue['ue_ip'], LTE_QCI),
                             ctx['guti'])
    trace.s1(t + 50, 0, False, 'InitialContextSetupRequest',
             A.initial_context_setup_request(mme_id, enb_id, LTE_EBI, LTE_QCI, SGW_U_IP, ctx['sgw_u'], accept),
             nas=['Attach Accept', 'Activate Default EPS Bearer Context Request'])
    trace.s1(t + 70, 0, True, 'InitialContextSetupResponse',
             A.initial_context_setup_response(mme_id, enb_id, LTE_EBI, ENB_S1U_IPS[0], ctx['enb_u']))
    trace.s1(t + 80, 0, True, 'UplinkNASTransport',
             A.uplink_nas_transport(mme_id, enb_id, E.attach_complete(LTE_EBI), eci),
             nas=['Attach Complete', 'Activate Default EPS Bearer Context Accept'])
    trace.s11(t + 85, True, V2.modify_bearer_request(seq[0], ctx['sgw_cp'], LTE_EBI, ctx['enb_u'], ENB_S1U_IPS[0]))
    trace.s11(t + 95, False, V2.modify_bearer_response(seq[0], ctx['mme_cp'], LTE_EBI))
    seq[0] += 1
    return ctx


def _ul(trace: Trace, ctx: dict, t: int, nas: bytes, names: list, enb: int = 0):
    trace.s1(t, enb, True, 'UplinkNASTransport',
             A.uplink_nas_transport(ctx['mme_id'], ctx['enb_id'], nas, ctx['eci'][enb]), nas=names)


def _dl(trace: Trace, ctx: dict, t: int, nas: bytes, names: list, enb: int = 0):
    trace.s1(t, enb, False, 'DownlinkNASTransport', A.downlink_nas_transport(ctx['mme_id'], ctx['enb_id'], nas),
             nas=names)


def _lte_release(trace: Trace, ctx: dict, t: int, cause: tuple, enb: int = 0):
    trace.s1(t, enb, False, 'UEContextReleaseCommand', A.ue_context_release_command(ctx['mme_id'], ctx['enb_id'], cause))
    trace.s1(t + 5, enb, True, 'UEContextReleaseComplete', A.ue_context_release_complete(ctx['mme_id'], ctx['enb_id']))


def _lte_expected(ues: int, procedures: dict, results: dict, causes: list, gap: dict, ledger: dict,
                  defect: dict, setup_ms=None, handover=None) -> dict:
    return {
        'ue_count': ues,
        # Découpage LTE propre à l'Analyzer (sessions `lte-session-*`) : non prédit.
        'analyzer_sessions': None,
        'procedures': procedures, 'results': results,
        'causes': [c for c in causes if c['count']],
        'setup_ms': dict({'attach_setup_ms': 50, 'create_session_ms': LTE_CREATE_SESSION_MS}, **(setup_ms or {})),
        'handover_count': dict({'n2': 0, 'xn': 0}, **(handover or {})),
        'gap': gap, 'ledger': ledger, 'ledger_with_defect': defect,
    }


# ---------------------------------------------------------------------------
# Écart 1 — ordre de lecture : horodatage contre (capture, numéro de paquet).

def timestamps_inverted(seed: int, ues: int) -> tuple:
    """5G : la Registration Accept (DL NAS Transport) est écrite APRÈS la
    Registration Request dans le pcap, mais avec un horodatage antérieur de
    10 ms. Puis Registration Complete et une PDU (ordre normal)."""
    trace = Trace(seed)
    trace.writers['N2'] = PcapWriter(keep_order=True)
    _ng_setup(trace, 0, 0)
    for i in range(ues):
        ue = _new_ue(trace, i, 0)
        g, amf_id, ran_id, nci = ue['gnb'], ue['amf_id'], ue['ran_id'], ue['nci']
        t = 100 + i * UE_SPACING_MS
        trace.send(t + 40, g, True, 'InitialUEMessage',
                   G.initial_ue_message(ran_id, N.registration_request(ue['imsi']), nci, 'mo-Signalling'),
                   nas=['Registration Request'])
        accept = N.registration_accept(G.AMF_REGION, G.AMF_SET, G.AMF_POINTER, ue['tmsi'])
        trace.send(t + 30, g, False, 'DownlinkNASTransport', G.downlink_nas_transport(amf_id, ran_id, accept),
                   nas=['Registration Accept'])
        trace.send(t + 50, g, True, 'UplinkNASTransport',
                   G.uplink_nas_transport(amf_id, ran_id, N.registration_complete(), nci),
                   nas=['Registration Complete'])
        sm_req = N.pdu_session_establishment_request(PSI, 1)
        trace.send(t + 60, g, True, 'UplinkNASTransport',
                   G.uplink_nas_transport(amf_id, ran_id, N.ul_nas_transport(sm_req, PSI, SST, DNN), nci),
                   nas=['UL NAS Transport', 'PDU Session Establishment Request'])
        sm_acc = N.pdu_session_establishment_accept(PSI, 1, ue['ue_ip'], SST, DNN)
        trace.send(t + 60 + PDU_ACCEPT_MS, g, False, 'PDUSessionResourceSetupRequest',
                   G.pdu_session_resource_setup_request(amf_id, ran_id, PSI, SST, N.dl_nas_transport(sm_acc, PSI),
                                                        UPF_N3_IP, ue['ul_teid']),
                   nas=['DL NAS Transport', 'PDU Session Establishment Accept'])
        trace.send(t + 60 + PDU_ACCEPT_MS + PDU_RESPONSE_MS, g, True, 'PDUSessionResourceSetupResponse',
                   G.pdu_session_resource_setup_response(amf_id, ran_id, PSI, GNB_N3_IPS[g], ue['dl_teid']))
    expected = {
        'ue_count': ues, 'analyzer_sessions': ues,
        'procedures': {'registration': ues, 'pdu_session_establishment': ues},
        'results': {'success': ues, 'failure': 0},
        'causes': [],
        # Request -> Accept vaut -10 ms à l'horloge : aucune durée de
        # Registration attendue (`gap.registration_setup_ms_expected`).
        'setup_ms': {'pdu_setup_ms': PDU_ACCEPT_MS},
        'handover_count': {'n2': 0, 'xn': 0},
        'gap': {'number': 1, 'rule': 'events are read in (capture_id, packet number) order, not by timestamp_ns',
                'clock_inversion_ms': 10, 'registration_setup_ms_expected': None},
        'ledger': _ledger(registration_initial=(ues, 0, 0), pdu_session=(ues, 0, 0)),
        # Trié par horodatage : l'Accept passe avant la Request et ne ferme
        # rien ; la Request ouvre ensuite une tentative qu'aucun message ne
        # ferme (pas d'ICS dans ce flux).
        'ledger_with_defect': _ledger(registration_initial=(0, 0, ues), pdu_session=(ues, 0, 0)),
    }
    return trace, expected


# ---------------------------------------------------------------------------
# Écart 2 — appariement par séquence GTPv2 (réponses croisées).

CS_CROSSED_REQ_GAP_MS = 5
CS_IMS_RESPONSE_MS = 40       # Create Session ims : Request -> Response (acceptée)
CS_UNKNOWN_RESPONSE_MS = 10   # Create Session APN inconnu : Request -> Response (refusée)
CAUSE_ESM_UNKNOWN_APN = 27


def create_session_crossed(seed: int, ues: int) -> tuple:
    """4G : attach réussi (Create Session n° s), puis deux PDN Connectivity
    Request autonomes (APN `ims`, puis APN inconnu). La MME envoie deux Create
    Session (séquences s+2 et s+3) ; la réponse de la seconde (refusée, cause
    78) arrive AVANT celle de la première (acceptée). PDN Connectivity Reject
    (ESM #27) pour l'APN inconnu ; E-RAB Setup (bearer par défaut EBI 6, QCI 5)
    pour `ims`."""
    trace = Trace(seed)
    _s1_setup(trace, 1)
    seq = [1]
    for i in range(ues):
        t = 100 + i * LTE_UE_SPACING_MS
        ctx = _lte_attach(trace, i, t, seq)
        ue = ctx['ue']
        ims_ip = trace.fiction.ue_ip(100 + i)
        sgw_u_ims, enb_u_ims = trace.fiction.teid(), trace.fiction.teid()
        p = t + 1_000
        _ul(trace, ctx, p, E.pdn_connectivity_request(2, IMS_DNN), ['PDN Connectivity Request'])
        _ul(trace, ctx, p + 2, E.pdn_connectivity_request(3, 'unknown.apn'), ['PDN Connectivity Request'])
        s_ims, s_unknown = seq[0], seq[0] + 1
        seq[0] += 2
        r1 = p + 10
        r2 = r1 + CS_CROSSED_REQ_GAP_MS
        trace.s11(r1, True, V2.create_session_request(s_ims, ue['imsi'], ctx['mme_cp'], MME_IP, IMS_DNN, 6, 5,
                                                      teid=ctx['sgw_cp']))
        trace.s11(r2, True, V2.create_session_request(s_unknown, ue['imsi'], ctx['mme_cp'], MME_IP, 'unknown.apn', 7,
                                                      LTE_QCI, teid=ctx['sgw_cp']))
        trace.s11(r2 + CS_UNKNOWN_RESPONSE_MS, False,
                  V2.create_session_response_rejected(s_unknown, ctx['mme_cp'], V2.CAUSE_MISSING_OR_UNKNOWN_APN))
        trace.s11(r1 + CS_IMS_RESPONSE_MS, False,
                  V2.create_session_response(s_ims, ctx['mme_cp'], ctx['sgw_cp'], SGW_C_IP, ims_ip, 6, sgw_u_ims,
                                             SGW_U_IP))
        _dl(trace, ctx, r2 + CS_UNKNOWN_RESPONSE_MS + 5, E.pdn_connectivity_reject(3, CAUSE_ESM_UNKNOWN_APN),
            ['PDN Connectivity Reject'])
        e = r1 + CS_IMS_RESPONSE_MS + 10
        bearer = E.activate_default_bearer_request(6, 2, IMS_DNN, ims_ip, 5)
        trace.s1(e, 0, False, 'E-RABSetupRequest',
                 A.erab_setup_request(ctx['mme_id'], ctx['enb_id'], [(6, 5, SGW_U_IP, sgw_u_ims, bearer)]),
                 nas=['Activate Default EPS Bearer Context Request'])
        trace.s1(e + 15, 0, True, 'E-RABSetupResponse',
                 A.erab_setup_response(ctx['mme_id'], ctx['enb_id'], [(6, ENB_S1U_IPS[0], enb_u_ims)], []))
        _ul(trace, ctx, e + 20, E.activate_default_bearer_accept(6), ['Activate Default EPS Bearer Context Accept'])
    success_ms = [LTE_CREATE_SESSION_MS, CS_IMS_RESPONSE_MS]
    # FIFO (`remove(0)`) : la réponse refusée ferme la tentative ims, la
    # réponse acceptée ferme la tentative APN inconnu.
    defect_failure_ms = CS_CROSSED_REQ_GAP_MS + CS_UNKNOWN_RESPONSE_MS
    defect_success_ms = CS_IMS_RESPONSE_MS - CS_CROSSED_REQ_GAP_MS
    expected = _lte_expected(
        ues, {'attach': ues, 'default_bearer': 2 * ues, 'create_session': 3 * ues, 'pdn_connectivity_rejected': ues,
              'erab_setup': ues},
        {'success': ues, 'failure': ues},
        [{'domain': 'ESM', 'kind': 'cause', 'value': CAUSE_ESM_UNKNOWN_APN, 'count': ues}],
        {'number': 2, 'rule': 'a Create Session Response closes the Create Session Request with the same GTPv2 '
                              'sequence number, not the oldest open one',
         'gtpv2_cause_rejected': V2.CAUSE_MISSING_OR_UNKNOWN_APN,
         'out_of_scope': 'crossed PFCP Session Establishment (N4): not generated in 0.7.0, the generator has no '
                         'PFCP writer yet',
         'create_session_ms': {'success': success_ms, 'failure': [CS_UNKNOWN_RESPONSE_MS]},
         'create_session_ms_with_defect': {'success': [LTE_CREATE_SESSION_MS, defect_success_ms],
                                           'failure': [defect_failure_ms]}},
        _ledger(create_session=(2 * ues, ues, 0), erab_setup=(ues, 0, 0)),
        _ledger(create_session=(2 * ues, ues, 0), erab_setup=(ues, 0, 0)))
    return trace, expected


# ---------------------------------------------------------------------------
# Écart 3 — l'ICS Response ne ferme pas une Registration.

CAUSE_5GMM_IMPLICITLY_DEREGISTERED = 10


def ics_before_registration_reject(seed: int, ues: int) -> tuple:
    """5G : Registration + PDU, libération pour inactivité ; puis nouveau
    contexte : Registration Request de mise à jour (mobility, S-TMSI), ICS
    Request (sans NAS, PDU rétablie par l'IE 71), ICS Response (IE 72), et
    SEULEMENT ENSUITE Registration Reject (5GMM #10) dans un DL NAS Transport.
    Le cas « Service Request suivi d'une ICS » est le scénario témoin
    `5g-service-request` (Service Accept dans l'ICS Request)."""
    trace = Trace(seed)
    _ng_setup(trace, 0, 0)
    for i in range(ues):
        ue = _new_ue(trace, i, 0)
        t = 100 + i * UE_SPACING_MS * 15
        t = _register_and_pdu(trace, ue, t)
        t = _release_inactivity(trace, ue, t + 1_000)
        ue['ran_id'] += 500
        t += 1_000
        amf_id, ran_id, nci = ue['amf_id'], ue['ran_id'], ue['nci']
        request = N.registration_request(ue['imsi'], reg_type=N.REGISTRATION_MOBILITY)
        trace.send(t, 0, True, 'InitialUEMessage',
                   G.initial_ue_message(ran_id, request, nci, 'mo-Signalling', (G.AMF_SET, G.AMF_POINTER, ue['tmsi'])),
                   nas=['Registration Request'])
        trace.send(t + 30, 0, False, 'InitialContextSetupRequest',
                   G.initial_context_setup_request(amf_id, ran_id, SST, pdu=(PSI, UPF_N3_IP, ue['ul_teid'])))
        trace.send(t + 35, 0, True, 'InitialContextSetupResponse',
                   G.initial_context_setup_response(amf_id, ran_id, pdu=(PSI, GNB_N3_IPS[0], ue['dl_teid'])))
        trace.send(t + 40, 0, False, 'DownlinkNASTransport',
                   G.downlink_nas_transport(amf_id, ran_id, N.registration_reject(CAUSE_5GMM_IMPLICITLY_DEREGISTERED)),
                   nas=['Registration Reject'])
        cause = ('nas', 'deregister')
        trace.send(t + 45, 0, False, 'UEContextReleaseCommand', G.ue_context_release_command(amf_id, ran_id, cause))
        trace.send(t + 50, 0, True, 'UEContextReleaseComplete', G.ue_context_release_complete(amf_id, ran_id, nci))
    expected = {
        'ue_count': ues,
        # Contexte 1 (Registration + PDU), contexte 2 (PDU rétablie par l'ICS).
        'analyzer_sessions': 2 * ues,
        'procedures': {'registration': 2 * ues, 'registration_rejected': ues, 'pdu_session_establishment': ues,
                       'ue_context_release': 2 * ues},
        'results': {'success': ues, 'failure': ues},
        'causes': [
            {'domain': 'NGAP', 'kind': 'radioNetwork', 'value': 'user-inactivity', 'count': 2 * ues},
            {'domain': 'NGAP', 'kind': 'nas', 'value': 'deregister', 'count': ues},
            {'domain': '5GMM', 'kind': 'cause', 'value': CAUSE_5GMM_IMPLICITLY_DEREGISTERED, 'count': ues}],
        'setup_ms': {'registration_setup_ms': REG_ACCEPT_MS, 'pdu_setup_ms': PDU_ACCEPT_MS},
        'handover_count': {'n2': 0, 'xn': 0},
        'gap': {'number': 3, 'rule': 'a Registration is closed by Registration Accept or Reject only; the '
                                     'InitialContextSetupResponse closes the ICS, not the most recent NAS attempt'},
        'ledger': _ledger(registration_initial=(ues, 0, 0), registration_other=(0, ues, 0), ics_5g=(2 * ues, 0, 0)),
        # L'ICS Response ferme la Registration (mobility) en succès ; le
        # Reject, arrivé après, ne trouve plus de tentative ouverte.
        'ledger_with_defect': _ledger(registration_initial=(ues, 0, 0), registration_other=(ues, 0, 0),
                                      ics_5g=(2 * ues, 0, 0)),
    }
    return trace, expected


# ---------------------------------------------------------------------------
# Écart 4 — l'Attach Reject ne ferme qu'un Attach.

CAUSE_EMM_EPS_NOT_ALLOWED = 7


def attach_reject_after_service_request(seed: int, ues: int) -> tuple:
    """4G : attach réussi ; puis, dans le même contexte, Attach Request
    (ré-attach), Service Request EPS (forme courte), Attach Reject (EMM #7)."""
    trace = Trace(seed)
    _s1_setup(trace, 1)
    seq = [1]
    for i in range(ues):
        t = 100 + i * LTE_UE_SPACING_MS
        ctx = _lte_attach(trace, i, t, seq)
        p = t + 2_000
        _ul(trace, ctx, p, E.attach_request(ctx['ue']['imsi'], 2), ['Attach Request', 'PDN Connectivity Request'])
        _ul(trace, ctx, p + 10, E.service_request_short(7, 1), ['EPS Service Request'])
        _dl(trace, ctx, p + 30, E.attach_reject(CAUSE_EMM_EPS_NOT_ALLOWED), ['Attach Reject'])
        _lte_release(trace, ctx, p + 35, ('nas', 'unspecified'))
    expected = _lte_expected(
        ues, {'attach': 2 * ues, 'attach_rejected': ues, 'default_bearer': ues, 'service_request_lte': ues},
        {'success': ues, 'failure': ues},
        [{'domain': 'EMM', 'kind': 'cause', 'value': CAUSE_EMM_EPS_NOT_ALLOWED, 'count': ues},
         {'domain': 'S1AP', 'kind': 'nas', 'value': 'unspecified', 'count': ues}],
        {'number': 4, 'rule': 'an Attach Reject closes the open Attach, never a Service Request'},
        _ledger(attach=(ues, ues, 0), service_request_lte=(0, 0, ues)),
        # `nas_lte_open.pop()` : le Reject ferme le Service Request (le plus
        # récent) en échec, le second Attach reste en attente.
        _ledger(attach=(ues, 0, ues), service_request_lte=(0, ues, 0)))
    return trace, expected


# ---------------------------------------------------------------------------
# Écart 5 — échec d'E-RAB Setup (IE 29).

ERAB_FAILED_CAUSE = ('radioNetwork', 'radio-resources-not-available')


def erab_setup_failure(seed: int, ues: int) -> tuple:
    """4G : attach réussi ; E-RAB Setup de deux bearers dédiés (EBI 6 QCI 1,
    EBI 7 QCI 2) : la réponse établit EBI 6 et refuse EBI 7 (IE 29) ; puis un
    E-RAB Setup d'un bearer (EBI 8, QCI 1) entièrement refusé."""
    trace = Trace(seed)
    _s1_setup(trace, 1)
    seq = [1]
    for i in range(ues):
        t = 100 + i * LTE_UE_SPACING_MS
        ctx = _lte_attach(trace, i, t, seq)
        mme_id, enb_id = ctx['mme_id'], ctx['enb_id']
        teids = [trace.fiction.teid() for _ in range(4)]
        e = t + 1_000
        trace.s1(e, 0, False, 'E-RABSetupRequest', A.erab_setup_request(mme_id, enb_id, [
            (6, 1, SGW_U_IP, teids[0], E.activate_dedicated_bearer_request(6, LTE_EBI, 1)),
            (7, 2, SGW_U_IP, teids[1], E.activate_dedicated_bearer_request(7, LTE_EBI, 2))]),
            nas=['Activate Dedicated EPS Bearer Context Request'] * 2)
        trace.s1(e + 20, 0, True, 'E-RABSetupResponse',
                 A.erab_setup_response(mme_id, enb_id, [(6, ENB_S1U_IPS[0], teids[2])], [(7, ERAB_FAILED_CAUSE)]))
        _ul(trace, ctx, e + 25, E.activate_dedicated_bearer_accept(6), ['Activate Dedicated EPS Bearer Context Accept'])
        e += 1_000
        trace.s1(e, 0, False, 'E-RABSetupRequest', A.erab_setup_request(mme_id, enb_id, [
            (8, 1, SGW_U_IP, teids[3], E.activate_dedicated_bearer_request(8, LTE_EBI, 1))]),
            nas=['Activate Dedicated EPS Bearer Context Request'])
        trace.s1(e + 20, 0, True, 'E-RABSetupResponse',
                 A.erab_setup_response(mme_id, enb_id, [], [(8, ERAB_FAILED_CAUSE)]))
    expected = _lte_expected(
        ues, {'attach': ues, 'default_bearer': ues, 'erab_setup': 2 * ues},
        {'success': ues, 'failure': ues},
        [{'domain': 'S1AP', 'kind': 'radioNetwork', 'value': ERAB_FAILED_CAUSE[1], 'count': 2 * ues}],
        {'number': 5, 'rule': 'an E-RAB Setup Response with E-RABFailedToSetupListBearerSURes (IE 29) fails the '
                              'E-RABs it lists; an attempt whose every E-RAB failed is a failure',
         'decoder_prerequisite': 'decoder-s1ap names and decodes IE 29 (E-RABList, item 35 E-RABItem with cause)',
         'erab': {'requested': 3 * ues, 'setup': ues, 'failed': 2 * ues},
         'partial_attempts': ues,
         'partial_rule': 'proposed: an attempt with at least one E-RAB set up is a success (partial), its failed '
                         'E-RABs are counted apart; to be fixed by the 2.66.2 contract'},
        _ledger(erab_setup=(ues, ues, 0)),
        # La Response ferme toujours en succès.
        _ledger(erab_setup=(2 * ues, 0, 0)))
    return trace, expected


# ---------------------------------------------------------------------------
# Écart 6 — handover X2 LTE (Path Switch), réussi puis en échec.

X2_FAILURE_CAUSE = ('radioNetwork', 'ho-target-not-allowed')


def x2_path_switch(seed: int, ues: int) -> tuple:
    """4G : attach sur eNB-1 ; handover X2 vers eNB-2 réussi (Path Switch,
    Modify Bearer, Acknowledge) ; puis handover X2 vers eNB-3 refusé
    (PathSwitchRequestFailure)."""
    trace = Trace(seed)
    _s1_setup(trace, 3)
    seq = [1]
    for i in range(ues):
        t = 100 + i * LTE_UE_SPACING_MS
        ctx = _lte_attach(trace, i, t, seq)
        mme_id = ctx['mme_id']
        enb2_id, enb3_id = 200 + i, 300 + i
        enb2_u, enb3_u = trace.fiction.teid(), trace.fiction.teid()
        h = t + 2_000
        trace.s1(h, 1, True, 'PathSwitchRequest',
                 A.path_switch_request(enb2_id, mme_id, LTE_EBI, ENB_S1U_IPS[1], enb2_u, ctx['eci'][1]))
        trace.s11(h + 10, True, V2.modify_bearer_request(seq[0], ctx['sgw_cp'], LTE_EBI, enb2_u, ENB_S1U_IPS[1]))
        trace.s11(h + 20, False, V2.modify_bearer_response(seq[0], ctx['mme_cp'], LTE_EBI))
        seq[0] += 1
        trace.s1(h + 30, 1, False, 'PathSwitchRequestAcknowledge', A.path_switch_request_acknowledge(mme_id, enb2_id))
        h += 2_000
        trace.s1(h, 2, True, 'PathSwitchRequest',
                 A.path_switch_request(enb3_id, mme_id, LTE_EBI, ENB_S1U_IPS[2], enb3_u, ctx['eci'][2]))
        trace.s1(h + 20, 2, False, 'PathSwitchRequestFailure',
                 A.path_switch_request_failure(mme_id, enb3_id, X2_FAILURE_CAUSE))
    expected = _lte_expected(
        ues, {'attach': ues, 'default_bearer': ues, 'handover_x2': 2 * ues, 'handover_x2_failed': ues},
        {'success': ues, 'failure': ues},
        [{'domain': 'S1AP', 'kind': 'radioNetwork', 'value': X2_FAILURE_CAUSE[1], 'count': ues}],
        {'number': 6, 'rule': 'an S1AP PathSwitchRequest opens an LTE handover (X2); Acknowledge closes it in '
                              'success, PathSwitchRequestFailure in failure',
         'not_in_2_66_2': True},
        _ledger(handover_lte=(ues, ues, 0)),
        # `opens = HandoverRequired || (nr && PathSwitchRequest)` : rien.
        _ledger(handover_lte=(0, 0, 0)),
        handover={'x2': ues})
    return trace, expected


# ---------------------------------------------------------------------------
# Écart 7 — Deregistration (5G) et Detach (4G), UE et réseau.

def deregistration_5g(seed: int, ues: int) -> tuple:
    """5G : Registration + PDU ; UE pairs : Deregistration à l'initiative de
    l'UE (Request UL, Accept DL) ; UE impairs : à l'initiative du réseau
    (Request DL, Accept UL). Puis UE Context Release (NAS deregister)."""
    trace = Trace(seed)
    _ng_setup(trace, 0, 0)
    for i in range(ues):
        ue = _new_ue(trace, i, 0)
        t = _register_and_pdu(trace, ue, 100 + i * UE_SPACING_MS * 5) + 1_000
        amf_id, ran_id, nci = ue['amf_id'], ue['ran_id'], ue['nci']
        if i % 2 == 0:
            request = N.deregistration_request_ue_originating(G.AMF_REGION, G.AMF_SET, G.AMF_POINTER, ue['tmsi'])
            trace.send(t, 0, True, 'UplinkNASTransport', G.uplink_nas_transport(amf_id, ran_id, request, nci),
                       nas=['Deregistration Request'])
            trace.send(t + 20, 0, False, 'DownlinkNASTransport',
                       G.downlink_nas_transport(amf_id, ran_id, N.deregistration_accept_ue_originating()),
                       nas=['Deregistration Accept'])
        else:
            trace.send(t, 0, False, 'DownlinkNASTransport',
                       G.downlink_nas_transport(amf_id, ran_id, N.deregistration_request_ue_terminated(
                           CAUSE_5GMM_IMPLICITLY_DEREGISTERED)), nas=['Deregistration Request'])
            trace.send(t + 20, 0, True, 'UplinkNASTransport',
                       G.uplink_nas_transport(amf_id, ran_id, N.deregistration_accept_ue_terminated(), nci),
                       nas=['Deregistration Accept'])
        trace.send(t + 25, 0, False, 'UEContextReleaseCommand',
                   G.ue_context_release_command(amf_id, ran_id, ('nas', 'deregister')))
        trace.send(t + 30, 0, True, 'UEContextReleaseComplete', G.ue_context_release_complete(amf_id, ran_id, nci))
    network = ues // 2
    expected = {
        'ue_count': ues, 'analyzer_sessions': ues,
        'procedures': {'registration': ues, 'pdu_session_establishment': ues, 'deregistration': ues,
                       'deregistration_ue_originating': ues - network, 'deregistration_network': network},
        'results': {'success': ues, 'failure': 0},
        'causes': [c for c in [
            {'domain': 'NGAP', 'kind': 'nas', 'value': 'deregister', 'count': ues},
            {'domain': '5GMM', 'kind': 'cause', 'value': CAUSE_5GMM_IMPLICITLY_DEREGISTERED, 'count': network}]
            if c['count']],
        'setup_ms': {'registration_setup_ms': REG_ACCEPT_MS, 'pdu_setup_ms': PDU_ACCEPT_MS},
        'handover_count': {'n2': 0, 'xn': 0},
        'gap': {'number': 7, 'rule': 'Deregistration (5GMM) is a ledger procedure: Request opens, Accept succeeds',
                'fixed_in': 'Analyzer 2.64.0'},
        'ledger': _ledger(deregistration=(ues, 0, 0)),
        # Corrigé en 2.64.0 : la version `ad5a4e4` donne déjà le bon registre.
        'ledger_with_defect': _ledger(deregistration=(ues, 0, 0)),
    }
    return trace, expected


CAUSE_EMM_MT_DETACH = 7


def detach_4g(seed: int, ues: int) -> tuple:
    """4G : attach réussi ; UE pairs : Detach à l'initiative de l'UE ; UE
    impairs : Detach à l'initiative du réseau (EMM #7). Delete Session sur
    S11, puis UE Context Release (NAS detach)."""
    trace = Trace(seed)
    _s1_setup(trace, 1)
    seq = [1]
    for i in range(ues):
        t = 100 + i * LTE_UE_SPACING_MS
        ctx = _lte_attach(trace, i, t, seq)
        d = t + 2_000
        if i % 2 == 0:
            _ul(trace, ctx, d, E.detach_request_mo(ctx['guti']), ['Detach Request'])
        else:
            _dl(trace, ctx, d, E.detach_request_mt(CAUSE_EMM_MT_DETACH), ['Detach Request'])
        trace.s11(d + 10, True, V2.delete_session_request(seq[0], ctx['sgw_cp'], LTE_EBI))
        trace.s11(d + 25, False, V2.delete_session_response(seq[0], ctx['mme_cp']))
        seq[0] += 1
        if i % 2 == 0:
            _dl(trace, ctx, d + 30, E.detach_accept(), ['Detach Accept'])
        else:
            _ul(trace, ctx, d + 30, E.detach_accept(), ['Detach Accept'])
        _lte_release(trace, ctx, d + 40, ('nas', 'detach'))
    network = ues // 2
    expected = _lte_expected(
        ues, {'attach': ues, 'default_bearer': ues, 'detach': ues, 'detach_ue_originating': ues - network,
              'detach_network': network},
        {'success': ues, 'failure': 0},
        [{'domain': 'EMM', 'kind': 'cause', 'value': CAUSE_EMM_MT_DETACH, 'count': network},
         {'domain': 'S1AP', 'kind': 'nas', 'value': 'detach', 'count': ues}],
        {'number': 7, 'rule': 'Detach (EMM) is a ledger procedure: Request opens, Accept succeeds',
         'fixed_in': 'Analyzer 2.64.0'},
        _ledger(detach=(ues, 0, 0)),
        _ledger(detach=(ues, 0, 0)))
    return trace, expected


# ---------------------------------------------------------------------------
# 0.7.6 — garde de la 2.66.6 (`lte-handover-continuity`) : un identifiant MME
# réutilisé après une libération ne relie pas deux abonnés.

MME_ID_REUSE_GAP_MS = 3_000


def mme_id_reuse_4g(seed: int, ues: int) -> tuple:
    """4G (cœur OIRAN-POLARIS #14 7599102717 §6) : pour chaque i, un abonné
    fait attach, detach (UE) et UE Context Release ; puis un AUTRE abonné fait
    attach et detach avec le MÊME `mme_ue_s1ap_id` (5000 + i) mais un autre
    `enb_ue_s1ap_id` (100 + i, puis 400 + i), sans aucune procédure de
    mobilité entre les deux. Attendu : deux sessions, avant comme après la
    2.66.6 ; une règle qui relierait par l'identifiant MME seul en ferait une."""
    trace = Trace(seed)
    _s1_setup(trace, 1)
    seq = [1]
    for i in range(ues):
        t = 100 + i * LTE_UE_SPACING_MS
        for k, enb_id in enumerate((100 + i, 400 + i)):
            start = t + k * MME_ID_REUSE_GAP_MS
            ctx = _lte_attach(trace, i + k * ues, start, seq, mme_id=5000 + i, enb_id=enb_id)
            d = start + 1_000
            _ul(trace, ctx, d, E.detach_request_mo(ctx['guti']), ['Detach Request'])
            trace.s11(d + 10, True, V2.delete_session_request(seq[0], ctx['sgw_cp'], LTE_EBI))
            trace.s11(d + 25, False, V2.delete_session_response(seq[0], ctx['mme_cp']))
            seq[0] += 1
            _dl(trace, ctx, d + 30, E.detach_accept(), ['Detach Accept'])
            _lte_release(trace, ctx, d + 40, ('nas', 'detach'))
    lives = 2 * ues
    expected = _lte_expected(
        ues, {'attach': lives, 'default_bearer': lives, 'detach': lives, 'detach_ue_originating': lives},
        {'success': lives, 'failure': 0},
        [{'domain': 'S1AP', 'kind': 'nas', 'value': 'detach', 'count': lives}],
        {'rule': 'an mme_ue_s1ap_id reused after UE Context Release links nothing: two subscribers, two sessions',
         'guards': 'Analyzer 2.66.6 lte-handover-continuity (cœur 7598701347)',
         'sessions_with_defect': ues},
        _ledger(attach=(lives, 0, 0), detach=(lives, 0, 0)),
        _ledger(attach=(lives, 0, 0), detach=(lives, 0, 0)))
    # Découpage LTE de l'Analyzer : un contexte par (capture, enb_ue_s1ap_id,
    # mme_ue_s1ap_id) ; ici chaque vie a son couple, sans mobilité.
    expected['analyzer_sessions'] = lives
    return trace, expected


# ---------------------------------------------------------------------------
# Écart 8 — la Release Command libère les sessions de l'IE 79.

IMS_FIVE_QI = 5
CAUSE_5GSM_REGULAR_DEACTIVATION = 36
PSI_IMS = 2


def pdu_release_second(seed: int, ues: int) -> tuple:
    """5G : Registration + PDU 1 (`internet`, 5QI 9) ; PDU 2 (`ims`, 5QI 5) ;
    PDUSessionResourceReleaseCommand de la PDU 2 SEULE (IE 79) avec PDU
    Session Release Command (5GSM #36), Response, Release Complete ; puis UE
    Context Release pour inactivité (la PDU 1 reste établie jusque-là)."""
    trace = Trace(seed)
    _ng_setup(trace, 0, 0)
    for i in range(ues):
        ue = _new_ue(trace, i, 0)
        t = _register_and_pdu(trace, ue, 100 + i * UE_SPACING_MS * 5) + 100
        g, amf_id, ran_id, nci = ue['gnb'], ue['amf_id'], ue['ran_id'], ue['nci']
        ims_ip = trace.fiction.ue_ip(100 + i)
        ul_teid, dl_teid = trace.fiction.teid(), trace.fiction.teid()
        sm_req = N.pdu_session_establishment_request(PSI_IMS, 2)
        trace.send(t, g, True, 'UplinkNASTransport',
                   G.uplink_nas_transport(amf_id, ran_id, N.ul_nas_transport(sm_req, PSI_IMS, SST, IMS_DNN), nci),
                   nas=['UL NAS Transport', 'PDU Session Establishment Request'])
        sm_acc = N.pdu_session_establishment_accept(PSI_IMS, 2, ims_ip, SST, IMS_DNN)
        trace.send(t + PDU_ACCEPT_MS, g, False, 'PDUSessionResourceSetupRequest',
                   G.pdu_session_resource_setup_request(amf_id, ran_id, PSI_IMS, SST,
                                                        N.dl_nas_transport(sm_acc, PSI_IMS), UPF_N3_IP, ul_teid,
                                                        five_qi=IMS_FIVE_QI),
                   nas=['DL NAS Transport', 'PDU Session Establishment Accept'])
        trace.send(t + PDU_ACCEPT_MS + PDU_RESPONSE_MS, g, True, 'PDUSessionResourceSetupResponse',
                   G.pdu_session_resource_setup_response(amf_id, ran_id, PSI_IMS, GNB_N3_IPS[g], dl_teid))
        r = t + 1_000
        command = N.dl_nas_transport(N.pdu_session_release_command(PSI_IMS, 0, CAUSE_5GSM_REGULAR_DEACTIVATION), PSI_IMS)
        trace.send(r, g, False, 'PDUSessionResourceReleaseCommand',
                   G.pdu_session_resource_release_command(amf_id, ran_id, [PSI_IMS], command),
                   nas=['DL NAS Transport', 'PDU Session Release Command'])
        trace.send(r + 10, g, True, 'PDUSessionResourceReleaseResponse',
                   G.pdu_session_resource_release_response(amf_id, ran_id, [PSI_IMS]))
        trace.send(r + 20, g, True, 'UplinkNASTransport',
                   G.uplink_nas_transport(amf_id, ran_id,
                                          N.ul_nas_transport_sm(N.pdu_session_release_complete(PSI_IMS, 0), PSI_IMS),
                                          nci),
                   nas=['UL NAS Transport', 'PDU Session Release Complete'])
        _release_inactivity(trace, ue, r + 1_000)
    expected = {
        'ue_count': ues,
        # Deux PDU par UE : deux sessions (contexte, PDU).
        'analyzer_sessions': 2 * ues,
        'procedures': {'registration': ues, 'pdu_session_establishment': 2 * ues, 'pdu_session_release': ues,
                       'ue_context_release': ues},
        'results': {'success': ues, 'failure': 0},
        'causes': [
            {'domain': 'NGAP', 'kind': 'radioNetwork', 'value': 'user-inactivity', 'count': 2 * ues},
            {'domain': 'NGAP', 'kind': 'nas', 'value': 'normal-release', 'count': ues},
            {'domain': '5GSM', 'kind': 'cause', 'value': CAUSE_5GSM_REGULAR_DEACTIVATION, 'count': ues}],
        'setup_ms': {'registration_setup_ms': REG_ACCEPT_MS, 'pdu_setup_ms': PDU_ACCEPT_MS},
        'handover_count': {'n2': 0, 'xn': 0},
        'gap': {'number': 8, 'rule': 'a PDUSessionResourceReleaseCommand releases the PDU session IDs of IE 79 '
                                     '(PDUSessionResourceToReleaseListRelCmd), not an arbitrary established one',
                'released_pdu_session_id': PSI_IMS, 'kept_pdu_session_id': PSI},
        'ledger': _ledger(pdu_session=(2 * ues, 0, 0)),
        'ledger_with_defect': _ledger(pdu_session=(2 * ues, 0, 0)),
        # Libérations par UE : la Release Command (PDU 2, IMS), puis la
        # libération du contexte (PDU 1, non IMS).
        'releases': [{'trigger': 'PDUSessionResourceReleaseCommand', 'pdu_session_ids': [PSI_IMS], 'ims': 1,
                      'count': ues},
                     {'trigger': 'UEContextRelease', 'pdu_session_ids': [PSI], 'ims': 0, 'count': ues}],
        # `pdu_established.iter().next()` retire la PDU 1 (plus petit ID) :
        # la Release Command est comptée non IMS, le contexte libère la PDU 2 IMS.
        'releases_with_defect': [{'trigger': 'PDUSessionResourceReleaseCommand', 'pdu_session_ids': [PSI], 'ims': 0,
                                  'count': ues},
                                 {'trigger': 'UEContextRelease', 'pdu_session_ids': [PSI_IMS], 'ims': 1,
                                  'count': ues}],
    }
    return trace, expected


GAP_SCENARIOS = {
    '5g-timestamps-inverted': timestamps_inverted,
    '4g-create-session-crossed': create_session_crossed,
    '5g-ics-before-registration-reject': ics_before_registration_reject,
    '4g-attach-reject-after-service-request': attach_reject_after_service_request,
    '4g-erab-setup-failure': erab_setup_failure,
    '4g-x2-path-switch': x2_path_switch,
    '5g-deregistration': deregistration_5g,
    '4g-detach': detach_4g,
    '4g-mme-id-reuse': mme_id_reuse_4g,
    '5g-pdu-release-second': pdu_release_second,
}
