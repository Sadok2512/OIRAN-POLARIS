"""Groupes de procédures de l'Analyzer OIRAN, reproduits À L'IDENTIQUE pour
le manifeste d'attendus (cœur OIRAN-POLARIS #14 7566079341 §A).

Source qui fait foi (version servie `a13bc7e`) :
`OIRAN/callflow-schema/src/lib.rs` — `procedure_group` (5G, l. 850-870) et
`lte_procedure_group` (LTE, l. 802-820). Toute évolution de ces fonctions
doit être recopiée ici ; le test `test_groups_mirror_the_analyzer` fige les
cas du générateur.
"""


def procedure_group(protocol: str, name: str) -> str:
    if protocol == 'SBI-HTTP2':
        if 'SMContext' in name:
            return 'SM Context'
        if 'N1N2' in name:
            return 'N1/N2 Transfer'
        return 'SBI Services'
    if protocol == 'GTP-U':
        return 'User Plane'
    if 'Heartbeat' in name or 'Deletion' in name or 'Release' in name:
        return 'Background / Lifecycle'
    if 'PFCP Session' in name:
        return 'PFCP Session'
    if 'PDUSession' in name:
        return 'PDU Session Resource Setup'
    return 'UE Registration and Context'


def lte_procedure_group(protocol: str, name: str) -> str:
    if protocol == 'GTP-U':
        return 'LTE User Plane'
    if protocol == 'PFCP':
        return 'Sxab Bearer Control'
    if protocol == 'Diameter':
        return 'S6a Subscriber Control'
    if protocol == 'GTPv2-C':
        return 'S11 Bearer Control'
    if 'Attach' in name:
        return 'EPS Attach'
    if 'Detach' in name or 'Release' in name:
        return 'EPS Release'
    if 'E-RAB' in name or 'ContextSetup' in name:
        return 'E-RAB and Context'
    return 'S1 Signalling'
