"""Messages SIP/SDP fictifs (RFC 3261, TS 24.229) sur UDP 5060, entre les
UE et un P-CSCF fictif. Identités IMS dérivées de l'IMSI de test
(`<imsi>@ims.mnc001.mcc001.3gppnetwork.org`), aucun MSISDN, aucun IMEI
(pas de `+sip.instance`), aucune clé : le défi 401 porte un nonce tiré de
la graine, la réponse est une empreinte fictive, sans calcul AKA.
"""
IMS_DOMAIN = 'ims.mnc001.mcc001.3gppnetwork.org'
SIP_PORT = 5060


def impu(imsi: str) -> str:
    return f'sip:{imsi}@{IMS_DOMAIN}'


def _message(start: str, headers: list, body: str = '') -> bytes:
    lines = [start] + headers
    if body:
        lines += ['Content-Type: application/sdp', f'Content-Length: {len(body.encode())}']
    else:
        lines.append('Content-Length: 0')
    return ('\r\n'.join(lines) + '\r\n\r\n' + body).encode()


def _via(host: str, branch: str) -> str:
    return f'Via: SIP/2.0/UDP {host}:{SIP_PORT};branch=z9hG4bK{branch}'


def sdp(owner_ip: str, media_port: int, session_id: int) -> str:
    return '\r\n'.join([
        'v=0',
        f'o=- {session_id} 1 IN IP4 {owner_ip}',
        's=-',
        f'c=IN IP4 {owner_ip}',
        't=0 0',
        f'm=audio {media_port} RTP/AVP 116',
        'a=rtpmap:116 AMR-WB/16000/1',
        'a=fmtp:116 mode-change-capability=2;max-red=0',
        'a=sendrecv',
    ]) + '\r\n'


def register(ue_ip: str, pcscf_ip: str, imsi: str, cseq: int, branch: str, call_id: str,
             authorization: str = None) -> bytes:
    headers = [
        _via(ue_ip, branch),
        'Max-Forwards: 70',
        f'From: <{impu(imsi)}>;tag=reg{cseq}',
        f'To: <{impu(imsi)}>',
        f'Call-ID: {call_id}',
        f'CSeq: {cseq} REGISTER',
        f'Contact: <sip:{imsi}@{ue_ip}:{SIP_PORT}>;expires=600000',
        'Expires: 600000',
    ]
    if authorization:
        headers.append(authorization)
    return _message(f'REGISTER sip:{IMS_DOMAIN} SIP/2.0', headers)


def response(code: int, reason: str, request: bytes, to_tag: str = None, extra: list = (), body: str = '') -> bytes:
    """Réponse construite depuis les en-têtes de la requête (Via, From, To,
    Call-ID, CSeq recopiés)."""
    head = request.split(b'\r\n\r\n', 1)[0].decode().split('\r\n')[1:]
    keep = []
    for line in head:
        name = line.split(':', 1)[0]
        if name in ('Via', 'From', 'Call-ID', 'CSeq'):
            keep.append(line)
        elif name == 'To':
            keep.append(line + (f';tag={to_tag}' if to_tag and ';tag=' not in line else ''))
    return _message(f'SIP/2.0 {code} {reason}', keep + list(extra), body)


def invite(caller_ip: str, caller: str, callee: str, next_hop: str, branch: str, call_id: str,
           media_port: int, session_id: int) -> bytes:
    body = sdp(caller_ip, media_port, session_id)
    return _message(f'INVITE {impu(callee)} SIP/2.0', [
        _via(caller_ip, branch),
        'Max-Forwards: 70',
        f'From: <{impu(caller)}>;tag=a{session_id}',
        f'To: <{impu(callee)}>',
        f'Call-ID: {call_id}',
        'CSeq: 1 INVITE',
        f'Contact: <sip:{caller}@{caller_ip}:{SIP_PORT}>',
        f'Route: <sip:{next_hop}:{SIP_PORT};lr>',
    ], body)


def in_dialog(method: str, cseq: int, sender_ip: str, sender: str, peer: str, from_tag: str, to_tag: str,
              branch: str, call_id: str) -> bytes:
    return _message(f'{method} {impu(peer)} SIP/2.0', [
        _via(sender_ip, branch),
        'Max-Forwards: 70',
        f'From: <{impu(sender)}>;tag={from_tag}',
        f'To: <{impu(peer)}>;tag={to_tag}',
        f'Call-ID: {call_id}',
        f'CSeq: {cseq} {method}',
    ])
