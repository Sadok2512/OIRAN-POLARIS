# OIRAN 5G PDU Session Data V1

This immutable working copy combines the establishment capture of one persistent synthetic UE session with its later bounded N3 functional test. Coherence is established by continuous UE/core process lifetimes and exact paired tunnel identifiers/endpoints, not by timestamp overlap.

Files: `N2.pcapng`, `N4.pcapng`, `N3.pcapng`, native `oiran_events.jsonl`, TShark CSV references, scenario manifest, expected sequence, and correlation evidence. Do not edit captures; derive a new dataset version instead.

2026-12-01: the 64 packet references of `oiran_events.jsonl` lost their `OIRAN/` prefix, so that they are found from the API storage directory like those of the call flow (#10 7326042179 §2). Nothing else changed, no capture. SHA-256 of the file: before `9c3072ea3325c9751dca3e76e97e57d62a0d060c5b4452845572d0af513e183b`, after `ccd0c789521f8f4569a59199035081bf9530d19c8f1634d5b5001eeed8b85c64`.
