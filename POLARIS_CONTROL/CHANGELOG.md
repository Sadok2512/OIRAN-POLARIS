# Changelog

## 0.39.23 — UE × scenario matrix: one server rule, published by /ues and applied by start_scenario (order #13 7396229645 S6, audit CLAUDE1 7396321341)

- **The cause.** Whether a UE × scenario pair can succeed was decided in four places (definition, start, execution, web copy), and none gave it whole. Nothing checked that the subscriber serves the `internet` DNN of a data scenario. The UI could offer a pair that would fail, or hide one that would succeed, by depending on a transient state.
- **One rule**, `ue_scenario_block_reason(facts, definition_reason, steps)`, in this order:
  - the definition's own cause (`scenario_definition_block_reason`, unchanged);
  - `SHARED_UE_PROTECTED`, `SUBSCRIBER_NOT_VERIFIED`, `LTE_E2E_CERTIFICATION_REQUIRED`;
  - `IMS_DNN_NOT_SUBSCRIBED`;
  - **`DNN_NOT_SUBSCRIBED:<dnn>`** for any non-`ims` DNN of a `pdu_establish` that the subscriber does not serve (`dnn_block_reason`).
  - **No condition on a transient state** (active PDU, started UE, IMS registered): the scenario establishes them itself. The existing web warnings (traffic first, detach) are unchanged.
- **The subscribers' DNNs**: `subscribed_dnns_by_ue` uses the same read-only source as `ims_subscribed_ue_ids` (`lookup_many`), with the same cache, now holding every DNN per UE. `ims_subscribed_ue_ids` derives from it. Under the test override, or when a UE's identity cannot be read, there is **no** DNN check: no assumption.
- **`/ues`** serves `scenario_eligibility: { <definition_id>: null | <reason> }` for every non-archived definition. It is computed before any controller lock.
- **`start_scenario`** applies the same DNN rule, re-read fresh, **before any gesture**, and refuses with 423 and the same reason.
- **Web**: `ueIncompatibility` reads the server matrix first (`eligibilityText`: « Abonné sans DNN internet », « Abonné non vérifié dans Open5GS »…). A definition refused for the row is greyed with its reason. Without a matrix (older Control), the local rules stay.
- **No Open5GS gesture**: the subscribers are read only, as before.
- Guards, red at the proofs `test(control): proof 0.39.23` (module `ue_scenario_matrix_0_39_23`) and `proof 0.39.23 (2)` (`lab.test.tsx`):
  - `DNN_NOT_SUBSCRIBED:internet` on a UE without internet, none with it, and none when the read is unavailable;
  - one order of causes;
  - the web shows the server reason, and `null` or an absent matrix keeps the local rules.
  - **Declared**: the `/ues` and `start_scenario` wiring is not exercised by a route test, since the test state uses the subscriber override. The rule itself is guarded.
- **Review CLAUDE1 7396598791:**
  1. **Implicit PDU.** A `traffic_*` step with no `pdu_establish` before it rides the PDU that UERANSIM opens by itself on the profile's DNN, so the subscriber must serve `profile.dnn` (`implicit_dnn_block_reason`, chained after `dnn_block_reason` in the rule, `/ues` and `start_scenario`). The guard is `traffic_without_pdu_establish_needs_the_profile_dnn_0_39_23`, red at `proof 0.39.23 (3)`.
  2. **Fail closed, declared.** For a scenario with a `pdu_establish` or a `traffic_*` step, `start_scenario` now reads the subscribers fresh. If that read fails, the start is refused (`subscriber_error`), so no data scenario starts while the subscriber base is unavailable. Before this lot, a data scenario did not depend on that read.
  3. **The LTE row** (built apart from the 5G profiles, under `access_point_name`) now carries `scenario_eligibility` too. Every definition is refused there with its own cause, `SHARED_UE_PROTECTED` or `LTE_E2E_CERTIFICATION_REQUIRED`, because scenarios run on UERANSIM profiles only. `lte: false` in the 5G loop is correct.
- Versions: 0.39.22 → 0.39.23 (5 version lines, `Cargo.lock` one line by hand).

## 0.39.22 — « IMS REGISTERED » exposed by the API: `ims_registered` in /ues, `ims.state` REGISTERED / NOT_REGISTERED in the profile view (order #13 7395857817 §5, audit CLAUDE1 7396149587)

- **The need.** The IMS registration state was stored nowhere. The profile view served the constant `ims.state: "NOT_OBSERVED"`, and `/ues` only `ims_subscribed`. The state exists only as an `ims_register` activity event, in the per-UE in-memory ring, and the IMS client (the UE's baresip container) is stopped at five places.
- **Change.**
  - `ims_registration_candidate`: the **last** `ims_register` of the ring is `OK`, and no `live_start`, `live_stop`, `cycle_stop` or `detach` came after it. An empty ring gives false.
  - `ims_registered_from`: the candidate **and** the UE's IMS client container running (`ims_client_running`, `docker inspect` bounded to 10 s).
  - `ims_registered_ue_ids` inspects Docker **only for the candidates**, inside `spawn_blocking`, before any lock.
  - **`/ues`** serves `ims_registered: bool`. **The profile view** serves `ims.state: "REGISTERED"` or `"NOT_REGISTERED"`.
  - **No invented state**: after a restart of Control the ring is empty, so the value is false until a REGISTER is observed.
- **Web (sprint S5, cœur 7396229645)**: an **« IMS enregistré »** badge on the UE row of `/simulator/lab/ues` when `ims_registered` is true. **Declared**: it is **information, not a call condition**. `simple-voice-call` starts the UE, the `ims` PDU and the REGISTER itself, and the state disappears between jobs, so a condition would hide calls that would succeed (CLAUDE1 7396149587, prudent option). Turning it into a condition is one line in `callIneligibility`, if the cœur decides so. Guard: badge shown or absent, and a non-registered UE stays an eligible callee (red at the proof `test(control): proof 0.39.22 (2)`).
- Guards, red at the proof `test(control): proof 0.39.22` (module `ims_registered_0_39_22`):
  - the last REGISTER decides;
  - each lifecycle event after it cancels it, unrelated events do not;
  - the container stopped gives false.
  - The Docker wiring itself is not exercised by a test, since no container exists in tests. It is declared, and checked at the gate.
- Versions: 0.39.21 → 0.39.22 (API and web version lines, `Cargo.lock` one line by hand).

## 0.39.21 — tcpdump without « -Z root », pcap written through a file Control opens; class « crashed » for SIGSEGV / SIGABRT / SIGBUS (order #13 7391974670 §3)

- **The need.** The N2 and call captures die with `exit_signal=11` (ANR2 7391340238), in `libc.so.6`, with no coredump (7391433152). `-Z root` goes through `getpwnam` / `initgroups` in libc. It is the direct suspect, and it is useless since Control runs as root.
- **`-Z root` removed** from both captures (`tcpdump_capture_options`, shared). Nothing else in the command changes: `-n -U -s 0 -i any`, same filters, same `timeout`, same `nsenter` for the call.
- **Added, declared — why not the removal alone.** 0.39.16 had added `-Z root` because tcpdump **on this lab drops to its system user once the interface is open** (0.39.16 entry below). Without `-Z`, it would then fail to open its file in the 0700 root directory, and every capture would turn into `permission_denied`.
  - So tcpdump now writes with **`-w -`** to its standard output.
  - That output is a **file Control opens itself** (`capture_stdout`): new (`create_new`, never an existing file or a link), mode 0600, in the same 0700 tmpfs directory, same path.
  - A process that drops its privileges keeps writing to the inherited descriptor. The file is removed on spawn failure, as on the other failure paths (unchanged).
- **Declared, OPEN.** A tcpdump built with a default user (`--with-user`) still calls `getpwnam` / `initgroups` for that user, even without `-Z`. If the crash comes from that lookup and not from `-Z root` itself, 0.39.21 does not remove it. The ANR2 diagnostic (b) / (b′) decides; CLAUDE1 asked for `/etc/os-release` as well (7391994325).
- **Class `crashed`.** SIGSEGV (11), SIGABRT (6) and SIGBUS (7) replace the generic `exited` and `exited_silent`. A class read on stderr is kept. `exit_signal` is published as before. GNU `timeout` re-raises tcpdump's signal on itself, so the signal is tcpdump's.
- Guards, red at the proof `test(control): proof 0.39.21` (module `capture_crash_and_privileges_0_39_21`):
  - the options carry no `-Z` and no user;
  - a process writing to `capture_stdout` fills the private file, which is 0600, and an existing file is refused;
  - SEGV, ABRT and BUS give `crashed`, SIGKILL and code 3 do not, and a stderr class is kept; `capture_error_detail` publishes `crashed` with `exit_signal: 11`;
  - a real child killed by SIGSEGV gives `signal:11`, then `crashed`.
- Versions: 0.39.20 → 0.39.21. The API and web version lines move together, and `Cargo.lock` is edited by hand on one line, to be checked with `--locked`. The web is unchanged and shows the new class through `captureFailureText` (0.39.20).

## 0.39.20 — « Appeler… » on each UE row of /simulator/lab/ues; capture failures show class and exit; « QoS N2 (démarrage) » (order #13 7391115740 §3, audit CLAUDE1 7391171849)

- **Web only.** The API is unchanged: its version follows the web, and `Cargo.lock` is edited by hand on one line, to be checked with `--locked`.
- **« Appeler… »** on each UE row:
  - It opens a small panel. The caller is this UE, and **the callee list holds eligible UEs only**.
  - « Lancer l'appel » makes the **same API call** as the « Scénarios » page: grant on [caller, callee] for 15 min, then `POST /scenarios/start {scenario_definition_id:"simple-voice-call", ue_ids:[caller, callee]}`. One module, `labCall.ts` (`startVoiceCall`), serves both places.
  - The caller row shows « En cours · Appel → <appelé> », and the result is in the caller's « Dernier run ».
  - The « Scénarios » place stays.
- **Eligibility** (`callIneligibility`): owned by the controller, subscriber VERIFIED, 5G (not LTE), subscriber with the `ims` DNN (`ims_subscribed !== false`), no run in progress from this page.
  - With no eligible callee, the button is disabled, with the reason as a tooltip (« Aucun autre UE appelable »). An ineligible caller shows its own reason.
- **Declared deviation, OPEN.** The order required RUNNING, an active `ims` PDU session and IMS REGISTERED. I did not apply it:
  - `simple-voice-call` **starts the UEs itself**, then the `ims` PDU and the REGISTER (CLAUDE1 audit);
  - the API exposes **no** IMS registration state (`ims.state` is the constant `NOT_OBSERVED`).
  - The strict rule would therefore exclude every stopped UE the scenario knows how to prepare, and would need a new API field. This is CLAUDE1's prudent option, pending the cœur's decision. If the strict rule is kept, `ims_registered` comes in the API, with its guard.
- **Capture failures** (audit §2a): the `n2_qos` and `voice_call` (FAILED) lines show `error · classe <class> · code <n>` or `· signal <n>`, from the fields 0.39.19 publishes (`captureFailureText`). Before, only `error` was shown.
- **« QoS N2 (?) »** (audit §2b): the N2 capture at UE start is recorded without a DNN. It now reads « QoS N2 (démarrage) », never `?`.
- Guards, red at the proof `test(control): proof 0.39.20` (`lab.test.tsx`):
  - `callIneligibility` reasons;
  - eligible callees only, and payload identical to « Scénarios »;
  - button disabled with its reason (no callee; ineligible caller);
  - `lastRun`: class and exit, « QoS N2 (démarrage) ».
  - The 0.36.14 « Scénarios » call test stays green on the shared module.

## 0.39.19 — every stderr line of a capture that never listens is classified; exit code or signal published; five new classes (order #13 7389442234 §2)

- **The need.** The 0.39.18 call failed with `IMS_CALL_CAPTURE_NOT_READY`, `error_class=exited`. 0.39.17 classified the **first** stderr line that was not a warning. With `-i any`, tcpdump 4.99 first prints the information line `tcpdump: data link type LINUX_SLL2`: it was retained, matched no class, and the real error further down was lost (CLAUDE2 7389246762).
- **Change.**
  - `wait_for_capture_listening` keeps the lines read **in memory** (at most 64, never published), then `classify_lines` classifies them.
  - Information lines are skipped: `WARNING`, `(promiscuous…`, `data link type`, `verbose output suppressed`.
  - **The first line of a known class wins, wherever it is.** With none, the result is as in 0.39.17: `exited`, `exited_silent` or `timeout`.
  - Information lines only (in the lab: `data link type`, then the exit) give `exited`, not `exited_silent`: stderr was not silent. Found by ANR2 7390045002: the first candidate `ffb52fa` failed its own guard here.
- **Five new classes** (`line_class`, never any text published):
  - `read_only_fs`;
  - `no_space`;
  - `privilege_drop` (`couldn't find user`, `setuid`, `setgid`, `chroot`, `initgroups`);
  - `bad_interface` (`doesn't exist`, `is not up`);
  - `capture_open_failed` (`can't open`, `couldn't open`, `cannot open`).
  - `nsenter:` is still recognised before the file patterns it can contain.
- **Exit status.** If the capture ended **on its own**, which is read before Control stops it, its status is added: `CODE#class#N` or `CODE#class#signal:N`. The event detail and the step `failure_evidence` then carry `exit_code` or `exit_signal`, **a number only**. Any malformed exit text is never published. The code returned to the web is unchanged.
- **Unchanged**: the 0.39.16 capture arguments, the 5 s deadline, and the stop and file removal on failure.
- Guards, red at the proof `test(control): proof 0.39.19`:
  - `all_stderr_lines_are_classified_and_new_classes_exist_0_39_19`;
  - `capture_failure_carries_the_exit_status_0_39_19`, on real `/bin/sh` children: `no_space` and exit 3, SIGKILL giving `signal:9`, detail with `exit_code` or `exit_signal`, a malformed exit never published.
  - The 0.39.17 guards are unchanged and still hold.
  - Mutation: revert to « first line only » and the guards turn red.

## 0.39.18 — startup subscription verification per profile: one unverifiable profile no longer revokes VERIFIED for all (CLAUDE1 #13 7387635337, ANR2 7387594561)

- **The defect, older than 0.39.17.** At startup, `verify_startup_profiles_against_open5gs` checked every `configured` profile against Open5GS (`lookup_many`, `polaris.owned` filter) and stopped at the **first** failure (`?`). The coverage was then **empty**, and `apply_startup_subscription_verification` set `subscription_verified = false` on **every** candidate profile.
  - UE-04 is `configured`, created by `provisioning_slot` at 16:26Z, and its subscriber is not `polaris.owned`. It therefore made UE-02 and UE-03 lose `VERIFIED` at each restart after it: the 0.39.17 pose, then the rollback to 0.39.16. The voice-call prerequisite was lost with them.
- **Change.** Each profile is verified on its own (`collect_startup_verification`): identity, presence of the `polaris.owned` subscriber, and profile-to-record agreement.
  - A failure leaves **that profile alone** unverified.
  - The first error code is kept for the `provisioning_attestation` audit, with `uncovered_ue_ids`.
  - Only a database failure (`lookup_many`) stays global, as before.
- **Unchanged**: the 0.39.17 capture error class, and the per-profile `validate-provisioning` path.
- Guard, red at the proof `test(control): proof 0.39.18`: `one_unverifiable_profile_never_revokes_the_others_at_startup_0_39_18`. With UE-02 and UE-03 verified and UE-04 not found, UE-02 and UE-03 stay `VERIFIED`, UE-04 alone is uncovered, and the first error is kept. Mutation: put back the « first error empties the coverage » and the guard turns red.

## 0.39.17 — a capture that never says « listening on » names the class of tcpdump's first error (order #13 7382223291 §1)

- **The need.** On 0.39.16 the UE-02 → UE-03 call failed with `IMS_CALL_CAPTURE_NOT_READY`: tcpdump did not print « listening on » within 5 s. ANR2's read-only checks (7382354106) found 0 AppArmor `DENIED` line in the call window, and they do not tell the possible causes apart. The event carried the code alone, and stderr was read only to look for « listening on ».
- **Change.** `wait_for_capture_listening` reads tcpdump's stderr until « listening on ». Otherwise it returns at the deadline (5 s, unchanged), or **as soon as the process closes stderr**, with the class of the first line read. Warnings are skipped: `-i any` first prints « WARNING … promiscuous mode ». The class is one of `apparmor`, `permission_denied`, `no_such_device`, `no_such_file`, `filter_syntax`, `nsenter_failed`, `exited`, `exited_silent` or `timeout`.
  - The line itself (paths, interfaces, addresses) is **never** recorded. Only a class from the list `CAPTURE_ERROR_CLASSES` reaches the event.
- **Events.**
  - `voice_call` `FAILED` now records `{"error":"IMS_CALL_CAPTURE_NOT_READY","error_class":…}` for the UE whose capture did not start. Before, no event was recorded for it.
  - `n2_qos` `FAILED` records `{"error":"N2_QOS_CAPTURE_NOT_READY","error_class":…}`, plus `dnn` on the PDU path.
  - The `voice_call` step fails with the JSON error `{"error":"IMS_CALL_CAPTURE_NOT_READY","error_class":…}`, the pattern of `iperf_failure`. The step record keeps `error` = the code exactly, and gets the class in `failure_evidence`, which the Execution Monitor shows.
- **Unchanged.**
  - The step `error` code read by the web stays exactly `IMS_CALL_CAPTURE_NOT_READY`, so the `api.ts` messages are unchanged.
  - The tcpdump arguments of 0.39.16 (`/dev/shm`, `-Z root`), the 5 s deadline, and the kill and removal of the file on failure are unchanged.
  - Cause not fixed here, because it is still OPEN. This version makes it readable at the next call.
- Guards, red at the proof `test(control): proof 0.39.17`:
  - `tcpdump_first_error_is_classified_0_39_17`;
  - `capture_readiness_wait_reports_the_error_class_0_39_17`, on real `/bin/sh` children: ready; permission denied without waiting for the deadline; warning then error; missing binary through `timeout(1)`; silent exit; slow start;
  - `capture_error_detail_carries_code_and_class_only_0_39_17`.

## 0.39.16 — transient pcaps in a private tmpfs and removed on every exit path, subscriber read failure reported as such, memory guard 2 able to give a verdict (order #13 7379947960)

- **Transient captures in RAM.** Before, `CallPcap` (voice call) and `N2QosCapture` (N2 5QI) wrote raw pcaps under `std::env::temp_dir()`, which is on ext4 for the service. ANR2 stopped the voice call on that point (7379923751). Those pcaps hold identities and addresses.
  - They now go to `/dev/shm/polaris-control-captures`, or to `POLARIS_CAPTURE_DIR` if it is set.
  - That directory is checked to be on **tmpfs** (`/proc/self/mountinfo`). If it is not, no capture is written: `CAPTURE_DIR_NOT_TMPFS`.
  - It is a real directory, not a symlink, set to **0700**.
  - It is prepared **once per process**: the `polaris-*.pcap` files left by a previous process are purged then, so a capture in progress is never touched. Other files are left alone.
- **Removal on every exit path.**
  - `Drop` on `CallPcap` and on `N2QosCapture`: a capture abandoned without `finish` or `stop` stops its process (SIGTERM to `timeout`, which passes it on to tcpdump, then SIGKILL), then removes its file.
  - Before, the file and a running `tcpdump` stayed behind when, for example, the callee's capture failed after the caller's had started, or a `?` happened between `start` and `finish`. The same held when a UE start failed after the N2 capture had started.
  - A process that has already been waited for is never signalled (no recycled PID).
  - `N2QosCapture::stop` hands its path over to decoding, which removes it as before.
  - **Parked N2 captures are removed at the end of every job** (order 7380428658 §3 (a), CLAUDE1 7380223173). `decode_parked_n2` now runs for the job's UEs whatever the outcome. Before, they were decoded only on a `detach` or in a voice call, so after `tpl-high-runner` or `simple-data-ul-dl` they stayed until Control restarted. Guard: `parked_n2_captures_are_removed_at_the_end_of_every_job_0_39_16`, red at the proof `test(control): proof 0.39.16 (2)`.
- **tcpdump `-Z root`**: tcpdump keeps its privileges so it can open its file in the 0700 directory. Declared: before, it could drop to its system user once the interface was open.
- **Subscriber read failure** (CLAUDE1 7378746568 nit 1).
  - At start, a failed subscriber read now answers **503 `OPEN5GS_DATABASE_UNAVAILABLE`** (`subscriber_error`, as `get_ue_profile` does), no longer 423 `IMS_DNN_NOT_SUBSCRIBED`.
  - `/ues` publishes no UE with `ims` in that case.
  - A failure is never cached.
- **0.39.14 memory guard 2**: 10 responses instead of 2,000. It measures the **peak** (`VmHWM`), which is reached at the first response when the whole history is cloned. In debug, 2,000 calls gave no verdict within 1 h 48 (ANR1 7377659796).
- Guards, red at the proof `test(control): proof 0.39.16`:
  - `transient_captures_stay_in_a_private_tmpfs_and_are_removed_0_39_16`: tmpfs detection component by component, 0700, purge of leftovers only, and removal of the file plus stop of the process when a capture is abandoned;
  - `ims_subscriber_read_failure_is_reported_as_database_unavailable_0_39_16`.
- Existing guard adapted, override type only: `ims_definitions_need_the_ims_dnn_on_each_ue_subscriber_0_39_15` passes `Some(Ok(set))`.

## 0.39.15 — IMS: the first REGISTER can run, any UE profile can register, register refusal read from the status line (order #13 7377156316)

- **(C2) Prerequisites separated from voice availability** (CLAUDE1 7376877433). 0.39.12 (e) gated every IMS step on `ims_available`, which is true only after a REGISTER 200 has been observed. That REGISTER could therefore never be launched: a deadlock, which is CLAUDE2's defect.
  - New `ims_prerequisites`: the Kamailio ims-lite container is running, and the digest file and the client script exist. Existence only; neither file is read.
  - These prerequisites now gate `pdu_establish(ims)`, `ims_register` and IMS definitions, in the list, the assignment and the start. They are read before the catalog lock.
  - In `/capabilities`, `ims_register` is executable on the prerequisites. `voice_call` also requires voice to be available (200 observed); otherwise it stays 423 `IMS_NOT_AVAILABLE`.
  - At run time, `voice_call` still requires both UEs to be registered in the same job (`IMS_CALL_REQUIRES_REGISTERED_UES`).
  - Declared:
    - the subscriber holding the `ims` DNN, which depends on the UE, is checked by (C2b) below;
    - the prerequisite check costs one `docker inspect` per list, assignment, start or `/capabilities` call, where `ims_available` used to be read from memory.
- **(C2b) Per-UE prerequisite: the UE's subscriber serves the `ims` DNN** (order 7378494483). This was missing from the first head (`e117f18`), even though the C2 order listed it.
  - Source: the same as the `ims.configured` field of a UE profile view: the profile's identity, then `subscriber_backend.lookup_many`, then `subscriber_serves_ims`, now shared with that view.
  - Start: a definition that requires IMS is refused, 423 `IMS_DNN_NOT_SUBSCRIBED` (« Non exécutable : abonné sans DNN ims. »), if one of its UEs does not have the DNN. It is re-read at each start.
  - `/ues`: each item carries `ims_subscribed`, read at most once every 30 s (`IMS_SUBSCRIPTION_TTL`, since `/ues` is polled every 10 s), before the controller lock.
  - « UE du lab »: on that UE's row, an IMS scenario is greyed with « Abonné sans DNN ims » (`ueIncompatibility`, `requiresIms` at any depth).
  - Declared:
    - a subscriber read that fails returns no UE, so IMS is refused, which is the prudent side;
    - after a DNN is added in Open5GS, the row greys out for up to 30 s more, while the start already reads the new state;
    - the assignment of a scenario to a profile does not check this prerequisite.
  - Guards, red at the proof `test(control): proof 0.39.15 (3)`: `ims_definitions_need_the_ims_dnn_on_each_ue_subscriber_0_39_15` (start, `/ues`, shared predicate), and in `lab.test.tsx`, « greys an IMS scenario on a UE whose subscriber lacks the ims DNN ».
- **(C1) SIP client name and AoR derived from the UE profile id.** `UE-02` gives `sip-ue-02` and `ue02`, and `UE-<1 to 4 digits>` is accepted. Before, only `UE-201` and `UE-05` were allowed, and UE-02 and UE-03 got `IMS_UE_NOT_AUTHORIZED`. Names already in service are unchanged. Kamailio ims-lite accepts any AoR in its domain (SOP §3).
- **Register refusal read from the status line** (CLAUDE1 7376877433 (b)). Success is detected as before. A refusal now comes only from the code of a registration status line (`{0/UDP/v4} 401 …` or `403 …`). Before, any "401" in the client log, such as a port or an address, ended the REGISTER as refused.
  - **The refusal is concluded only at the 30 s deadline** (order 7377435423, CLAUDE1 7377432602). `docker logs` is cumulative, so a 401 challenge, if baresip logs it, stays visible until the 200 arrives. Success stays immediate.
  - Declared deviation from the order's wording: the rule "same line seen on two successive polls" was not coded, because it does not protect a cumulative log. The order's other branch, "at the deadline", was coded.
  - Cost: a real refusal is reported after 30 s instead of about one second. The poll loop also reads the log once at the deadline.
  - Guard: `ims_register_refusal_is_concluded_only_at_the_deadline_0_39_15`, red at the proof `test(control): proof 0.39.15 (2)`.
- Guards, red at the proof `test(control): proof 0.39.15`:
  - `ims_client_name_is_derived_from_the_ue_profile_id_0_39_15`;
  - `ims_prerequisites_unlock_the_register_but_not_the_call_0_39_15`;
  - `ims_register_outcome_reads_the_status_line_not_any_401_0_39_15`.
- No change for Open5GS, Kamailio or the web client: the web version follows the API version.

## 0.39.14 — polled routes stop re-allocating: paged History, cached LTE status, bounded traffic sessions, History polled only on its page (order #13 7366502077)

- Control grows by about 35 MB per 15 min **without any job** (ANR2 7365941076). The code inventories of CLAUDE1 and CLAUDE2 agree that no collection grows at rest, so the growth comes from what runs at rest: the UI polling. Mechanism hypothesis: large transient allocations the heap does not return. This lot removes them from the two candidate routes, whatever the verdict of the observation.
- **(r1) `GET /scenarios/history` paged.**
  - `?limit=`, 50 by default, capped at `MAX_HISTORY_IN_MEMORY`. The most recent records are returned in history order, with `total` and `limit`.
  - The body is written record by record (`history_response_body`), each one cleaned in turn: the whole History is no longer cloned in one block.
  - **The GET no longer refreshes or persists**: `/scenarios/status`, polled every 2 s, already does.
- **(r2) LTE status cached.**
  - `LteStatusCache`: TTL 5 s, a single computation in flight (`flight`), the others re-read its result. It serves the polled routes `/lte/status`, `/lte/profiles/…`, `/capabilities`, `/lab`, `/nodes` and `/ues`.
  - Each computation ran several `docker logs --tail 400` and `docker exec` calls. The LTE gestures (`start/stop_lte_component`, `ensure_lte_attached`) still read the fresh status, and starting or stopping a component empties the cache.
  - The `docker logs` reads were already bounded (`--tail 400`/`--tail 200`).
  - Declared: an error is cached too, for 5 s.
- **(r3) `TrafficSessionStore` bounded.**
  - At most 256 **finished** sessions are kept in memory. The oldest are appended, with their samples, to `traffic-sessions-archive.jsonl` (mode 0600). They leave memory only once the write has succeeded.
  - A running session is never evicted, and nothing is deleted.
- **(r4) UI.** The History is polled (10 s) **only on the History page**. The Console reads its last 4 runs once (`?limit=4`).
- Existing tests adapted, with reason: the seven direct calls `history(State(…)).await.0` go through `history_payload`, which asks for the widest page, since the handler now takes the query and returns a body. Their assertions are unchanged.
- Guards, red at the proof `test(control): proof 0.39.14`:
  - `history_response_serves_the_most_recent_page_0_39_14`;
  - `history_polling_stays_under_a_memory_ceiling_0_39_14`: in a **separate process**, 2,000 responses on 256 records of 300 steps, with peak growth under 16 MiB;
  - `lte_status_is_cached_and_computed_once_in_flight_0_39_14`;
  - `terminal_traffic_sessions_are_bounded_and_archived_0_39_14`;
  - `historyQuery.test.ts`.
- **Startup bound persisted** (ANR2 7375002560). At startup, `load_job_runtime` reads `jobs.json`, recovers interrupted jobs and bounds the history (0.39.13 m1). When the bound has archived records, `jobs.json` is rewritten at once (`persist_runtime_at`).
  - Before, the startup archived the excess but left `jobs.json` with it until the next persistence, which only a finished job triggers now that the GET no longer persists (r1). Each restart before that archived the same records again, in duplicate.
  - Declared: a startup over the bound now rewrites `jobs.json` (same streamed, temporary-then-rename write, same mode). A crash between the archive append and the rename can still duplicate that one batch.
  - Guard: `startup_bound_is_persisted_and_a_second_start_archives_nothing_0_39_14`, red at the proof `test(control): proof 0.39.14 (2)`.

## 0.39.13 — Control no longer accumulates memory: bounded history, streamed persistence, audit read as a stream (order #13 7365264236)

- Acceptance run of 0.39.11 (ANR2 7365028484, 7365109202): `polaris-control` was killed by the OOM killer twice, at 01:33Z and 01:45Z. The `anon-rss` was about 200 MB for a `MemoryMax` of 256 MiB, on unrelated scenarios (a 1 MiB transfer included). This is Control's own memory, so any job could be cut. Causes traced in the code (CLAUDE2 7365038446, CLAUDE1 7365064047, 7365139809).
- **(m1) Bounded history.** At most `MAX_HISTORY_IN_MEMORY` = 256 records stay in memory, on the model of `MAX_CPU_DECISIONS`.
  - Every addition goes through `push_history`. The completion path (`refresh_runtime_with_state`) and the startup load are bounded too: the lab's file holds 339 records.
  - Older records are written cleaned (`sanitize_history_record`), appended to `jobs.history-archive.jsonl` next to the state file (mode 0600). They leave memory only once that write has succeeded. **Nothing is ever deleted.**
- **(m2) Streamed persistence.** `persist_runtime` writes the document compact, one cleaned record at a time, through a `BufWriter`. It writes to a temporary file, then renames it.
  - Before, each call held two full copies of the history plus a `pretty` buffer, on 22 call sites, including the step polling during a job.
  - A failed write no longer leaves a truncated file in place of the previous one.
- **Mode of `jobs.json`** (CLAUDE1 7365404721). The temporary file of (m2) takes the mode of the existing `jobs.json` (`set_permissions`, so independent of the umask), or 0600 if there is none. Without this, the first persistence after the pose would have replaced a 0600 file with one at the default mode. Declared: a `jobs.json` created for the first time is 0600, where it used to be at the umask mode. Guard: `persist_runtime_keeps_the_mode_of_the_existing_state_file_0_39_13` (0600 and 0640 kept), red at the proof `test(control): proof 0.39.13 (2)`.
- **(m3) Audit as a stream.** `GET /scenarios/history` reads the audit line by line (`read_until`), and only decodes lines containing `http_refusal`. It does so **before** taking the `runtime` lock. Before, the whole append-only audit file was loaded on each call, under that lock. The aggregate is unchanged (`add_certified_error` / `certified_error_groups`).
- Guards, red at the proof `test(control): proof 0.39.13`:
  - `history_is_bounded_in_memory_and_the_oldest_record_is_archived_0_39_13`: 257 jobs give 256 in memory, and the archive holds the oldest;
  - `audit_is_read_as_a_stream_under_a_memory_ceiling_0_39_13`: a 50 MiB synthetic audit, generated on the fly with no file, is read in a **separate test process** (`audit_stream_memory_probe_child_0_39_13`, CLAUDE1 7365280394). The peak growth (`VmHWM` − `VmRSS` before) must stay under 32 MiB, and the aggregate count is checked.

## 0.39.12 — IMS scenarios are not offered while the IMS is unavailable; test definitions hidden on « UE du lab » (order #13 7364298883)

- Real acceptance run of 0.39.11 on UE-02 (ANR2 7364245460): 6 OK; the 3 IMS scenarios FAILED with `IMS_PDU_PENDING`, because the network does not grant the `ims` PDU. CLAUDE1 7364278708 traced both points below.
- **(e) IMS.** `scenario_definition_block_reason` now takes the lab's IMS availability, given by the same check as the voice header: `ims_available` = `voice_status_value(...)["voice"]["available"]`, i.e. an IMS REGISTER 200 really observed. `voice_status` itself is unchanged; its body is extracted into `voice_status_value`.
  - A definition with `ims_register`, `voice_call` or `pdu_establish` on DNN `ims` is non executable while the IMS is unavailable: `IMS_NOT_AVAILABLE`, « Non exécutable : IMS non disponible au lab. »
  - The same contract applies to the selector (listing view), to assignment and to `POST /scenarios/start`, which answers 423.
  - Declared: `voice_call` is added to the two step types of the order, because a call needs the IMS.
  - Declared, OPEN: the availability comes from an observed REGISTER 200, so an IMS scenario cannot itself make the IMS available again. A REGISTER observed by another path (the voice client) is needed.
- **(d) Test definitions.** `isTestDefinition` (`anr2-`, `test-`) is shared in `labShared.tsx`. It is used by `isListed` (Scénarios page), by the « UE du lab » picker (`runnable` and `blocked`), and by the « Non exécutables en 5G » card. Nothing is deleted.
- **Test changed, with reason:** the start test of `tpl-voice-short` expected 422 `VOICE_TWO_DISTINCT_UES_REQUIRED`. Without an observed IMS on the bench, the start now refuses first with 423 `IMS_NOT_AVAILABLE`. The `tpl-small-traffic` assignment test passes the new IMS argument.
- Guards: `ims_definitions_are_not_executable_while_ims_is_unavailable_0_39_12` and `lab.test.tsx` « 0.39.12 (d) », red at the proof `test(control): proof 0.39.12`.
- **(f) UL measurement** (order 7364630103, CLAUDE1 7364543908, ANR2 7364506428). The UL receiver's JSON (`iperf3 -s -1 -J` in the DN container) was awaited then thrown away (`let _ = receiver_output`). The received counter is now read from it when the client report has no `server_output_json`, so a full transfer no longer shows `IPERF3_SERVER_OUTPUT_MISSING;IPERF3_UL_RECEIVER_ZERO_BYTES`. The measurement contract is unchanged: a warning never fails the step. The parsing is extracted into `ul_iperf_measurement`. Guard: `ul_measurement_reads_the_receiver_report_when_server_output_is_missing_0_39_12`, red at the proof `test(control): proof 0.39.12 (2)`.
- **(g)** The definitions list reads the IMS availability once per call (`scenario_definition_view_with`), like `dl_available`. Single-definition responses keep computing it. No behaviour change, no dedicated guard.
- **(h) `GET /capabilities`** uses the same IMS criterion as (e): without an observed REGISTER 200, `ims_register` and `voice_call` leave `executable_scenario_step_types` and are listed in `unavailable_scenario_step_types` with 423 `IMS_NOT_AVAILABLE`. **Tests changed, with reason:** `capabilities_publish_executable_and_locked_scenario_step_types` and `capabilities_publish_bounded_ims_register_independently_from_dl_sender` expected `ims_register` to be executable on a bench without IMS. They now expect it locked; they are the guards of (h), red at the proof (2).

## 0.39.11 — a scenario that cannot succeed on 5G is never offered as runnable (order #13 7360863117, plan CLAUDE1 7360873718 §0 and (a))

- Sadok's capture of 02/12: UE-02 (5G SA) offered « 5G SA Data UL — UDP 1 Mbit/s ». The 5G path refuses UDP by construction (`TRAFFIC_UDP_NOT_MEASURED_ON_5G`). Root cause (CLAUDE1): the lab's stored `tpl-5g-*` definitions from before 0.37.0 still declare UDP (builtin version 1 never bumped). `definition_support_status` judges the code descriptor (TCP), so the listing said `SUPPORTED`, `executable: true`.
- **Executable is judged on the stored steps.** `scenario_definition_block_reason` runs the contract the execution applies (`five_g_traffic_step_contract`) on every resolved `traffic_ul`/`traffic_dl` step. A refused step makes the definition non executable, with its reason:
  - `TRAFFIC_UDP_NOT_MEASURED_ON_5G`, « Non exécutable : UDP non mesurable en 5G. » ;
  - `TRAFFIC_PROTOCOL_INVALID` ;
  - `TCP_EXPLICIT_AUTHORIZATION_REQUIRED` ;
  - `TRAFFIC_STEP_PARAMETER_INVALID`.
  `POST /scenarios/start` refuses such a definition up front (422 and the message) instead of failing at the step.
- **No false OK from an invalid definition.** The listing turned a resolution error into « executable » (`.ok().flatten()`). It is now `executable: false`, `SCENARIO_DEFINITION_INVALID`, « Non exécutable : définition invalide. »
- UI « UE du lab » (simulator-control 0.39.11): a non-executable definition stays in the picker, greyed (`disabled`), as « <name> — <reason> », and can never be chosen. The executable ones are unchanged.
- **(a0) Migration by content** (order 7361097836, GO for the lab at the pose). A stored `tpl-` template whose content (name, description, loop, RAT, simulator, steps and parameters; neither version, timestamps nor archiving) differs from the code's, **at equal version**, is replaced by the code's. The old definition goes to the audit, like a version upgrade. The operator's archiving is kept, in both cases. A newer stored version is never touched, user (non-`tpl-`) definitions are never touched, and a second startup changes nothing. The lab's `tpl-5g-data-ul`/`-dl` (v1, UDP) thus become the code's TCP definitions again.
- **No false `SUPPORTED`.** `definition_support_status` judges the stored steps first: a 5G definition with a step declaring UDP is `BACKEND_REQUIRED`, even under a TCP template id. Its block reason stays the precise one (`TRAFFIC_UDP_NOT_MEASURED_ON_5G`), and the UI greys it whatever its `backend_support` (LTE excepted).
- **Production build** (order 7362220575; ANR2 7362199755, CLAUDE1 7362216242): `npm run build` failed at `tsc -b` with TS2559 on `blockedReason(d)` (`LabUes.tsx:260`), because `WireScenarioDefinition` did not declare the `executable`/`execution_block_reason`/`execution_message` fields the server sends. They are now declared, and the casts `(d as { executable?: boolean })` are removed. No behaviour change. Vitest does not check types; the guard is `npm run build`.
- **(a) per UE** (plan CLAUDE1 7360873718 (a), review 7361280306). On each row of « UE du lab », a definition that does not start the UE is greyed with its reason when the UE cannot run it:
  - traffic alone (first step `traffic_ul`/`traffic_dl`) needs a running UE with an ACTIVE PDU session, otherwise « UE sans session PDU active » (the traffic target does not resolve);
  - detach alone needs a running UE, otherwise « UE arrêté » (`UE_NOT_STARTED`).
  It can never be chosen or launched on that row.
  - Declared gap: done in the UI from the row's fields (`process_state`/`registration_state`, `pdu_session`), without the `GET /ues/:id/scenarios` route of the plan. The server still refuses at run time.
  - Guard: `lab.test.tsx` « 0.39.11 (a, per UE) », red at the proof `test(control): proof 0.39.11 (5)`.
- **(b) « Hors service : <raison> »** (UI « UE du lab »). A UE that can run nothing says why, before any last event, and its **Lancer** stays disabled:
  - shared UE: `SHARED_UE_PROTECTED` or the server's reason;
  - LTE: certification required;
  - subscriber not verified;
  - 5G UE with no executable 5G scenario: « aucun scénario exécutable ».
  Guard: `lab.test.tsx` « 0.39.11 (b) », red at the proof `test(control): proof 0.39.11 (3)`.
- **(c) « Cloner en TCP ».** After (a0) the system templates are TCP. A **user** 5G definition whose traffic declares UDP is never rewritten (operator data). It stays non executable with its reason, and the scenarios page lists it under « Non exécutables en 5G » with a « Cloner en TCP » action.
  - `POST /scenario-definitions/:id/clone` takes `as_tcp: true` (`clone_definition_as_tcp`): every `traffic_ul`/`traffic_dl` step declaring UDP, nested ones included, becomes TCP with `tcp_authorized`. The clone is named « <name> (TCP) » and keeps its `source_definition_id`. The source is untouched.
  - A definition without 5G UDP traffic, or an LTE one, is refused with `SCENARIO_CLONE_TCP_NOT_APPLICABLE`. Without `as_tcp` the clone is unchanged.
  - Guards: `clone_as_tcp_rewrites_udp_5g_traffic_steps_0_39_11` and `lab.test.tsx` « 0.39.11 (c) », red at the proof `test(control): proof 0.39.11 (4)`.
- Guard updated, with reason: `a_stored_udp_5g_traffic_step_is_not_executable_0_39_11` expected `SUPPORTED` for the stored UDP copy and now expects `BACKEND_REQUIRED`, which is the fix itself.
- Guards: `a_stored_udp_5g_traffic_step_is_not_executable_0_39_11`, `an_invalid_stored_definition_is_not_executable_0_39_11`, and `lab.test.tsx` « 0.39.11 — a non-executable 5G scenario is greyed… », all red at the proof `test(control): proof 0.39.11`.

## 0.39.10 — scenario steps make real gestures, and never say OK for a gesture not made (orders #13 7356954287, 7357039049, decisions 7357401008)

- Lab run of 02/12 19:42Z (Sadok): `registration`, `pdu_establish` and `detach` were OK on UE-02, already running since 18:35Z, while no Registration, PDU establishment or Deregistration reached the AMF (CLAUDE1 #13 7356825602). `registration` was even written OK without reading anything.
- **Real cycle.** `ue_start` on a UE already running **and owned by Control** stops it for real through `stop_one_live_for_definition` (PDU release and switch-off Deregistration, then stop). `STOPPED`/`INACTIVE` must be observed within 30 s (`STOP_NOT_OBSERVED` otherwise, event `cycle_stop`). It is then started, and `REGISTERED` then `ACTIVE` must be observed within 60 s (`CYCLE_START_STATE_NOT_OBSERVED` otherwise). Only then does the UE count as started by the job. Registration and PDU establishment are really played. The UE is recorded for restore before the stop.
- **Restore.** After a real `detach` (`STOPPED`/`INACTIVE`), a UE running before the job is started again, and `REGISTERED` then `ACTIVE` must be observed within 60 s. The event is `restore` `RESTORED`; its success outcome is `RESTORED` so that its badge differs from OK. The cleanup of a job that did not complete restores it too, after its stops. A restored UE stays out of `started_ues`. **A failed restore is never retried**: `restore` `FAILED` with the cause and `left_not_running` (registry not RUNNING; after a refused launch the registry shows `UNKNOWN`, not a proven stopped container), the UE leaves the restore set and is stopped if a start left it running, and the step fails.
- **Detach-only scenario** (`tpl-5g-deregistration`) on a UE owned by Control and running before the job: real detach, then restore.
- **Shared UE** (not owned by Control, e.g. historical UE-01): never stopped. It is read by `observe_shared`, since it has no launch approval: `registration` `OBSERVED` (`FAILED` `REGISTRATION_NOT_OBSERVED` if not registered, never `LIVE_RUNTIME_APPROVAL_MISSING`), `detach` `PRESERVED`. Its route cleanup is skipped when Control owns no traffic target for it.
- `registration`: never written without reading the UE. `OK` only after a start by the step, `OBSERVED` for a shared UE kept running, `FAILED` `REGISTRATION_NOT_OBSERVED` otherwise.
- `pdu_establish`: the outcome is recorded only after `ACTIVE` is observed **and** the policy routing is in place. A routing failure is `FAILED` alone. `OK` when the PDU came up during the job (established by the step, or opened by UERANSIM after the job's start). `OBSERVED` for a DNN present on a UE the job did not start (an unknown prior state counts as present).
- UI « Suivi UE » (simulator-control 0.39.10, aligned on Control as in 0.37.5): `OBSERVED`, `PRESERVED`, `RESTORED` badges in the `run` colour, distinct from OK; steps « Arrêt de l’UE (cycle) » and « Remise en service ». No layout change.
- Unchanged: `gnb_ngap_check` (gNB restarted by Control when NGAP is down), declared to Sadok.
- Round 2 guards (proof `test(control): proof 0.39.10 round 2`, red on `c0f3ef5`): (a) rewritten for a shared UE without launch approval, `control_03910_shared_ue_without_approval_is_observed_then_preserved`, `control_03910_pdu_routing_failure_is_failed_without_ok`, `control_03910_failed_restore_is_explicit_and_never_retried`, `control_03910_detach_only_on_owned_running_ue_is_real_then_restored`.
- Two 0.36.29 guards encoded the behaviour this order replaces (a pre-existing owned UE kept untouched) and are adapted in this commit: `control_03629_final_detach_preserves_preexisting_voice_ue_and_stops_job_started_peer` becomes `control_03910_final_detach_restores_cycled_voice_ue_and_stops_job_started_peer`; `control_03629_persists_initial_states_and_cumulative_started_ues` now expects UE-05 in `started_ues`, `restore_requested` and UE-05 restored. Both use `CyclingUeRuntime`, `FakeLiveUeRuntime` cannot restart a stopped UE.
- Guards (proof `test(control): proof 0.39.10`, red on 0.39.9 `ed40c58`): (a) `control_03910_running_unregistered_ue_is_never_registration_ok`, (b) `control_03910_running_owned_ue_is_really_cycled_by_ue_start`, (c) `control_03910_detach_is_real_then_restores_the_preexisting_ue`, (c bis) `control_03910_failed_job_cleanup_restores_the_cycled_ue`, (d) `control_03910_shared_ue_is_observed_and_preserved_never_stopped`, UI `shows the real cycle, the restore and the honest statuses`. Test double `CyclingUeRuntime`.

## 0.39.9 — the implicit probe is the Analyzer local probe (M3d-3e)

- Order #10 7315229642 §2, option (a) of CLAUDE1 7315045620. `DEFAULT_PROBE_ID` becomes `oiran-vprobe-local-01`, the local probe of the Analyzer registry (common identifier decided in 7304988076 §0). `probe-01` was refused by the Analyzer LTE import (lot 31).
- Persisted state with the old name is read without refusal: a `configuration.json` that explicitly declares the old implicit probe (`probe-01`, 13 dumpcap, `oiran-lab-capture-1`) is read as the current implicit probe, logged `PROBE_DECLARATIONS_LEGACY_DEFAULT_MAPPED` with `probe_id_provenance = "legacy_default_mapped"` (lot 30b word). Any other declaration of `probe-01` is kept. A default configuration is never written (`skip_serializing_if`), so `configuration.json` stays byte-identical to 0.37.5.
- Inventory of what read `probe-01` (36bcc18): only `default_probe_declarations()`. History: no `probe_ids` for the default declaration since 0.39.8 (0.39.7 never posed, so no record holds `probe-01`). LTE evidence: a single-probe run writes no `probe_id`, so no `capture:probe-01:<plane>` key exists. Control `/health` shows no probe id. Tests: the M1 guard "explicit implicit probe = 0.37.5 file" still holds through the mapping; the interop generator keeps `probe-01` on purpose as the unknown-probe witness.
- Guard `m3d3e_default_probe_is_the_analyzer_local_probe` (red on 0.39.8 `36bcc18`). Must be posed before any probe declaration (barrier B2).

## 0.39.8 — no probe_ids for the default probe declaration (M3d-3a, CLAUDE1 reserve)

- CLAUDE1 7315045620, option (b): with the **default** probe declaration (implicit probe `probe-01`, absent from the Analyzer registry), History records get **no** `probe_ids` key, so the single-probe History is unchanged and does not record that identifier. A non-default declaration writes the sorted declared ids as in 0.39.7. The key is inserted only when present (no `null` key).
- Guard `m3d3a_default_probe_declaration_writes_no_probe_ids` (red on 0.39.7 `d960203`). Test helper `process_job` uses `probe_ids: None`.
- Still open, to arbitrate: aligning `DEFAULT_PROBE_ID` with the Analyzer local probe `oiran-vprobe-local-01` (option a) before any probe is declared.

## 0.39.7 — recipe History records carry the declared probe ids (M3d-3a)

- Order #10 7314905888 §2, audit 7244838926 point 6. Every History record created at a recipe start — certified scenario job (`job_json`), mock and live scenario definitions, certified start failure — carries `probe_ids`: the probes **declared** in the configuration, sorted, frozen at the start. No call to the Analyzer.
- `probe_ids` is a History key (`HISTORY_RECORD_KEYS`), so the History filter returns it intact (audit trap C5). Older records have no `probe_ids`; nothing is rewritten.
- Guard `m3d3a_recipe_history_records_carry_the_declared_probe_ids` (red on 0.39.6 `1d27a4d`). Test helper `process_job` gains the new field (mechanical).

## 0.39.6 — interop fixture generator: probe id checked, 0.39.5 note corrected (test only)

- `POLARIS_INTEROP_PROBE` must follow the probe id rule of M2 (`valid_probe_id`): the value names a directory and can never be a path. Review CLAUDE1 #10 7305061129.
- Correction of the 0.39.5 entry: with the default probe, the generator writes the same **cases** as 0.39.4 (`none`, `probe-01`). Only `none` is byte-identical. The events of `probe-01` now carry `probe_id`, so its events file and digests differ from 0.39.4.

## 0.39.5 — interop M1b fixture generator takes the probe as a parameter (test only)

- `m1b_interop_fixture_generator` reads the probe of the with-probe case from `POLARIS_INTEROP_PROBE` (default `probe-01`, the 0.39.4 behaviour). Cases written under `POLARIS_INTEROP_OUT`: `none`, `<probe>`, and `probe-01` as the unknown-probe witness when another probe is requested. Events of a with-probe plane carry `probe_id`; the `none` case is byte-identical to 0.39.4. The mixed case uses the requested probe plus a second one and is still refused by Control (`LTE_EVIDENCE_BUNDLE_SPANS_PROBES`). Order #10 7304988076 §3, step 2 of note 7303556725. No production code changed, nothing to deploy.

## 0.39.4 — 2026-11-29 — Générateur de fixture d'interopérabilité M1b Control ↔ Analyzer (tests seulement)

Test seul, sans aucun changement du binaire. Ordre cœur #10 7262919858 §3.1. Sur 0.39.3 `69e9e54`.

- `write_interop_release` écrit une release synthétique complète. Elle comprend un pcap, des événements au format `session_engine::EventRecord` (même forme que `build_bundle()` de `OIRAN/live-probe/src/lte_evidence.rs`) et des SHA-256 calculés sur les fichiers écrits.
- `m1b_interop_fixture_generator` passe par le vrai chemin Control (`finalize_authorized_evidence_release` puis `build_oiran_evidence_envelope`). Il traite deux cas d'émission, sans sonde et avec `probe-01`, et vérifie que Control refuse lui-même une preuve qui mêle deux sondes (`LTE_EVIDENCE_BUNDLE_SPANS_PROBES`).
- **Sans variable**, le test vérifie dans un répertoire temporaire, puis le supprime. **Avec `POLARIS_INTEROP_OUT=<répertoire absent ou vide>`**, il y laisse, pour chaque cas, `envelope.json` et le bundle, à importer par l'Analyzer. Le répertoire fourni n'est jamais effacé.

## 0.39.3 — 2026-11-29 — Lot M1b refait par FUSION sur la production 0.38.2 `f39f09e` (lot M1 posé)

Fusion, sans rebase. Ordre cœur #10 7262814756 §3.1. Parents : M1b 0.39.2 `6989a37`, et la production Control 0.38.2 `f39f09e`, posée à 21:14:21Z (7262716231).

- **Aucun conflit de code.** M1 modifie `apps/api/src/lib.rs` et M1b `apps/api/src/lte_orchestrator.rs`. Les seuls conflits portent sur la version (`apps/api/Cargo.toml`, `Cargo.lock`) et sur le changelog. Ils sont résolus ici, en gardant les deux séries d'entrées dans l'ordre des versions.
- **Contenu identique aux deux têtes testées.** Le contenu fusionné reprend, sans retouche, `f39f09e` pour les sondes déclarées en configuration et `6989a37` pour une preuve par sonde et `probe_id` dans `CaptureRef`.
- **Deux copies identiques de la règle `probe_id`.** Le crate porte maintenant deux fonctions `valid_probe_id`, même règle M2, au caractère près : une dans `lib.rs` (configuration, M1) et une dans `lte_orchestrator.rs` (preuves, M1b). Leur unification est laissée à un lot ultérieur, pour garder ici une fusion pure.

## 0.39.2 — 2026-11-29 — `probe_id` de `CaptureRef` suit la règle de M2 posée en 2.21.210 (lot M1b, correction avant pose)

Patch, sur 0.39.1 `c6db06c`, jamais posée. Relecture CLAUDE2 #10 7258361312. Même règle qu'en configuration (M1 0.38.2) :
- 3 à 63 octets ;
- une première lettre minuscule ;
- l'alphabet `[a-z0-9-]` ;
- jamais 6 chiffres consécutifs.

`LTE_EVIDENCE_PROBE_ID_INVALID` sinon. Le reste est inchangé.

## 0.39.1 — 2026-11-29 — `probe_id` de `CaptureRef` prend l'alphabet de l'Analyzer (lot M1b, correction avant pose)

Patch, sur 0.39.0 `f5958a5`, qui n'a jamais été posée. Relecture CLAUDE2 du pendant Analyzer `a0d7a1f`, #10 7257988184.

- `probe_id` d'une référence de capture : `[a-z0-9-]{1,64}`, comme `safe_id` de l'Analyzer et `probe_id` de la configuration (M1 0.38.1). Sinon `LTE_EVIDENCE_PROBE_ID_INVALID`. Une enveloppe avec sonde produite par Control n'est donc jamais refusée par l'Analyzer pour la forme de son identifiant.
- Le reste est inchangé : une preuve = une sonde, et sans sonde, octet de 0.37.5.

## 0.39.0 — 2026-11-29 — Une preuve LTE par sonde et par run ; `probe_id` dans `CaptureRef` (lot M1b, contrat partagé, NON POSABLE sans GO du cœur)

Mineure. Ordre cœur #10 7247230757 §4 B, reconduit par 7254496892. Audit CLAUDE2 7244838926, points 3, 4 et 5. Base : production 0.37.5 @ `18667e6`. Le lot est **indépendant de M1 (0.38.0)**, non empilé dessus. Preuve rouge : `proof/control-m1b-probe-evidence-on-18667e6`.

- **Point 4** : `CaptureRef` gagne `probe_id`, optionnel. C'est une chaîne opaque déclarée, au format `[A-Za-z0-9._-]{1,64}`, et Control ne la déduit jamais. Absent, il n'est pas écrit : la référence reste à l'octet celle de 0.37.5.
  - Un ensemble de références forme **une preuve d'une seule sonde**. Mêler des sondes, ou des références avec et sans sonde, est refusé par `LTE_EVIDENCE_BUNDLE_SPANS_PROBES`. Un `probe_id` mal formé est refusé par `LTE_EVIDENCE_PROBE_ID_INVALID`.
  - L'unicité du plan reste vérifiée dans chaque preuve (`LTE_EVIDENCE_PLANE_DUPLICATE`). Deux sondes qui voient le même plan publient deux preuves : l'unicité `(probe_id, plane)` se tient au niveau du run.
- **Point 3** : `RunRecord.probe_evidence` contient une preuve par sonde, `bundle_id` et `capture_refs`, indexée par `probe_id`. Le champ n'est pas écrit quand il est vide, et `public_json` ne l'expose que s'il est rempli.
  - Une seconde sonde publie pour le même run.
  - La même sonde qui republie la même preuve est idempotente ; une preuve différente rend `LTE_EVIDENCE_PUBLICATION_CONFLICT`, comme un identifiant de preuve déjà pris par une autre sonde.
  - Une preuve sans sonde et des preuves par sonde ne coexistent jamais sur un run : `LTE_EVIDENCE_PUBLICATION_CONFLICT`.
  - `run.capture_refs` devient l'union des preuves des sondes, dans l'ordre des `probe_id`.
- **Point 5** : avec une sonde, les références d'étape et de liaison s'écrivent `capture:{probe_id}:{plane}`. Sans sonde, elles restent `capture:{plane}`. L'enveloppe d'une sonde ne reprend pas les références déjà publiées par une autre sonde du run.
- **Choix prudent, OUVERT** : pour un run réussi, **chaque** preuve de sonde doit porter les trois plans (`LTE_EVIDENCE_REQUIRED_PLANE_MISSING`). Le cas de sondes qui observent des plans disjoints n'est pas couvert.
- **Contrat partagé, OUVERT** : à `8beb58a`, l'Analyzer (`live-probe/src/lte_evidence.rs`) déclare `LteCaptureRef` en `deny_unknown_fields` et exige `evidence_ref == capture:{plane}` (`:1089`). Une enveloppe qui porte une sonde y serait refusée tant qu'ANR1 n'a pas livré le pendant. Le mono-sonde est inchangé.
## 0.38.2 — 2026-11-29 — `probe_id` suit la règle de M2 posée en 2.21.210 (lot M1, correction avant pose)

Patch, sur 0.38.1 `a957ee3`, jamais posée. Relecture CLAUDE2 #10 7258361312. La règle stricte de l'Analyzer en production (`OIRAN/apps/api/src/polaris_config.rs`, `8beb58a`) impose :
- 3 à 63 octets ;
- une première lettre minuscule ;
- l'alphabet `[a-z0-9-]` ;
- **jamais 6 chiffres consécutifs**, pour qu'un identifiant de sonde ne porte jamais une suite de chiffres de forme abonné.

Elle est plus stricte que `[a-z0-9-]{1,64}` : tout `probe_id` accepté par Control l'est donc par l'Analyzer, quelle que soit la règle qu'il retienne. `PROBE_ID_INVALID` sinon. La sonde implicite `probe-01` est conforme et le mono-sonde est inchangé.

## 0.38.1 — 2026-11-29 — `probe_id` prend l'alphabet de l'Analyzer (lot M1, correction avant pose)

Patch, sur 0.38.0 `8959d25`, qui n'a jamais été posée. Relecture CLAUDE2 du pendant Analyzer de M1b, #10 7257988184 : `safe_id` de l'Analyzer (`live-probe/src/lte_evidence.rs`) n'admet que `[a-z0-9-]`.

- `probe_id` en configuration : `[a-z0-9-]{1,64}` au lieu de `[A-Za-z0-9._-]{1,64}`. Tout `probe_id` déclaré à Control est ainsi accepté par l'Analyzer. Sinon `PROBE_ID_INVALID` au démarrage.
- La sonde implicite `probe-01` est inchangée, et le mono-sonde reste à l'octet celui de 0.37.5.

## 0.38.0 — 2026-11-29 — Les sondes de capture se déclarent en configuration ; le compte `dumpcap` et la garde santé en dérivent (lot M1)

Mineure. Ordre cœur #10 7247230757 §4 A, reconduit par 7254496892. Audit CLAUDE2 7244838926, points 9, 1 et 2. Base : production 0.37.5 @ `18667e6`. Preuve rouge : `proof/control-m1-probes-on-18667e6`.

- **Point 9, déclaration** : `configuration.json` accepte une liste `probes`. Chaque entrée porte trois champs, et tout champ inconnu fait refuser le fichier :
  - `probe_id` : chaîne opaque **déclarée**, jamais déduite d'un nom d'hôte, d'une interface ou d'un conteneur ;
  - `local_dumpcap_count` : nombre de `dumpcap` que la sonde fait tourner sur l'hôte de Control ;
  - `capture_containers` : ses conteneurs de capture, exigés sains.

  La liste est lue et validée au démarrage. Aucune route ne la modifie, et `POST /configuration` la recopie au lieu de l'effacer.
- **Point 1** : `LTE_EXTERNAL_CAPTURE_SET_MISMATCH` et `dumpcaps_preserved` comparent le nombre de `dumpcap` de l'hôte, toujours en égalité stricte, à la **somme des sondes déclarées**. La constante `EXPECTED_EXTERNAL_DUMPCAP_COUNT = 13` est supprimée.
- **Point 2** : la garde santé (`LAB_HEALTH_GATE_FAILED`) exige les conteneurs de capture de **toutes** les sondes, dans l'ordre de déclaration, à la place de `oiran-lab-capture-1` écrit en dur.
- **Une sonde = 0.37.5.** Sans liste `probes`, Control prend une sonde implicite `probe-01` : 13 `dumpcap`, `oiran-lab-capture-1`. Une liste égale à cette sonde n'est pas écrite. `configuration.json`, la réponse de `/configuration`, le compte attendu et la liste des conteneurs exigés restent donc ceux de 0.37.5 (golden à l'octet).
- **Refus au démarrage**, sans complétion :
  - `PROBE_SET_EMPTY` ;
  - `PROBE_COUNT_OUT_OF_RANGE` : plus de 16 sondes ;
  - `PROBE_ID_INVALID` : `probe_id` hors de `[A-Za-z0-9._-]{1,64}` ;
  - `PROBE_ID_SUBSCRIBER_MARKER` ;
  - `PROBE_ID_DUPLICATE` ;
  - `PROBE_DUMPCAP_COUNT_OUT_OF_RANGE` : hors de 1 à 64 ;
  - `PROBE_CAPTURE_CONTAINER_REQUIRED` ;
  - `PROBE_CAPTURE_CONTAINER_INVALID` ;
  - `PROBE_CAPTURE_CONTAINER_DUPLICATE`.

  Une sonde sur un autre hôte, sans `dumpcap` ni conteneur local, est refusée et non surveillée. Ni sa garde ni son transport de preuve n'existent encore (audit, point 11, OUVERT).
- Hors périmètre, inchangés : la preuve LTE (points 3 et 4, lot M1b), l'History (6), la télémétrie CPU (10).

## 0.37.5 — 2026-11-27 — Une clé n'est jamais assainie, jusqu'à la plus longue clé que le système génère ; un marqueur d'abonné est refusé à l'entrée ; une recherche perdue n'est plus avalée (lot C5bis, reprise de C5)

Patch. Ordres cœur #9 7218377047, 7218858535 (règles arbitrées), 7225711657 (C5bis, base et version), refus ANR2 #10 7225668191 de C5 `8ca508b` (0.37.4, jamais posé). Base : 0.37.4 @ `4e848fd` (C10, CLAUDE2), elle-même au-dessus de la production `995a173` (C9). Antériorité mesurée par ANR2 : 1 échec sur 42 passages sur `55f480d`.

Ce lot reprend **tout C5**, dont les règles 2 et 3 restent inchangées, et corrige la borne refusée.

**Le défaut corrigé par C5** : `job_id` passait par le filtre de l'History. Dès que son suffixe portait dix chiffres d'affilée, il devenait `history-…`. Cela arrivait pour environ 1,59 % des jobs de définition, et toujours pour un `scenario_id` certifié horodaté. L'enregistrement était muté en mémoire et sur disque, puis rechargé tel quel par `recover_runtime`. Les recherches par valeur d'origine échouaient ensuite, et `let _ =` avalait l'erreur : transitions, `STEP_FAILED` et état terminal perdus sans bruit ; stop `STOPPING` fabriqué ; après un redémarrage, idempotence et `OWNERSHIP_TARGET_MISMATCH` sautées.

**Le défaut de C5 refusé** : la reconnaissance de clé réutilisait `valid_job_id`, prédicat d'**entrée** borné à 64, pour reconnaître des clés **générées**. Or un job de définition vaut `<définition ≤ 64>-<12 hexadécimaux>`, jusqu'à 77 caractères : une définition de 52 caractères produisait une clé de 65, non reconnue, donc assainie.

- **Règle 1, une clé n'est jamais assainie** (`sanitize_history_value`) : au premier niveau, `job_id`, `target_ue_id` et `ue_ids` sont retirés avant le filtre et remis tels quels, en mémoire, sur disque et dans la réponse. Une valeur est traitée en clé si :
  - elle n'utilise que `[A-Za-z0-9_-]`, donc ni adresse ni texte libre ;
  - elle ne porte aucun marqueur d'abonné ;
  - elle mesure au plus **`HISTORY_KEY_MAX_LEN`**.

  Les autres champs texte restent assainis à l'écriture : la propriété au repos de 0.36.31 est conservée.
- **Borne dérivée, jamais écrite en dur** : `HISTORY_KEY_MAX_LEN` est le maximum des trois générateurs de `job_id`. Si `safe_id` ou un générateur change, la reconnaissance suit. Aujourd'hui elle vaut 77.
  - `scenario_id` certifié : `CERTIFIED_JOB_ID_MAX_LEN`, borne de `valid_job_id` ;
  - job de définition : `scenario_definitions::DEFINITION_ID_MAX_LEN` (borne de `safe_id`), plus le séparateur, plus `2 × DEFINITION_JOB_SUFFIX_BYTES` (`definition_job_id`) ;
  - échec certifié : `FAILURE_JOB_ID_PREFIX` plus `2 × FAILURE_JOB_SUFFIX_BYTES`.
- **Règle 2, la clé est validée à l'entrée** (inchangée depuis C5) :
  - `POST /api/v1/scenarios/start` refuse un `scenario_id` ou un `scenario_definition_id` portant `imsi`, `supi`, `msisdn`, `imei`, `suci`, `guti` ou `tmsi`, quelle que soit la casse : **422 `SCENARIO_ID_SUBSCRIBER_MARKER`** ;
  - la création d'une définition refuse le même cas ;
  - une suite de chiffres seule est acceptée.
- **Règle 3, une recherche perdue n'est plus avalée** (inchangée depuis C5) : les six `let _ = update_definition_record(…)` journalisent `event=RECORD_UPDATE_LOST`. Le stop sans enregistrement répond **500 `SCENARIO_JOB_NOT_FOUND`** avec `cancel_requested: true`.
- **Client** (règle #9 7222823828) : `newScenarioId()` et `duplicateScenario` tirent en hexadécimal, au lieu de la base 36 qui formait un marqueur 42 fois sur 2 000 000 tirages simulés. `@telecom/simulator-control` passe à **0.37.5**.
- **OUVERT** :
  - (1) les enregistrements déjà écrits avec un `job_id` devenu `history-…` ne retrouvent pas leur clé ; ANR2 en a compté 10 parmi les jobs de définition et 10 parmi les jobs certifiés (#10 7225746176) ;
  - (2) une définition stockée dont l'identifiant porte un marqueur ne se lance plus (422) ;
  - (3) le nom saisi d'un scénario de laboratoire qui contient un marqueur est refusé à la création.
- **Tests** :
  - Côté Control : les six gardes C5 (`c5_*_0_37_4`), plus deux gardes C5bis. `c5bis_generated_key_of_65_from_a_52_character_definition_is_never_sanitized_0_37_5` couvre la frontière 52/65 ; `c5bis_longest_accepted_definition_yields_a_key_that_is_never_sanitized_0_37_5` est le garde anti-dérive : il sonde par HTTP la plus longue définition acceptée et génère sa clé par le vrai chemin.
  - Côté web : `scenarioIds.test.ts`.
  - Tous ROUGES sur la preuve `proof/control-c5bis-on-4e848fd`, sauf le témoin d'alphabet. Les deux gardes C5bis sont aussi **ROUGES sur la tête refusée `8ca508b`** (`proof/control-c5bis-guards-on-8ca508b`). Tous sont VERTS ici.
  - `c5bis_every_key_generator_at_its_maximum_is_recognised_0_37_5` : ajouté avec le candidat et non rejouable avant, puisqu'il appelle les constantes dérivées.

## 0.37.4 — La porte E-RAB compte ses marqueurs sur le texte brut : une ligne qui porte aussi un mot d'identité n'est plus perdue (lot C10)

Lot C10, ordre du cœur #9 7224408968, à la suite de l'écart C6 mesuré à zéro cooccurrence par ANR2. L'incident est fermé, le défaut de conception restait ouvert. Base : la production `995a173` (C9, 0.37.3). Reprise sur ordre du cœur #9 7225711657 : la première version de ce lot (`de8bf1a`, 0.37.5) était empilée sur C5 `8ca508b`, refusée ; elle ne se rebase pas sur du code refusé. C5bis suit en 0.37.5 sur cette tête. Montée : **patch**, de `polaris-control-api` seul. Le web n'est pas touché.

- **Défaut.** `count_markers` et `count_ordered_marker_pairs` (porte `evaluate_erab_establishment`) comptaient **après** `sanitize_log_line`. Or cette fonction remplace **toute** la ligne dès qu'elle porte un mot d'identité, et la tronque à 500 caractères. Une ligne portant à la fois un marqueur de recette et un mot d'identité tombait donc du compteur **en silence**, et la porte pouvait conclure `LTE_ERAB_NOT_ESTABLISHED` à tort.
- **Correction.** Le texte de comptage est la ligne **brute**, en minuscules et sur toute sa longueur (`marker_text`). Les lignes de vidage hexadécimal restent écartées comme avant. **On compte sur ce qu'on garde, on montre ce qui est assaini** : seuls des comptes sortent de la porte. Le flux stocké (`bounded_sanitized_log`), l'enregistrement de journal (`build_full_log_record`) et la preuve sérialisée passent par l'assainissement, sans changement.
- **Garde** `a_marker_line_carrying_an_identity_word_is_counted_and_stays_redacted_0_37_5`. Un marqueur ICS, un marqueur MBR direct et la paire ordonnée MBR/PFCP portent chacun un mot d'identité synthétique. Le garde vérifie que :
  - chacun est **compté** ;
  - la porte passe ;
  - **aucun** mot d'identité ni aucune valeur n'apparaît dans le flux stocké, la queue de l'enregistrement ou la preuve sérialisée ;
  - chaque ligne stockée vaut `[REDACTED_SUBSCRIBER_MATERIAL]`.

  Il est **rouge sur `995a173`** (`proof/control-c10-guard-on-995a173`) comme sur `8ca508b` (`proof/control-c10-guard-on-8ca508b`), avec le message `marqueur ICS + identité non compté` et un compte de 0, et vert ici.
- **Déclaré :** un marqueur situé au-delà du 500ᵉ caractère d'une ligne est désormais compté lui aussi. C'est la même règle, « compter sur ce qu'on garde ».

## 0.37.3 — Reprise de l'History : le jumeau `started_at_epoch_s` ne se dérive jamais de la chaîne `started_at` (lot C9)

Lot C9, ordre du cœur #9 7223299148, à la suite de l'écart déclaré en #9 7222978560 et 7223413399. Base : la tête de C8 `e41120b` (0.37.2), qui contient C7bis `22bb4a5`, la production 0.37.1. Montée : **patch**, de `polaris-control-api` seul. Le web n'est pas touché par ce lot.

- **Défaut.** À la reprise (`recover_runtime` → `normalize_terminal_record`), un enregistrement sans `started_at_epoch_s` recevait `started_at` parsé en `u64`, puis `ended_at_epoch_s` = cette valeur + `duration_seconds`. Le filtre de l'History ne visite que les chaînes, donc ces deux **nombres** sortaient **en clair**. De plus, la valeur ainsi parsée devenait le jumeau qui exemptait `started_at` lui-même (clause 2 de 0.37.1), ce qui rendait l'exemption circulaire.
- **Correction.** Le jumeau n'est lu que s'il est **déjà** un nombre. Sinon `started_at_epoch_s` reste **absent** et `started_at` passe par le filtre. Faute de début connu, `ended_at_epoch_s` manquant vaut `0 + duration_seconds`, comme c'était déjà le cas pour un `started_at` non parseable.
- **Garde** `a_started_at_without_twin_never_creates_its_own_twin_on_recovery_0_37_3`. Il prend un enregistrement sans jumeau, avec un `started_at` synthétique de quinze chiffres, et un enregistrement avec jumeau concordant. Il vérifie après la reprise, puis à la réponse, à la mise à jour, à l'écriture et à une seconde reprise, que :
  - `started_at` est remplacé ;
  - le jumeau est absent ;
  - ni la valeur ni valeur + durée n'apparaît ;
  - le `started_at` concordant reste intact.

  Il est **rouge sur la tête de C8**.
- **Non couvert, déclaré :** aucune réécriture des fichiers d'History existants. Le nombre d'enregistrements relus sans jumeau n'a pas été mesuré.

## 0.37.2 — 2026-11-27 — Le formulaire 5G des sessions de trafic s'initialise en TCP et n'émet jamais UDP (lot C8)

Patch. Ordres cœur #9 7222823828 et 7223299148. Base : 0.37.1 @ `22bb4a5` (C7bis, CLAUDE2), elle-même au-dessus de `5892f03` (C2b, production).

Depuis C2b (0.37.0), `POST /api/v1/traffic/sessions` refuse une session 5G en UDP (HTTP 422 `TRAFFIC_5G_UDP_NOT_MEASURED`). Le formulaire de `apps/simulator-control` (`src/pages/TrafficSessions.tsx`) s'initialisait en UDP : toute session 5G lancée depuis l'interface échouait.

- **Valeur initiale 5G = TCP**, le seul protocole mesuré sur le 5G.
- **UDP désactivé avec son motif** (choix « désactivé avec motif », préféré par le cœur) : l'option porte `TRAFFIC_5G_UDP_NOT_MEASURED`, et une ligne sous le champ l'explique.
- **Jamais émis** : sur le 5G, la requête porte toujours `TCP`, même si la valeur du champ est forcée ; revenir du LTE au 5G repasse en TCP (avant : l'UDP du LTE restait).
- **Chemin LTE inchangé** : UDP réel (`measure_bounded_udp`), TCP désactivé.
- **Aucun autre client de la maison** n'envoie de session de trafic : `git grep -n "traffic/sessions\|startTrafficSession" -- apps packages POLARIS_CONTROL/apps/web e2e` → seule cette page (et un appel e2e à corps vide).
- **API** : aucun code modifié ; version portée à 0.37.2 pour identifier la release. `apps/simulator-control` passe à 0.37.2. `POLARIS_CONTROL/apps/web` n'est pas touché et garde sa version.
- **Tests** : `apps/simulator-control/src/pages/TrafficSessions.test.tsx` — 4 gardes ROUGES sur la preuve `proof/control-c8-5g-form-default-on-22bb4a5`, verts ici ; un témoin LTE vert des deux côtés.

## 0.37.1 — History : les jetons `psn-`/`scenario-`, l'horodatage `started_at` prouvé et les empreintes SHA-256 de transfert ne sont plus remplacés par le test des chiffres

Lot C7bis, ordre du cœur #9 7222731801. Il remplace C7 `6dae3cd`, refusé par ANR2 (#10 7222646595). Base : la production `5892f03` (0.37.0, C2b). Montée : **patch**, de `polaris-control-api` seul. Le web n'est pas touché.

Le principe : **le filtre ne s'ouvre que sur une valeur dont la nature se vérifie dans l'enregistrement lui-même**. On n'exempte pas un nom de champ, on exempte une valeur prouvée.

- **Clause 1, jetons propres du filtre.** Le test des 10 chiffres ignore `addr-`, `history-`, **`psn-`** et **`scenario-`**, chacun ancré sur exactement 12 hexadécimaux suivis d'un caractère non hexadécimal. Le littéral à 16 hexadécimaux de 0.36.30, `psn-0123456789abcdef`, échappe à l'ancrage : il **reste remplacé**, et le garde d'octets identiques reste vert.
- **Clause 2, `started_at`.** Il est exempté **seulement** si trois conditions sont réunies :
  - il est au **premier niveau** de l'enregistrement ;
  - `started_at_epoch_s` du même enregistrement est un **nombre** ;
  - `started_at` en est **exactement** l'écriture décimale.

  Un `started_at` imbriqué, même entièrement numérique, passe par le filtre, ainsi qu'une valeur discordante ou une valeur sans jumeau numérique. Le `started_at` exempté n'apporte rien qui ne soit déjà en clair dans `started_at_epoch_s`.
- **Clause 3, empreintes de `TRANSFER_VERIFY`.** `sender_sha256` et `receiver_sha256` sont exemptés **seulement** si la valeur fait exactement 64 caractères `0-9a-f`. Il n'y a pas de règle générique en `*_sha256` : un autre nom de champ, ou une forme non stricte (63 caractères, majuscules), passe par le filtre. Avant ce lot, environ 18 % des empreintes (probabilité 0,1812) étaient remplacées, ce qui rendait la comparaison émetteur/récepteur impossible.
- **Gardes**, sur le parcours réel de l'History (écriture, relecture, mise à jour, réponse), un par clause :
  - `own_psn_and_scenario_references_survive_every_history_pass_0_37_1` ;
  - `a_started_at_equal_to_its_numeric_twin_survives_every_history_pass_0_37_1`, qui couvre aussi les cas adverses d'ANR2 : `started_at` imbriqué entièrement numérique, discordant, et jumeau non numérique ;
  - `transfer_digests_of_64_hex_survive_every_history_pass_0_37_1`.

  Les trois sont **rouges sur `5892f03`** (`proof/control-c7bis-guards-on-5892f03`) et verts ici. Le garde de la clause 2 est aussi rouge sur C7 `6dae3cd`, sur le cas imbriqué entièrement numérique.
- **Non couvert, déclaré :**
  - les textes fournis par l'utilisateur ;
  - **aucune réparation rétroactive** : les empreintes déjà remplacées sont perdues.

## 0.37.0 — 2026-11-27 — Le chemin 5G déclare le TCP qu'il mesure, et refuse l'UDP qu'il ne mesure pas (lot C2b)

**Mineure** `polaris-control-api` : des requêtes acceptées jusqu'ici sont désormais refusées, et une variable d'environnement cesse d'avoir effet. Ordre cœur #9 7214037835 et 7216533055, audit #9 7213941919. Base : 0.36.38 (lot C4).

Depuis 0.20.1 (`58bea57`, 31/10), toute mesure de données 5G de Control est un iperf3 **TCP** (jamais de `-u`), quel que soit le protocole affiché. Les gabarits `tpl-5g-*` de données déclaraient « UDP », `protocol = "UDP"`, `tcp_authorized = false`, et l'exécution ne lisait que `bytes`. Relevé ANR2 : l'exécution `tpl-5g-registration-pdu-data` du 14/11 porte `retransmissions` et `tcp_window`.

- **Gabarits** : `tpl-5g-data-ul`, `tpl-5g-data-dl`, `tpl-5g-registration-pdu-data`, `tpl-5g-full-session` déclarent ce qui est mesuré — libellés « TCP », `transport = "TCP"`, `tcp_authorized = true`, étapes `protocol = "TCP"`. Les gabarits LTE (UDP réel) et les gabarits 5G sans données ne changent pas. La validation du catalogue exige ce contrat.
- **L'exécution lit et applique `protocol` et `rate_bps`, ou refuse l'étape** (`traffic_ul` / `traffic_dl`) : `UDP` → `TRAFFIC_UDP_NOT_MEASURED_ON_5G`, sans mesure ; `TCP` déclaré sans `tcp_authorized = true` → `TCP_EXPLICIT_AUTHORIZATION_REQUIRED` ; autre valeur → `TRAFFIC_PROTOCOL_INVALID`. Le débit appliqué à iperf3 (`-b`) est `rate_bps` de l'étape, borné à ]0, 100 Mbit/s].
- **Étape sans `protocol` déclaré** (`simple-data-ul-dl`, relevé ANR2 : aucun champ `protocol`) : défaut **écrit** dans le code, TCP à 1 Mbit/s (`TRAFFIC_STEP_DEFAULT_PROTOCOL`, `TRAFFIC_STEP_DEFAULT_RATE_BPS`). Le résultat de chaque étape de données expose `protocol`, `protocol_source` (`declared` / `default`) et `rate_bps`.
- **`POLARIS_IPERF3_RATE` n'a plus d'effet** : le débit vient toujours de ce que l'appelant déclare. Le test `iperf_rate_is_bounded_to_an_explicit_numeric_unit` est remplacé par `iperf_rate_comes_from_the_declared_rate_and_is_bounded`.
- **Session de trafic 5G** (`POST /api/v1/traffic/sessions`) : `"protocol":"UDP"` → 422 `TRAFFIC_5G_UDP_NOT_MEASURED`. Le débit de la mesure est `rate_mbps`. Le chemin LTE n'est pas touché.
- **Changements de comportement à connaître** : (1) au lab, `simple-data-ul-dl` mesurait au débit de `POLARIS_IPERF3_RATE` (`"5M"` dans un relevé du 15/11, #10 6899243388) ; il mesure désormais à **1 Mbit/s**, sauf si sa définition déclare `rate_bps`. (2) La page des sessions de trafic de `apps/simulator-control` propose `UDP` par défaut : sur un UE 5G, elle reçoit désormais le refus. Aucun fichier web n'est modifié dans ce lot.
- **OUVERT** : mesurer réellement en UDP sur le 5G (lot C2a, non commencé). Les valeurs par défaut globales du catalogue (`"transport":"UDP"`, `lib.rs`) restent celles du LTE. `duration_seconds` n'est toujours pas appliqué par l'étape (c'est `bytes` qui borne le transfert).
- **Tests** : `five_g_data_templates_declare_the_tcp_they_measure`, `five_g_traffic_step_declared_udp_is_refused_and_never_measured`, `five_g_traffic_session_requesting_udp_is_refused` — ROUGES sur la preuve `proof/control-c2b-declared-protocol`, VERTS ici ; `five_g_traffic_step_applies_the_declared_rate_and_reports_its_protocol` (débit transmis à la mesure, défaut écrit, TCP non autorisé refusé) — ajouté avec le candidat, non rejouable à la base : l'interface ne transmettait pas le débit, c'est le défaut corrigé.

## 0.36.38 — 2026-11-27 — Le test de l'inventaire UE affirme une référence protégée, plus une adresse en clair (lot C4)

Patch `polaris-control-api`, test seul. Ordre cœur #9 7214037835. Base : 0.36.37 (lot C1).

- `live_group_starts_only_ue_02_and_ue_03_and_inventory_uses_current_observations` attendait `items[1].ue_ip == "10.46.0.5"` en clair. Depuis 0.36.35 (`55f480d`, « protect assigned addresses in UE inventory »), `/ues` rend une référence protégée : le test était **rouge à la base de production** (5 sur 5, et rejoué sur `55f480d` pur). Le code a raison, le test avait tort.
- Le test affirme désormais, pour les deux UE démarrés, une référence de la forme `addr-` + douze caractères hexadécimaux (ou `addr-redacted` sans clé), et **l'absence de toute adresse brute** observée par le runtime dans la réponse entière. Ni clé en dur, ni valeur attendue en clair.
- Aucun code de production ne change.

## 0.36.37 — 2026-11-27 — Une session de trafic conclut à sa durée de mur ; ses échantillons sont datés à l'heure réelle (lot C1)

Patch `polaris-control-api`. Ordre cœur #9 7213520584, audit #9 7212972142. Base : 0.36.36 @ `1004202` (lot C3, nouvelle tête, CLAUDE2 #9 7216898492 ; `ecc1be6` abandonné), elle-même au-dessus de `55f480d` (0.36.35, relevée sur le processus par ANR2 #10 7213626334) — têtes successives, ordre #9 7214037835. Preuve : `proof/control-traffic-duration-on-1004202` (première preuve sur `55f480d` : `proof/control-traffic-duration` @ `a888b5e`).

- **Durée** : sur le chemin 5G (`spawn_traffic_driver`), `duration_s` était compté en tours de boucle, chaque tour valant la mesure iperf3 **puis** une seconde de sommeil. À 1 Mbit/s (125 000 octets, ≈ 1 s de transfert plus les lancements `docker` / `nsenter`), une session de 20 s restait `RUNNING` plus de 40 s. La boucle s'arrête désormais à `duration_s` de mur ; un tour dure une seconde au moins, mesure comprise : plus de sommeil par-dessus une mesure qui a déjà duré une seconde, jamais de sommeil au-delà de l'échéance.
- **Horodatage** : chaque échantillon était daté `départ + numéro du tour + 1`, ce qui affichait 20 s pour 40 s réelles et masquait le défaut. Il est daté à l'heure réelle de la mesure qu'il rapporte.
- **Changement de comportement** : quand les mesures durent plus d'une seconde, une session compte moins d'échantillons qu'avant (un par mesure réelle, pas `duration_s`) ; le débit par seconde publié devient juste.
- **OUVERT** : un tour déjà commencé à l'échéance termine sa mesure ; une mesure iperf3 qui s'accroche peut encore prolonger la session jusqu'à ses `timeout 30s`. Le chemin LTE (`spawn_lte_traffic_driver`) n'est pas modifié. Une session déclarée UDP reste mesurée en TCP sur le chemin 5G : lot C2, audit séparé.
- **Tests** : `traffic_session_completes_at_wall_clock_duration_with_real_sample_times` (mesures de 1,2 s, session de 3 s : conclue avant 4,5 s, chaque échantillon daté à moins d'une seconde de la fin de sa mesure) — ROUGE à `55f480d` (« session de 3 s conclue en 6.611125018s ») et sur la preuve au-dessus de `1004202`, VERT ici ; `traffic_session_with_fast_measurements_keeps_one_sample_per_second` (mesures de 50 ms : trois échantillons, conclusion à 3 s) — vert avant et après.

## 0.36.36 — History : une adresse garde son pseudonyme `addr-*` à tous les passages du filtre

Lot C3, ordres du cœur #9 7213520584 et 7216533055, après le refus d'ANR2 (#10 7216338396) de la première tête `ecc1be6`, abandonnée. Montée : **patch**, de `polaris-control-api` seul. Le web n'est pas touché et reste en 0.36.35.

- **Défaut.** `sanitize_history_text_with` cherchait une suite d'au moins 10 chiffres sur la chaîne **déjà pseudonymisée**. Le suffixe hexadécimal d'un `addr-*` (12 caractères) pouvait la former à lui seul, et toute la chaîne devenait alors `history-…`. Classe exacte, déterministe par clé : `P = 68359375 / 2^32 ≈ 1,59 %`. L'History repasse le filtre à l'écriture, à la mise à jour et à la réponse : le filtre réagissait donc aussi à ses **propres sorties**. Aucune fuite.
- **Corrigé, une seule règle.** La suite est cherchée dans le texte **privé des jetons que le filtre produit lui-même** (`without_own_history_tokens`) : `addr-` ou `history-`, suivi d'exactement 12 caractères hexadécimaux, puis d'un caractère non hexadécimal. Le filtre donne ainsi le même résultat à tous les passages. Une adresse ne porte jamais 10 chiffres d'affilée : les vraies suites et les marqueurs d'identité restent protégés à l'identique. L'entrée du HMAC `history-…` ne change pas, ni aucun format.
- **Écart déclaré.** `psn-…` n'est **pas** retiré du test. Le garde d'octets identiques de 0.36.30 contient `psn-0123456789abcdef`, de 16 caractères, et l'attend remplacé. Le filtre réagit donc encore à ce jeton-là.
- **Non rétroactif, sur décision du cœur.** Les entrées déjà écrites gardent leur `history-…`.
- **Gardes.**
  - `no_address_loses_its_pseudonym_in_history_0_36_36` : 1 024 adresses, un passage, 0 perte.
  - `an_address_keeps_its_pseudonym_through_write_reload_update_and_response_0_36_36` : parcours réel (écriture, relecture du fichier, mise à jour, réponse de `GET /scenarios/history`). L'adresse est choisie dans la classe, et elle garde son `addr-…` à chaque étape. Une vraie suite de chiffres et `imsi` restent `history-…`.
- **Preuves rouges.**
  - Sur `55f480d` (`238f6c1`) : les deux gardes échouent (11 adresses sur 1 024 perdues, perte dès l'écriture).
  - Sur `ecc1be6` (`365a018`) : le garde du parcours échoue, avec une perte à la mise à jour.

## 0.36.35 — Références d’adresses dans l’inventaire UE

- Corrige une exposition antérieure au lot IMSI. L’API de l’inventaire renvoie une référence protégée pour les adresses NR, LTE et PDU attribuées. La table UE affiche cette référence.

## 0.36.34 — Affichage IMSI piloté par l’API

Expose le réglage dans `/ues` et affiche la valeur projetée par le serveur dans la table UE. Le réglage d’affichage ne change ni le masquage des adresses ni les protections de journalisation.

## 0.36.33 — Finalisation du detach après observation de la sortie du processus

Après un arrêt vérifié et la réconciliation gNB, le registre finalise aussi les jobs que l’observateur avait déjà classés `Stopped`. Le detach conserve son exigence `STOPPED/INACTIVE` et journalise le couple observé en cas de rejet. Simulator-controller passe à 0.3.1.

## 0.36.32 — 2026-11-24 — Le matériel d'authentification n'est jamais rendu dans les journaux srsRAN ; garde « octet pour octet » déterministe

Ordre cœur #9 7138374225 (priorité 1), refus ANR2 #10 7138095747. Base : `e949ffe` (0.36.31, non déployée).

- **Fuite de secret corrigée.** `sanitize_log_line` (journaux srsRAN) ne reconnaissait que ` ki=`, `opc`, `auth key` et `subscriber key`. Une ligne `K=<valeur>`, `key=<valeur>`, `k = <valeur>`, `op = <valeur>`, `Ki: <valeur>`… passait **telle quelle**. **Interrupteur fermé aussi** : le défaut existait déjà en 0.36.30 déployée, et 0.36.31 l'exposait de plus quand la ligne portait aussi l'IMSI.
- **Reconnaissance par contenu** (`line_carries_authentication_material`), quel que soit l'interrupteur. Tout nom de champ suivi de `=` ou `:`, avec ou sans espaces ni guillemets, quelle que soit la casse, et y compris un nom en deux mots, est examiné. La ligne est remplacée si ce nom vaut `k`, `ki`, `key`, `op`, `opc`, `op_c`/`op-c` ou `sqn`, s'il **finit par `key`** (`auth key`, `subscriber key`, `authentication_key`, `secret_key`…), s'il **commence par `k_`/`k-`** (`K_asme`, `K_eNB`, `K-NAS-enc`…) ou s'il contient `secret`. C'est fermé par défaut : un faux positif retire une ligne, jamais l'inverse.
- **Formes relevées dans le dépôt** et couvertes : srsRAN `[usim]` (`k = `, `opc = `, `op = `), UERANSIM (`key: `, `op: `, `authentication_key: `), Open5GS (`security:{k:"…",opc:"…"}`), JSON (`"key": `), et leurs voisines.
- **Garde** : `authentication_material_is_never_rendered_in_any_form_0_36_32`. Il reprend les deux variantes adverses d'ANR2 (`K=` et `key=` sur une ligne qui porte l'IMSI), plus 21 autres formes, chacune **interrupteur fermé et ouvert**, avec une ligne ordinaire en contrôle (pas de faux positif). **Rouge sur `e949ffe`** dès l'interrupteur fermé (`k = …` rendu tel quel) : branche de preuve poussée **`proof/control-0.36.32-secret-guard-on-e949ffe`**, rejouable par tous.
- **Garde « octet pour octet » rendu autonome.** L'empreinte dépendait de la clé de télémétrie de la machine (`telemetry_pseudonym_key`). Un crochet **réservé aux tests** (`TEST_TELEMETRY_KEY`, fil courant, `#[cfg(test)]`) fixe la clé. L'empreinte de référence a été **recalculée sur `2626a2e` (0.36.30)** avec ce seul crochet : **`ae83ab2c…ce35`, 3 870 octets**. 0.36.32 interrupteur fermé donne la même. L'ancienne valeur `daaefeb6…` venait d'une machine **sans** clé : elle était fausse partout ailleurs.
- Versions API et web alignées sur 0.36.32.

## 0.36.31 — 2026-11-24 — Interrupteur `POLARIS_IDENTITIES_IN_CLEAR` : identités et adresses en clair sur demande

Ordres cœur #9 7133029202 et 7135266817 ; audit #9 7133297354.

- **Un seul réglage**, `POLARIS_IDENTITIES_IN_CLEAR`, lu une fois par processus (`subscriber_provisioning::identities_in_clear`).
  - Absent, `0`, vide ou toute autre valeur : comportement **0.36.30 octet pour octet**. Une valeur non reconnue est signalée au démarrage, sans être répétée.
  - `1` : l'IMSI, le MSISDN et les adresses IP sont rendus **en clair dans toutes les sorties de Control**.
- **A — identités d'abonné.**
  - `mask_subscriber_identity` rend l'IMSI canonique : fiche UE `/ues/:id/activity`, `/ues`, `/ue-profiles`, `/ue-profiles/:id`.
  - `sanitize_for_role` rend l'IMSI et le MSISDN pour toute visibilité ; `for_role` donne `Imsi` à tout rôle.
  - Les réponses de création, mise à jour, clonage et scénario de profil, et la création d'abonné, rendent l'IMSI au lieu de `PROTECTED`.
- **B — télémétrie, journal et History.** `telemetry_reference_is_sensitive`, `safe_telemetry_code` (dont la ligne `POLARIS_CONTROL_JOB … error=`) et `sanitize_history_text` ne remplacent plus ni identités ni adresses.
- **C — journaux srsRAN.** `sanitize_log_line` laisse passer les lignes qui ne portent que l'IMSI, le SUPI ou le MSISDN. La sortie `nr-cli` (`filter_identity_fields`) ne filtrait déjà pas l'IMSI : inchangée.
- **D — portail web.** Interrupteur ouvert, l'API ajoute `identities_in_clear: true` à la réponse d'activité, et **seulement** dans ce cas. La page d'activité affiche alors l'identité via `displaySubscriberIdentity` ; sinon, elle remasque comme en 0.36.30. La fiche `simulator-control` affiche ce que rend l'API.
- **Jamais ouverts**, quel que soit le réglage : K, OPc (`authentication_material: PROTECTED`), la clé HMAC de télémétrie, `/etc/oiran/secrets/`, et les identités temporaires et d'équipement (GUTI, TMSI, IMEI) dans les journaux srsRAN.
- **Limites, déclarées.**
  - L'History est assainie **à l'écriture** (`update_definition_record`). Les entrées écrites interrupteur fermé restent stockées masquées (références HMAC irréversibles). Seules les entrées écrites interrupteur ouvert sont en clair.
  - Restent `PROTECTED` : l'inventaire LTE et la génération d'abonnés en lot, où l'IMSI n'est pas à portée dans la réponse.
  - `safeAuditReference` (codes de refus du web) garde son contrôle de forme.
- **Gardes.**
  - `identities_switch_closed_is_byte_identical_to_0_36_30` : empreinte SHA-256 des sorties de toutes les fonctions de masquage sur un même jeu d'entrées. `daaefeb6…db39`, calculée sur `2626a2e` (0.36.30), est identique en 0.36.31 fermé.
  - `identities_switch_closed_by_default_on_real_routes_0_36_31` : création de profil, fiche, inventaire et History par les vraies routes, masqués sans la variable.
  - Familles A, B et C des deux côtés : `…_family_a_…`, `…_family_b_…`, `…_family_c_…`.
  - Web : `0.36.31 opens the identity only when the API signals the switch, masks otherwise`.
- Versions API et web alignées sur 0.36.31.

## 0.36.30 — 2026-11-22 — Pseudonymes à clé et état detach observé par UE

- Remplace les pseudonymes sensibles dérivés d'un SHA-256 nu par un HMAC-SHA-256 à domaines séparés, alimenté par un secret privé stable du service ; l'absence de clé produit un masque opaque et jamais un digest réversible par dictionnaire.
- Publie dans les mesures `detach` l'état réellement observé de chaque UE : l'UE préexistant reste actif et enregistré, tandis que seul le pair démarré par le scénario est arrêté et désenregistré.
- Ajoute les tests adverses de clé, séparation de domaine, repli fail-closed, valeur de retour et History à deux UE ; aligne les versions API et web sur 0.36.30.

## 0.36.29 — 2026-11-22 — Nettoyage voix et History sans adresse sensible

- Préserve un UE déjà actif à l'étape finale d'un scénario voix : seuls les clients IMS et les PDU créés par le scénario sont libérés ; un UE lancé par le scénario reste arrêté normalement.
- Nettoie récursivement les adresses IPv4/IPv6 et les références d'identité dans History, à l'écriture comme à la lecture, avec un pseudonyme d'adresse stable et sans réécrire les anciens enregistrements lors d'une simple lecture.
- Ajoute les tests adverses de modèle final voix à deux UE et de garde récursif History ; aligne les versions API et web sur 0.36.29.

## 0.36.28 — 2026-11-22 — Masquage uniforme des références numériques

- Aligne l'API Rust sur la règle du web : toute suite d'au moins cinq chiffres consécutifs rend une référence sensible et déclenche son masquage avant l'audit, History ou l'agrégation.
- Masque également à la lecture les codes sensibles déjà présents dans History, sans réécrire les données persistées.
- Conserve les codes légitimes dont la plus longue suite numérique ne dépasse pas quatre chiffres ; les chiffres séparés ne forment pas une suite et restent admis sous les autres gardes existants.
- Aligne l'API, le web, `apps/simulator-control` et le verrou Cargo sur 0.36.28.

## 0.36.27 — 2026-11-22 — Intégration Control C5, voix, C6 et C7

- Intègre C5 : refus et motifs de boutons en français, sans restitution de texte libre ; les codes contenant au moins cinq chiffres consécutifs sont aussi masqués dans les refus et l’audit.
- Intègre la correction voix 0.36.26 : l’autorisation d’un UE déjà actif reste disponible sans transférer la propriété de son nettoyage.
- Intègre C6 : gate du trafic certifié selon la cible et télémétrie pseudonymisée des refus dans History et l’agrégation.
- Intègre C7 : archivage et restauration réversibles des scénarios utilisateur, sans suppression ni application automatique d’une liste d’archivage.
- Aligne l’API, le web, `apps/simulator-control` et le verrou Cargo sur 0.36.27.

## 0.36.25 — 2026-11-22 — Refus C5 sans fuite et actions explicites

- Reprise de la base C5 `c46360d` : un refus API ne restitue jamais un texte brut ; seul un code strictement conforme peut être affiché, et les préfixes `psn-` ne contournent pas l’inspection.
- Les refus opérateur 5G (UE, scénarios, trafic UL/DL, PDU, IMS/voix, réconciliation, CPU, session, CSRF et permissions) ont un libellé français et une action corrective dédiée.
- Les codes LTE, grant, migration ou import non encore dédiés utilisent uniquement le code assaini et une action générique ; aucun texte serveur libre n’est propagé.
- Tous les boutons désactivés exposent visiblement un motif français avec `Action :`, sans transformation directe d’un motif serveur.
- Les versions API, web et `apps/simulator-control` sont alignées sur 0.36.25.
- OUVERT : les trois tests manuels `#[ignore]` (deux benchmarks de volume et un contrat MongoDB restauré) restent volontairement exclus des suites automatiques.

## 0.36.26 — 2026-11-22 — Appel voix avec UE déjà actif

- `ue_start` conserve désormais l'autorisation d'exécution d'un UE déjà actif pour les étapes IMS suivantes, sans revendiquer la propriété de son arrêt lors du nettoyage.
- Le test voix couvre séparément la cible déjà active et le pair lancé par le scénario ; l'ancien code échouait sur la cible avec `UE_NOT_STARTED`.
- Le débit iperf interne par défaut est aligné sur le paramètre résolu des modèles, soit 1 Mbit/s au lieu de 5 Mbit/s.

## 0.36.23 — 2026-11-21 — Ergonomie Control C5

- Les modèles sont visibles par défaut, recherchables par nom ou identifiant, avec l'état réel du backend et un bouton Run direct.
- History trie du plus récent au plus ancien, filtre par état ou texte, pagine par dix et affiche la cible, le job et la cause terminale.
- Les refus de démarrage connus sont expliqués en français avec la marche à suivre ; `Open5GS UNKNOWN` est présenté comme une absence de télémétrie, jamais comme un arrêt prouvé.
- La liste des nœuds de la Console et la page dédiée utilisent toujours le même composant et la table UE conserve les états propres à chaque UE.

## 0.36.22 — 2026-11-21 — Attestation C3 autoritative au démarrage

- Le démarrage vérifie en lecture seule les profils contrôlés directement contre les abonnés Open5GS marqués POLARIS, y compris l'identité, les secrets d'authentification et le réseau servi.
- L'UE-01 partagé est exclu de cette attestation tant que son transfert de propriété à Control n'est pas actif ; son ancien profil minimal ne bloque donc plus UE-201 et UE-05.
- Le fichier d'attestation périmé n'est plus utilisé comme repli pour déclarer une couverture actuelle. Une base indisponible ou une divergence reste visible comme attestation incomplète, sans écriture Open5GS.

## 0.36.21 — 2026-11-21 — Gate et télémétrie du trafic certifié

- Le Start certifié choisit le gate selon la cible validée : le parcours partagé conserve l'exigence du runtime historique, tandis qu'une cible appartenant à Control utilise le gate sans UE historique.
- Les refus certifiés attachent une extension interne typée ; le middleware journalise code, action, scénario et cible pseudonymisée sans relire le corps HTTP.
- Les erreurs de Start 422, 423 et 503 alimentent History avec leur cause et leur cible pseudonymisée. La même réponse expose une agrégation en lecture seule des refus de validation et de Start par code, cible, action et statut ; les arrêts opérateur en sont exclus.
- Les tests couvrent la sélection des gates, deux cibles distinctes, la projection History sans identité ni adresse et le passage de l'extension typée vers l'audit.

## 0.36.24 — 2026-11-21 — Archivage réversible du catalogue

- Les définitions utilisateur portent un état `archived`, rétrocompatible avec les catalogues existants (`false` par défaut) et persisté atomiquement.
- La liste masque les archives par défaut ; `include_archived=true` les rend visibles avec leur état et leur motif de non-exécution.
- Les mutations opérateur `archive` et `restore` sont protégées par rôle et CSRF, refusent les modèles système et écrivent l'audit.
- Un scénario archivé ne peut pas être exécuté ; sa restauration le rend à nouveau visible sans changer son identifiant, et les références historiques ne sont pas réécrites.
- Aucun identifiant n'est archivé automatiquement et aucune donnée du catalogue n'est supprimée.

## 0.36.20 — 2026-11-21 — Identités abonné masquées sur les GET Control

- `/ues`, les profils UE, les vues abonnés et Activity JSON/SSE projettent uniquement les quatre derniers chiffres (`…0201`), quel que soit le rôle.
- `subscriber_identity_exposed` reste faux et aucun MSISDN n'est projeté par ces routes GET.
- Le helper web conserve une valeur déjà masquée conforme, remasque défensivement toute identité brute et refuse une valeur non conforme ; les tests scannent un corps multi-UE complet pour chaque rôle.
- Les secrets d'authentification restent protégés ; les mutations et la route POST de lookup existante sont inchangées.

## 0.36.19 — 2026-11-21 — Stop UE cohérent avec le contexte gNB (patch)

- Le Stop envoie désormais la libération PDU puis le désenregistrement `switch-off` avant l'arrêt du conteneur UE.
- Au Start, Control compare deux relevés `ue-list`, attend de façon bornée l'état `REGISTERED` et enregistre durablement le `ran-ngap-id` uniquement lorsqu'un seul nouveau contexte est apparu. Un enregistrement ou un mapping non prouvé échoue fermé et nettoie le lancement au lieu de publier un succès sans mapping.
- Au Stop, seul ce mapping durable peut autoriser `ue-release`. Sans mapping univoque, aucune libération gNB n'est envoyée et l'UE passe en `STOP_INCOMPLETE / GNB_STOPPED_CONTEXT_AMBIGUOUS`.
- Le fallback temporel sur un orphelin stable est supprimé : ni l'âge ni une transition AMF ne servent de preuve de propriété.
- L'écran indique de demander à un agent lab le redémarrage du gNB lorsque tous les UE sont inactifs ; l'enveloppe de propriété reste conservée pour la reprise.
- Les régressions couvrent un autre UE devenant orphelin pendant le Stop et deux contextes apparaissant simultanément au Start.

## 0.36.18 — 2026-11-21 — Run depuis la bibliothèque de scénarios

- Le bouton Run des scénarios utilisateur et des modèles ouvre un choix explicite d’UE.
- Seuls les UE que l’API déclare démarrables sont sélectionnables ; chaque refus expose sa cause et renvoie vers UE Manager.
- Le lancement réutilise `POST /scenarios/start`, puis ouvre le suivi du job courant.

## 0.36.17 — 2026-11-16 — Garde CPU : PSI mesurée sur les conteneurs du lab, pas sur tout system.slice (patch)

- Essai vTAP 5 d'ANR2 (#10, 21:14) : sans agent, la PSI de `system.slice` a une médiane de 10,34 avec des pointes à 22, au-dessus du seuil de reprise (10). Observation : l'Analyzer 2.21.9, dans `system.slice`, tourne à 65,6 % de CPU, mémoire au plafond (4 GiB). Le garde, censé protéger le trafic du lab, mesurait l'Analyzer avec.
- `psi_cgroup` accepte un motif à un `*` ; défaut `/system.slice/docker-*.scope` (conteneurs Open5GS/UERANSIM, driver systemd confirmé par ANR2). La PSI retenue est celle du conteneur le PLUS sous pression (avg10 « some » maximal) ; totaux sommés pour le delta. Source exposée : `cgroup_glob_max_cpu.pressure`. Aucun conteneur trouvé → `/proc/pressure/cpu`, avec la source exposée.
- Le surcoût eBPF de l'agent vTAP, exécuté dans le contexte des processus NF, reste compté : c'est voulu.
- Test `psi_glob_takes_the_most_pressured_lab_container_and_ignores_other_units` (oiran-api à 60 ignoré, conteneur le plus chargé à 7,5 retenu). Suite : 421 passed, 0 failed, 3 ignored.

## 0.36.16 — 2026-11-16 — Récupération NGAP : attendre gNB `healthy` avant la gate santé (patch)

- Cause prouvée par ANR2 (#10, job `simple-data-ul-dl-19900c89a294`) : `gnb_ngap_recover` redémarrait le gNB (StartedAt 18:01:57.9) puis rendait la main dès NGAP up. La gate santé (`resource_gate_for_budget` → `container_is_healthy`) était alors évaluée < 1 s plus tard, sur un gNB en `starting` → `LAB_HEALTH_GATE_FAILED` à `ue_start`, sans trafic. Même cause probable pour l'échec du job d'ANR1 à la même heure.
- `GnbNgapChecker::wait_for_container_healthy` : après un restart et NGAP up, attente du healthcheck docker `running/healthy` (`GNB_HEALTH_TIMEOUT_SECONDS = 120`, sondage 1 s). Journalisation `GNB_HEALTHY_AFTER_RESTART` / `GNB_NOT_HEALTHY_AFTER_RESTART` (avec waited_ms et l'état observé). Délai dépassé → erreur `GNB_NOT_HEALTHY_AFTER_RESTART: <état>`, jamais `RestartedAndUp`.
- La gate santé elle-même est inchangée (aucune attente dans les aperçus `GET`).
- Tests : `restart_with_ngap_up_but_container_not_healthy_fails_explicitly`, `restart_waits_for_container_healthy_before_returning`. Suite complète `cargo test --locked --workspace -j 2` : 420 passed, 0 failed, 3 ignored.

## 0.36.15 — 2026-11-16 — Garde CPU : les builds basse priorité ne bloquent plus le lab (patch)

Écart OUVERT « builds → 503 » (encore observé par ANR2, #10 6921238261 : `BLOCKED_CPU_PRESSURE` sur `simple-data-ul-dl`). Cause dans `cpu_safety.rs` : (1) le temps `nice` des builds en `nice -n 19` était compté comme utilisation de l'hôte et comme marge perdue ; (2) la PSI lue était celle de TOUT l'hôte (`/proc/pressure/cpu`), où les threads d'une build en attente de CPU créent de la pression « some » même avec la priorité minimale.
- `HostCpuTelemetry` : nouveaux champs `nice_percent` et `available_percent = idle + nice`. `usage_percent` exclut le nice ; la marge (`INSUFFICIENT_HOST_CPU_HEADROOM`, `available_host_cpus`) se calcule sur `available_percent`.
- PSI lue sur le cgroup du lab `system.slice/cpu.pressure` (`POLARIS_CPU_PSI_CGROUP` pour le changer). Si le fichier est absent → `/proc/pressure/cpu`. La source effective est exposée dans l'évidence (`pressure.source`) : rien de silencieux.
- `scripts/polaris-build.sh` : lance builds et tests dans `polaris-build.slice` (CPUWeight=1, CPUQuota=200 %, IOWeight=1, nice 19, ionice idle), donc hors de `system.slice`. Sans systemd-run ou sans root : nice/ionice seuls, avec le log `POLARIS_BUILD_NO_SLICE`.
- Inchangé : seuils, hystérésis, throttling du cgroup de l'API, fail-closed sur télémétrie absente ou périmée. Une vraie saturation du lab bloque toujours.
- Tests : `niced_build_load_does_not_block_lab_scenarios`, `host_delta_excludes_nice_from_usage_and_counts_it_available`, `psi_is_read_from_lab_cgroup_and_falls_back_to_host_with_explicit_source`.
- OUVERT : chemin réel du cgroup des conteneurs Open5GS/UERANSIM sur le lab (system.slice en driver systemd) à vérifier par ANR2 avec `cat /proc/<pid NF>/cgroup`.

## 0.36.14 — 2026-11-16 — Lancement d'appel UI explicite (patch)

- Audit navigateur de la page Lab/Scénarios : le clic crée d'abord le grant live, puis envoie `POST /api/v1/scenarios/start` avec `scenario_definition_id: simple-voice-call` et les deux identifiants UE, dans cet ordre.
- L'interface affiche désormais l'étape intermédiaire après création du grant, puis le `job_id` retourné ; une erreur indique si elle vient de l'autorisation ou du démarrage du scénario. Aucun échec silencieux.
- Test de régression dédié au bouton « Lancer l’appel » : ordre grant → start, corps du start et affichage du `job_id`.
- Écart de version fermé : `apps/simulator-control/package.json` était resté à `0.36.5` alors que Control progressait ; le paquet web est réaligné sur le patch `0.36.14`.

## 0.36.13 — 2026-11-16 — « Arrêter l'UE » libère le scénario (patch)

- Cause prouvée par ANR2 (#10 6919471495) : `POST /ues/stop` arrêtait l'UE (handle nul, conteneur exited) sans annuler le job de scénario qui le portait ; le job restait `RUNNING/idle` dans `definition_jobs` → toute relance : 409 SCENARIO_CONFLICT (Sadok : « UE-05 se lance une fois, après arrêt on ne peut plus lancer »).
- `cancel_definition_jobs_for_ue` : l'arrêt d'un UE annule tout job de définition qui le porte (UE démarré, client IMS ou UE du run), et seulement ceux-là ; enregistrement `STOPPING / UE_STOPPED_BY_OPERATOR` ; le job sort à sa prochaine attente et se retire. Réponse de l'arrêt : `cancelled_scenario_jobs`.
- Test `stopping_a_ue_cancels_only_the_scenario_job_that_carries_it`.

## 0.36.12 — 2026-11-16 — Pré-check gNB : détection d'écoute AMF réparée (patch)

- Cause prouvée par ANR2 (#10 6917003639, runs simple-data-ul-dl-23a3a0648956 / -60b0fb3eabde) : la sonde d'écoute AMF lançait `ss … state listen`, rejeté par iproute2 (« wrong state name: listen ») → AMF déclaré absent alors qu'il écoutait sur SCTP 38412 → `GNB_NGAP_DOWN_AMF_UNAVAILABLE` immédiat, gNB jamais redémarré. Commande remplacée par `ss -H -n -l -A sctp` (sockets en écoute). Le contrôle `amf-list` de 0.36.11 est conservé.
- Test `amf_listen_probe_uses_a_valid_ss_invocation`.
- Ouvert : la validité réelle de la commande `ss` dans le conteneur AMF n'est prouvable que sur le serveur (pas de CI) — à prouver en recette.

## 0.36.11 — 2026-11-16 — Pré-check gNB : NGAP up exige un AMF connu (patch)

- Cause prouvée par ANR2 (#10 6915042783, UE-201 bloqué MM-DEREGISTERED/ATTEMPTING-REGISTRATION) : après le redémarrage de l'AMF, UERANSIM garde `is-ngap-up: true` mais sa liste d'AMF est vide (« Could not find a suitable AMF ») ; Control publiait `gnb_ngap_check OK` et ne redémarrait pas le gNB.
- `effective_ngap_state` : NGAP up seulement si `nr-cli <gnb> -e amf-list` liste au moins un AMF ; liste vide → down (→ redémarrage du seul gNB si l'AMF écoute) ; liste illisible → `GNB_NGAP_STATUS_UNREADABLE`, aucune action. Même règle dans l'attente post-redémarrage.
- Tests `ngap_up_with_an_empty_amf_list_is_down`, `empty_amf_list_with_amf_listening_triggers_a_gnb_restart`.

## 0.36.10 — 2026-11-15 — 409 SCENARIO_CONFLICT explicite (patch)

- Le lab n'exécute qu'un scénario à la fois (`definition_jobs`). Le 409 `SCENARIO_CONFLICT` renvoie désormais `active_job_id`, `active_scenario_id`, `active_ue_ids` et un message en français, pour que l'UI dise quel scénario bloque (constat Sadok : « Données UL/DL ne lance pas » après un appel voix).
- Test `scenario_conflict_names_the_blocking_scenario_and_ues`.

## 0.36.9 — 2026-11-15 — Pré-check gNB toujours tracé (patch)

- Retour ANR2 #9 6899036879 (FAIL 0.36.8) : quand NGAP est déjà up, aucune activité n'était émise. Désormais `gnb_ngap_check` / OK `{"ngap":"up","action":"aucune (NGAP déjà up)"}` à chaque lancement 5G ; `gnb_ngap_recover` après redémarrage ; `gnb_ngap_check` / FAILED sur erreur (inchangé).
- 2 tests (`gnb_ngap_activity_tests`).

## 0.36.8 — 2026-11-15 — Pré-check gNB NGAP + reprise ciblée (patch)

- Revue : un statut `nr-cli status` illisible (`Unknown`) ne déclenche **jamais** de redémarrage du gNB ; le run échoue en `GNB_NGAP_STATUS_UNREADABLE`, aucune action. Seul un NGAP prouvé down avec AMF en écoute redémarre le gNB.

Corrige le FAIL ANR1 (#9 #10 6898459838) où le gNB UERANSIM tente son SCTP vers l'AMF avant que celui-ci écoute, reçoit `Connection refused`, ne retente **jamais** → cellule barrée → UE jamais enregistré → le run échoue en générique `PDU_DNN_NOT_OBSERVED` (`lib.rs:2643`), cause racine masquée.

### Pré-check avant tout scénario 5G

Nouveau module isolé `apps/api/src/gnb_ngap_check.rs` (fonctions pures, testables sans Docker) :

- `parse_nr_cli_status(output)` : classe la sortie de `nr-cli <gnb-node> -e status` en `NgapState { NgapUp | NgapDown | Unknown }`. Toute sortie non reconnue est traitée comme `NgapDown` **par construction** (jamais présumer `Up` — règle « un écart se déclare OUVERT »).
- `decide_gnb_recovery(ngap, amf_listening)` : table de transition explicite à 6 cas couvrant `{Up, Down, Unknown} × {amf_up, amf_down}`.
- `check_gnb_ngap_up_or_recover(checker, timeout)` : flux complet, orchestré via le trait `GnbNgapChecker` pour isoler l'IO en test.

Erreurs explicites publiées au run :

- **`GNB_NGAP_DOWN`** : NGAP ne revient pas up après un restart ciblé.
- **`GNB_NGAP_DOWN_AMF_UNAVAILABLE`** : NGAP est down ET l'AMF n'écoute pas 38412 SCTP — aucun restart gNB tenté (redémarrer ne servirait à rien tant que l'AMF est absente).

### Reprise ciblée — jamais silencieuse

- `DockerGnbNgapChecker` (prod) : `docker exec oiran-lab-ueransim-gnb-1 nr-cli <node> -e status`, test AMF listening via `inspect_container_interface_state` + `ss -A sctp state listen`, et **restart du SEUL conteneur gNB** (`docker restart oiran-lab-ueransim-gnb-1`). **Aucun conteneur Open5GS** n'est jamais touché.
- Trace activité : événement `gnb_ngap_recover` avec payload `{action: "gNB redémarré : NGAP down", container: "oiran-lab-ueransim-gnb-1"}` enregistré pour chaque UE du scénario.
- Erreur : événement `gnb_ngap_check` `FAILED` avec `{error: <code>}` par UE, puis propagation via `Err(code)` qui surface dans le run.

### Garde test (`n2_qos_capture: false`)

Le pré-check s'exécute uniquement quand `state.n2_qos_capture == true` — la même garde runtime que la capture N2 (introduite en 0.36.5). En test, cette valeur est `false` → le pré-check est sauté, les suites ne dépendent ni de `docker` ni du lab réel. En prod, elle est `true` → le pré-check tourne.

Le pré-check est aussi sauté quand le scénario cible **uniquement** l'UE LTE (srsran, pas UERANSIM) — le gNB UERANSIM n'est pas impliqué.

### Tests ajoutés (7 unitaires dans `gnb_ngap_check::tests`)

- `parse_nr_cli_status_classifies_true_false_and_unknown` (cas up/down/inconnu/casse mixte).
- `decide_gnb_recovery_covers_the_four_transitions` (6 cas exhaustifs).
- `check_gnb_ready_short_circuits_without_restart`.
- `check_gnb_down_with_amf_listening_restarts_then_passes`.
- `check_gnb_down_with_amf_listening_restart_fails_to_recover_returns_gnb_ngap_down`.
- `check_gnb_down_with_amf_not_listening_fails_without_restart` — **aucun** restart tenté si AMF down.
- `check_gnb_unknown_status_with_amf_down_also_fails_without_restart`.

### Preuves (runner devmat, 2026-11-15)

```
$ cargo test --release --offline -p polaris-control-api --lib -- gnb_ngap_check
running 7 tests
test gnb_ngap_check::tests::check_gnb_down_with_amf_not_listening_fails_without_restart ... ok
test gnb_ngap_check::tests::check_gnb_down_with_amf_listening_restart_fails_to_recover_returns_gnb_ngap_down ... ok
test gnb_ngap_check::tests::check_gnb_down_with_amf_listening_restarts_then_passes ... ok
test gnb_ngap_check::tests::check_gnb_ready_short_circuits_without_restart ... ok
test gnb_ngap_check::tests::check_gnb_unknown_status_with_amf_down_also_fails_without_restart ... ok
test gnb_ngap_check::tests::decide_gnb_recovery_covers_the_four_transitions ... ok
test gnb_ngap_check::tests::parse_nr_cli_status_classifies_true_false_and_unknown ... ok
test result: ok. 7 passed; 0 failed; 354 filtered out

$ cargo test --release --offline --workspace --no-fail-fast
# exit=0 ; 17 suites, 407 passed, 0 failed, 3 ignored
# +7 vs 400 en 0.36.5
```

### Hors périmètre respecté

- `POLARIS_CONTROL/apps/api/src` uniquement (élargi pour ce lot).
- Aucune modif `OIRAN/`, aucune modif UI.

Bump patch : `polaris-control-api 0.36.5 → 0.36.8` (0.36.6/0.36.7 réservés aux lots `simulator-control` déjà déployés en parallèle).

## 0.36.5 — 2026-11-14 — Tests indépendants de l'hôte (patch)

- Corrige le FAIL ANR2 de 0.36.4 (#10 6885069540) : sur le serveur, le gNB
  réel existe, donc la garde « gNB présent » laissait la capture N2 tourner
  pendant le test simulé `live_definition_reports_real_step_transitions_
  without_host_execution`. Nouveau champ `AppState.n2_qos_capture` : vrai
  dans le service, faux dans l'état de test. Les tests ne dépendent plus
  ni de tcpdump ni des conteneurs du lab.

## 0.36.4 — 2026-11-14 — Pas d'attente PDU sans UE réel (patch)

- Corrige 2 tests en échec sur le serveur (ANR2 #10 6884304792) :
  `live_definition_reports_real_step_transitions_without_host_execution` et
  `operator_stop_cancels_definition_and_cleans_only_job_started_ues`.
  Depuis 0.36.2, `ue_start` attendait jusqu'à 8 s une PDU active ; avec
  tcpdump présent sur l'hôte, un UE simulé (conteneur inexistant) faisait
  expirer l'attente de terminaison des tests. L'attente s'arrête désormais
  dès que le CLI de l'UE est injoignable, et les captures N2 ne sont
  lancées que si le gNB du lab (`oiran-lab-ueransim-gnb-1`) existe.
  Reproduit en local avec tcpdump installé : 2 FAIL avant, 2 PASS après.

## 0.36.3 — 2026-11-14 — Comptage RTP et SIP de l'appel fiables (patch)

- Corrige l'écart ANR1 #10 6883618493 (API 143 paquets RTP par sens,
  PCAP 301). Cause dans le code : `tcpdump -A` écrivait dans un pipe lu
  seulement à la sortie (`wait_with_output`) ; une fois le tampon de
  64 KiB plein, tcpdump bloquait et le RTP suivant était perdu.
  143 × 2 paquets × ~230 octets de texte ≈ 64 KiB.
- Les deux UE recevaient les chiffres de l'appelant
  (`measurements.clone()`). Désormais une capture par UE (appelant ET
  appelé) dans son netns, en pcap (`tcpdump -w`), analysée par tshark
  après l'appel ; chaque événement `voice_call` porte ses propres
  compteurs, son rôle et `capture.kernel_drops`.
- SIP : le contrôle « BYE 200 » acceptait n'importe quel 200 (celui de
  l'INVITE). Il exige maintenant un 200 dont le CSeq est BYE
  (`sip.CSeq.method`). Idem pour 180 et 200 de l'INVITE.

## 0.36.2 — 2026-11-14 — 5QI de la PDU ouverte à l'enregistrement (patch)

- Corrige l'écart ANR2 #10 6883071989 (`n2_qos internet five_qi=[]`).
  UERANSIM ouvre sa PDU configurée (internet) juste après
  l'enregistrement, pendant `ue_start` : la capture placée autour de
  `pdu_establish` ne voyait aucun Setup Request. La capture N2 couvre
  maintenant `ue_start` jusqu'à ce que les PDU aient une adresse (8 s max).
  `pdu_establish` ne capture plus quand la DNN est déjà active.
- Attribution par session : tshark lit `ngap.pDUSessionID` + `ngap.fiveQI`,
  et chaque événement `n2_qos` porte {dnn, psi, five_qi} filtré sur le PSI
  de cette DNN (relevé dans `nr-cli ps-list`).
- Limite déclarée : plusieurs UE démarrés à la suite → fenêtres
  successives, attribution par PSI dans la fenêtre de chaque UE.

## 0.36.1 — 2026-11-14 — Capture N2 fiable, décodage hors étapes radio (patch)

- Corrige l'écart ANR2 #10 6881802375 : le Setup Request internet (5QI 9,
  frame à 1794678560.15) était vu par OIRAN mais pas par la capture API.
  `start()` attend maintenant la ligne « listening on » de tcpdump (5 s
  max, sinon `N2_QOS_CAPTURE_NOT_READY`) au lieu d'un `sleep` de 500 ms.
- L'arrêt envoie SIGTERM à `timeout`, qui le transmet à tcpdump (le SIGKILL
  précédent laissait tcpdump orphelin).
- tshark ne tourne plus pendant les étapes radio : les pcaps sont décodés
  (`nice -n 19`) après l'appel (`voice_call`) et au `detach`. Réduit la
  charge du cgroup API pendant `ue_start`/`pdu_establish`. La cause des
  refus `BLOCKED_CGROUP_THROTTLING` reste **OUVERTE** : à mesurer.

## 0.36.0 — 2026-11-14 — 5QI de l'appel voix réellement observé (minor)

- `voice_call` ne renvoie plus un `qos` figé à `FIVE_QI_1_NOT_OBSERVED`
  (valeur codée en dur, lib.rs). Chaque `pdu_establish` est encadré par une
  capture N2 (`tcpdump -i any sctp port 38412`, netns hôte) lue par
  `tshark -e ngap.fiveQI` ; le résultat est publié comme événement
  `n2_qos` {dnn, five_qi[], source}. Le verdict de l'appel vaut
  `FIVE_QI_1_OBSERVED` seulement si la PDU `ims` de chaque UE montre 5QI 1
  sur N2, sinon `FIVE_QI_1_NOT_OBSERVED` avec les valeurs vues par UE.
- Capture ou tshark indisponible → événement `n2_qos` FAILED avec la cause
  (`N2_QOS_CAPTURE_UNAVAILABLE`, `N2_QOS_TSHARK_UNAVAILABLE`), jamais une
  valeur supposée. Le pcap temporaire de Control est effacé après lecture.

## 0.35.1 — 2026-11-14 — subscriber MSISDN and two-UE voice validation

- Reads the lab subscriber MSISDN from Open5GS without mutation and displays it
  next to the full IMSI in UE Manager and Activity, with an explicit fallback
  when the subscriber has no MSISDN.
- Keeps the two-UE call result evidence-driven: SIP signalling, bidirectional
  RTP and 5QI 1 must all be observed before the call can be certified.

## 0.35.0 — 2026-11-14 — simplified rich control surface

- Exposes the rich Simulator Control UI as the single operator surface and
  limits its main library to the three French lab workflows.
- Adds an honest two-UE call launcher that remains locked until two verified,
  controller-owned UE profiles are available.
- Reports disk-probe failures explicitly, including their measured cause,
  instead of leaving either frontend in a perpetual measuring state.

## 0.34.1 — 2026-11-14 — test-lab IMSI display

- Show the complete operator-provided lab IMSI in rich and minimal UE lists and Activity views.
- Keep authentication material, logs, reports, and exports protected.

## 0.34.0 — 2026-11-13 — Honest IMS PDU readiness

- Rejects empty, `null`, and non-IPv4 UERANSIM PDU addresses instead of
  treating a pending IMS session as ready.
- Waits for `PS-ACTIVE` with a real address and reports bounded
  `IMS_PDU_PENDING:state=<raw UERANSIM state>` evidence on timeout.
- Emits every CLI PDU slice as explicit hexadecimal (`--sd 0x<profile SD>`),
  and advertises the bounded REGISTER-only step while calls remain locked.

## 0.33.2 — 2026-11-13 — Rich UI delivery independent from IMS certification

- Ships the validated rich Simulator UI, multi-DNN PDU observations and UE-05
  catalogue support without claiming IMS registration is certified.
- Keeps the bounded `ims_register` implementation for diagnosis, but advertises
  it as unavailable with `IMS_NOT_AVAILABLE`; voice remains false unless an
  actual REGISTER 200 event exists.

## 0.33.1 — 2026-11-13 — Wait duration compatibility

- Normalizes legacy wait/idle `duration_ms` to editor seconds at the web wire
  boundary without rewriting persisted definitions, and serializes new values
  back to API milliseconds.
- Replaces verbose backend warnings with short French operator messages while
  retaining technical details in tooltips.
- Waits for the IMS tunnel that owns the IMS PDU address before starting the
  per-run Baresip client, and publishes `ims_register` as executable while
  keeping `voice_call` unavailable.
- Lists every observed PDU by DNN in `/ues`, UE detail and Activity; Stop
  requests `ps-release-all` before terminating the owned UE namespace.
- Makes the rich Simulator Control artifact the 0.33.1 reference: Run is the
  primary row action, Start/Stop live under the overflow menu, IMSIs stay
  masked, and the header reads the same REGISTER-200 voice probe as Activity.

## 0.33.0 — 2026-11-13 — IMS registration phase 1

- Adds a bounded, per-run `ims_register` step for UE-201/UE-05: IMS PDU and
  P-CSCF route verification, digest-protected Baresip startup and real SIP 200 evidence.
- Makes Activity and Voice consume one REGISTER-based IMS probe. Stopping a run
  stops only its SIP client; voice calls remain uncertified for 0.34.0.

## 0.32.0 — 2026-11-13 — scenario and UE workflow simplification

- Protects system templates with HTTP 403 and clone-only editing, repairs seed
  timestamps, assignment counts, duplicate name/version detection, and exposes a
  single executable/draft contract shared by API and UI.
- Makes seconds-to-milliseconds conversion explicit and rejects traffic whose
  byte/rate estimate exceeds the bounded server execution window.
- Simplifies UE actions around Run, masks subscriber identities in lists, and
  reports Activity values and failure details without invented states.
- Uses the UE receiver's actual iperf3 JSON for downlink accounting and aligns
  traffic capability labels with the backend already present in this branch.
- Aligns platform, API and web manifests on 0.32.0. IMS voice remains unavailable
  until the separately documented SIP/IMS design is implemented.

## 0.31.2 — 2026-11-13 — platform version string alignment (patch)

Upgrade PATCH : 0.31.1 oubliait d'actualiser le littéral hardcodé
`"platform":"0.31.0"` dans `polaris_control_api::version()` ; constat ANR1 sur
`451f52f` : `GET /api/v1/version` renvoyait `{"api":"0.31.1","platform":"0.31.0",…}`
(platform et api désalignés).

- `apps/api/src/lib.rs:3723` : littéral `platform` passé à `"0.31.2"`.
- Manifestes alignés sur `0.31.2` : `apps/api/Cargo.toml`, `Cargo.lock`
  (polaris-control-api), `apps/web/package.json`, `apps/web/package-lock.json`,
  `VERSION_MANIFEST.toml` (platform / web / api).
- Aucun changement fonctionnel, aucun changement sur la règle 13 captures
  introduite en 0.31.1.
- test : `emergency_stop_cleanup` déterministe (`dumpcap_count_override`),
  ne dépend plus des `dumpcap` réels de la machine.

## 0.31.1 — 2026-11-13 — 0.31.0 + exigence de 13 captures issue de 0.30.1 (ANR1 #10)

ANR1 a prouvé (issue #10) que 0.31.0 (SHA `68f4784`) ne contenait pas le
correctif 13 captures livré sur 0.30.1 (`be66bf3`). Sur un run réel à
13 processus `dumpcap`, le test d'arrêt d'urgence rendait 503 parce que
`lte_start_resource_gate` et `cleanup_lte_run` exigeaient encore
`external_dumpcap_count() == 12` (12 interfaces, sans IMS). Côté Rust :
328 tests passés, 1 échec, 3 ignorés.

- Fusionne `origin/fix/polaris-control-0.30.1-dumpcap-gate` (commit merge
  `d61da9b`) sans réécrire l'historique publié de `feat/oiran-2.9.0`. Deux
  commits apportés dans la lignée 0.31.0 :
  - `a2477b0` feat(polaris-control-api): 0.30.0 — LTE certification-run
    endpoint + 423 lift + DN default (ANR1 #10 6737561274).
  - `be66bf3` fix(polaris-control): require 13 capture processes.
- Le préflight LTE exige désormais exactement 13 processus `dumpcap`
  (12 interfaces + IMS) via `external_dumpcap_set_is_expected(count) :=
  count == EXPECTED_EXTERNAL_DUMPCAP_COUNT` avec
  `EXPECTED_EXTERNAL_DUMPCAP_COUNT = 13`. L'égalité est stricte : 12 ou
  14 captures renvoient `LTE_EXTERNAL_CAPTURE_SET_MISMATCH` et bloquent
  le démarrage. Même règle appliquée au nettoyage
  (`cleanup.dumpcaps_preserved`).
- Test dédié : `p0_tests::lte_preflight_requires_exactly_thirteen_external_dumpcaps`
  prouve que 12 bloque, 13 passe et 14 bloque.
- Bump manifestes `platform`/`web`/`api` → `0.31.1` et
  `polaris-control-api` 0.31.1 (`Cargo.toml` + `Cargo.lock`).

## 0.31.0 — 2026-11-12 — open laboratory access

- Adds `POLARIS_OPEN_ACCESS=1`: unauthenticated requests receive the synthetic
  `sadok` operator session, `/auth/me` reports an authenticated operator, and
  UI mutations do not require a CSRF token in this explicit deployment mode.
- Removes sign-in/sign-out controls and role-based disabling from the web and
  simulator portal while retaining all operational safety gates: the thirteen
  dumpcap preflight, disk ceiling, certified-scenario checks, ownership checks,
  and the prohibition on restarting shared processes.
- Enables open access in the production service-unit example and aligns the
  platform, API, and web manifests on version 0.31.0.

## 0.30.1 (polaris-control-api) — 2026-11-12

- Le préflight LTE exige exactement 13 processus `dumpcap` : les 12 interfaces
  de capture de la plateforme et la capture IMS. Douze ou quatorze processus
  bloquent toujours le démarrage.

## 0.30.0 (polaris-control-api) — 2026-11-09 — LTE certification-run endpoint + 423 lift + DN default (ANR1 #10 6737561274)

ANR1 a prouvé que l'API 0.29.16 reste bloquée en 423 sur
`lte_attach`/`lte_detach`/`lte_traffic_ul`/`lte_traffic_dl` :
impasse logique puisque le run produit lui-même la certification.
ANR1 a aussi observé que `config/scenarios/lte.yaml:4` vise
`10.77.16.100` alors que le DN SGi réel est `10.77.16.30`
(sidecar `polaris-lte-sgi-dn`,
`deployment/dn-sender/lte-sgi/compose.yaml:30`).

### Nouveau endpoint `POST /polaris-api/v1/lte/certification-run`

- `require_operator` (rôle `operator` ou `administrator` + CSRF
  valide). Viewer → 403 `OPERATOR_PERMISSION_REQUIRED`.
- Exige `execution_mode=live`, `srsran_live_enabled=true` et le
  mode `LteOperationMode::CertificationRun` (env
  `POLARIS_LTE_CERTIFICATION_RUN_ENABLED=1`). Sinon 423
  `LTE_CERTIFICATION_RUN_REQUIRED` avec l'état courant pour
  diagnostic.
- Génère un `run_id` sûr (`lte-certif-<16 hex>` ; validation
  stricte via `lte_certification_run_id_is_valid`).
- Écrit une ligne d'audit
  `LTE_CERTIFICATION_RUN_AUTHORIZED` via la sink `audit()`
  existante.
- Retourne `target_dn_ip` lu de `configured_traffic_peer()`
  (env override + fallback `LTE_SGI_DN_DEFAULT_PEER_IP =
  10.77.16.30`), `authorized_steps` = exactement
  `[lte_attach, lte_detach, lte_traffic_ul, lte_traffic_dl]`
  (pas `lte_attach_data`), et `authorized_at_epoch_s`.

### 423 levée pour le mode CertificationRun

Deux sites du gate 423 modifiés :
- `apps/api/src/lib.rs:12961-12979` (steps `lte_attach` et
  siblings dans `resolved[*]`) : accepte désormais le mode
  `CertificationRun` en plus de `LiveOperational`.
- `apps/api/src/lib.rs:10911-10921` (traffic session request) :
  même règle.

La condition devient `lte_operation_mode(&state) !=
LteOperationMode::Disabled` + `execution_mode=live` +
`srsran_live_enabled=true`. Le démarrage effectif de srsENB +
srsUE reste orchestré par les routes existantes
`POST /lte/runs` et `POST /lte/components/start` qui lancent
`docker compose --profile lte` via `COMPOSE_FILE_ARGS` (0.29.13).

### DN LTE SGi — valeur par défaut dans le code

`apps/api/src/srsran_controller.rs` :
- Nouvelle constante publique
  `LTE_SGI_DN_DEFAULT_PEER_IP = "10.77.16.30"` (source de
  vérité : le sidecar `polaris-lte-sgi-dn`,
  `deployment/dn-sender/lte-sgi/compose.yaml:30` `ipv4_address`).
- `configured_traffic_peer()` retombe désormais sur cette
  constante quand `POLARIS_LTE_TRAFFIC_PEER_IP` n'est pas défini.
  L'override opérateur par env PRIME. ANR1 observait
  `10.77.16.100` dans `/root/POLARIS/config/scenarios/lte.yaml:4` ;
  la nouvelle valeur par défaut corrige l'impasse de recette
  côté code, indépendamment de l'édit YAML.
- Fonction `configured_traffic_peer_public()` expose au reste
  du crate l'IP résolue (utilisée par
  `authorize_lte_certification_run`).

### Tests

- `p0_tests::lte_certification_run_id_validates_safe_identifier_only_0_30_0`
  — chaque chemin de validation `run_id` (préfixe, longueur
  ≤ 48, caractères shell-unsafe rejetés).
- `p0_tests::lte_certification_response_authorizes_only_the_four_canonical_steps_0_30_0`
  — les 4 steps autorisés exactement, pas de `lte_attach_data`,
  et la sérialisation JSON ne fuit AUCUN secret (IMSI/IMEI/K/
  OPc/password tous absents).
- `srsran_controller::tests::configured_traffic_peer_rejects_collision_with_n6_sender`
  — étendu : prouve le fallback 0.30.0 sur `10.77.16.30`
  quand l'env opérateur est absent.

### Lignée

Basée sur `feat/oiran-2.9.0` (tip `a4f640d`, OIRAN 2.9.16) qui
contient `aaa15fb` (le commit « 2.7.7 / 0.29.16 » que ANR1 référence).
`git merge-base --is-ancestor aaa15fb HEAD` → true.

## 0.29.16 (polaris-control-api) — 2026-11-04 — privacy contract lock-down for `subscriber_pseudonym` / `identity_pseudonym`

- `privacy_safe_value()` adds a single lock-down exception agreed with
  OIRAN 2.7.7: any JSON object carrying a key literally named
  `subscriber_pseudonym` or `identity_pseudonym`, or any object whose `name`
  field equals one of these, is accepted ONLY when its value (or sibling
  `value` field) matches `^psn-[0-9a-f]{32}$`. Every other blacklist rule
  (imsi/suci/guti/tmsi/imei/imeisv/msisdn/opc/subscriber_id/subscriber_identity
  substrings, decimal identities, bare 32-hex secrets) stays in force.

## 0.29.15 (polaris-control-api) — 2026-11-03 — service-scope the `config_files` label expectation

- `parse_container_inspect()` now expects the `config_files` label per
  service: only `srsenb` and `srsue` must carry the comma-joined
  `base,overlay` value; every other service (Open5GS core: mme, sgwc, sgwu…)
  is expected to carry the base compose file alone. 0.29.14 applied the
  `base,overlay` expectation to every discovered service and therefore
  rejected the healthy MME/SGW-U as ownership conflicts, converting a real
  S1 Setup into a `LTE_S1_SETUP_TIMEOUT` false negative — see ANR3 run
  evidence on issue #10 comment 6614961920.
- Introduces `expected_config_files(service: &str) -> String` as the single
  source of truth for the per-service label. It returns
  `compose_config_files_label()` for srsRAN LTE services and `COMPOSE` for
  everything else.
- The srsRAN ownership ledger (which only tracks srsenb/srsue) continues to
  record `compose_config_files_label()` (`base,overlay`). The dedicated
  `SRSRAN_OWNERSHIP_LEDGER_OBSOLETE_COMPOSE_LABEL` migration code is
  preserved.
- New regression tests exercising the EXACT real-run labels published by
  ANR3:
  - `expected_config_files_is_base_overlay_only_for_srsran_services`
  - `parse_container_inspect_accepts_base_only_label_for_open5gs_core_services`
    (mme / sgwc / sgwu)
  - `parse_container_inspect_rejects_an_open5gs_core_container_with_the_overlay_label`
  - `parse_container_inspect_rejects_srsue_with_base_only_label`
  - `parse_container_inspect_rejects_open5gs_core_container_from_a_different_project`
- No change to compose files, image digests, safety-guard behaviour, or
  `CERTIFIED_COMPOSE_MODEL_SHA256`
  (`fa7fe0c168bf6139b9c67f2b9b129ae3b7a0370d94f7dac70f9858dc380121fc`).

## 0.29.14 (polaris-control-api) — 2026-11-03 — accept the `base,overlay` compose label

- `parse_container_inspect()` and the srsRAN ownership ledger now compare
  `com.docker.compose.project.config_files` to the comma-joined list of
  `COMPOSE_FILES`, in Docker declaration order. 0.29.13 kept comparing to the
  base file alone, so every srsENB/srsUE that create() spawned (with both
  `-f` files) was immediately rejected with `LTE_RUNTIME_OWNERSHIP_CONFLICT`
  and no S1 setup could occur. The expected value was validated by ANR3 on a
  real run — see issue #10 comment 6613958815.
- Introduces `compose_config_files_label()` as the single source of truth for
  that string, built from `COMPOSE_FILES: [&str; 2]`; `COMPOSE_FILE_ARGS` also
  references `COMPOSE_FILES`. Every ownership check and ledger access reads
  from the same constant.
- Migrates the ownership ledger validation: an existing ledger that still
  records `compose: COMPOSE` (base only, written by 0.29.13 or earlier) is
  rejected fail-closed with the dedicated code
  `SRSRAN_OWNERSHIP_LEDGER_OBSOLETE_COMPOSE_LABEL`. No silent upgrade path.
- Audit of the whole workspace for any `/root/POLARIS/compose/` or
  `config_files` reference: the three legacy UE-01 migration call sites in
  `apps/api/src/lib.rs` read the base compose file directly and are not part
  of the LTE ownership path; left untouched.
- Adds six regression tests: the exact `base,overlay` label value, accept /
  reject container labels, reject label from a different project, legacy
  ledger rejection with the dedicated error code, and new-ledger acceptance.
- No change to `CERTIFIED_COMPOSE_MODEL_SHA256`
  (`fa7fe0c168bf6139b9c67f2b9b129ae3b7a0370d94f7dac70f9858dc380121fc`), the
  overlay content, compose files, image digests, or safety-guard behaviour.

## 0.29.13 (polaris-control-api) — 2026-11-03 — unify LTE `docker compose` file list

- `DockerSrsranRuntime::create()` now passes the same `-f` compose files as the
  certified compose model render (`compose_config_args()`): both the base
  `docker-compose.oiran-lab.yml` and the LTE overlay
  `docker-compose.polaris-0.29.8.yml`. 0.29.12 shipped `create()` with only the
  base file, so srsUE was spawned without the overlay (/tmp = 64 MiB default
  instead of the certified 16 MiB, and no SYS_NICE / rtprio / memlock), while
  the SHA256 of the certified compose model kept covering both files.
- Introduces `COMPOSE_FILE_ARGS: [&str; 4]` as the single source of truth for
  the `-f` list, used by `create()` and `compose_config_args()`. Any new
  `docker compose` subcommand added later must reuse it.
- Adds three regression tests: the `-f` pairs of `create()` are strictly
  identical to those of the certified model, every compose call includes the
  overlay, and `CERTIFIED_COMPOSE_MODEL_SHA256` is unchanged
  (`fa7fe0c168bf6139b9c67f2b9b129ae3b7a0370d94f7dac70f9858dc380121fc`).
- No change to the compose model, the overlay content, image digests, log
  fragments, or safety-guard behaviour.

## 0.29.12 (polaris-control-api) — 2026-11-03 — writable confined iperf3 runtime

- Gives both LTE iperf3 endpoints a bounded 16 MiB `/tmp` tmpfs with
  `noexec,nosuid,nodev` and mode 1777. The previous SGi DN sidecar used mode
  1700 while running as uid 65532, so iperf3 could accept its control
  connection but could not create the UDP stream.
- Runs the pre-Grant UE/DN tooling checks with the same read-only rootfs and
  writable confined `/tmp` used by the live services.
- Persists the final 512 UTF-8 bytes of iperf3 stdout and stderr plus its exit
  code before a failed traffic step is cleaned up.

## 0.29.11 (polaris-control-api) — 2026-11-03 — validate the real Initial Attach Modify Bearer completion

- Fixes the fail-closed E-RAB gate for the Open5GS Initial Attach path. SGW-C
  does not log a literal `Modify Bearer Response` on this path: after
  `Modify Bearer Request`, the successful PFCP `Session Modification Response`
  causes `sxa-handler.c` to build and commit the S11 response without naming it
  in the log. The gate now accepts that ordered pair while rejecting reversed,
  incomplete, or unrelated PFCP responses; the direct S5-C response marker
  remains supported.

## 0.29.10 (polaris-control-api) — 2026-11-03 — pin the runtime canonical Compose digest

- Pins the certified LTE Compose model to the digest produced by the API's
  actual `serde_json` canonicalization path. POLARIS 0.29.9 incorrectly pinned
  the output of `jq -cS`; numeric rendering differs, so the runtime model was
  rejected before Grant consumption. The preflight remains fail-closed and no
  live run was started with the mismatched release.
- Aligns the deployed UE log fragment with the controller's nine frozen
  runtime log pairs by adding `usim_level = warning`. The previous fragment
  omitted that pair, so the fail-closed log gate rejected run creation before
  srsENB/srsUE startup. This is a configuration-only correction and does not
  require a POLARIS service restart.

## 0.29.9 (polaris-control-api) / safety-guard 0.2.1 — 2026-11-03 — restore the 98% disk ceiling + 8 GiB reserve removed in 0.29.8

- Restores observable srsENB/srsUE runtime logs: the LTE overlay no longer
  selects Docker's `none` logging driver and both runtime fragments emit to
  stdout. This keeps `docker logs`, the exact ICS/MBR gates and terminal
  evidence collection on the same stream without changing the LTE real-time,
  CPU, capability or command settings.
- Restores `crates/safety-guard/src/lib.rs` byte-identical to the 7a256ac0
  state (POLARIS 0.29.8 pre-merge of commits 34f0c6d / 99dce07). The
  original `Policy` defaults are back:
  `information: 95, warning: 97, stop: 98, hard: 98, reserve_bytes: 8 GiB`.
  Evaluation enforces the percentage thresholds + absolute reserve +
  `available_inodes > 16`, as mandated by the project policy that bans
  disabling the 98 % ceiling. The original tests are back as well
  (`exact_thresholds`,
   `projected_budget_and_absolute_reserve_fail_closed_before_98_percent`,
   `inode_exhaustion_and_measurement_failure_remain_closed`,
   `reserve_caps_budget`, `monitor_failure_is_closed`,
   `legacy_thresholds_do_not_block_when_budget_and_reserve_fit`).
- Bumps `safety-guard` from `0.2.0` to `0.2.1` with the same change
  recorded in its `VERSION` constant and `Cargo.toml`. Clients tracking
  the crate's VERSION will see the bump even though the behaviour is
  "back to the 0.29.7 default" — this is the project's safety-guard
  guarantee being restored, not a new regression.

## 0.29.8 (polaris-control-api) — 2026-11-03 — bounded LTE diagnostics + deterministic bearer gates

- Writes bounded srsUE/srsENB logs to root-only per-run files, disables the
  PHY-library flood, raises only RRC/NAS/PDCP/RLC to debug, and persists a
  private final-4-KiB RRC extract. Hex-dump continuation lines are removed by
  the subscriber-material sanitizer.
- Applies real-time/memlock limits only to srsUE and srsENB, removes their CPU
  quotas, preserves `SYS_NICE`, and pins the resulting canonical compose model.
- Requires the exact srsRAN 25.10 `Tx S1AP SDU,
  InitialContextSetupResponse` marker and the Open5GS SGW-C `Modify Bearer
  Response` marker; approximate legacy strings no longer produce a PASS.
- Executes both UE and LTE DN tooling checks in the certified-release gate
  before profile activation/Grant consumption.
- Removes percentage-based disk gates. Writes remain fail-closed on
  insufficient free bytes, exhausted inodes, or ENOSPC.
- Installs and validates a fixed `[log]` section in
  `/root/POLARIS/runtime/srsran/ue.conf` before every run, with
  `phy_lib_level=none`, `phy_level=warning`, `mac_level=info`,
  `rlc_level=debug`, `pdcp_level=debug`, `rrc_level=debug`,
  `nas_level=debug`, `usim_level=warning`, `all_hex_limit=64`. The patch
  is section-aware and every other section stays byte-identical. Addresses the
  15730a0f pathology where 99.77 % of 156 328 srsUE log lines were
  PHY_LIB/I noise and the RRC window vanished with Docker log rotation.
  Expected total log volume per run < 5 MiB with these levels.
- The release deployment assets install the matching eNB log section outside
  the sandboxed API process, with backup and rollback.
- Terminal evidence now carries an `rrc_extracts: BTreeMap<String, String>`
  with the sanitized `[RRC]` lines of srsUE and srsENB, bounded 4 KiB
  tail per component. The private evidence remains in the root-only run
  store (`/var/lib/polaris-control/lte-runs-v2/<run_id>.json`), never in
  a public HTTP body.
- New primitives (pure functions): `inject_log_section`,
  `extract_rrc_lines`, and the constant `RUN_UE_LOG_SECTION`.
- The runtime gate verifies the installed UE log section before starting
  srsRAN and fails closed if it is absent or altered.

## 0.29.7 (polaris-control-api) — 2026-11-03 — ERAB gate + terminal evidence persistence

- Adds a fail-closed `LTE_ERAB_NOT_ESTABLISHED` gate run **before every ping
  or UDP step**. The gate reads srsENB and MME logs via the runtime and
  requires at least one Initial Context Setup Response marker (S1AP
  procedure 9 successfulOutcome, E-RAB id 5) on srsENB **and** at least one
  Modify Bearer Response marker (GTPv2 type 35) on the MME. Returns the
  observed marker counts in the sanitized evidence so an operator can see
  exactly what was and was not emitted. Addresses the d62245de pathology
  (ICS Request arrived, ICS Response never sent, Modify Bearer absent,
  S1-U 0 trames).
- Persists the FULL sanitized `docker logs` of srsENB and srsUE
  **before cleanup** to a root-only file (`/var/lib/polaris-control/runs/
  <run_id>/<component>.log`, mode `0o600`). The public evidence contains
  only path + SHA256 + byte count + bounded last-512 tail, never the raw
  contents. srsRAN container stdout is no longer lost at cleanup.
- Collects read-only `ip neigh` and `ip -s link` in srsENB and
  `ip neigh` in the SGW-U container before cleanup. No Open5GS mutation.
- Introduces `TerminalEvidence`, `FullLogRecord`, `EnbNetworkDiagnostics`
  and `ErabEstablishmentEvidence` as JSON-serialisable structs; the
  runtime trait gains `verify_erab_established()` and
  `collect_terminal_evidence()` with safe Mock defaults + injectable
  overrides for tests.

## 0.29.6 (polaris-control-api) — 2026-11-02 — pinned 0.29.6-rc1 image + exec preflight

- Pins the certified UE tooling image reference to
  `oiran/srsran4g-ue-tools:0.29.6-rc1` and the image ID to
  `sha256:aab719ffdfa518777ed3d197ffe02cdcef02f78f578095d9abb1da9f327db2a5`.
  The previous 0.29.4-rc1 reference / `sha256:218e848b…4d04` is explicitly
  rejected with `LTE_CERTIFIED_IMAGE_MISMATCH` so an operator pointing at a
  stale image gets a precise diagnostic.
- Pins `CERTIFIED_COMPOSE_MODEL_SHA256` and `SRSRAN4G_COMPOSE_MODEL_SHA256`
  to `1e93feba4b3511f1c46ee27e63175c0ce5be2125f9b11af65c27f670f24b3ed1`
  (0.29.6-rc1 compose render); the previous `d0c80ea1…35f5d` is rejected
  with `LTE_CERTIFIED_COMPOSE_MODEL_MISMATCH`.
- Adds an exec preflight before every Grant V2 issuance: a disposable
  container is spawned from the certified image with the *same* cap_drop /
  cap_add / user / `read_only` / `no-new-privileges` as the live service
  (`UE_SERVICE_EXEC_SPEC` and `DN_SGI_SERVICE_EXEC_SPEC`), `--network none`,
  running `ping -c1 -W1 127.0.0.1 && iperf3 --version`. A non-zero exit
  surfaces `LTE_UE_TOOLING_NOT_EXECUTABLE` or `LTE_DN_TOOLING_NOT_EXECUTABLE`
  with a bounded tail-preserving diagnostic.
- Preserves every 0.29.5 safeguard (SGi/N6 safeguards, Grant V2, finalizer,
  dumpcap ownership, Open5GS). Workspace behaviour unchanged on the data
  plane.

## 0.29.6-rc1 (srsran4g-ue-tools) — 2026-11-02 — unprivileged ping execution

- Derives only from the certified 0.29.4 UE tooling image and removes the
  `cap_net_raw=ep` file capability from `/usr/bin/ping`; no container
  capability is added. With the production-equivalent `cap_drop: ALL`,
  `NET_ADMIN`, `SYS_NICE`, read-only filesystem and no-new-privileges policy,
  the network-isolated loopback ping now exits successfully.
- Keeps `srsue` and `srsenb` byte-identical to the certified base image.

## 0.29.5 (polaris-control-api) — 2026-11-02 — LTE ping failure evidence retention

- Review corrections retain the filtered final 512 UTF-8 bytes of srsUE/srsENB
  logs, capture S1-U/ZMQ eNB link counters, and restore fail-closed DL sender
  tooling classification on the ping result.
- Persists bounded, subscriber-sanitized ping stdout/stderr/exit status before
  `fail_step` and before cleanup, so terminal run evidence retains the exact
  `LTE_PING_FAILED` cause.
- Preserves read-only UE interface counters and routes, filtered 200-line
  srsUE/srsENB log tails, eNB UL/DL bitrate lines, effective S1-C/S1-U bind
  addresses, attached eNB networks and running container image IDs.
- Bounds every diagnostic stream to 512 UTF-8 bytes and expands subscriber
  material filtering to SUCI/GUTI/TMSI/IMEI/IMEISV/MSISDN markers.
- Adds unit coverage for each diagnostic field and for persistence across the
  failed-step/cleanup transition. No live, Grant, deployment or capture change.

## 0.29.4 (polaris-control-api) — 2026-11-02 — LTE UE UL route installation

- Adds a fail-closed `/32` route installation to the configured LTE SGi peer
  through `tun_srsue` after UE IP readiness and before any UL traffic probe.
  Installation failures surface as `LTE_UL_ROUTE_INSTALL_FAILED`.
- Verifies `ip`, `ping`, and `iperf3` in a disposable, network-disabled UE
  image container before issuing a certification Grant V2; missing tooling
  surfaces as `LTE_UE_TOOLING_MISSING`.
- Persists bounded (512-character), subscriber-sanitized exit code, stdout and
  stderr diagnostics for UL and DL route probes in each step evidence record.
- Adds a UE tooling image derived from the exact certified srsRAN4G digest,
  adding only pinned `iperf3=3.16-1build2`; the `srsue` binary remains
  byte-identical and is verified during the offline release gate.
- Preserves SGi/N6 separation, Grant V2, cleanup, evidence finalization,
  Open5GS configuration and external dumpcap ownership.

## 0.29.3 (polaris-control-api) — 2026-11-02 — LTE SGi dedicated DN + hardened preflight

- Requires an explicit LTE DN sender container
  (`POLARIS_LTE_DN_SENDER_CONTAINER`); refuses silent fallback to the 5G N6
  `polaris-dn-sender`. Rejects empty names, invalid characters, and verbatim
  collision with the N6 container (`LTE_DN_SENDER_COLLIDES_WITH_N6`).
- Requires a configured PGW-U LTE next-hop
  (`POLARIS_LTE_PGW_U_NEXT_HOP`) and a UE subnet
  (`POLARIS_LTE_UE_SUBNET`, defaults to `10.45.0.0/16`); missing or
  malformed values fail-closed before any traffic is spawned.
- Hardens `evaluate_lte_dl_return_route`:
  - rejects UE addresses outside the configured subnet
    (`LTE_UE_IP_OUTSIDE_SUBNET`);
  - rejects `unreachable` resolutions and unparseable `dev` fields
    (`LTE_DL_RETURN_ROUTE_UNAVAILABLE`);
  - rejects outbound devices listed in
    `POLARIS_LTE_FORBIDDEN_RETURN_DEVS`
    (`LTE_DL_RETURN_ROUTE_VIA_FORBIDDEN_DEV` — default list rejects `lo`,
    `null0`, `blackhole`, `eth0`, and the N6 bridge `oiran-lab-n6`);
  - requires an explicit `via <PGW-U LTE>` next-hop matching
    `POLARIS_LTE_PGW_U_NEXT_HOP` (`LTE_DL_RETURN_ROUTE_MISSING_VIA`
    and `LTE_DL_RETURN_ROUTE_WRONG_NEXT_HOP`).
- Rejects explicit SGi/N6 IP collision at `configured_traffic_peer`
  (`LTE_SGI_COLLIDES_WITH_N6`).
- Classifies DN container exec exit codes 126/127 and
  `command not found` stderr as `LTE_DN_SENDER_TOOLING_MISSING`
  without leaking raw stderr.
- Removes the active `Environment=POLARIS_LTE_TRAFFIC_PEER_IP=10.77.24.30`
  line from the N6 drop-in; the LTE path now reads the dedicated SGi drop-in
  `deployment/dn-sender/lte-sgi/polaris-control-lte-sgi.conf`, with the
  offline-validated container, peer, next-hop, UE subnet and forbidden-device
  policy. Production activation remains separately gated.
- Ships the offline-certified SGi sidecar definition
  (`deployment/dn-sender/lte-sgi/compose.yaml`) with `cap_drop: [ALL]`,
  `no-new-privileges`, `read_only`, non-root user, pid/mem/cpu limits
  and immutable image digest
  `sha256:e60eb72bf7619fd049f6bbbc45cf06927eb73ed7c613446678644f6742af31f3`.
- Adds a digest- and ownership-bound route installer plus a systemd unit;
  the SGi interface is named `sgi_lte` and the return route is required to be
  `10.45.0.0/16 via 10.77.16.15 src 10.77.16.30`.
- Synchronizes `VERSION_MANIFEST.toml` with API 0.29.3, web 3.2.3,
  UERANSIM adapter 0.5.1 and safety-guard 0.2.0.
- Preserves Grant V2, cleanup, finalizer, 12-dumpcap ownership, disk
  policy 98% / 8 GiB reserve, and OIRAN 2.7.5 compatibility.

## 0.29.2 (polaris-control-api) — 2026-11-02 — LTE SGi / N6 topology separation

- Removes the ANR2 strict-equality requirement
  `POLARIS_LTE_TRAFFIC_PEER_IP == POLARIS_DL_SENDER_IP`. The LTE SGi peer
  is a dedicated DN endpoint distinct from the 5G N6 sender; the two values
  may legitimately differ and the LTE path no longer requires
  `POLARIS_DL_SENDER_IP` to be defined.
- Adds fail-closed LTE SGi preflights before every ping and iperf3 call:
  - UL preflight runs `docker exec UE ip route get <peer>` inside the UE
    container and rejects any resolution that does not use `tun_srsue`.
    Error code: `LTE_UL_ROUTE_NOT_VIA_UE_TUN`.
  - DL preflight runs `docker exec polaris-dn-sender ip route get <ue_ip>`
    and rejects `unreachable`, loopback/blackhole exits, or an unparseable
    resolution. Error code: `LTE_DL_RETURN_ROUTE_UNAVAILABLE`.
- Binds UL traffic to the UE tun interface and source IP:
  - `ping -I tun_srsue -c <count> <peer>` from the UE container.
  - `iperf3 -c <peer> -B <ue_ip> ...` from the UE container.
  - Guarantees the Linux stack cannot pick a bridge interface even if one is
    reachable from the UE container.
- Preserves bounded error codes and sanitized counters: the preflight returns
  explicit codes with the raw `ip route get` line included in the step
  evidence; no raw stderr, no secret, no subscriber material leaks.
- Does not change Grant V2, cleanup, finalizer, OIRAN compatibility (2.7.5),
  12-dumpcap ownership or Open5GS. Disk policy 98% / 8 GiB reserve unchanged.

## 0.29.1 (polaris-control-api) / safety-guard 0.2.0 / web 3.2.3 — 2026-11-02 — 98% disk ceiling

- Replaces the legacy 80/85/90 percentage blockers with 95% information,
  97% warning and a fail-closed 98% hard ceiling.
- Preserves an 8 GiB absolute free-space reserve and rejects an operation when
  its projected write budget cannot fit below both the ceiling and reserve.
- Keeps measurement failure, inode exhaustion, ENOSPC and unexpected growth
  fail-closed while leaving Stop, cleanup and read-only inspection available.
- Applies the same budget decision to LTE and generic scenario start gates and
  reports the estimate, maximum admitted budget and reserve in gate evidence.

## 0.29.0 (polaris-control-api) — 2026-11-01 — real LTE evidence finalizer

- Adds the Operator+CSRF protected `evidence-finalize` boundary that consumes
  only server-owned `SANITIZED_APPROVED` releases and never trusts capture
  paths, hashes, provenance, timestamps or session references from HTTP.
- Binds releases to the exact run/profile/scenario, RAT, terminal outcome and
  start/end timestamps; re-hashes every sanitized PCAP and normalized JSONL,
  rejects identity-bearing events, then creates an immutable private bundle by
  atomic rename before publishing any capture reference.
- Preserves non-empty observed subsets for `FAILED` and `CANCELLED` runs,
  requires S1-MME/S11/S1-U for `COMPLETED`, and keeps exact retries idempotent
  while returning HTTP 409 for drift.
- Does not read collector-owned paths, create captures, import production data,
  synthesize events or promote LTE E2E certification.

## 0.28.4 (polaris-control-api) — 2026-11-01 — LTE traffic peer preflight

- Fails the certification request before Grant consumption or simulator start
  when the LTE traffic peer is absent, invalid, or differs from the validated
  controller-managed DN sender address.
- Adds the missing `POLARIS_LTE_TRAFFIC_PEER_IP=10.77.24.30` to the canonical
  DN-sender deployment drop-in and documents the required exact match.
- Retains the precise bounded ping/UDP failure code in run evidence instead of
  collapsing every controller error into `LTE_TRAFFIC_FAILED`; cleanup,
  expiration and revocation behavior is unchanged.

## 0.28.3 (polaris-control-api) — 2026-11-01 — LTE Attach deadline reconciliation

- Replaces unscoped srsUE/MME log matching with an Open5GS MME `Attach
  Complete` proof carrying a verified RFC3339 event timestamp and explicit
  provenance, bounded to the current srsUE start window.
- Extends the Attach budget to a bounded 90 seconds, always clipped by the
  Grant V2/global deadline, and adds a two-second observation reconciliation
  window that accepts only events emitted no later than the protocol deadline.
- Keeps IP assignment separate from Attach proof, rejects late events after
  timeout, and revalidates the consumed Grant immediately before every ping or
  UDP launch so expiration or revocation cannot restart traffic.
- Retains clean terminal `FAILED` and `CANCELLED` evidence publication for the
  independently observed LTE planes; successful publication remains gated on
  the complete S1-MME/S11/S1-U proof set.

## 0.28.2 (polaris-control-api) — 2026-11-01 — srsENB Docker health handling

- Parses the complete `docker inspect` JSON instead of dereferencing the
  optional `.State.Health` field in a Go template.
- Classifies absent/null, starting, healthy and unhealthy health states while
  treating a running process without a healthcheck only as startup evidence.
- Keeps S1 readiness bound to an independently observed SCTP association and
  fails closed on stopped, crashed, unhealthy or timed-out containers with
  controller-owned rollback and cleanup preserved.

## 0.28.1 (polaris-control-api) — 2026-11-01 — evidence scope and replay binding

- Binds every server-staged LTE evidence manifest to the exact run, controller
  profile and certification scenario before any capture reference is published.
- Persists the admitted bundle ID with the run, makes an exact retry idempotent,
  and rejects changed bundle or capture metadata as a publication conflict.
- Confines capture and normalized-event files after canonicalization so a nested
  directory symlink cannot escape the private evidence bundle.

## 0.28.0 (polaris-control-api) — 2026-11-01 — fail-closed OIRAN LTE evidence bridge

- Adds an Operator+CSRF protected evidence-envelope route for completed LTE
  certification runs and emits the exact OIRAN 2.7.1 ingestion wrapper.
- Publishes only three independently observed `SANITIZED_APPROVED` LTE capture
  proofs (`S1_MME`, `S11`, `S1_U`), with lower-case SHA256, decoder/schema
  versions, bounded frame ranges, provenance and pseudonymous session refs.
- Rejects missing, duplicate, raw, unsupported/5G or unresolved evidence and
  preserves `POLARIS_LTE_E2E_CERTIFIED=false`; evidence publication never
  promotes operational certification.
- Accepts only a bundle id over HTTP. The OIRAN capture finalizer stages a
  private proof manifest and sanitized files; POLARIS streams and re-hashes
  every referenced capture/event file before emitting the direct OIRAN 2.7.1
  ingestion wrapper.

## 0.27.1 (polaris-control-api) — 2026-11-01 — activation revocation hardening

- Makes Administrator profile disable revoke the bound Certification Grant V2
  before clearing temporary activation.
- Rejects idempotent activation retries after grant revocation, preventing the
  original Operator request from restoring an Administrator-disabled profile.
- Serializes LTE start and cleanup, rechecks the consumed Grant immediately
  before each process start, and fails closed when expiry or cancellation wins.
- Applies the exact Grant V2 ping/UDP limits to runtime commands, including
  rate, duration and payload bounds for both traffic directions.
- Enforces both the 4 GiB available-memory reserve and the 16 GiB used-memory
  ceiling before LTE starts, with explicit measurement errors.
- Preserves the activation request/response schema, certification envelope,
  grant-independent cleanup and existing UERANSIM/5G behavior.

## 0.27.0 (polaris-control-api) — 2026-11-01 — temporary Operator LTE activation

- Adds a persisted, one-time temporary activation for only
  `LTE-SRSUE-TEST-01`, bound to the authenticated Operator session and exact
  Certification Grant V2 nonce, expiry, profile and certified digests.
- Keeps permanent profile enablement administrator-only and keeps
  `LIVE_OPERATIONAL` locked while `POLARIS_LTE_E2E_CERTIFIED=false`.
- Revokes temporary activation on expiry, Stop, failure, grant revocation or
  restart, while retaining grant-independent emergency cleanup.
- Preserves the one-UE, 300-second, ping and bidirectional UDP <=1 Mbit/s
  certification envelope and all existing UERANSIM paths.

## 0.26.0 (polaris-control-api) — 2026-10-31 — bounded LTE certification run

- Separates the one-time `CERTIFICATION_RUN` bootstrap path from
  `LIVE_OPERATIONAL` without changing `POLARIS_LTE_E2E_CERTIFIED` from real
  evidence or a run result.
- Requires the exact controller-owned LTE test profile, certified image and
  canonical Compose digests, Grant V2 purpose, subject/session ownership,
  RBAC, CSRF, nonce, expiry, anti-replay and the one-UE/five-minute traffic
  envelope before the certification orchestrator can start.
- Adds a five-minute global timeout, grant-independent emergency cleanup and
  automatic restart recovery while preserving observed-state transitions and
  the existing UERANSIM 5G paths.
- Publishes certification pending/running/failed/certified state separately
  from operation mode and keeps certification promotion manual.

## 0.25.2 (polaris-control-api) — 2026-10-31 — canonical LTE Compose model

- Includes the `lte` profile explicitly in the fixed-argv canonical Compose
  rendering so the digest covers the real `srsenb` and `srsue` service model.
- Sorts every JSON object recursively before hashing, independently of the
  `serde_json` map backend or the key order emitted by Docker Compose.
- Keeps the immutable image reference check independent from the rendered-model
  digest; neither mismatch can be used to authorize a runtime operation.
- Adds a regression test proving that the canonical command cannot silently
  omit profile-gated LTE services.

## 0.25.1 (polaris-control-api) — 2026-10-31 — isolated read-only staging

- Adds `POLARIS_STAGING_READ_ONLY=true`, a router-level fail-closed gate that
  permits reads and local staging login/logout while returning HTTP 423 before
  every lifecycle, grant, traffic, provisioning or catalogue mutation handler.
- Publishes `staging_read_only` from `/health` and `/version` so staging probes
  can prove the safety mode without relying on deployment configuration alone.
- Keeps all state/audit paths configurable so staging uses isolated registries
  and never writes to the production controller state.

## 0.25.0 (polaris-control-api) — 2026-10-31 — real-lab evidence only

- Makes `/nodes` publish Docker/process/socket and srsRAN observations with
  explicit evidence sources; unavailable PLMN, cell, address and interface
  evidence stays `NOT_AVAILABLE` or `NOT_OBSERVED`.
- Enriches the canonical LTE profile contract for UE Manager and derives its
  runtime/APN/timestamp fields from current srsRAN observation.
- Removes requested-rate traffic accounting fallback: unavailable UERANSIM or
  iperf measurement now fails the session without emitting synthetic samples.
- Preserves Grant V2, RBAC, CSRF, ownership, bounded cleanup and the immutable
  13-template LTE/5G catalogue introduced in 0.24.0.

## 0.24.0 (polaris-control-api) — 2026-10-31 — professional default scenario catalogue

- Adds the versioned read-only `/scenario-templates` catalogue with six LTE
  srsRAN and seven 5G SA UERANSIM templates, exact RAT/simulator metadata,
  required capabilities and honest `SUPPORTED`, `BACKEND_REQUIRED` or
  `CERTIFICATION_REQUIRED` status.
- Applies conservative defaults of one UE, one execution, UDP 1 Mbit/s for
  60 seconds. TCP requires an explicit authorization parameter; no multi-UE
  template is advertised before certification.
- Keeps system templates immutable while server-side clone creates a durable,
  mutable user definition with source provenance. Existing user scenarios are
  migrated additively and never replaced.
- Rejects UDP rate/duration templates with `SCENARIO_BACKEND_REQUIRED` until
  the dedicated executor exists; existing 5G and LTE safety, RBAC, CSRF,
  ownership, Grant V2 and certification gates remain authoritative.

## 0.23.1 (polaris-control-api) — 2026-10-31 — proof-before-state and unified LTE cleanup

- Separates durable operation intent from public LTE run state; S1, Attach,
  EPC context, UE IP and traffic states advance only after current evidence.
- Requires independent sanitized EPS Attach and EPC-context observations;
  S1 connectivity plus a UE address can no longer imply `ATTACHED`.
- Routes cancellation, expiry, revocation, Stop and start failures through one
  idempotent cleanup path that explicitly removes/observes run-owned sidecars
  and finalizes the journal as `CLEAN` or `RECOVERY_BLOCKED`.
- Rechecks the hard deadline, cancellation and resource gate immediately
  before every ping/UDP side effect and persists the precise gate failure.
- Aligns capture references with the amended canonical evidence contract by
  requiring `decoder_version` and `event_schema_version`.

## 0.23.0 (polaris-control-api) — 2026-10-31 — LTE orchestration V2

- Adds the checksummed, atomic, mode-0600 LTE run journal, exclusive profile
  lease, restart-to-cleanup recovery and idempotent run creation.
- Implements the contracted ENB/S1/UE/Attach/IP/traffic/cleanup phase machine,
  bounded retries and deadlines, cancellation and grant-independent cleanup.
- Emits bounded sanitized evidence using
  `oiran-polaris.lte-e2e-evidence.v1`; mandatory OIRAN capture references are
  unique, approved and validated before handoff.
- Raises the LTE preflight memory reserve to 4 GiB and requires the exact set
  of twelve external dumpcap processes without signalling them.

## 0.22.1 (polaris-control-api) — 2026-10-31 — final LTE Grant V2 and runtime hardening

- Adds the persistent, checksummed, mode-0600 LTE Grant V2 store with atomic
  writes, nonce hashing, subject binding, bounded idempotency and one-time
  consumption. API restarts revoke issued grants and move consumed grants to
  recovery-only instead of restoring privilege.
- Adds the exact `LTE-SRSUE-TEST-01` profile and
  `lte-e2e-certification-v1` run contract (`/lte/profiles/:id`, `/lte/runs`,
  `/lte/runs/:id`, `/lte/runs/:id/stop`). V1 grants remain compatible only
  with the existing UERANSIM paths; mixed V1/V2 bodies fail closed.
- Replaces user-addressable LTE component Start with Grant V2 run
  consumption. Cleanup remains Operator/CSRF protected but grant-exempt.
- Pins the runtime to the exact Compose project/file/services and image,
  verifies ownership labels, and bounds Compose operations with a timeout.
  No HTTP value becomes a command, service, path or container argument.
- Aligns run evidence with the ANR1 `polaris.lte-evidence.v1` schema and ANR3
  sanitized capture handoff contract. Full live certification remains locked.
- Resolves the real `srsenb` and `srsue` Compose services by immutable Compose
  labels and the authoritative `oiran-lab` configuration path; container names
  are no longer assumed.
- Adds an atomic mode-0600 ownership ledger. Start, Stop and traffic operate on
  exact recorded container IDs and reject unowned or ambiguous instances.
- Bounds Docker/Compose/exec operations with host-enforced TERM/KILL timeouts,
  exact cleanup and start rollback. No shell or HTTP-supplied command is used.
- Derives S1, Attach, UE IP and session from current structured observations;
  unverifiable values are `UNKNOWN`, never inferred from stale logs.
- Gates LTE traffic on certification, live mode, active non-expired grant,
  verified ownership, current Attach/IP/session and disk/memory safety. LTE uses
  bounded iperf3 results and never enters the legacy 5G synthetic-sample path.
- Adds negative coverage for ownership, timeout classification, rollback and
  the allowlisted LTE UE identifier while retaining existing RBAC/grant tests.
- Binds Grant V2 consumption to the issuing authenticated session and role,
  validates the canonical scenario hash, and prevents legacy V1 grants from
  authorizing LTE traffic or scenario execution.
- Adds a bounded ENB/S1/UE/Attach run orchestrator with persistent states,
  hard-deadline cleanup, cancellation, revocation cleanup and rollback.

## 0.21.0 (polaris-control-api) — 2026-10-31 — bounded srsRAN LTE integration

- Integrates LTE into the existing POLARIS API through `/lte/status`,
  `/lte/logs` and bounded `/lte/components/{start,stop}` actions; no second
  control application is introduced.
- Adds an injected srsRAN controller with an exact ENB-01 / LTE-UE-01
  allowlist, real Docker observations, sanitized logs, idempotent Stop and
  audit events. It never invokes a shell or accepts a command/path from HTTP.
- Live Start is fail-closed behind Operator + CSRF, an active UE grant,
  disk/memory safety, `POLARIS_SRSRAN_LIVE_ENABLED=true` and
  `POLARIS_LTE_E2E_CERTIFIED=true`. Both flags default false. Stop stays
  grant-exempt so an expired grant cannot trap a process.
- Extends `/nodes`, `/ues`, `/capabilities` and `/version` with typed LTE,
  srsENB/srsUE, EPC/S1 and controller-version fields. Unknown measurements
  remain `NOT_OBSERVED`; no LTE state or UE IP is fabricated.
- Adds catalog validation for LTE Attach, Detach, UL, DL and Attach + Data.
  Mock/catalog flows are available, while live scenario execution returns
  `423 LTE_E2E_CERTIFICATION_REQUIRED` pending ANR1 certification.
- Subscriber authentication material remains `PROTECTED`; srsRAN log lines
  containing identity/authentication markers are replaced with a redaction.


## 0.20.2 (polaris-control-api) — 2026-10-31 — role-aware IMSI on /ue-profiles and /ues

Rebased on top of `29f8ef5` (0.20.1 — Traffic Generator HTTP surface +
samples ring). `git merge-base --is-ancestor 29f8ef5 HEAD` → true.
This bundles Traffic Generator **and** role-aware IMSI; it is the
single POLARIS API deployment target going forward.

### Routes gaining the 0.19.7 (#48) IMSI gate
- `GET /api/v1/ue-profiles` — each item in `items[]` now carries a
  role-projected `subscriber_identity`: raw IMSI for
  `operator` / `administrator`, `"PROTECTED"` for every other role
  (anonymous viewer, unauthenticated session). Response gains the
  top-level `subscriber_identity_exposed: bool` flag so the UI can
  render the correct chip without round-tripping to `/auth/me`.
- `GET /api/v1/ue-profiles/:ue_id` — same projection on the top-level
  `subscriber_identity`, on the nested
  `subscriber.subscriber_identity` (via the new
  `subscriber_provisioning::sanitize_for_role(record, visibility)` path),
  and the response adds `subscriber_identity_exposed`.
- `GET /api/v1/ues` — every entry in both `items[]` and
  `configured_profiles[]` gains `subscriber_identity`
  (role-projected) + `authentication_material: "PROTECTED"`. The
  response adds `subscriber_identity_exposed`. IMSI per UE is resolved
  **once** at the top of the handler into a `BTreeMap<ue_id, IMSI>` so
  the hot per-row loop remains O(n).

### What stays protected for every role
- **K / OPc** material never leaves the API process. The
  `authentication_material` field is hard-coded to `"PROTECTED"` on
  every surface, independent of role (operator included).
- The **mutation** responses (`POST`, `PUT`, `PATCH /scenario`, clone)
  keep `subscriber_identity = "PROTECTED"` in their reply bodies even
  for an operator. These are deliberate: only the two GET surfaces +
  `/ues` project the IMSI. The test
  `ue_profile_endpoints_reject_mutation_responses_from_leaking_imsi`
  locks this invariant.

### Reused infrastructure
- `subscriber_provisioning::SubscriberIdentityVisibility::for_role` —
  the exact helper 0.19.7 ships for `/subscribers`. No new vocabulary.
- `subscriber_provisioning::sanitize_for_role(record, visibility)` —
  same path 0.19.7 uses to project the nested subscriber record on
  `/subscribers` detail. New call site: the nested `subscriber` object
  on `/ue-profiles/:id`.
- `profile_store.subscriber_imsi(record)` — internal join between a
  managed profile and its Open5GS subscription. Docstring updated to
  reflect that 0.19.7 / 0.20.2 allow this value through the
  `SubscriberIdentityVisibility::for_role` gate (and nowhere else).

### Tests (`cargo test -p polaris-control-api`)
- `ue_profiles_list_exposes_raw_imsi_for_operator_and_protects_viewer`
  — operator → IMSI + `subscriber_identity_exposed:true`; viewer →
  "PROTECTED" + `subscriber_identity_exposed:false`; viewer body does
  not contain the raw IMSI string anywhere.
- `ue_profile_detail_exposes_raw_imsi_for_operator_and_protects_viewer`
  — same, plus the nested `subscriber.subscriber_identity` is also
  role-projected.
- `ues_list_tags_each_item_with_role_aware_subscriber_identity` —
  both `items[]` and `configured_profiles[]` tagged. K / OPc never
  appear in the operator body.
- `ue_profile_endpoints_reject_mutation_responses_from_leaking_imsi`
  — PATCH scenario response keeps IMSI out even for an operator.
- Full `cargo test -p polaris-control-api` → **195 passed · 0 failed
  · 3 ignored** (ignored pre-existing). No regression on the 191
  tests shipped at 0.20.1.

### Deployment envelope
0.20.2 is the single POLARIS API we deploy going forward: Traffic
Generator (0.20.1) + role-aware IMSI (0.20.2) in one atomic release.

## 0.20.1 (polaris-control-api) — 2026-10-30 — Traffic Generator HTTP surface

Rebased on top of `ebcf851` (0.20.0 — Traffic Generator state machine
+ validation). `git merge-base --is-ancestor ebcf851 HEAD` → true.

### Routes (#47)
- `POST   /api/v1/traffic/sessions` — operator-gated. Requires an active
  live grant covering every UE in `ue_ids` (same gate as `scenarios/start`).
  Validates the payload against the 0.20.0 contract and returns `422`
  with the stable error code on bad input, `423`
  `TRAFFIC_SESSION_GRANT_REQUIRED` when no grant covers the request.
  Spawns the driver loop via `tokio::spawn` and returns `201 Created`
  with the session snapshot.
- `GET    /api/v1/traffic/sessions` — list all sessions.
- `GET    /api/v1/traffic/sessions/:id` — one session's full snapshot.
- `DELETE /api/v1/traffic/sessions/:id` — **always allowed** (0.20.0
  Stop-is-sacred rule); still requires a valid CSRF token.
- `GET    /api/v1/traffic/sessions/:id/samples` — new in 0.20.1.
  Returns the per-session rolling ring (max 60 ticks at 1 Hz) for the
  simulator-control 0.13.1 live charts. Shape (POLARIS top-level
  envelope, matching `/live/grant`): `{items: [TrafficSample…],
  session_id, samples_ring_max: 60}` where each sample carries
  `{epoch_s, bytes_ul_cum, bytes_dl_cum, rate_ul_bps?, rate_dl_bps?}`.

### Response envelope
POLARIS endpoints answer with raw top-level named fields (not the OIRAN
`{data, meta}` envelope). This matches the existing `/scenarios`,
`/live/grant`, `/subscribers` conventions and keeps `polarisApi<T>`'s
`unwrapPolarisBody` auto-unwrap a no-op for the Traffic Generator routes.
- `GET /traffic/sessions` → `{items: [TrafficSession…], total: N}`
- `GET /traffic/sessions/:id` / `POST` / `DELETE` → raw `TrafficSession`
- `GET /traffic/sessions/:id/samples` → `{items, session_id, samples_ring_max}`

### iperf3 (measurement, never blocking)
- One `tokio::spawn` per POST drives the measurement loop at 1 Hz.
  Each tick:
  1. Attempts to resolve a `VerifiedTrafficTarget` per UE via
     `UeRuntime::resolve_traffic_target`.
  2. For UEs whose target resolves, spawns a blocking iperf3
     measurement (`tokio::task::spawn_blocking` →
     `UeRuntime::execute_iperf_ul/_dl`) and folds the result's warning
     codes into `record_measurement`.
  3. For UEs whose target does **not** resolve (mock mode, UE not
     `REGISTERED` + PDU-`ACTIVE`, …) surfaces the resolution failure
     as a warning string and keeps the pipeline moving so the live
     chart still draws — the 0.19.8 "measurement never fails the
     session" invariant.
- Exits early when the session leaves `RUNNING`. At `duration_s` the
  session transitions to `COMPLETED` (idempotent — a STOP beats a
  natural completion).

### State machine extensions (traffic_sessions.rs)
- `TrafficSample` struct + per-session bounded `VecDeque<TrafficSample>`
  (cap = `SAMPLES_RING_MAX = 60`) keyed by `session_id`. Fixed-size — a
  10-minute run cannot grow the API process RSS.
- `push_sample` evicts the oldest tick on overflow; `samples()` returns a
  cloned snapshot; `complete()` transitions `Running → Completed` and
  stays a no-op on terminal `Stopped` / `Failed`.

### Tests
- 5 new unit tests in `traffic_sessions::tests`. Full module: 15 / 15.
- 5 new HTTP integration tests in `p0_tests`:
  - `traffic_session_post_requires_an_active_grant` — 423
    `TRAFFIC_SESSION_GRANT_REQUIRED`.
  - `traffic_session_post_rejects_invalid_payload_with_422` — empty
    `ue_ids` → 422 `TRAFFIC_SESSION_UE_IDS_REQUIRED`.
  - `traffic_session_happy_path_posts_then_lists_then_gets_then_streams_samples`
    — grant installed → 201 → 1.2 s sleep → list + detail + samples
    endpoint all serve the session with the UL rate sample present.
  - `traffic_session_delete_is_always_allowed_but_still_requires_csrf`
    — DELETE without CSRF → 403; with CSRF → 200 twice (idempotent).
  - `traffic_session_samples_endpoint_returns_404_on_unknown_id`.
- Full `cargo test -p polaris-control-api` → **191 passed · 0 failed · 3
  ignored** (ignored are pre-existing).

### Identity invariant (unchanged)
The Traffic Generator never carries subscriber identity on the wire. UE
ids are the operator-facing `UE-NN` / `UE-NNNNN` labels; IMSI / IMEI /
TMSI / GUTI / RNTI / K / OPc never reach the state store or the samples
endpoint.

## 0.17.9 (polaris-control-api) — AMBR BSON int (0.17.8 rolled back in lab)

- **#39 (continued), live labo rejection**: Codex deployed 0.17.8 (BSON
  `long` for AMBR `value`) and observed `UDR: No UE-AMBR`, AMF `GET am-data`
  returning HTTP 400, UE refused with `FIVEG_SERVICES_NOT_ALLOWED`. The
  lab's healthy WebUI-created subscribers store both `ambr.value` and
  `ambr.unit` as BSON `int32`; the Open5GS 2.8.0 UDR path running there
  does not accept a `long` encoding for the AMBR magnitude, even though
  `bson_iter_as_int64` would read it in isolation. 0.17.8 was rolled back
  to 0.17.7 in production.
- Fix: AMBR is now written as `(value: int32, unit: int32)` with the
  largest unit for which the quotient is a positive int32. The 3GPP /
  Open5GS unit convention is used (0=bps, 1=Kbps, 2=Mbps, 3=Gbps,
  4=Tbps, 5=Pbps). Reference points matching the operator spec:
  - 1 Gbit/s → `{value: 1,    unit: 3}`
  - 500 Mbit/s → `{value: 500,  unit: 2}`
  - 1 Mbit/s → `{value: 1,    unit: 2}`
  - 1.5 Gbit/s → `{value: 1500, unit: 2}` (not an exact Gbps multiple).
  The encoding/decoding lives in `encode_ambr_bps_to_value_unit` /
  `decode_ambr_value_unit`; both are covered by round-trip unit tests.
- `MongoSubscriberBackend::provision_batch` and
  `apply_update_script` both emit the AMBR as `NumberInt(value)` /
  `NumberInt(unit)` at every schema path (`ambr.{uplink,downlink}.*` and
  `slice.0.session.*.ambr.{uplink,downlink}.*`). The 0.17.8 `NumberLong`
  form is explicitly asserted absent by the regression test.
- `decode_record` now reads the stored `(value, unit)` pair and
  rematerialises the bps magnitude for the sanitised response, so the
  `GET /subscribers/:slot` AMBR field continues to report the full bits-
  per-second number the operator typed in.
- `apply_update_script` adds a defensive `parseExistingAmbrLeg` helper
  for the DNN-rewrite path: if the current record was previously written
  by POLARIS 0.17.0..0.17.8 (EJSON sub-doc or BSON long) we still extract
  a usable value, cast to BSON int32, and rewrite the sessions correctly.
- Tests:
  - Unit: `encode_ambr_picks_largest_unit_with_integer_quotient` locks
    the operator's four reference points plus overflow guard;
    `encode_decode_ambr_roundtrip_preserves_magnitude` round-trips 7
    representative bps values.
  - Static regression: `apply_update_script_never_emits_ejson_literals_for_ambr`
    asserts the emitted mongosh script contains `NumberInt(500)`,
    `NumberInt(1500)`, `NumberInt(2)` and does NOT contain the 0.17.8
    `NumberLong("...")` form.
  - Live-MongoDB: `ambr_put_writes_real_bson_long_in_live_mongo` (same
    name kept for continuity) now asserts `$type == "int"` strictly for
    every AMBR `value` and `unit` field (top-level and both sessions),
    plus `qos.index` + `qos.arp.priority_level`. Round-trip proof on
    live Mongo:
    `BSON_TYPES={"sessions":[{"dl_unit_type":"int","dl_value":1500,"dl_value_type":"int",...}]`.
    Reproduce: `POLARIS_TEST_MONGODB_CONTAINER=<container>
    cargo test -p polaris-control-api --lib
    subscriber_provisioning::tests::ambr_put_writes_real_bson_long_in_live_mongo
    -- --nocapture`.
  - Full suite: `cargo test -p polaris-control-api --lib` → **129 passed,
    0 failed, 3 ignored** (up from 127 on 0.17.8; +2 encoding unit tests).

## 0.17.8 (polaris-control-api) — critical AMBR BSON corruption patch

- **#39 critical, data corruption**: `PUT /subscribers/:slot` (regressed in
  0.17.0 when the subscriber update path was added) wrote the AMBR as a
  literal JSON sub-document `{"$numberLong":"N"}` instead of a BSON long.
  mongosh evaluates the surrounding `--file` input as JavaScript, not EJSON,
  so each `$set` payload serialized through `serde_json::to_string` embedded
  the EJSON marker as plain field names in a sub-document rather than as a
  BSON `Long` constructor call. Downstream, the Open5GS UDR read the field
  as a sub-document (`bson_iter_as_int64` fails), the AMF then returned
  HTTP 400 on `GET am-data`, and the UE was refused with
  `FIVEG_SERVICES_NOT_ALLOWED`.

  Fix: `MongoSubscriberBackend::apply_update_script` now builds the mongosh
  script text directly — not by serializing a `serde_json::Map` — and emits
  real `NumberLong("N")` / `NumberInt(U)` constructor calls at every AMBR
  path (`ambr.{uplink,downlink}.{value,unit}` and
  `slice.0.session.*.ambr.{uplink,downlink}.{value,unit}`). The duplicate
  `$set` key in the DNN-rewrite branch (two `$set` keys in the same
  updateOne argument, where the second silently clobbered the first — the
  AMBR update was dropped on the floor whenever DNNs were also updated) is
  removed in favour of a single typed `setFields` object. The DNN rewrite
  also preserves per-session `qos.index` / `qos.arp.*` and carries the AMBR
  (either from the update or the current record) rather than reducing each
  session to `{name}` only.

- **BSON type note.** The healthy subscribers created by the lab's Open5GS
  WebUI 2.8.0 store both `ambr.*.value` and `ambr.*.unit` as BSON `int`
  (int32). 0.17.8 writes `value` as BSON `long` (int64) and keeps `unit` as
  BSON `int`. This deliberate asymmetry is accepted: Open5GS reads AMBR
  with `bson_iter_as_int64`, which accepts both `int` and `long` without
  precision loss, and `long` lifts the 2.1 Gbit/s ceiling that `int32`
  would impose on `value` — a 5G AMBR can legitimately exceed `2^31` bps.
  `unit` is a small enum (0..=5) and stays `int` to match the lab schema
  exactly. The `$type ∈ {int, long}` assertion in the live-MongoDB test
  reflects this contract.

- **#38**: `POST /subscribers/generate` default AMBR raised from 1 Mbit/s
  to 1 Gbit/s uplink and downlink, with the same typed BSON encoding
  flowing through `provision_batch`.

- `MongoSubscriberBackend::provision_batch` now also emits `NumberLong(...)`
  for the AMBR `value` field (previously it used the untyped mongosh
  `Number()`, which stores as a BSON double — functional on the Open5GS
  side, but not what the schema contract above specifies).

- Tests:
  - Static regression lock
    (`apply_update_script_never_emits_ejson_literals_for_ambr`) asserts
    that the emitted script never contains the EJSON injection form and
    that it uses `NumberLong(...)` / `NumberInt(...)` for every typed
    field, and that it issues exactly one `db.subscribers.updateOne` call.
  - Mandatory live-MongoDB test
    (`ambr_put_writes_real_bson_long_in_live_mongo`) gated by
    `POLARIS_TEST_MONGODB_CONTAINER`. When the env var is set the test
    MUST pass; when unset it skips with a loud `SKIPPED_NO_MONGO` marker
    and is NOT `#[ignore]`'d. The test provisions a subscriber with TWO
    DNNs (so there are TWO sessions, not just the first) via
    `provision_batch`, PUTs a new AMBR via `apply_update`, then runs a
    `$type` aggregation that **first `$unwind`s `$slice` and then
    `$unwind`s `$slice.session`** before applying `$type` to the scalar
    leaves. Applying `$type` directly to `"$slice.session.ambr.*"` would
    have classified the paths as `array` (because `slice[]` and
    `slice[].session[]` are both arrays), hiding whether each leaf is
    actually a BSON long; the unwind pipeline forces one row per session
    and gives honest leaf-level types. The test asserts
    `$type ∈ {int, long}` for every AMBR `value` and `unit` on BOTH
    top-level and EVERY session row, plus `qos.index` and
    `qos.arp.priority_level`. It also re-reads the full document and
    asserts that `slice` is still an array of session-bearing objects,
    `slice[0].session` is still an array of session objects, and that
    no AMBR `value` field anywhere in the document is a leftover
    `{"$numberLong":"N"}` sub-doc from the pre-0.17.8 EJSON injection
    bug. Validated locally against a `mongo:7` container; command for
    operator reproduction:
    `POLARIS_TEST_MONGODB_CONTAINER=<container> cargo test -p polaris-control-api --lib subscriber_provisioning::tests::ambr_put_writes_real_bson_long_in_live_mongo -- --nocapture`.

## 0.17.7 (polaris-control-api)

- Retain the immutable runtime approval and process handle acquired by a
  scenario job until that job reaches its terminal state.
- Reuse the job-owned approval for `detach`, explicit terminal stop and failure
  cleanup, while keeping already-`STOPPED` cleanup idempotent. Runtime
  observation can therefore clear its registry copy without causing a false
  `LIVE_RUNTIME_APPROVAL_MISSING` failure.
- Use the controller stop result as the authoritative final `STOPPED` / PDU
  `INACTIVE` observation instead of querying the already-terminated runtime a
  second time.

## 0.17.6 (polaris-control-api)

- Make terminal `detach` issue `ps-release-all`, immediately continue with
  switch-off deregistration and stop, then require the authoritative final
  controller observation to be `STOPPED` with an `INACTIVE` PDU state.
- Keep standalone `pdu_release` strict: it still waits for UERANSIM `ps-list`
  to stop reporting an active PSI. This avoids treating the transient release
  window before UERANSIM automatic re-establishment as a durable state.
- Record separate release-request and final-state evidence for completed
  detach steps.
- Treat a controller-owned UE already observed `STOPPED` after switch-off as
  an idempotent stop success, even when runtime observation has already
  cleared its launch approval and process handle.

## 0.17.5 (polaris-control-api)

- Make `transfer_verify` SHA-256 equality the blocking delivery proof and run
  it before the corresponding paced iperf3 measurement in certified E2E jobs.
- Persist `IPERF3_RECEIVER_SHORT` as a non-blocking warning with sender bytes,
  receiver bytes and retransmission count. Connection failures and zero-byte
  receiver reports remain blocking.

## 0.17.4 (polaris-control-api)

- Pace UL and DL iperf3 transfers with a validated configurable rate
  (`POLARIS_IPERF3_RATE`, default `5M`) and retain the server's independent
  JSON report through `--get-server-output`.
- Keep the `64K` TCP window after isolated loss tests showed fewer
  retransmissions and exact delivery than the unbounded run.
- Add the strict `transfer_verify` scenario step for a byte-exact 1 MiB TCP
  transfer with independent sender/receiver SHA-256 evidence.

## 0.17.3 (polaris-control-api)

- Bound the TCP sender socket window to `64K` for both UL and DL iperf3
  transfers. This prevents the client control channel from issuing
  `TEST_END` while a large unacknowledged payload remains queued across a
  lossy GTP-U path.
- Preserve the byte-exact contract: a successful traffic step requires the
  receiver report to equal the requested sender byte count.
- Reproduce the prior short receive in disposable network namespaces with
  packet loss and verify exact UL/DL delivery with the bounded window.

## 0.17.2 (polaris-control-api)

- Install an idempotent source-policy rule inside each owned UE network
  namespace after PDU establishment: priority `10000`, source UE IPv4,
  routing table `100`, default device the verified `uesimtunN` interface.
- Remove that namespace-local rule and route on PDU release, detach and UE
  stop. No host route or Open5GS configuration is changed.
- Run UL and DL pre-flight as
  `ip route get <DN sender> from <UE IPv4>` and retain the bounded raw kernel
  result in successful step measurements as well as failure evidence.
- Derive `GET /api/v1/version` from `CARGO_PKG_VERSION` to prevent release
  metadata drift.
- Add unit coverage for rule idempotence and source-policy pre-flight.

## 0.17.1 (polaris-control-api)

- UL / DL pre-flight: before spawning iperf3 the API now runs
  `ip route get <destination>` inside the UE network namespace
  (`nsenter --target <ue_pid> --net -- ip route get …`) and parses the
  `dev` field. If the kernel resolves the route to anything other than the
  verified UE TUN interface (`uesimtun*`), the step fails fast with
  `UL_ROUTE_NOT_VIA_UE_TUN` (uplink leg) or `DL_ROUTE_NOT_VIA_UE_TUN`
  (downlink receiver), *without* spawning iperf3. The raw `ip route get`
  output and the parsed `{expected_dev, actual_dev, src}` land in
  `failure_evidence.preflight` so the operator can prove the UE routing
  state at the exact spawn attempt time, even when iperf3 is never run.
- UL client bind: the UE-side iperf3 client now runs with
  `-B <ue_ip> --bind-dev <uesimtun*>` so the socket cannot pick an
  unrelated host interface. The pinned `release/iperf3-3.21` binary
  advertises `--bind-dev` (SO_BINDTODEVICE) — a feature added upstream
  in iperf3 3.17 and present in 3.21.
- Pre-flight failure body also carries over when iperf3 is spawned and
  then fails later (`IPERF3_UL_FAILED`): the `preflight` object is
  appended to the regular `failure_evidence` body, so a "command sent
  but 0 bytes" post-mortem still shows the UE route state at the time
  of the attempt.
- Tests: new unit coverage for `parse_ip_route_get` /
  `evaluate_ue_route_preflight` with two shapes (route-via-TUN → ok,
  route-via-host-iface → `UL_ROUTE_NOT_VIA_UE_TUN`) and for the
  composite `preflight_failure` JSON body.
- Persist bounded iperf3 JSON `stdout` alongside `stderr`, exit code and the
  executed command in step `failure_evidence`. iperf3 emits `-J` connection
  errors on stdout, so prior evidence could retain an empty stderr while losing
  the actionable diagnostic. Both streams are independently limited to 2048
  characters and no command execution behaviour or safety gate is changed.

## 0.17.0 (polaris-control-api)

- Added `GET /api/v1/subscribers/:slot` — returns the sanitized subscriber
  record (slot, state, PLMN, SNSSAI, DNNs, AMBR) plus
  `linked_profile_ue_ids[]` resolved via the plan file and the UE profile
  registry. Identity and authentication material remain `PROTECTED` and
  are never surfaced in the response. Read-only, no operator role needed.
- Added `PUT /api/v1/subscribers/:slot` — operator-gated partial update
  of slice (SST/SD), DNNs, AMBR and/or authentication material (K/OPc).
  `k` / `opc` are strictly write-only: they are never present in the
  response body. The served-network policy still gates the slice/DNN
  values. Backend writes the Open5GS record and takes a mongodump backup
  first via the existing `backup()` path.
- Added `POST /api/v1/subscribers/generate` — operator-gated bulk
  generator. Allocates `count` fresh IMSIs in the fixed `001/01` range
  (lowest free MSIN) and provisions each with `K`/`OPc` material drawn
  from the OS CSPRNG (`rand_core::OsRng` via `getrandom`). Response is
  the array of `{slot, state:"PROVISIONED", subscriber_identity:"PROTECTED",
  authentication_material:"PROTECTED"}` — `K` and `OPc` never leave the
  server. `count` is bounded by `GENERATE_MAX_COUNT=1000`.
- Enriched `GET /api/v1/scenarios/:job_id/steps` with job-level `state`,
  `started_at`, `ended_at`, `duration_ms` and a `failure` object
  summarizing the first FAILED step: `{step_id, step_name, code, message,
  failure_evidence, started_at, ended_at, duration_ms}`. `failure_evidence`
  is the bounded iperf3 payload delivered in 0.16.3 and is passed through
  unchanged. No change to the per-step records.
- `subscriber_provisioning.rs` grew the new `SubscriberUpdate` type, three
  new `SubscriberBackend` trait methods (`fetch_slot`, `apply_update`,
  `taken_imsis`), a `generate_authentication_key()` CSPRNG helper and an
  `allocate_next_imsis()` next-free MSIN allocator. All new logic lives
  in that module — `lib.rs` only grew by the three HTTP handlers and the
  update-side validator.
- Tests: added seven new unit tests in `subscriber_provisioning::tests`
  covering CSPRNG uniqueness, next-free IMSI allocation (including the
  `SUBSCRIBER_GENERATE_COUNT_INVALID` bound), partial update behaviour,
  authentication-material rewrite, missing-slot fail-closed, sanitized
  fetch and the `taken_imsis` projection. Every sanitize-oriented test
  explicitly asserts the serialized JSON does **not** contain the raw
  IMSI, K or OPc.
- Does not touch `POLARIS_IPERF3_PATH`, `failure_evidence` (0.16.3) nor
  the pinned `release/iperf3-3.21/*` runtime (2e89c71).

## 0.16.4 (polaris-control-api)

- Port the 0.15.5 portable test harness and `lab_nf_tests` module on top of
  Codex's 0.16.3 iperf failure-evidence base. Does not touch
  `POLARIS_IPERF3_PATH` nor `failure_evidence` (both delivered in 0.16.3).
- Portable P0 test paths: the two hard-coded `/root/.hermes/cache/scratch/*`
  literals in `apps/api/src/lib.rs` (previously `state()` and
  `restored_open5gs_copy_accepts_provisioning_without_secret_disclosure`)
  now use `std::env::temp_dir()`, so the suite runs on any workstation /
  CI runner, not only the Codex Hermes sandbox.
- Tests: the `uid=0` check in the UE profile registry and the scenario
  catalog loaders is split via `#[cfg(all(unix, not(test)))]` (strict,
  release) vs `#[cfg(all(unix, test))]` (owner uid tolerated, group /
  world-write bits still refused). Covers
  `UE_PROFILE_REGISTRY_PERMISSIONS_UNSAFE` and
  `SCENARIO_CATALOG_PERMISSIONS_UNSAFE`.
- Tests: three new `lab_nf_tests` units exercise Codex's
  `network_function_observation` + the 12-entry `LAB_NETWORK_FUNCTIONS`
  catalogue (AMF, SMF, UPF, NRF, AUSF, UDM, UDR, PCF, NSSF, BSF, Kamailio,
  RTPengine). Absent containers render `observed:false` with null
  `process_state` / `health`, matching the honest-UI contract.
- No change to runtime behaviour, no deployment, no shared service touched.

## 0.16.2 (polaris-control-api)

- Store Open5GS UE-AMBR and session AMBR values as native numeric BSON values so Open5GS 2.8 can produce AccessAndMobilitySubscriptionData.

## 0.16.1 (polaris-control-api)

- Fix controller-owned scenario resource validation so it no longer depends on the legacy shared UE-01 container or profile; disk, memory, CPU and shared lab infrastructure health gates remain enforced.
- Normalize persistent controller UE identifiers and render the configured/default NSSAI fields required by runtime provisioning validation.
- Scope launch-time provisioning verification to the explicitly requested controller-owned UE so unrelated legacy profiles cannot block or contaminate its lifecycle decision.
- Verify POLARIS-owned launch profiles byte-for-byte against the current protected MongoDB subscriber record, while retaining the legacy attestation path for non-POLARIS records.

## 0.16.0 (polaris-control-api)

- Adds a health-gated N6 downlink sender for `traffic_dl`, using a digest-pinned, non-public
  iperf3 container with a scoped route to the UE pool through the UPF.
- Measures downlink bytes independently in the DN sender report and the UE-network-namespace
  receiver report; no UE identity or authentication material is exposed.
- Routes `traffic_ul` to a one-shot iperf3 receiver in the same DN container and records both the
  UE sender count and DN receiver count instead of assuming a server on the UPF tunnel address.
- Advertises `traffic_dl` as executable only while the sender container, N6 identity and UE route
  are all measured healthy; otherwise the existing `DL_SENDER_NOT_AVAILABLE` fail-closed contract
  remains active.

## 0.15.4 (polaris-control-api)

- Adds `PATCH /api/v1/ue-profiles/:ue_id/scenario`, which updates only scenario metadata and preserves the protected subscriber link and provisioning evidence.
- Preserves `subscription_verified` on full profile updates when all subscriber-facing fields are unchanged; subscriber/network changes still require revalidation.
- Rejects assignment of definitions containing unavailable steps with the exact backend code (`DL_SENDER_NOT_AVAILABLE` or `IMS_NOT_AVAILABLE`).

## 0.15.3 (polaris-control-api)

- Patch: expose a measured `observed.nfs[]` inventory from `/lab` for every Open5GS network
  function plus Kamailio and RTPengine, using Docker inspect state and health only.
- Honesty: missing or uninspectable containers are returned with `observed: false` and null state
  fields; the API never fabricates network-function availability.

## 0.15.2 (polaris-control-api)

- Patch: create a UE from a POLARIS-owned subscriber using IMSI alone; K and OPc are resolved
  inside the protected subscriber backend and never cross the API response or audit boundary.
- Patch: accept canonical 15-digit IMSIs and the equivalent `imsi-` form for subscriber
  provisioning, UE creation and CSV imports.
- Safety: validate subscriber S-NSSAI and DNN against the explicitly configured AMF/SMF served
  network policy; unsupported slices fail with `422 SNSSAI_NOT_SERVED`.

## 0.15.1 (polaris-control-api)

- Patch: raise the persistent UE profile registry ceiling to 100,000 while retaining the
  independently bounded live-UE limit, server-side pagination, search and atomic persistence.
- Validation: benchmark 100,000-profile bulk persistence/reload and paginated search, and exercise
  the production MongoDB adapter against an isolated restored Open5GS copy.

## 0.15.0 (polaris-control-api)

- Minor: add Operator/CSRF-protected Open5GS subscriber provisioning with mandatory protected
  `mongodump`, POLARIS ownership markers, sanitized inventory, and bounded CSV batching.
- Minor: create UE profiles by protected subscriber identity, add bounded CSV profile import,
  sanitized profile detail, and real gNB/owner/PLMN/DNN menu registries.
- Security: IMSI, K, and OPc remain write-only and are excluded from response types, audit targets,
  errors, and logs; existing non-POLARIS subscriber records are never modified.

## 0.14.0 (polaris-control-api)

- Minor: advertise the scenario-definition step contract through `GET /api/v1/capabilities`,
  separating executable step types from the explicitly unavailable downlink and IMS types.
- Contract: publish the enforced traffic-byte, repeat-depth, and resolved-step ceilings without
  changing the live-definition authorization lock or any runtime safety gate.

## 0.13.0 (polaris-control-api)

- Minor: add four immutable, clonable traffic/voice scenario templates and bounded nested
  `repeat`, `idle`, `detach`, `traffic_ul`, and `traffic_dl` contracts.
- Minor: add duration estimates plus versioned JSON v2 export/import with Operator, CSRF,
  collision, schema, and payload-size enforcement.
- Safety: keep IMS steps locked with `IMS_NOT_AVAILABLE`, reject downlink execution without a
  verified DN sender, retain the global live-definition feature lock, and record measured iperf3
  uplink bytes only after an authorized execution.

## Follow-up security ticket — migrate React Router 7

- The laboratory deployment decision accepted the two moderate advisories reported by
  `npm audit --omit=dev` for the explicitly pinned `react-router-dom` 6.30.6 candidate.
- Track a separately reviewed migration to React Router 7; do not apply npm's breaking
  `--force` upgrade without frontend contract and browser regression validation.

## 0.12.1 (polaris-control-api)

- Patch: execute `pdu_establish` with UERANSIM `nr-cli ps-establish` and `pdu_release` with
  `nr-cli ps-release-all` inside the exact controller-owned UE container.
- Patch: require an observed `ACTIVE`/`INACTIVE` state after each PDU command; PDU release no
  longer stops the UE process.

## 0.12.0 (polaris-control-api)

- Minor: execute the six V1 scenario-definition steps through the existing controller-owned UE
  runtime, bounded UDP profile and `MAX_LIVE_UES` selection limit.
- Minor: keep definition execution fail-closed behind
  `POLARIS_DEFINITION_LIVE_ENABLED=true` (disabled by default), persist real per-step transitions,
  and make Operator stop clean up only UEs started by the job.
- Minor: allow `polaris-provisioning-attest` to attest the current protected UE profile registry
  after slot binding; the documented helper remains dry-run by default and never writes Open5GS.

## 3.2.5 - Candidate UE inventory latency correction

- Replaced process-global UE observation coordination with per-application state.
- Reuse a verified runtime observation for a bounded ten-second interval so route polling does not repeatedly block on Docker inspection.
- Preserve a full refresh after process restart or cache expiry; configuration and runtime counts remain authoritative.
- Added a regression for the route-navigation race that previously caused the nineteenth browser test to time out.

## 3.2.4 - E2E-002 release stabilization

- Restored the certified V3.2 Apply Configuration, Add UE, multi-selection and selected Start/Stop controls on top of the CPU-evidence candidate.
- Kept configuration changes independent from UE execution and retained Viewer, ownership and execution-mode locks.
- Added fail-closed credential injection for authenticated browser tests and serialized candidate logins.
- Reconciled production-browser assertions with the evidence-bearing CPU safety contract without weakening a hard block.

## 3.2.3 - Evidence-preserving CPU admission decisions

- Persisted bounded, protected, atomic CPU safety decision evidence with exact trigger metrics and thresholds.
- Split warnings into non-blocking and latched blocking states with consecutive-sample and recovery hysteresis.
- Kept stale telemetry, unknown capacity, cgroup exhaustion, sustained pressure/throttling, and resource overcommit fail-closed.
- Added operator-only decision inspection and evidence-bearing HTTP 503 responses.

## 3.2.2 - UE-targeted bounded traffic (offline validated)

- Replaced the load-average/API-quota CPU gate with host `/proc/stat` deltas, PSI, cgroup capacity and throttling deltas, scenario budgets, telemetry freshness, consecutive samples, and hysteresis.
- Added precise READY/WARNING/BLOCKED safety states and production UI evidence without changing CPU quotas or enabling live execution.
- Added selection of verified controller-owned, registered UEs with active PDU Sessions to the Traffic Generator.
- Bound each traffic job to an allowlisted UE registry record, exact owned container, network namespace, `uesimtunN` interface, UE source IP, and approved route.
- Preserved the five-datagram UDP profile and fixed laboratory destination without accepting browser-provided interfaces, namespaces, commands, or destinations.
- Kept traffic and UE lifecycles independent; exact-job Stop changes traffic state without terminating the UE or releasing its PDU Session.
- Added sustained CPU-contention rejection plus targeted ownership, TUN/route, PDU, duplicate-job, RBAC, and shared-UE regression coverage.
- Added a non-applied four-profile configuration plan for UE-01 through UE-04. No production state or simulator process was changed.

## 3.2.1 - Configured UE profile visibility

- Merged configured UE profiles with observed and controller-owned runtime state using stable internal UE IDs.
- Made the Console and UE Manager show one honest state row for every configured profile.
- Kept provisioning, process, Registration, PDU Session, and traffic state as independent dimensions.
- Added explicit `NOT_STARTED`, `NOT_OBSERVED`, and `INACTIVE` states without fabricating runtime activity.
- Added regression coverage for 1, 3, 5, and 10 configured profiles and retained lifecycle authorization locks.

## 3.2.0 - Ten synthetic subscriber readiness

- Provisioned nine missing synthetic Open5GS records for a total of ten compatible subscribers.
- Added ten restricted UERANSIM profiles with unique authentication material.
- Increased configurable UE capacity from five to ten while retaining a live-certified maximum of one.
- Added an idempotent, compensating-rollback provisioning workflow and sanitized verification reports.
- Preserved all live UE/gNB lifecycle locks; no simulator process was started.

## 3.1.1 - Configurable inventory counts

- Added persistent Operator-controlled UE (1..5) and gNB (1..2) inventory selectors.
- Added configuration-only `Add UE` workflow and explicit subscriber provisioning status.
- Separated configured, running, registered, and PDU-active UE counts.
- Added atomic configuration persistence, RBAC/CSRF enforcement, and audit logging.
- Kept all uncertified UE/gNB lifecycle operations locked; configuration never starts processes.

## 3.0.0-dev

- Replaced the guided V2 dashboard with one compact operational console.
- Added complete light, dark, and system themes using semantic tokens with persisted preference.
- Added real node inventory, separate UE process/registration/PDU state, and precise lifecycle restrictions.
- Added independent scenario and traffic controls without coupling traffic completion to UE lifecycle.
- Added measured CPU/memory telemetry and explicit zero/no-data traffic visualization.
- Added the `/api/v1/nodes` inventory and CPU sampling to system health.
- Preserved Viewer/Operator/Administrator enforcement, CSRF, exact process ownership, disk gates, and the single certified bounded profile.
- Added browser validation at 1440×900 and 1920×1080 in both themes.

## 2.1.2-dev

- Added one authoritative runtime snapshot containing the active job and most recent terminal job.
- Preserved short-lived `COMPLETED`, `FAILED`, and `STOPPED` results across polling, page refreshes and browser sessions.
- Added start/end timestamps, terminal result, owned PID and explicit UDP write accounting to persisted jobs.
- Corrected duplicate Start and Stop-after-completion behavior without weakening exact process ownership.
- Updated the Dashboard Scenario Status panel without redesigning the application.
- Audited UERANSIM 3.3.0 multi-UE capabilities; new UE creation remains locked and current 85.04% disk utilization blocks capture-producing tests.

## 2.1.1-dev

- Replaced browser-stored bearer credentials with named Operator/Administrator accounts, Argon2id password hashes, server-side sessions, Secure HttpOnly SameSite cookies, and CSRF protection.
- Added explicit login/logout UI and a root-only `polaris-userctl` provisioning command.
- Required an authenticated, session-bound validation of the exact certified profile before Start.
- Kept new UE creation, multi-UE, gNB lifecycle and all unrestricted control locked.
- Added Viewer denial, login, CSRF, role, resource-gate, certified-profile, idempotent Start/Stop and password-storage tests.

## 2.1.0-dev

- Added configurable Viewer, Operator, and Administrator authorization.
- Added a persistent certified-scenario policy registry and Administrator enable/disable control.
- Enabled Start/Stop only for `bounded-existing-ue-udp-v1` using the existing healthy UE and PDU Session.
- Added exact controller-owned process handles, idempotent duplicate Start, exact-job Stop, persisted history, and restart recovery.
- Added append-only audit logging for authorization, Start, Stop, resource failures, and policy changes.
- Replaced the generic lock message with explicit capability and execution states in the Web UI.
- Kept new UE creation, multi-UE execution, gNB lifecycle control, LTE, ICMP, and TCP locked.
- Kept public HTTP in Viewer mode by stripping authorization at the public-IP proxy; Operator control is available through the existing HTTPS endpoint or localhost tunnel.

## POLARIS-LIVE-001

- Added a single-purpose, one-time backend execution path for the explicitly approved bounded test.
- Reused the already healthy shared gNB, UE registration, and PDU session without restarting them.
- Sent exactly five UDP datagrams through `uesimtun0` to the controlled UPF endpoint.
- Consumed and removed the ephemeral approval, kept generic Start/Stop locked, and verified zero orphan processes.
- Recorded ten N3 GTP-U packets: five uplink UDP packets and five downlink ICMP port-unreachable responses.

## 2.0.0-dev

- Replaced the audit-style landing page with a four-step guided simulator workflow.
- Added capability-driven 5G SA and LTE cards; LTE remains disabled because Attach is not certified.
- Added bounded scenario validation, real UE inventory state, traffic state, and running-scenario views.
- Added the dedicated Running Scenarios workspace and clearer profile/runtime distinctions.
- Expanded real host and laboratory health reporting without adding control privileges.
- Preserved the live-execution approval gate: no simulator process is started by this release.
- Preserved public read-only access after the operator's prior token-removal request.

## 1.0.0-dev

- Removed all access-token requirements by explicit operator request; the public role remains read-only and live execution stays locked.
- Added isolated React/TypeScript control application and Rust API.
- Added bounded UE/scenario/traffic validation.
- Added exact controller-owned job registry and idempotent lifecycle model.
- Added permanent 75/80/85/90 disk safety guard with fail-closed monitoring.
- Kept live UERANSIM execution disabled pending explicit approval.

# 3.1.0 — 2026-10-25

- Added a bounded five-profile UERANSIM model with unique UE/profile validation and secret-safe configuration rendering.
- Added independent controller-owned UE process, Registration, PDU Session and traffic state tracking.
- Added idempotent single/group Start and Stop contracts with partial-failure isolation and exact ownership.
- Updated UE Manager with configured/running/registered/PDU counts, profile selection and lifecycle controls.
- Added a non-deployed gNB-02 plan; multi-gNB execution remains locked for LIVE-005.
- Preserved the one-UE live certification boundary and kept all new lifecycle actions locked pending LIVE-002/003/004.
- Added offline multi-UE, authorization, resource-safety and UI regression coverage.
## API 0.10.0 — minor

- Add an atomic, versioned scenario-definition catalog with CRUD and clone routes.
- Add nested scenario/step fixed-loop V1 validation, backend random-parameter resolution, persisted
  resolved values, definition-based offline execution history, and per-job step status retrieval.
- Add versioned UE inventory snapshots and fixture-backed browser inventory coverage.
- Preserve the legacy certified scenario endpoints and reject definition-based Live execution until
  it receives separate authorization and validation.

## Web 3.2.2 — patch

- Replace four lab-state-dependent inventory checks with a strict, known API fixture.
- Keep a separate read-only Live inventory test disabled by default and manually selectable.

## 0.11.0 (polaris-control-api) / 0.4.0 (ueransim-adapter)

- Minor: `serving_gnb` now feeds the UERANSIM `gnbSearchList` through a gNB registry
  (laboratory default `GNB-01 → 10.77.0.20`, or a validated JSON file named by
  `POLARIS_GNB_REGISTRY_PATH`). An unknown gNB is refused with `UNKNOWN_SERVING_GNB`; there is
  no silent fallback. Rendering for `GNB-01` is byte-identical to 0.10.0, so existing
  provisioning attestations remain valid.
- Minor: new read-only `GET /api/v1/gnbs`.
- Minor: `POST /api/v1/ue-profiles` accepts `provisioning_slot` to bind a profile to a subscriber
  already provisioned in Open5GS. SUPI/K/OPc are read server-side from the private V3.2 plan
  (`POLARIS_SUBSCRIBER_PLAN_PATH`, default `/var/lib/polaris-control/subscriber-secrets/v3.2.plan`,
  mode must deny group/other). A slot binds at most once. Open5GS is never written.
- Minor: new read-only `GET /api/v1/ue-profiles/provisioning-slots` (slot ids and bound UE only).
# 0.16.3

- Preserve bounded iperf3 failure evidence (command, exit code and bounded stderr).
- Use the packaged POLARIS iperf3 client instead of assuming `/usr/bin/iperf3` exists.
