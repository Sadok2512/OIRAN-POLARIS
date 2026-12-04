// 0.36.0 — « UE du lab » : the simplified UE list from the user's mockup.
// Per row: IMSI, subscriber, live state, a scenario picker and ONE action
// (Lancer / Arrêter). Lancer = live grant for this UE (15 min) + start of
// the chosen definition; the row then shows « En cours ». Clicking the UE
// opens its monitoring page. No auto-opening of the monitor.

import { useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { Card, PageHeader } from '@/components/mockup';
import { useStopScenario, useUes } from '@/data/queries';
import { fetchScenarioSteps, useScenarioDefinitions, useStartScenarioRun } from '@/data/scenarioApi';
import { useCreateLiveGrant } from '@/data/liveGrantApi';
import type { UeState } from '@/data/polarisTypes';
import type { WireScenarioDefinition } from '@/scenarios/wireCodec';
import { enterQuiet, leaveQuiet } from '@/data/quietMode';
import { Badge, isTestDefinition, needsTwoUes, reasonFr, requiresIms, stepsSummary, type Tone } from './labShared';
import { callIneligibility, startVoiceCall } from './labCall';

type Row = UeState & {
  subscriber_identity?: string | null;
  scenario_id?: string | null;
  /** 0.39.15 (C2b) — the UE's subscriber serves the `ims` DNN (`/ues`). */
  ims_subscribed?: boolean | null;
  /** 0.39.22 (cœur #13 7396229645 S5) — IMS REGISTERED now (`/ues`): information only. */
  ims_registered?: boolean | null;
  /** 0.39.23 (S6) — the server's UE × scenario matrix: definition id → null (OK) or reason. */
  scenario_eligibility?: Record<string, string | null> | null;
};

/** 0.39.23 (S6) — French text of a server eligibility reason. */
export function eligibilityText(reason: string): string {
  if (reason.startsWith('DNN_NOT_SUBSCRIBED:')) return `Abonné sans DNN ${reason.slice('DNN_NOT_SUBSCRIBED:'.length)}`;
  if (reason === 'IMS_DNN_NOT_SUBSCRIBED') return 'Abonné sans DNN ims';
  if (reason === 'SUBSCRIBER_NOT_VERIFIED') return 'Abonné non vérifié dans Open5GS';
  return reasonFr(reason) || reason;
}

/** 0.39.11 — the reason a definition cannot run, from the server's
 * `execution_message` (« Non exécutable : UDP non mesurable en 5G. » →
 * « UDP non mesurable en 5G »). */
export function blockedReason(d: { execution_message?: string | null; execution_block_reason?: string | null }): string {
  const text = (d.execution_message ?? d.execution_block_reason ?? 'non exécutable').trim();
  return text.replace(/^(?:Brouillon )?non exécutable\s*:\s*/i, '').replace(/\.$/, '');
}

const TERMINAL = new Set(['COMPLETED', 'FAILED', 'STOPPED', 'CANCELLED', 'ABORTED', 'SUCCEEDED']);

/** Local run memory: UE id → job started from this page. */
export interface LocalRun {
  jobId: string;
  scenarioName: string;
  state: string;
}

/** 0.39.11 (a, per UE) (plan CLAUDE1 7360873718 (a), review 7361280306) —
 * why a definition that does not start the UE cannot run on this row:
 * traffic alone needs a running UE with an ACTIVE PDU session (the traffic
 * target does not resolve otherwise), detach alone a running UE
 * (`UE_NOT_STARTED`). Empty when compatible. */
export function ueIncompatibility(
  d: Pick<WireScenarioDefinition, 'steps'> & { id?: string },
  row: {
    process_state?: string | null;
    registration_state?: string | null;
    pdu_session?: string | null;
    ims_subscribed?: boolean | null;
    scenario_eligibility?: Record<string, string | null> | null;
  },
): string {
  // 0.39.23 (S6, cœur #13 7396229645) — the server's single rule first (`/ues`).
  const server = d.id ? row.scenario_eligibility?.[d.id] : undefined;
  if (server) return eligibilityText(server);
  // 0.39.15 (C2b) (cœur #13 7378494483) — an IMS scenario needs the `ims`
  // DNN on this UE's subscriber; the server refuses the start otherwise
  // (`IMS_DNN_NOT_SUBSCRIBED`).
  if (row.ims_subscribed === false && requiresIms(d)) return 'Abonné sans DNN ims';
  const first = (d.steps ?? [])[0]?.type;
  const running = row.process_state === 'RUNNING' || row.registration_state === 'REGISTERED';
  if ((first === 'traffic_ul' || first === 'traffic_dl') && !(running && row.pdu_session === 'ACTIVE')) {
    return 'UE sans session PDU active';
  }
  if (first === 'detach' && !running) return 'UE arrêté';
  return '';
}

export function ueKey(row: Row): string {
  return row.id;
}

export function rowState(row: Row, run: LocalRun | undefined): { tone: Tone; label: string; pulse?: boolean } {
  if (run && !TERMINAL.has(run.state)) return { tone: 'run', label: `En cours · ${run.scenarioName}`, pulse: true };
  if (row.process_state === 'STOP_INCOMPLETE') return { tone: 'bad', label: 'Arrêt incomplet' };
  if (row.process_state === 'RUNNING' || row.registration_state === 'REGISTERED') {
    return { tone: 'ok', label: row.registration_state === 'REGISTERED' ? 'Enregistré' : 'Démarré' };
  }
  if (run && TERMINAL.has(run.state)) {
    return run.state === 'FAILED' ? { tone: 'bad', label: 'Échec' } : { tone: 'ok', label: 'Terminé' };
  }
  return { tone: 'idle', label: 'Arrêté' };
}

export function LabUesPage() {
  const ues = useUes();
  const defs = useScenarioDefinitions();
  const createGrant = useCreateLiveGrant();
  const startRun = useStartScenarioRun();
  const stopRun = useStopScenario();
  const [choice, setChoice] = useState<Record<string, string>>({});
  const [runs, setRuns] = useState<Record<string, LocalRun>>({});
  const [busy, setBusy] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  // 0.39.20 (cœur #13 7391115740 §3) — « Appeler… » : open panel and chosen callee per caller.
  const [callOpen, setCallOpen] = useState<string | null>(null);
  const [callee, setCallee] = useState<Record<string, string>>({});

  const rows: Row[] = useMemo(() => (ues.data?.items ?? []) as Row[], [ues.data]);
  const runnable = useMemo(
    () =>
      (defs.data?.items ?? []).filter(
        (d) => !isTestDefinition(d) && d.backend_support === 'SUPPORTED' && d.executable !== false && !needsTwoUes(d),
      ),
    [defs.data],
  );
  // 0.39.11 (cœur #13 7360863117, 7361097836) — what the server refuses
  // stays visible, greyed, with its reason; it can never be chosen. LTE
  // definitions (certification required) keep their own path.
  const blocked = useMemo(
    () =>
      (defs.data?.items ?? []).filter(
        (d) =>
          !isTestDefinition(d) &&
          d.backend_support !== 'CERTIFICATION_REQUIRED' &&
          d.executable === false &&
          !needsTwoUes(d),
      ),
    [defs.data],
  );

  // Poll the jobs started here until they are terminal (one light call per active job).
  useEffect(() => {
    const active = Object.entries(runs).filter(([, r]) => !TERMINAL.has(r.state));
    if (active.length === 0) {
      leaveQuiet();
      return;
    }
    const timer = window.setInterval(async () => {
      enterQuiet(10_000); // keep background polling off while a run is active
      for (const [ue, r] of active) {
        try {
          const steps = await fetchScenarioSteps(r.jobId);
          const state = steps.state ?? (steps.steps.every((s) => TERMINAL.has(s.state)) ? 'COMPLETED' : 'RUNNING');
          if (state !== r.state) setRuns((prev) => ({ ...prev, [ue]: { ...prev[ue], state } }));
        } catch {
          /* keep last known state; the monitor page shows the detail */
        }
      }
    }, 3000);
    return () => window.clearInterval(timer);
  }, [runs]);

  async function launch(row: Row) {
    const id = ueKey(row);
    const defId = choice[id] ?? row.scenario_id ?? '';
    const def = runnable.find((d) => d.id === defId);
    if (!def) return;
    setBusy(id);
    setMessage(null);
    enterQuiet(60_000);
    try {
      await createGrant.mutateAsync({ ue_ids: [id], duration_minutes: 15 });
      const job = await startRun.mutateAsync({ scenario_definition_id: def.id, ue_ids: [id] });
      setRuns((prev) => ({ ...prev, [id]: { jobId: job.job_id, scenarioName: def.name, state: job.state || 'RUNNING' } }));
      setMessage(`« ${def.name} » lancé sur ${id}. Clique sur ${id} pour suivre en direct.`);
    } catch (error) {
      const e = error as { code?: string; message?: string; status?: number };
      setMessage(`${id} : lancement refusé — ${reasonFr(e.code) || e.message || 'erreur'}${e.status ? ` (HTTP ${e.status})` : ''}`);
    } finally {
      setBusy(null);
    }
  }

  async function launchCall(caller: string) {
    const target = callee[caller];
    if (!target || target === caller) return;
    setBusy(caller);
    setMessage(null);
    enterQuiet(90_000); // two UE starts + IMS + call: keep the API cgroup quiet
    let phase = 'autorisation live';
    try {
      const job = await startVoiceCall(createGrant.mutateAsync, caller, target, (p) => {
        phase = p;
      });
      const state = job.state || 'RUNNING';
      setRuns((prev) => ({
        ...prev,
        [caller]: { jobId: job.job_id, scenarioName: `Appel → ${target}`, state },
        [target]: { jobId: job.job_id, scenarioName: `Appel ← ${caller}`, state },
      }));
      setCallOpen(null);
      setMessage(`Appel ${caller} → ${target} lancé (job ${job.job_id}). Résultat dans « Dernier run » de ${caller}.`);
    } catch (error) {
      const e = error as { code?: string; message?: string; status?: number };
      setMessage(`Appel refusé pendant ${phase} — ${reasonFr(e.code) || e.message || 'erreur'}${e.status ? ` (HTTP ${e.status})` : ''}`);
    } finally {
      setBusy(null);
    }
  }

  async function stop(id: string) {
    const run = runs[id];
    if (!run) return;
    setBusy(id);
    try {
      await stopRun.mutateAsync(run.jobId);
      setRuns((prev) => ({ ...prev, [id]: { ...prev[id], state: 'STOPPED' } }));
    } catch (error) {
      setMessage(`${id} : arrêt refusé — ${(error as Error).message}`);
    } finally {
      setBusy(null);
    }
  }

  return (
    <>
      <PageHeader
        eyebrow="Lab"
        title="UE du lab"
        desc="Choisis un scénario sur la ligne de l’UE, puis Lancer. La ligne passe « En cours ». Clique sur le nom de l’UE pour son suivi en direct."
        actions={
          <Link
            to="/ues"
            className="inline-flex items-center h-10 px-4 rounded-md bg-brand text-white text-ep-md font-semibold"
            data-testid="lab-add-ue"
          >
            + Ajouter un UE
          </Link>
        }
      />
      {message && (
        <p role="status" className="text-ep-sm rounded-md border border-line bg-surface px-3 py-2" data-testid="lab-message">
          {message}
        </p>
      )}
      <Card className="overflow-x-auto">
        <table className="w-full min-w-[720px] text-ep-sm" data-testid="lab-ue-table">
          <thead>
            <tr className="text-left text-ep-xs uppercase tracking-wider text-mute">
              <th className="px-3 py-3 font-semibold">UE</th>
              <th className="px-3 py-3 font-semibold">IMSI</th>
              <th className="px-3 py-3 font-semibold">Abonné</th>
              <th className="px-3 py-3 font-semibold">État</th>
              <th className="px-3 py-3 font-semibold">Scénario</th>
              <th className="px-4 py-3 font-semibold text-right">Action</th>
            </tr>
          </thead>
          <tbody>
            {ues.isLoading && (
              <tr><td colSpan={6} className="px-4 py-6 text-mute">Chargement des UE…</td></tr>
            )}
            {ues.isError && (
              <tr><td colSpan={6} className="px-4 py-6 text-bad">Inventaire indisponible : {(ues.error as Error).message}</td></tr>
            )}
            {rows.map((row) => {
              const id = ueKey(row);
              // 0.39.20 — the UI only offers a call that can start: eligible callees only.
              const callReason = callIneligibility(row, rowState(row, runs[id]).tone === 'run');
              const callees = rows.filter(
                (other) => ueKey(other) !== id && !callIneligibility(other, rowState(other, runs[ueKey(other)]).tone === 'run'),
              );
              const callTitle = callReason || (callees.length === 0 ? 'Aucun autre UE appelable' : 'Appeler un autre UE (simple-voice-call)');
              const run = runs[id];
              const st = rowState(row, run);
              const running = st.tone === 'run';
              const lte = row.technology === 'LTE 4G' || row.simulator === 'srsRAN';
              const verified = row.subscription_status === 'VERIFIED';
              const pilotable = row.controller_owned && verified && !lte;
              const selected = choice[id] ?? row.scenario_id ?? '';
              const selectable = runnable.some((d) => d.id === selected && !ueIncompatibility(d, row));
              // 0.39.11 (b) (cœur #13 7361097836) — a UE that can run nothing
              // says why, prefixed « Hors service », and Lancer stays disabled.
              const outOfService = !row.controller_owned
                ? reasonFr(row.actions?.reason || 'SHARED_UE_PROTECTED')
                : lte
                  ? reasonFr(row.actions?.reason || 'LTE_E2E_CERTIFICATION_REQUIRED')
                  : !verified
                    ? 'Abonné non vérifié dans Open5GS'
                    : runnable.every((d) => d.rat === 'LTE')
                      ? 'aucun scénario exécutable'
                      : '';
              const reason = outOfService
                ? `Hors service : ${outOfService}`
                : row.last_event
                  ? reasonFr(row.last_event)
                  : !selectable
                    ? 'Choisis un scénario'
                    : '';
              return (
                <tr key={id} className="border-t border-line" data-testid={`lab-ue-row-${id}`}>
                  <td className="px-4 py-3">
                    <Link to={`/lab/ues/${encodeURIComponent(id)}`} className="font-semibold text-brand underline underline-offset-2">
                      {id}
                    </Link>
                    <div className="text-ep-xs text-mute whitespace-nowrap">{row.technology ?? '5G SA'} · {row.serving_node ?? '--'}</div>
                  </td>
                  <td className="px-3 py-3 font-mono text-ep-sm">{row.subscriber_identity && row.subscriber_identity !== 'PROTECTED' ? row.subscriber_identity : '-- (protégé)'}</td>
                  <td className="px-3 py-3">
                    {verified ? <Badge tone="ok">Vérifié</Badge> : <Badge tone="warn">{row.subscription_status ?? 'Inconnu'}</Badge>}
                  </td>
                  <td className="px-3 py-3">
                    <Badge tone={st.tone} pulse={st.pulse}>{st.label}</Badge>
                    {/* 0.39.22 (S5) — information, not a call condition: simple-voice-call registers the UE itself. */}
                    {row.ims_registered === true && (
                      <span className="ml-1 align-middle" data-testid={`lab-ims-${id}`} title="Client IMS en marche et dernier REGISTER réussi">
                        <Badge tone="ok">IMS enregistré</Badge>
                      </span>
                    )}
                  </td>
                  <td className="px-3 py-3">
                    <select
                      aria-label={`Scénario pour ${id}`}
                      className="h-10 w-full max-w-[210px] rounded-md border border-line bg-surface px-2 text-ep-sm"
                      value={selectable ? selected : ''}
                      disabled={!pilotable || running}
                      onChange={(e) => setChoice((prev) => ({ ...prev, [id]: e.target.value }))}
                    >
                      <option value="">— choisir un scénario —</option>
                      {runnable.filter((d) => d.rat !== 'LTE').map((d) => {
                        const why = ueIncompatibility(d, row);
                        return why ? (
                          <option key={d.id} value={d.id} disabled title={why}>{`${d.name} — ${why}`}</option>
                        ) : (
                          <option key={d.id} value={d.id} title={stepsSummary(d)}>{d.name}</option>
                        );
                      })}
                      {blocked.filter((d) => d.rat !== 'LTE').map((d) => (
                        <option key={d.id} value={d.id} disabled title={blockedReason(d)}>{`${d.name} — ${blockedReason(d)}`}</option>
                      ))}
                    </select>
                  </td>
                  <td className="px-4 py-3 text-right">
                    {running ? (
                      <button
                        type="button"
                        className="h-10 px-4 rounded-md border border-bad text-bad font-semibold"
                        disabled={busy === id}
                        onClick={() => void stop(id)}
                      >
                        Arrêter
                      </button>
                    ) : (
                      <button
                        type="button"
                        className="h-10 px-5 rounded-md bg-brand text-white font-semibold disabled:bg-track disabled:text-mute"
                        disabled={!pilotable || !!outOfService || !selectable || busy === id}
                        onClick={() => void launch(row)}
                        data-testid={`lab-run-${id}`}
                      >
                        {busy === id ? 'Lancement…' : 'Lancer'}
                      </button>
                    )}
                    {!running && reason && <div className="text-ep-xs text-mute mt-1 max-w-[180px] ml-auto">{reason}</div>}
                    <button
                      type="button"
                      className="mt-2 h-9 px-3 rounded-md border border-brand text-brand text-ep-sm font-semibold disabled:border-line disabled:text-mute"
                      disabled={!!callReason || callees.length === 0 || busy === id}
                      title={callTitle}
                      aria-expanded={callOpen === id}
                      onClick={() => setCallOpen((open) => (open === id ? null : id))}
                      data-testid={`lab-call-${id}`}
                    >
                      Appeler…
                    </button>
                    {callOpen === id && !callReason && callees.length > 0 && (
                      <div className="mt-2 flex flex-col items-end gap-2" data-testid={`lab-call-panel-${id}`}>
                        <select
                          aria-label={`Appelé par ${id}`}
                          className="h-9 w-full max-w-[210px] rounded-md border border-line bg-surface px-2 text-ep-sm"
                          value={callee[id] ?? ''}
                          onChange={(e) => setCallee((prev) => ({ ...prev, [id]: e.target.value }))}
                        >
                          <option value="">— appelé —</option>
                          {callees.map((other) => (
                            <option key={ueKey(other)} value={ueKey(other)}>{ueKey(other)}</option>
                          ))}
                        </select>
                        <button
                          type="button"
                          className="h-9 px-4 rounded-md bg-brand text-white font-semibold disabled:bg-track disabled:text-mute"
                          disabled={!callee[id] || !callees.some((other) => ueKey(other) === callee[id]) || busy === id}
                          onClick={() => void launchCall(id)}
                          data-testid={`lab-call-run-${id}`}
                        >
                          {busy === id ? 'Lancement…' : 'Lancer l’appel'}
                        </button>
                      </div>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </Card>
      <p className="text-ep-xs text-mute">
        L’appel voix entre deux UE se lance par « Appeler… » sur la ligne de l’appelant, ou depuis <Link to="/lab/scenarios" className="underline">Scénarios</Link>. Le lancement crée une autorisation live de 15 min pour l’UE.
      </p>
    </>
  );
}
