// 0.36.0 — simplified lab pages: pure helpers + the run flow (grant → start → « En cours »).
import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { LabUesPage, rowState, ueIncompatibility } from './LabUes';
import { DEFAULT_FORM, LabScenariosPage, buildSteps, callScenarios, isListed, slugify } from './LabScenarios';
import { LabUeMonitorPage, lastRun, nextSamples, rrcView, toneFor } from './LabUeMonitor';
import { needsTwoUes, reasonFr, stepsSummary } from './labShared';
import { callIneligibility } from './labCall';
import type { WireScenarioDefinition } from '@/scenarios/wireCodec';

const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });

const DATA: WireScenarioDefinition = {
  id: 'simple-data-ul-dl', name: 'Données UL/DL', loop_count: 1, version: 1, rat: '5G_SA',
  backend_support: 'SUPPORTED', catalog_scope: 'USER',
  steps: [
    { type: 'ue_start', loop_count: 1, parameters: {} },
    { type: 'pdu_establish', loop_count: 1, parameters: { dnn: { fixed: 'internet' } } },
    { type: 'traffic_ul', loop_count: 1, parameters: { bytes: { fixed: 1048576 } } },
    { type: 'detach', loop_count: 1, parameters: {} },
  ],
};
const CALL: WireScenarioDefinition = { ...DATA, id: 'simple-voice-call', name: 'Appel', steps: [{ type: 'voice_call', loop_count: 1, parameters: {} }] };

describe('lab helpers', () => {
  it('builds the exact wire steps of simple-data-ul-dl', () => {
    expect(buildSteps(DEFAULT_FORM)).toEqual([
      { type: 'ue_start', loop_count: 1, parameters: {} },
      { type: 'pdu_establish', loop_count: 1, parameters: { dnn: { fixed: 'internet' } } },
      { type: 'traffic_ul', loop_count: 1, parameters: { bytes: { fixed: 1048576 } } },
      { type: 'traffic_dl', loop_count: 1, parameters: { bytes: { fixed: 1048576 } } },
      { type: 'detach', loop_count: 1, parameters: {} },
    ]);
    expect(buildSteps({ ...DEFAULT_FORM, pdu: false }).map((s) => s.type)).toEqual(['ue_start', 'detach']);
  });
  it('slugs names and filters the list', () => {
    expect(slugify('Data 5 Mo à fond')).toBe('lab-data-5-mo-a-fond');
    expect(isListed(DATA)).toBe(true);
    expect(isListed({ ...DATA, id: 'anr2-x' })).toBe(false);
    expect(isListed({ ...DATA, rat: 'LTE' })).toBe(false);
    expect(isListed({ ...DATA, backend_support: 'BACKEND_REQUIRED' })).toBe(false);
  });
  it('labels steps and detects 2-UE scenarios', () => {
    expect(stepsSummary(DATA)).toBe('Démarrer l’UE → PDU internet → Trafic UL 1.0 Mo → Détacher');
    expect(needsTwoUes(CALL)).toBe(true);
    expect(needsTwoUes(DATA)).toBe(false);
  });
  it('maps states and samples', () => {
    expect(toneFor('RRC_CONNECTED')).toBe('ok');
    expect(toneFor('DEREGISTERED')).toBe('idle');
    expect(toneFor('FAILED')).toBe('bad');
    expect(nextSamples([], { ue_id: 'x', running: true, counters: { rx_bytes: 0, rx_packets: 0, tx_bytes: 0, tx_packets: 0, rx_bps: 8000, tx_bps: 2000 } })).toEqual([{ dl: 8000, ul: 2000 }]);
    expect(nextSamples([], { ue_id: 'x', running: false })).toEqual([]);
    const row = { id: 'UE-201', registration_state: 'DEREGISTERED', pdu_session: 'NONE', ue_ip: null, traffic_state: 'IDLE', last_event: null, controller_owned: true };
    expect(rowState(row, { jobId: 'j', scenarioName: 'Données', state: 'RUNNING' }).label).toBe('En cours · Données');
    expect(rowState(row, undefined).label).toBe('Arrêté');
    expect(rowState({ ...row, process_state: 'STOP_INCOMPLETE' }, undefined).label).toBe('Arrêt incomplet');
    expect(reasonFr('GNB_STOPPED_CONTEXT_AMBIGUOUS')).toContain('quand aucun UE n’est actif');
  });
});

describe('ueIncompatibility — 0.39.15 (C2b, cœur #13 7378494483)', () => {
  const IMS: WireScenarioDefinition = {
    ...DATA,
    id: 'ims-register',
    name: 'REGISTER IMS',
    steps: [
      { type: 'ue_start', loop_count: 1, parameters: {} },
      { type: 'pdu_establish', loop_count: 1, parameters: { dnn: { fixed: 'ims' } } },
      { type: 'ims_register', loop_count: 1, parameters: {} },
    ],
  };
  it('greys an IMS scenario on a UE whose subscriber lacks the ims DNN, not on one that has it', () => {
    const stopped = { process_state: 'NOT_STARTED', registration_state: 'NOT_OBSERVED', pdu_session: 'INACTIVE' };
    expect(ueIncompatibility(IMS, { ...stopped, ims_subscribed: false })).toBe('Abonné sans DNN ims');
    expect(ueIncompatibility(IMS, { ...stopped, ims_subscribed: true })).toBe('');
    expect(ueIncompatibility(DATA, { ...stopped, ims_subscribed: false })).toBe('');
  });
});

describe('ueIncompatibility — 0.39.23 (S6, cœur #13 7396229645, audit CLAUDE1 7396321341)', () => {
  it('reads the server matrix first: a data scenario on a UE whose subscriber lacks the internet DNN is refused', () => {
    const stopped = { process_state: 'NOT_STARTED', registration_state: 'NOT_OBSERVED', pdu_session: 'INACTIVE', ims_subscribed: true };
    expect(ueIncompatibility(DATA, { ...stopped, scenario_eligibility: { 'simple-data-ul-dl': 'DNN_NOT_SUBSCRIBED:internet' } })).toBe('Abonné sans DNN internet');
    expect(ueIncompatibility(DATA, { ...stopped, scenario_eligibility: { 'simple-data-ul-dl': 'SUBSCRIBER_NOT_VERIFIED' } })).toBe('Abonné non vérifié dans Open5GS');
    expect(ueIncompatibility(DATA, { ...stopped, scenario_eligibility: { 'simple-data-ul-dl': null } })).toBe('');
    // Sans matrice (Control antérieur), les règles locales restent.
    expect(ueIncompatibility(DATA, stopped)).toBe('');
  });
});

describe('LabUesPage run flow', () => {
  afterEach(() => vi.restoreAllMocks());

  it('Lancer creates a live grant, starts the run and shows « En cours »', async () => {
    const calls: Array<{ url: string; body?: string }> = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      calls.push({ url, body: init?.body as string | undefined });
      if (url.endsWith('/ues')) {
        return json(200, {
          items: [{ id: 'UE-201', subscriber_identity: '208930000000201', subscription_status: 'VERIFIED', registration_state: 'DEREGISTERED', pdu_session: 'NONE', ue_ip: null, traffic_state: 'IDLE', last_event: null, controller_owned: true, technology: '5G SA', scenario_id: null }],
          configured_profiles: [], configured_count: 1, active_count: 0, registered_count: 0,
        });
      }
      if (url.endsWith('/scenario-definitions')) return json(200, { items: [DATA, CALL], total: 2, schema_version: 2 });
      if (url.endsWith('/live/grant')) return json(200, { grant_id: 'g1', ue_ids: ['UE-201'] });
      if (url.endsWith('/scenarios/start')) return json(200, { job_id: 'job-1', state: 'RUNNING' });
      return json(200, {});
    });
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={client}>
        <MemoryRouter initialEntries={['/lab/ues']}>
          <Routes><Route path="/lab/ues" element={<LabUesPage />} /></Routes>
        </MemoryRouter>
      </QueryClientProvider>,
    );
    expect(await screen.findByText('208930000000201')).toBeTruthy();
    const select = await screen.findByLabelText('Scénario pour UE-201');
    // The 2-UE call is not offered on a single-UE row.
    expect(screen.queryByRole('option', { name: 'Appel' })).toBeNull();
    fireEvent.change(select, { target: { value: 'simple-data-ul-dl' } });
    fireEvent.click(screen.getByTestId('lab-run-UE-201'));
    expect(await screen.findByText('En cours · Données UL/DL')).toBeTruthy();
    const grant = calls.find((c) => c.url.endsWith('/live/grant'));
    const start = calls.find((c) => c.url.endsWith('/scenarios/start'));
    expect(JSON.parse(grant!.body!)).toEqual({ ue_ids: ['UE-201'], duration_minutes: 15 });
    expect(JSON.parse(start!.body!)).toEqual({ scenario_definition_id: 'simple-data-ul-dl', ue_ids: ['UE-201'] });
    expect(screen.getByRole('link', { name: 'UE-201' }).getAttribute('href')).toBe('/lab/ues/UE-201');
    await waitFor(() => expect(calls.findIndex((c) => c.url.endsWith('/live/grant'))).toBeLessThan(calls.findIndex((c) => c.url.endsWith('/scenarios/start'))));
  });

  // 0.39.11 (cœur OIRAN-POLARIS #13 7360863117) — Sadok : UE-02 proposait
  // « 5G SA Data UL — UDP », refusé par construction en 5G. Un scénario non
  // exécutable reste visible, grisé, avec sa raison, et ne se choisit pas.
  it('0.39.11 — a non-executable 5G scenario is greyed with its reason and cannot be chosen', async () => {
    const UDP = {
      ...DATA, id: 'tpl-5g-data-ul', name: '5G SA Data UL — UDP 1 Mbit/s', catalog_scope: 'SYSTEM',
      executable: false, execution_block_reason: 'TRAFFIC_UDP_NOT_MEASURED_ON_5G',
      execution_message: 'Non exécutable : UDP non mesurable en 5G.',
    } as unknown as WireScenarioDefinition;
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.endsWith('/ues')) {
        return json(200, {
          items: [{ id: 'UE-202', subscriber_identity: null, subscription_status: 'VERIFIED', registration_state: 'REGISTERED', pdu_session: 'ACTIVE', ue_ip: null, traffic_state: 'IDLE', last_event: null, controller_owned: true, technology: '5G SA', scenario_id: null }],
          configured_profiles: [], configured_count: 1, active_count: 1, registered_count: 1,
        });
      }
      if (url.endsWith('/scenario-definitions')) return json(200, { items: [DATA, UDP], total: 2, schema_version: 2 });
      return json(200, {});
    });
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={client}>
        <MemoryRouter initialEntries={['/lab/ues']}>
          <Routes><Route path="/lab/ues" element={<LabUesPage />} /></Routes>
        </MemoryRouter>
      </QueryClientProvider>,
    );
    const greyed = (await screen.findByRole('option', { name: '5G SA Data UL — UDP 1 Mbit/s — UDP non mesurable en 5G' })) as HTMLOptionElement;
    expect(greyed.disabled).toBe(true);
    expect((screen.getByRole('option', { name: 'Données UL/DL' }) as HTMLOptionElement).disabled).toBe(false);
  });

  // 0.39.12 (d) (cœur #13 7364298883) — test definitions (`anr2-`, `test-`)
  // are hidden on « UE du lab » exactly as on the Scénarios page.
  it('0.39.12 (d) — test definitions are never offered on « UE du lab »', async () => {
    const TEST = { ...DATA, id: 'anr2-c7-reversible-20261122', name: 'Test ANR2' } as WireScenarioDefinition;
    const BLOCKED_TEST = {
      ...DATA, id: 'test-udp', name: 'Test bloqué', executable: false,
      execution_block_reason: 'TRAFFIC_UDP_NOT_MEASURED_ON_5G', execution_message: 'Non exécutable : UDP non mesurable en 5G.',
    } as WireScenarioDefinition;
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.endsWith('/ues')) {
        return json(200, {
          items: [{ id: 'UE-206', subscriber_identity: null, subscription_status: 'VERIFIED', registration_state: 'DEREGISTERED', pdu_session: 'NONE', ue_ip: null, traffic_state: 'IDLE', last_event: null, controller_owned: true, technology: '5G SA', scenario_id: null }],
          configured_profiles: [], configured_count: 1, active_count: 0, registered_count: 0,
        });
      }
      if (url.endsWith('/scenario-definitions')) return json(200, { items: [DATA, TEST, BLOCKED_TEST], total: 3, schema_version: 2 });
      return json(200, {});
    });
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={client}>
        <MemoryRouter initialEntries={['/lab/ues']}>
          <Routes><Route path="/lab/ues" element={<LabUesPage />} /></Routes>
        </MemoryRouter>
      </QueryClientProvider>,
    );
    const row = within(await screen.findByTestId('lab-ue-row-UE-206'));
    expect(row.getByRole('option', { name: 'Données UL/DL' })).toBeTruthy();
    expect(row.queryByRole('option', { name: /Test ANR2/ })).toBeNull();
    expect(row.queryByRole('option', { name: /Test bloqué/ })).toBeNull();
  });

  // 0.39.11 (a, per UE) (plan CLAUDE1 7360873718 (a), relecture 7361280306) —
  // a scenario that does not start the UE needs it: traffic alone needs a
  // running UE with an ACTIVE PDU session, detach alone a running UE.
  // Otherwise it is greyed on that row with its reason, never offered.
  it('0.39.11 (a, per UE) — traffic-only and detach-only scenarios are greyed on a stopped UE, offered on a running one', async () => {
    const UL = { ...DATA, id: 'tpl-5g-data-ul', name: 'Data UL seul', steps: [{ type: 'traffic_ul', loop_count: 1, parameters: {} }] } as WireScenarioDefinition;
    const DEREG = { ...DATA, id: 'tpl-5g-deregistration', name: 'Désenregistrement', steps: [{ type: 'detach', loop_count: 1, parameters: {} }] } as WireScenarioDefinition;
    const ue = (id: string, up: boolean) => ({
      id, subscriber_identity: null, subscription_status: 'VERIFIED', registration_state: up ? 'REGISTERED' : 'DEREGISTERED',
      pdu_session: up ? 'ACTIVE' : 'NONE', process_state: up ? 'RUNNING' : 'STOPPED', ue_ip: null, traffic_state: 'IDLE',
      last_event: null, controller_owned: true, technology: '5G SA', scenario_id: null,
    });
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.endsWith('/ues')) {
        return json(200, { items: [ue('UE-204', false), ue('UE-205', true)], configured_profiles: [], configured_count: 2, active_count: 1, registered_count: 1 });
      }
      if (url.endsWith('/scenario-definitions')) return json(200, { items: [DATA, UL, DEREG], total: 3, schema_version: 2 });
      return json(200, {});
    });
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={client}>
        <MemoryRouter initialEntries={['/lab/ues']}>
          <Routes><Route path="/lab/ues" element={<LabUesPage />} /></Routes>
        </MemoryRouter>
      </QueryClientProvider>,
    );
    const stopped = within(await screen.findByTestId('lab-ue-row-UE-204'));
    expect((stopped.getByRole('option', { name: 'Data UL seul — UE sans session PDU active' }) as HTMLOptionElement).disabled).toBe(true);
    expect((stopped.getByRole('option', { name: 'Désenregistrement — UE arrêté' }) as HTMLOptionElement).disabled).toBe(true);
    expect((stopped.getByRole('option', { name: 'Données UL/DL' }) as HTMLOptionElement).disabled).toBe(false);
    const running = within(screen.getByTestId('lab-ue-row-UE-205'));
    expect((running.getByRole('option', { name: 'Data UL seul' }) as HTMLOptionElement).disabled).toBe(false);
    expect((running.getByRole('option', { name: 'Désenregistrement' }) as HTMLOptionElement).disabled).toBe(false);
  });

  // 0.39.11 (b) (cœur #13 7361097836, plan CLAUDE1 7360873718) — a UE that
  // cannot run anything says « Hors service : <raison> » and its Lancer is
  // disabled: a shared UE, and a 5G UE when no scenario is executable.
  it('0.39.11 (b) — a shared UE and a UE with no executable scenario are « Hors service » with Lancer disabled', async () => {
    const UDP = {
      ...DATA, id: 'tpl-5g-data-ul', name: 'UDP seul', catalog_scope: 'SYSTEM', executable: false,
      execution_block_reason: 'TRAFFIC_UDP_NOT_MEASURED_ON_5G', execution_message: 'Non exécutable : UDP non mesurable en 5G.',
    } as unknown as WireScenarioDefinition;
    const ue = (id: string, owned: boolean) => ({
      id, subscriber_identity: null, subscription_status: 'VERIFIED', registration_state: 'REGISTERED', pdu_session: 'ACTIVE',
      ue_ip: null, traffic_state: 'IDLE', last_event: null, controller_owned: owned, technology: '5G SA', scenario_id: null,
      actions: { start: false, stop: false, reason: owned ? '' : 'SHARED_UE_PROTECTED' },
    });
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.endsWith('/ues')) {
        return json(200, { items: [ue('UE-01', false), ue('UE-02', true)], configured_profiles: [], configured_count: 2, active_count: 2, registered_count: 2 });
      }
      if (url.endsWith('/scenario-definitions')) return json(200, { items: [UDP], total: 1, schema_version: 2 });
      return json(200, {});
    });
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={client}>
        <MemoryRouter initialEntries={['/lab/ues']}>
          <Routes><Route path="/lab/ues" element={<LabUesPage />} /></Routes>
        </MemoryRouter>
      </QueryClientProvider>,
    );
    expect(await screen.findByText('Hors service : UE partagé protégé (non pilotable) · SHARED_UE_PROTECTED')).toBeTruthy();
    expect(await screen.findByText('Hors service : aucun scénario exécutable')).toBeTruthy();
    expect((screen.getByTestId('lab-run-UE-01') as HTMLButtonElement).disabled).toBe(true);
    expect((screen.getByTestId('lab-run-UE-02') as HTMLButtonElement).disabled).toBe(true);
  });

  // 0.39.11 (cœur #13 7361097836) — the server now says BACKEND_REQUIRED for a
  // stored UDP 5G definition (support judged on the stored steps): it is still
  // greyed with its reason, never hidden, never choosable.
  it('0.39.11 — a stored UDP definition reported BACKEND_REQUIRED is greyed too', async () => {
    const UDP = {
      ...DATA, id: 'operator-udp-5g', name: 'Opérateur UDP', catalog_scope: 'USER', backend_support: 'BACKEND_REQUIRED',
      executable: false, execution_block_reason: 'TRAFFIC_UDP_NOT_MEASURED_ON_5G',
      execution_message: 'Non exécutable : UDP non mesurable en 5G.',
    } as unknown as WireScenarioDefinition;
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      const url = String(input);
      if (url.endsWith('/ues')) {
        return json(200, {
          items: [{ id: 'UE-203', subscriber_identity: null, subscription_status: 'VERIFIED', registration_state: 'REGISTERED', pdu_session: 'ACTIVE', ue_ip: null, traffic_state: 'IDLE', last_event: null, controller_owned: true, technology: '5G SA', scenario_id: null }],
          configured_profiles: [], configured_count: 1, active_count: 1, registered_count: 1,
        });
      }
      if (url.endsWith('/scenario-definitions')) return json(200, { items: [DATA, UDP], total: 2, schema_version: 2 });
      return json(200, {});
    });
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={client}>
        <MemoryRouter initialEntries={['/lab/ues']}>
          <Routes><Route path="/lab/ues" element={<LabUesPage />} /></Routes>
        </MemoryRouter>
      </QueryClientProvider>,
    );
    const greyed = (await screen.findByRole('option', { name: 'Opérateur UDP — UDP non mesurable en 5G' })) as HTMLOptionElement;
    expect(greyed.disabled).toBe(true);
  });
});

describe('LabScenariosPage voice call flow — 0.36.14', () => {
  afterEach(() => vi.restoreAllMocks());

  it('creates the two-UE grant, then starts simple-voice-call and exposes the job id', async () => {
    const calls: Array<{ url: string; body?: string }> = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      calls.push({ url, body: init?.body as string | undefined });
      if (url.endsWith('/ues')) return json(200, {
        items: ['UE-05', 'UE-201'].map((id) => ({ id, subscription_status: 'VERIFIED', controller_owned: true, technology: '5G SA' })),
      });
      if (url.endsWith('/scenario-definitions')) return json(200, { items: [CALL], total: 1, schema_version: 2 });
      if (url.endsWith('/live/grant')) return json(201, { id: 'grant-test', ue_ids: ['UE-05', 'UE-201'] });
      if (url.endsWith('/scenarios/start')) return json(200, { job_id: 'simple-voice-call-test', state: 'RUNNING' });
      return json(200, {});
    });
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={client}>
        <MemoryRouter initialEntries={['/lab/scenarios']}>
          <Routes><Route path="/lab/scenarios" element={<LabScenariosPage />} /></Routes>
        </MemoryRouter>
      </QueryClientProvider>,
    );
    fireEvent.change(await screen.findByLabelText('Appelant'), { target: { value: 'UE-05' } });
    fireEvent.change(screen.getByLabelText('Appelé'), { target: { value: 'UE-201' } });
    fireEvent.click(screen.getByTestId('lab-call-run'));
    expect(await screen.findByText(/simple-voice-call-test/)).toBeTruthy();
    const grantIndex = calls.findIndex((call) => call.url.endsWith('/live/grant') && call.body);
    const startIndex = calls.findIndex((call) => call.url.endsWith('/scenarios/start'));
    expect(grantIndex).toBeGreaterThanOrEqual(0);
    expect(startIndex).toBeGreaterThan(grantIndex);
    expect(JSON.parse(calls[startIndex].body!)).toEqual({
      scenario_definition_id: 'simple-voice-call',
      ue_ids: ['UE-05', 'UE-201'],
    });
  });

  // 0.39.11 (c) (cœur #13 7361097836, plan CLAUDE1 7360873718) — a user
  // definition whose 5G traffic declares UDP is listed with its reason and a
  // « Cloner en TCP » action; the clone request asks the server for TCP.
  it('0.39.11 (c) — offers « Cloner en TCP » for a user UDP 5G definition', async () => {
    const UDP = {
      ...DATA, id: 'operator-udp-5g', name: 'Opérateur UDP', catalog_scope: 'USER', backend_support: 'BACKEND_REQUIRED',
      executable: false, execution_block_reason: 'TRAFFIC_UDP_NOT_MEASURED_ON_5G',
      execution_message: 'Non exécutable : UDP non mesurable en 5G.',
    } as unknown as WireScenarioDefinition;
    const calls: Array<{ url: string; method?: string; body?: string }> = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      calls.push({ url, method: init?.method, body: init?.body as string | undefined });
      if (url.endsWith('/ues')) return json(200, { items: [] });
      if (url.endsWith('/scenario-definitions')) return json(200, { items: [DATA, UDP], total: 2, schema_version: 2 });
      if (url.endsWith('/clone')) return json(201, { ...UDP, id: 'operator-udp-5g-tcp', name: 'Opérateur UDP (TCP)', executable: true });
      return json(200, {});
    });
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={client}>
        <MemoryRouter initialEntries={['/lab/scenarios']}>
          <Routes><Route path="/lab/scenarios" element={<LabScenariosPage />} /></Routes>
        </MemoryRouter>
      </QueryClientProvider>,
    );
    expect(await screen.findByText('Opérateur UDP — UDP non mesurable en 5G')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: 'Cloner en TCP' }));
    await waitFor(() => expect(calls.some((c) => c.url.endsWith('/scenario-definitions/operator-udp-5g/clone'))).toBe(true));
    const clone = calls.find((c) => c.url.endsWith('/scenario-definitions/operator-udp-5g/clone'))!;
    expect(clone.method).toBe('POST');
    expect(JSON.parse(clone.body!)).toEqual({ target_id: 'operator-udp-5g-tcp', as_tcp: true });
  });

  it('shows the scenarios/start failure after the grant instead of failing silently', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.endsWith('/ues')) return json(200, {
        items: ['UE-05', 'UE-201'].map((id) => ({ id, subscription_status: 'VERIFIED', controller_owned: true, technology: '5G SA' })),
      });
      if (url.endsWith('/scenario-definitions')) return json(200, { items: [CALL], total: 1, schema_version: 2 });
      if (url.endsWith('/live/grant')) return json(201, { id: 'grant-test', ue_ids: ['UE-05', 'UE-201'] });
      if (url.endsWith('/scenarios/start') && init?.method === 'POST') return json(503, { error: 'SCENARIO_START_UNAVAILABLE' });
      return json(200, {});
    });
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={client}>
        <MemoryRouter initialEntries={['/lab/scenarios']}>
          <Routes><Route path="/lab/scenarios" element={<LabScenariosPage />} /></Routes>
        </MemoryRouter>
      </QueryClientProvider>,
    );
    fireEvent.change(await screen.findByLabelText('Appelant'), { target: { value: 'UE-05' } });
    fireEvent.change(screen.getByLabelText('Appelé'), { target: { value: 'UE-201' } });
    fireEvent.click(screen.getByTestId('lab-call-run'));
    expect(await screen.findByText(/Appel refusé pendant démarrage du scénario/)).toBeTruthy();
    expect(screen.getByRole('status').textContent).toContain('SCENARIO_START_UNAVAILABLE');
  });
});

describe('LabUeMonitorPage — 0.36.1 (ANR2 FAIL 0.36.0)', () => {
  afterEach(() => {
    vi.restoreAllMocks();
    vi.useRealTimers();
  });

  const EVENTS = [
    { detail: {}, epoch_s: 1794672069, kind: 'live_start', outcome: 'OK' },
    { detail: { already_running: false }, epoch_s: 1794672069, kind: 'registration', outcome: 'OK' },
    { detail: { dnn: 'internet' }, epoch_s: 1794672070, kind: 'pdu_establish', outcome: 'OK' },
    { detail: { direction: 'UL', rate: '5M', receiver_bytes: 1310720, retransmissions: 0, sender_bytes: 1310720, warning: null }, epoch_s: 1794672074, kind: 'iperf3', outcome: 'OK' },
    { detail: { direction: 'DL', rate: '5M', receiver_bytes: 1310720, retransmissions: 0, sender_bytes: 1310720, warning: null }, epoch_s: 1794672078, kind: 'iperf3', outcome: 'OK' },
    { detail: { pdu_state: 'INACTIVE', process_state: 'STOPPED' }, epoch_s: 1794672080, kind: 'detach', outcome: 'OK' },
  ];

  it('lastRun rebuilds the run from the prod events', () => {
    const run = lastRun([{ detail: {}, epoch_s: 1, kind: 'live_start', outcome: 'OK' }, ...EVENTS]);
    expect(run.map((r) => r.label)).toEqual(['Démarrage UE', 'RRC + enregistrement 5G', 'Session PDU', 'Trafic UL', 'Trafic DL', 'Détachement']);
    expect(run[3].detail).toContain('1.3 Mo reçus');
  });

  // 0.39.10 (cœur #13 7357039049) — real cycle and restore are shown; a step only observed,
  // preserved or restored is never shown as OK.
  it('shows the real cycle, the restore and the honest statuses', () => {
    expect(toneFor('OBSERVED')).toBe('run');
    expect(toneFor('PRESERVED')).toBe('run');
    expect(toneFor('RESTORED')).toBe('run');
    expect(toneFor('OK')).toBe('ok');
    expect(toneFor('NOT_OBSERVED')).not.toBe('run');
    const cycled = lastRun([
      { detail: { process_state: 'STOPPED', pdu_state: 'INACTIVE' }, epoch_s: 1, kind: 'cycle_stop', outcome: 'OK' },
      { detail: {}, epoch_s: 2, kind: 'live_start', outcome: 'OK' },
      { detail: { already_running: true, registration_state: 'REGISTERED' }, epoch_s: 3, kind: 'registration', outcome: 'OK' },
      { detail: { dnn: 'internet' }, epoch_s: 4, kind: 'pdu_establish', outcome: 'OK' },
      { detail: { pdu_state: 'INACTIVE', process_state: 'STOPPED' }, epoch_s: 5, kind: 'detach', outcome: 'OK' },
      { detail: { process_state: 'RUNNING', registration_state: 'REGISTERED', pdu_session_state: 'ACTIVE' }, epoch_s: 6, kind: 'restore', outcome: 'RESTORED' },
    ]);
    expect(cycled.map((r) => r.label)).toEqual(['Arrêt de l’UE (cycle)', 'Démarrage UE', 'RRC + enregistrement 5G', 'Session PDU', 'Détachement', 'Remise en service']);
    expect(cycled[5].detail).toBe('RUNNING · REGISTERED · PDU ACTIVE');
    const shared = lastRun([
      { detail: {}, epoch_s: 1, kind: 'live_start', outcome: 'OK' },
      { detail: { already_running: true, registration_state: 'REGISTERED' }, epoch_s: 2, kind: 'registration', outcome: 'OBSERVED' },
      { detail: { dnn: 'internet', already_present: true }, epoch_s: 3, kind: 'pdu_establish', outcome: 'OBSERVED' },
      { detail: { process_state: 'RUNNING', registration_state: 'REGISTERED', preexisting_ue_preserved: true }, epoch_s: 4, kind: 'detach', outcome: 'PRESERVED' },
    ]);
    expect(shared[1].detail).toBe('UE déjà démarrée, état constaté');
    expect(shared[2].detail).toBe('DNN internet · déjà présente');
    expect(shared[3].detail).toBe('UE préexistante conservée · RUNNING');
  });

  it('keeps polling while SSE is open and shows the last run', async () => {
    class FakeES {
      static OPEN = 1;
      readyState = 1;
      onopen: (() => void) | null = null;
      onerror: (() => void) | null = null;
      onmessage: ((e: MessageEvent) => void) | null = null;
      close() {}
    }
    vi.stubGlobal('EventSource', FakeES);
    let n = 0;
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input) => {
      if (String(input).endsWith('/ues')) {
        return json(200, { items: [{ id: 'UE-201', subscriber_identity: '001010000000201' }], configured_profiles: [], configured_count: 1, active_count: 0, registered_count: 0 });
      }
      n += 1;
      return json(200, n === 1
        ? { ue_id: 'UE-201', running: false, reason: 'UE_NOT_RUNNING', events: [] }
        : { ue_id: 'UE-201', running: true, states: { rrc_state: 'RRC_CONNECTED', rm_state: 'RM-REGISTERED' }, pdus: [{ dnn: 'internet', state: 'ACTIVE', address: '10.45.0.9' }], counters: { rx_bytes: 10, rx_packets: 1, tx_bytes: 5, tx_packets: 1, rx_bps: 4_000_000, tx_bps: 1_000_000 }, events: EVENTS });
    });
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={client}>
        <MemoryRouter initialEntries={['/lab/ues/UE-201']}>
          <Routes><Route path="/lab/ues/:ueId" element={<LabUeMonitorPage />} /></Routes>
        </MemoryRouter>
      </QueryClientProvider>,
    );
    // First snapshot is empty; the 2 s poll must bring live values despite SSE OPEN.
    expect(await screen.findByText('RRC_CONNECTED', {}, { timeout: 4000 })).toBeTruthy();
    expect(screen.getByText('ACTIVE')).toBeTruthy();
    expect(screen.getByText(/DL 4\.0 Mbit\/s/)).toBeTruthy();
    expect(screen.getByTestId('monitor-last-run').textContent).toContain('Trafic DL');
    expect(await screen.findByText(/IMSI 001010000000201/)).toBeTruthy();
    vi.unstubAllGlobals();
  }, 10000);
});

describe('rrcView — 0.36.2 (ANR2 FAIL 0.36.1 : rrc_state=null)', () => {
  it('derives RRC from CM state when nr-cli gives none', () => {
    expect(rrcView({ rrc_state: null, cm_state: 'CM-CONNECTED' })).toEqual({ value: 'RRC-CONNECTED', source: 'déduit de CM-CONNECTED' });
    expect(rrcView({ rrc_state: null, cm_state: 'CM-IDLE' }).value).toBe('RRC-IDLE');
    expect(rrcView({ rrc_state: 'RRC-CONNECTED', cm_state: 'CM-IDLE' })).toEqual({ value: 'RRC-CONNECTED', source: 'nr-cli' });
    expect(rrcView({}).value).toBeNull();
  });
});

describe('lastRun — 0.36.3 5QI', () => {
  it('shows the N2 5QI and the call verdict', () => {
    const run = lastRun([
      { detail: {}, epoch_s: 1, kind: 'live_start', outcome: 'OK' },
      { detail: { dnn: 'ims', five_qi: [1] }, epoch_s: 2, kind: 'n2_qos', outcome: 'OK' },
      { detail: { duration_ms: 7489, rtp: { rx_packets: 148 }, qos: { five_qi: 1, status: 'FIVE_QI_1_OBSERVED' } }, epoch_s: 3, kind: 'voice_call', outcome: 'OK' },
    ]);
    expect(run[1]).toMatchObject({ label: 'QoS N2 (ims)', detail: '5QI 1' });
    expect(run[2].detail).toContain('5QI 1');
  });
});

describe('callScenarios — 0.36.4 (ANR2 FAIL 0.36.3 : tpl-voice-long choisi)', () => {
  it('puts simple-voice-call first even when listed after tpl-voice-long', () => {
    const long = { ...CALL, id: 'tpl-voice-long', name: 'Voice long ×100', catalog_scope: 'SYSTEM' as const };
    const calls = callScenarios([long, DATA, CALL]);
    expect(calls.map((d) => d.id)).toEqual(['simple-voice-call', 'tpl-voice-long']);
  });
});

describe('quietMode — 0.36.5 (ANR2 #10 6882271073 : charge UI → throttling)', () => {
  it('suspends background polling while quiet', async () => {
    const { enterQuiet, leaveQuiet, isQuiet, politeInterval } = await import('@/data/quietMode');
    leaveQuiet();
    expect(politeInterval(10_000)()).toBe(10_000);
    enterQuiet(60_000);
    expect(isQuiet()).toBe(true);
    expect(politeInterval(10_000)()).toBe(false);
    expect(isQuiet(Date.now() + 61_000)).toBe(false);
    leaveQuiet();
  });
});

// 0.39.20 (cœur OIRAN-POLARIS #13 7391115740 §3, audit CLAUDE1 7391171849) —
// « Appeler… » on each UE row: the callee list holds eligible UEs only, the
// button is disabled with its reason when none is, and the API payload is
// the one of the « Scénarios » page.
describe('0.39.20 — Appeler… depuis la ligne d’UE', () => {
  afterEach(() => vi.restoreAllMocks());
  const ue = (id: string, extra: Record<string, unknown> = {}) => ({
    id, subscriber_identity: null, subscription_status: 'VERIFIED', registration_state: 'DEREGISTERED', pdu_session: 'NONE',
    ue_ip: null, traffic_state: 'IDLE', last_event: null, controller_owned: true, technology: '5G SA', scenario_id: null,
    ims_subscribed: true, ...extra,
  });
  const mount = (items: unknown[], calls: Array<{ url: string; body?: string }> = []) => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      calls.push({ url, body: init?.body as string | undefined });
      if (url.endsWith('/ues')) return json(200, { items, configured_profiles: [], configured_count: items.length, active_count: 0, registered_count: 0 });
      if (url.endsWith('/scenario-definitions')) return json(200, { items: [DATA, CALL], total: 2, schema_version: 2 });
      if (url.endsWith('/live/grant')) return json(201, { id: 'g', ue_ids: [] });
      if (url.endsWith('/scenarios/start')) return json(200, { job_id: 'call-job', state: 'RUNNING' });
      return json(200, {});
    });
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={client}>
        <MemoryRouter initialEntries={['/lab/ues']}>
          <Routes><Route path="/lab/ues" element={<LabUesPage />} /></Routes>
        </MemoryRouter>
      </QueryClientProvider>,
    );
  };

  it('callIneligibility: VERIFIED, owned, 5G, ims DNN, not busy', () => {
    expect(callIneligibility(ue('UE-01'))).toBe('');
    expect(callIneligibility(ue('UE-01'), true)).toBe('Run en cours');
    expect(callIneligibility(ue('UE-01', { ims_subscribed: false }))).toBe('Abonné sans DNN ims');
    expect(callIneligibility(ue('UE-01', { subscription_status: 'MISSING' }))).toBe('Abonné non vérifié dans Open5GS');
    expect(callIneligibility(ue('UE-01', { controller_owned: false }))).toBe('UE partagé protégé');
    expect(callIneligibility(ue('UE-01', { technology: 'LTE 4G' }))).toBe('UE LTE');
  });

  it('lists eligible callees only and starts simple-voice-call with the payload of « Scénarios »', async () => {
    const calls: Array<{ url: string; body?: string }> = [];
    mount([ue('UE-01'), ue('UE-02'), ue('UE-03', { ims_subscribed: false })], calls);
    fireEvent.click(await screen.findByTestId('lab-call-UE-01'));
    const callee = screen.getByLabelText('Appelé par UE-01');
    const options = within(callee).getAllByRole('option').map((o) => (o as HTMLOptionElement).value).filter(Boolean);
    expect(options).toEqual(['UE-02']);
    fireEvent.change(callee, { target: { value: 'UE-02' } });
    fireEvent.click(screen.getByTestId('lab-call-run-UE-01'));
    expect(await screen.findByText('En cours · Appel → UE-02')).toBeTruthy();
    const grant = calls.find((c) => c.url.endsWith('/live/grant') && c.body);
    const start = calls.find((c) => c.url.endsWith('/scenarios/start'));
    expect(JSON.parse(grant!.body!)).toEqual({ ue_ids: ['UE-01', 'UE-02'], duration_minutes: 15 });
    expect(JSON.parse(start!.body!)).toEqual({ scenario_definition_id: 'simple-voice-call', ue_ids: ['UE-01', 'UE-02'] });
  });

  // 0.39.22 (cœur OIRAN-POLARIS #13 7396229645 S5) — « IMS enregistré » est une
  // information sur la ligne, jamais une condition : un UE non enregistré reste appelable.
  it('shows « IMS enregistré » from /ues without changing who can be called', async () => {
    mount([ue('UE-01', { ims_registered: true }), ue('UE-02', { ims_registered: false })]);
    expect(await screen.findByTestId('lab-ims-UE-01')).toHaveTextContent('IMS enregistré');
    expect(screen.queryByTestId('lab-ims-UE-02')).toBeNull();
    fireEvent.click(screen.getByTestId('lab-call-UE-01'));
    const callee = screen.getByLabelText('Appelé par UE-01');
    expect(within(callee).getAllByRole('option').map((o) => (o as HTMLOptionElement).value).filter(Boolean)).toEqual(['UE-02']);
  });

  it('disables « Appeler… » with its reason when no callee is eligible, and on an ineligible caller', async () => {
    mount([ue('UE-01'), ue('UE-03', { ims_subscribed: false })]);
    const button = await screen.findByTestId('lab-call-UE-01');
    expect((button as HTMLButtonElement).disabled).toBe(true);
    expect(button.getAttribute('title')).toBe('Aucun autre UE appelable');
    const other = screen.getByTestId('lab-call-UE-03');
    expect((other as HTMLButtonElement).disabled).toBe(true);
    expect(other.getAttribute('title')).toBe('Abonné sans DNN ims');
  });
});

// 0.39.20 (cœur #13 7391115740, audit CLAUDE1 7391171849 §2a/§2b) — the
// capture failure shows its class and exit, and the N2 capture at UE start
// reads « démarrage », never « ? ».
describe('lastRun — 0.39.20 capture failures', () => {
  it('shows error class and exit, and « QoS N2 (démarrage) »', () => {
    const run = lastRun([
      { detail: {}, epoch_s: 1, kind: 'live_start', outcome: 'OK' },
      { detail: { error: 'N2_QOS_CAPTURE_NOT_READY', error_class: 'exited', exit_signal: 9 }, epoch_s: 2, kind: 'n2_qos', outcome: 'FAILED' },
      { detail: { dnn: 'ims', error: 'N2_QOS_CAPTURE_NOT_READY', error_class: 'timeout' }, epoch_s: 3, kind: 'n2_qos', outcome: 'FAILED' },
      { detail: { error: 'IMS_CALL_CAPTURE_NOT_READY', error_class: 'no_space', exit_code: 3 }, epoch_s: 4, kind: 'voice_call', outcome: 'FAILED' },
    ]);
    expect(run[1]).toMatchObject({ label: 'QoS N2 (démarrage)', detail: 'N2_QOS_CAPTURE_NOT_READY · classe exited · signal 9' });
    expect(run[2]).toMatchObject({ label: 'QoS N2 (ims)', detail: 'N2_QOS_CAPTURE_NOT_READY · classe timeout' });
    expect(run[3].detail).toBe('IMS_CALL_CAPTURE_NOT_READY · classe no_space · code 3');
  });
});
