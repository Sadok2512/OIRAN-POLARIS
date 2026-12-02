// P22 (CLAUDE1 7331652282) — le panneau des champs décodés de Call Flow Viewer
// rend le même arbre que Packet Analyzer : une entrée d'identifiant de session
// (`name`, `value`, `source`, sans `status` ni `length`) le faisait tomber.
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { expect, it, vi } from 'vitest';
import { CallFlowViewer } from '../pages/CallFlowViewer';
import { api } from '../services/api';

vi.mock('../services/api', () => ({ api: vi.fn(), downloadExport: vi.fn() }));

const packet = { source_file: 'capture://N2.pcapng', packet_number: 7, byte_offset: 128, interface_id: 0, captured_length: 96, original_length: 96 };
const identifier = { name: 'pdu_session_id', value: '1', source: 'session_identifiers' };
const event = {
  event_id: 'ng-up', timestamp: '1792872460.866283311Z', timestamp_ns: '1792872460866283311',
  interface: 'N2', protocol: 'NGAP', message_name: 'InitialUEMessage', source_participant: 'gNB',
  destination_participant: 'AMF', direction: 'gNB_TO_AMF', decoded_ie_tree: [identifier],
  decoding_status: 'DECODED', semantic_status: 'NORMAL', association: 'SESSION',
  procedure_group: 'UE Registration', packet_references: [packet], capture_id: 'cap',
  decoder_name: 'decoder-ngap', decoder_version: '1.0.0', raw_payload_reference: 'sha256:x', errors: [],
};
const flow = {
  callflow_id: 'cf-s1', session_id: 's1', technology: '5G SA', start_timestamp: event.timestamp,
  end_timestamp: event.timestamp,
  participants: [{ id: 'gnb', role: 'gNB', addresses: [] }, { id: 'amf', role: 'AMF', addresses: [] }],
  interfaces: ['N2'], procedures: [{ id: 'reg', name: 'UE Registration', event_ids: ['ng-up'], status: 'OBSERVED' }],
  events: [event], correlation_edges: [], correlation_status: { N2_N4: 'UNKNOWN', N4_N3: 'UNKNOWN', E2E: 'UNKNOWN' },
  decoder_versions: {}, schema_version: '1.5.6', capture_references: ['cap'],
  accounting: { source_events: 1, session_events: 1, background_events: 0, unmatched_events: 0, duplicate_events: 0, extra_events: 0 },
  unresolved_fields: 0,
};
const summary = {
  session_id: 's1', dataset_id: 'dataset-a', ue_context_id: 'ue-a', technology: '5G SA', ue_pseudonym: 'UE-A',
  pdu_session_id: '1', procedure: 'Registration', start_timestamp: event.timestamp, end_timestamp: event.timestamp,
  duration_ns: '0', interfaces: ['N2'], message_count: 1, source_event_count: 1, background_event_count: 0,
  correlation_status: 'UNKNOWN', decode_completeness: { decoded: 1, partial: 0, unresolved_fields: 0 }, state: 'ACTIVE',
};

it('shows a session identifier entry in the decoded fields of a call flow (P22)', async () => {
  vi.mocked(api).mockImplementation(async (path?: string) => {
    if (path === '/sessions/s1?dataset_id=dataset-a') return { data: { summary }, meta: {} } as never;
    if (path === '/sessions/s1/callflow?limit=100&dataset_id=dataset-a') return { data: flow, meta: {} } as never;
    if (path === '/sessions/s1/correlations?dataset_id=dataset-a') return { data: { status: flow.correlation_status, edges: [] }, meta: {} } as never;
    return { data: [], meta: {} } as never;
  });
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  let failure: unknown;
  try {
    render(
      <QueryClientProvider client={client}>
        <MemoryRouter initialEntries={['/investigation/callflow/s1?dataset_id=dataset-a']}>
          <Routes><Route path="/investigation/callflow/:sessionId" element={<CallFlowViewer />} /></Routes>
        </MemoryRouter>
      </QueryClientProvider>,
    );
    await userEvent.click(await screen.findByLabelText('InitialUEMessage, NGAP, gNB to AMF'));
    await userEvent.click(screen.getByRole('tab', { name: /Decoded Fields/ }));
  } catch (error) {
    failure = error;
  }
  expect(failure).toBeUndefined();
  expect(screen.getAllByText('pdu_session_id').length).toBeGreaterThan(0);
  // Longueur absente : un tiret, jamais « undefined bytes ».
  expect(screen.queryByText(/undefined/)).toBeNull();
  expect(screen.getAllByText('—').length).toBeGreaterThan(0);
});
