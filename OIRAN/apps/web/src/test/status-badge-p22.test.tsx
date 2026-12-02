// P22 (ordre #13 7331585483 §2) — Packet Analyzer tombait sur une trame dont un
// élément décodé n'a pas de `status` texte : `StatusBadge` appelait
// `toLowerCase` sur la valeur reçue. L'API rend `decoded_ie_tree` tel quel ;
// le type web ne garantit donc rien.
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { expect, it, vi } from 'vitest';
import { StatusBadge } from '../components/StatusBadge';
import { PacketAnalyzer } from '../pages/PacketAnalyzer';
import { api } from '../services/api';

vi.mock('../services/api', () => ({ api: vi.fn(), downloadExport: vi.fn() }));

// Valeurs que l'API peut rendre à la place d'un statut texte.
const odd = [undefined, null, 7, { code: 'X' }] as unknown as string[];

it('renders a badge for a missing or non-text status (P22)', () => {
  for (const value of odd) {
    let failure: unknown;
    try {
      const { unmount } = render(<StatusBadge value={value} />);
      expect(screen.getByText('UNKNOWN')).toBeTruthy();
      unmount();
    } catch (error) {
      failure = error;
    }
    expect(failure, String(value)).toBeUndefined();
  }
});

it('keeps a text status unchanged (P22)', () => {
  render(<StatusBadge value="PARTIALLY_DECODED" />);
  const badge = screen.getByText('PARTIALLY DECODED');
  expect(badge.className).toBe('status status-partially-decoded');
});

it('shows the fields of a packet whose element has no status (P22)', async () => {
  const element = { id: 1, name: 'cause', length: 1, value: '0', raw_sha256: null };
  const packet = {
    packet_id: 'pkt-p22', capture_id: 'cap', event_id: 'evt', timestamp: '1792872460.0Z',
    timestamp_ns: '1792872460000000000', interface: 'N2', protocol: 'NGAP', source: 'gNB',
    destination: 'AMF', direction: 'gNB_TO_AMF', message_name: 'InitialUEMessage',
    captured_length: 64, original_length: 64, byte_offset: 0, packet_number: 1,
    source_file: 'capture://N2.pcapng', decode_status: 'DECODED', decoder_name: 'decoder-ngap',
    decoder_version: '1', raw_payload_reference: 'sha256:x', information_elements: [element],
    raw_bytes: 'RESTRICTED_NOT_STORED_IN_EVENT_MODEL',
  };
  vi.mocked(api).mockResolvedValue({ data: [packet], meta: { page: 1, total_pages: 1 } } as never);
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  let failure: unknown;
  try {
    render(
      <QueryClientProvider client={client}>
        <MemoryRouter initialEntries={['/analysis/packets']}>
          <PacketAnalyzer />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    await userEvent.click(await screen.findByRole('tab', { name: /Fields/ }));
  } catch (error) {
    failure = error;
  }
  expect(failure).toBeUndefined();
  expect(await screen.findByText('cause')).toBeTruthy();
});
