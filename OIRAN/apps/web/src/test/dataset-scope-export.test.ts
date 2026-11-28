import { afterEach, expect, it, vi } from 'vitest';
import { downloadExport } from '../services/api';

afterEach(() => vi.unstubAllGlobals());

it('uses the selected dataset when downloading an exported callflow', async () => {
  const fetch = vi.fn().mockResolvedValue(new Response(null, { status: 409 }));
  vi.stubGlobal('fetch', fetch);
  await expect(downloadExport('shared/session', 'json', 'set + one')).rejects.toThrow();
  expect(fetch).toHaveBeenCalledWith(
    '/api/v1/exports/callflow/shared%2Fsession?format=json&dataset_id=set%20%2B%20one',
    expect.objectContaining({ headers: expect.any(Headers) }),
  );
});
