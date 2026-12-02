// Ordre #13 7330225853 §1 — preuve rouge sur la base web servie (2.10.2,
// `302b984`) du rattrapage 2.14.8 (`9aafb96`) : l'export d'un call flow porte
// le jeu choisi (`ce41f65`), et la version annoncée est la nouvelle.
import { afterEach, expect, it, vi } from 'vitest';
import * as api from '../services/api';
import pkg from '../../package.json';

afterEach(() => vi.unstubAllGlobals());

// Signature large : la base servie n'a pas le troisième argument, qu'elle
// ignore ; la vérification de types passe sur les deux têtes.
type Export = (sessionId: string, format: 'json' | 'html', datasetId: string) => Promise<void>;

it('exports the call flow of the selected dataset (rattrapage 2.14.8)', async () => {
  const fetch = vi.fn().mockResolvedValue(new Response(null, { status: 409 }));
  vi.stubGlobal('fetch', fetch);
  const downloadExport = api.downloadExport as unknown as Export;
  await expect(downloadExport('shared/session', 'json', 'set + one')).rejects.toThrow();
  expect(fetch.mock.calls[0]?.[0]).toBe(
    '/api/v1/exports/callflow/shared%2Fsession?format=json&dataset_id=set%20%2B%20one',
  );
});

it('announces the caught-up web version', () => {
  expect(pkg.version).toBe('2.14.8');
});
