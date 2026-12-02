// Gate navigateur d'un bundle web Analyzer sur un preview (ordre #13 7330900848
// §3). Le même gate se joue sur le bundle servi et sur le candidat : le
// comparatif se fait entre leurs deux sorties.
//
//   node scripts/gate-preview.mjs <url du preview, préfixe compris>
//       [--workers 0] [--version 2.14.8] [--packets-seconds 120]
//       [--token-file <fichier>]
//
// Attentes de lab : en mono-sonde, aucune ligne de worker sur Probe Manager.
// Packet Analyzer n'affiche son titre qu'après la réponse de /packets : attente
// bornée ; une réponse HEAVY_WORK_IN_PROGRESS est tolérée et comptée.
// Sortie : une ligne JSON, en classes et comptes seulement (routes sans
// identifiant, codes d'erreur, types) : jamais un corps de réponse, ni une
// valeur affichée. Rien n'est écrit sur disque. Code 0 si toutes les étapes
// passent.
import { chromium } from '@playwright/test';
import { readFileSync } from 'node:fs';
import { realpathSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const HEADING_MS = 30_000;
const STEPS = [
  { name: 'overview', path: '/overview', heading: 'Operational Overview' },
  { name: 'probes', path: '/operations/probes', heading: 'Probe Manager', workers: true },
  { name: 'sessions', path: '/investigation/sessions', heading: /^(Session Explorer|Select a dataset)$/ },
  { name: 'callflow', path: '/investigation/callflow', heading: 'Call Flow Viewer' },
  { name: 'packets', path: '/analysis/packets', heading: 'Packet Analyzer', packets: true },
  { name: 'exports', path: '/reports/exports', heading: 'Export & Reports' },
];

function options(argv) {
  const [base, ...rest] = argv;
  if (!base || !/^https?:\/\//.test(base)) throw new Error('url du preview attendue');
  const found = { base: base.replace(/\/$/, ''), workers: 0, version: null, packetsSeconds: 120, tokenFile: null };
  for (let index = 0; index < rest.length; index += 2) {
    const [name, value] = [rest[index], rest[index + 1]];
    if (value === undefined) throw new Error(`valeur manquante : ${name}`);
    if (name === '--workers') found.workers = Number.parseInt(value, 10);
    else if (name === '--version') found.version = value;
    else if (name === '--packets-seconds') found.packetsSeconds = Number.parseInt(value, 10);
    else if (name === '--token-file') found.tokenFile = value;
    else throw new Error(`option inconnue : ${name}`);
  }
  if (!Number.isInteger(found.workers) || found.workers < 0) throw new Error('--workers : entier');
  if (!Number.isInteger(found.packetsSeconds) || found.packetsSeconds < 1 || found.packetsSeconds > 900) {
    throw new Error('--packets-seconds : 1 à 900');
  }
  return found;
}

/** Route d'API sans identifiant : `/api/v1/callflows/x` → `/callflows/:id`. */
export function route(url) {
  const path = new URL(url).pathname;
  const at = path.indexOf('/api/v1/');
  if (at < 0) return 'page';
  const [resource, ...rest] = path.slice(at + 8).split('/').filter(Boolean);
  return `/${resource ?? ''}${rest.length ? '/:id' : ''}`;
}

/** Classe d'un message de console d'erreur : réseau ou autre, jamais son texte. */
export function consoleClass(text) {
  return text.startsWith('Failed to load resource') ? 'console-error:network' : 'console-error:other';
}

function count(map, key) {
  map[key] = (map[key] ?? 0) + 1;
}

async function errorCode(response) {
  try {
    const body = await response.json();
    const code = body?.error?.code;
    return typeof code === 'string' && /^[A-Z0-9_]{1,64}$/.test(code) ? code : 'NO_CODE';
  } catch {
    return 'NOT_JSON';
  }
}

async function run(found) {
  const browser = await chromium.launch({ headless: true });
  const context = await browser.newContext({ serviceWorkers: 'block' });
  if (found.tokenFile) {
    const token = readFileSync(found.tokenFile, 'utf8').trim();
    await context.addInitScript(value => sessionStorage.setItem('oiran.access_token', value), token);
  }
  const page = await context.newPage();
  const report = { base_url_given: true, steps: [], errors: {}, packets: [], dataset_requests: {}, version: null };
  let step = 'start';
  // Requête → (étape, début) : une réponse tardive reste à son étape.
  const started = new Map();
  // Lectures de corps en cours : attendues avant de juger une étape.
  const pending = new Set();
  page.on('console', message => {
    if (message.type() === 'error') count(report.errors, `${step} ${consoleClass(message.text())}`);
  });
  page.on('pageerror', error => count(report.errors, `${step} pageerror:${error.name}`));
  page.on('requestfailed', request => count(report.errors, `${step} requestfailed:${route(request.url())}`));
  page.on('request', request => started.set(request, { step, at: Date.now() }));
  page.on('response', response => {
    const task = (async () => {
      const origin = started.get(response.request()) ?? { step, at: Date.now() };
      const url = new URL(response.url());
      const status = response.status();
      if (url.searchParams.has('dataset_id')) count(report.dataset_requests, `${route(response.url())} ${status}`);
      const failed = status >= 400;
      const code = failed ? await errorCode(response) : null;
      if (failed) count(report.errors, `${origin.step} HTTP ${status} ${route(response.url())} ${code}`);
      if (route(response.url()) === '/packets') {
        report.packets.push({ step: origin.step, status, ms: Date.now() - origin.at, code });
      }
    })();
    pending.add(task);
    task.finally(() => pending.delete(task));
  });
  for (const entry of STEPS) {
    step = entry.name;
    const result = { name: entry.name, pass: false };
    try {
      await page.goto(`${found.base}${entry.path}`, { waitUntil: 'domcontentloaded' });
      const heading = page.getByRole('heading', { level: 1, name: entry.heading });
      if (entry.packets) {
        // Titre, ou état d'erreur dû à la seule garde lourde : attente bornée.
        const failed = page.locator('.state-box.error');
        await heading.or(failed).first().waitFor({ timeout: found.packetsSeconds * 1000 });
        await Promise.allSettled([...pending]);
        if (await heading.isVisible()) {
          result.pass = true;
        } else {
          const own = report.packets.filter(item => item.step === entry.name && item.status >= 400);
          result.heavy = own.filter(item => item.code === 'HEAVY_WORK_IN_PROGRESS').length;
          result.pass = own.length > 0 && result.heavy === own.length;
          result.tolerated = result.pass;
        }
      } else {
        await heading.waitFor({ timeout: HEADING_MS });
        result.pass = true;
      }
      if (entry.name === 'overview') {
        report.version = (await page.getByTestId('web-version').textContent({ timeout: HEADING_MS }))?.trim() ?? null;
        if (found.version && report.version !== found.version) result.pass = false;
      }
      if (entry.workers) {
        const lists = page.locator('[aria-label="Continuous workers"]');
        result.worker_lists = await lists.count();
        result.worker_rows = result.worker_lists ? await lists.locator('dt').count() : 0;
        if (result.worker_rows !== found.workers && !(found.workers <= 1 && result.worker_lists === 0)) {
          result.pass = false;
        }
      }
    } catch (error) {
      result.failure = error?.name ?? 'Error';
    }
    report.steps.push(result);
  }
  await Promise.allSettled([...pending]);
  await browser.close();
  report.pass = report.steps.every(item => item.pass);
  return report;
}

// Lancé directement (chemin encodé et liens résolus), pas importé par un test.
const direct = process.argv[1] && import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href;
if (direct) {
  try {
    const report = await run(options(process.argv.slice(2)));
    console.log(JSON.stringify(report));
    process.exit(report.pass ? 0 : 1);
  } catch (error) {
    console.log(JSON.stringify({ refused: error?.message ?? String(error) }));
    process.exit(2);
  }
}
