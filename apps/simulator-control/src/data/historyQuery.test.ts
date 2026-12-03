// 0.39.14 (r4) (cœur OIRAN-POLARIS #13 7366502077) — the History is polled
// only on the History page; the Console reads its last 4 runs once.
import { describe, expect, it } from 'vitest';
import { scenarioHistoryPath, scenarioHistoryQuery } from './queries';

describe('scenario history query — 0.39.14 (r4)', () => {
  it('polls only when asked (History page), never in the background of Console', () => {
    expect(scenarioHistoryQuery({ poll: true }).refetchInterval).toBe(10_000);
    expect(scenarioHistoryQuery({ limit: 4 }).refetchInterval).toBe(false);
    expect(scenarioHistoryQuery().refetchInterval).toBe(false);
  });

  it('asks the server for the page it needs', () => {
    expect(scenarioHistoryPath({ limit: 4 })).toBe('/scenarios/history?limit=4');
    expect(scenarioHistoryPath({ poll: true })).toBe('/scenarios/history');
    expect(scenarioHistoryQuery({ limit: 4 }).queryKey).toEqual(['polaris', 'scenario-history', 4]);
  });
});
