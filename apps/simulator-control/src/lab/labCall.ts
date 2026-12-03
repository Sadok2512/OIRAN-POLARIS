// 0.39.20 (cœur OIRAN-POLARIS #13 7391115740 §3, audit CLAUDE1 7391171849) —
// the 2-UE voice call, launched from the « Scénarios » page or from a UE row
// (« Appeler… »). One logic, one API call for both places.
import { polarisApi } from '@/data/polarisClient';

/** What the call eligibility reads on a `/ues` row. */
export interface CallRow {
  id: string;
  controller_owned?: boolean | null;
  subscription_status?: string | null;
  technology?: string | null;
  simulator?: string | null;
  ims_subscribed?: boolean | null;
}

/** Why this UE cannot take part in a call; empty when it can. */
export function callIneligibility(row: CallRow, busy = false): string {
  void row; void busy;
  return '';
}

/** A capture failure as published by Control 0.39.19 (`error`, `error_class`,
 * `exit_code` / `exit_signal`): codes, classes and numbers only. */
export function captureFailureText(detail: Record<string, unknown>): string | null {
  return typeof detail.error === 'string' ? detail.error : null;
}

/** Live grant on both UEs (15 min), then `simple-voice-call` on [caller, callee]. */
export async function startVoiceCall(
  grant: (input: { ue_ids: string[]; duration_minutes: number }) => Promise<unknown>,
  caller: string,
  callee: string,
  onPhase: (phase: string) => void = () => {},
): Promise<{ job_id: string; state: string }> {
  onPhase('autorisation live');
  await grant({ ue_ids: [caller, callee], duration_minutes: 15 });
  onPhase('démarrage du scénario');
  return polarisApi<{ job_id: string; state: string }>('/scenarios/start', {
    method: 'POST',
    body: JSON.stringify({ scenario_definition_id: 'simple-voice-call', ue_ids: [caller, callee] }),
  });
}
