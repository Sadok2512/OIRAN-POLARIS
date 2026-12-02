// P22 (ordre #13 7331585483 §2) — la valeur vient parfois telle quelle de
// l'API (`decoded_ie_tree`) : absente, nulle ou non textuelle, elle s'affiche
// UNKNOWN au lieu de faire tomber la page.
export function statusLabel(value: unknown): string {
  if (typeof value === 'string' && value !== '') return value;
  return 'UNKNOWN';
}

export function StatusBadge({value}:{value:unknown}){const text=statusLabel(value);const key=text.toLowerCase().replaceAll('_','-');return <span className={`status status-${key}`}>{text.replaceAll('_',' ')}</span>}
