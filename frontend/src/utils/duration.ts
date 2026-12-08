/**
 * Formats integer seconds into localized human durations using Baseline `Intl.DurationFormat`
 * (with a concise fallback for environments lacking `Intl.DurationFormat`).
 */
export function formatSecondsSpan(totalSeconds: number, style: 'narrow' | 'short' = 'narrow'): string {
  const abs = Math.max(0, Math.round(Math.abs(totalSeconds)));
  const hours = Math.floor(abs / 3600);
  const minutes = Math.floor((abs % 3600) / 60);
  const seconds = abs % 60;

  const DurationFmt = (
    Intl as unknown as {
      DurationFormat?: new (
        locale: string,
        opts: { style: string },
      ) => { format: (d: { hours?: number; minutes?: number; seconds?: number }) => string };
    }
  ).DurationFormat;

  if (DurationFmt) {
    const fmt = new DurationFmt('en-US', { style });
    if (hours > 0) return fmt.format({ hours, minutes });
    if (minutes > 0) return fmt.format({ minutes });
    return fmt.format({ seconds: Math.max(1, seconds) });
  }

  if (hours > 0) return `${hours}h ${minutes}m`;
  if (minutes > 0) return `${minutes}m`;
  return `${Math.max(1, seconds)}s`;
}

export function formatUtcClock(iso: string | null): string {
  if (!iso) return '—';
  const d = new Date(iso);
  return new Intl.DateTimeFormat('en-US', {
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
    timeZone: 'UTC',
  }).format(d);
}
