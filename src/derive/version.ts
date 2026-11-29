/**
 * Version is serialized through JavaScript Number and displayed back to the
 * learner. Keep one deliberately small, exactly representable range across
 * the form, the pipeline and the comparison panel.
 */
export const MIN_VERSION = 1;
export const MAX_VERSION = 999;

export function isSupportedVersion(value: number): boolean {
  return Number.isSafeInteger(value) && value >= MIN_VERSION && value <= MAX_VERSION;
}

export function nextSupportedVersion(value: number): number | null {
  return isSupportedVersion(value) && value < MAX_VERSION ? value + 1 : null;
}
