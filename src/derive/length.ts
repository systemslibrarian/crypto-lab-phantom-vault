export const MIN_LENGTH = 8;
export const MAX_LENGTH = 64;

export function isSupportedLength(length: number): boolean {
  return Number.isInteger(length) && length >= MIN_LENGTH && length <= MAX_LENGTH;
}
