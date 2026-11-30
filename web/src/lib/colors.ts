/** The colour of a share: one of five, by its id, the same everywhere. */
export function shareHue(id: number): string {
  return `var(--h-${(((id - 1) % 5) + 5) % 5})`;
}
