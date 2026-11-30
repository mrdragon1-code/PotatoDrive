/**
 * A loading flag that only shows itself after a short wait, so a fast answer
 * does not flash a placeholder: `busy` is true while loading, `slow` once it
 * has taken longer than the delay.
 */
export class Loading {
  busy = $state(false);
  slow = $state(false);
  #timer: ReturnType<typeof setTimeout> | undefined;
  readonly #delay: number;

  constructor(delay = 150) {
    this.#delay = delay;
  }

  start(): void {
    clearTimeout(this.#timer);
    this.busy = true;
    this.#timer = setTimeout(() => (this.slow = true), this.#delay);
  }

  stop(): void {
    clearTimeout(this.#timer);
    this.busy = false;
    this.slow = false;
  }
}
