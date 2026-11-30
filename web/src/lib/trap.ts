const FOCUSABLE =
  'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

function engage(node: HTMLElement, onEscape?: () => void) {
  const before = document.activeElement as HTMLElement | null;
  let close = onEscape;
  const items = () => [...node.querySelectorAll<HTMLElement>(FOCUSABLE)].filter((el) => el.offsetParent !== null);

  if (!node.hasAttribute('tabindex')) node.tabIndex = -1;
  (node.querySelector<HTMLElement>('[data-autofocus]') ?? items()[0] ?? node).focus();

  function onKey(e: KeyboardEvent) {
    if (e.key === 'Escape' && close) {
      e.stopPropagation();
      close();
      return;
    }
    if (e.key !== 'Tab') return;
    const list = items();
    if (list.length === 0) {
      e.preventDefault();
      return;
    }
    const first = list[0] as HTMLElement;
    const last = list[list.length - 1] as HTMLElement;
    const inside = node.contains(document.activeElement);
    if (e.shiftKey && (document.activeElement === first || !inside)) {
      e.preventDefault();
      last.focus();
    } else if (!e.shiftKey && (document.activeElement === last || !inside)) {
      e.preventDefault();
      first.focus();
    }
  }
  node.addEventListener('keydown', onKey);

  return {
    setClose(fn?: () => void) {
      close = fn;
    },
    release() {
      node.removeEventListener('keydown', onKey);
      // After the screen has caught up with whatever closed the overlay: the
      // control that opened it may be gone by then (a button of a selection
      // bar, once the selection was acted on), and focus then starts at the page.
      queueMicrotask(() => {
        // Another overlay may have taken this one's place in the same step (a
        // form giving way to the dialog that shows its result). If it does not
        // contain the opener, it holds focus, and the opener is behind it.
        const modals = [...document.querySelectorAll('[aria-modal="true"]')];
        if (modals.length > 0 && !modals.some((m) => before && m.contains(before))) return;
        if (before && document.contains(before)) before.focus();
        else document.getElementById('main')?.focus({ preventScroll: true });
      });
    },
  };
}

/**
 * Keeps keyboard focus inside an overlay: focus moves in when it opens, Tab
 * and Shift+Tab wrap around, Escape asks to close, and focus goes back to
 * where it was when the overlay closes.
 */
export function trap(node: HTMLElement, onEscape?: () => void) {
  const h = engage(node, onEscape);
  return { update: h.setClose, destroy: h.release };
}

/** The same, switched on and off, for a panel that is always in the page. */
export function trapWhen(node: HTMLElement, p: { active: boolean; onEscape?: () => void }) {
  let h = p.active ? engage(node, p.onEscape) : null;
  return {
    update(next: { active: boolean; onEscape?: () => void }) {
      if (next.active && !h) h = engage(node, next.onEscape);
      else if (!next.active && h) {
        h.release();
        h = null;
      } else h?.setClose(next.onEscape);
    },
    destroy() {
      h?.release();
    },
  };
}
