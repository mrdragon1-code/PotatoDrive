/** Treemap layout (squarified): one rectangle per value, area proportional to it. */
export interface Rect {
  x: number;
  y: number;
  w: number;
  h: number;
}

const sum = (a: number[]): number => a.reduce((s, v) => s + v, 0);

// The worst aspect ratio in a row of areas laid along a side of length `side`.
function worst(row: number[], side: number): number {
  const s = sum(row);
  return Math.max((side * side * Math.max(...row)) / (s * s), (s * s) / (side * side * Math.min(...row)));
}

/** Values must be positive and sorted from large to small. */
export function squarify(values: number[], width: number, height: number): Rect[] {
  const out: Rect[] = [];
  const total = sum(values);
  if (values.length === 0 || total <= 0 || width <= 0 || height <= 0) return out;
  const areas = values.map((v) => (v / total) * width * height);
  let x = 0;
  let y = 0;
  let w = width;
  let h = height;
  let i = 0;
  while (i < areas.length) {
    const side = Math.min(w, h);
    let row = [areas[i] as number];
    let j = i + 1;
    while (j < areas.length) {
      const next = [...row, areas[j] as number];
      if (worst(next, side) > worst(row, side)) break;
      row = next;
      j++;
    }
    const thick = sum(row) / side;
    const column = w >= h; // the row stands as a column on the left
    let offset = 0;
    for (const area of row) {
      const len = area / thick;
      out.push(column ? { x, y: y + offset, w: thick, h: len } : { x: x + offset, y, w: len, h: thick });
      offset += len;
    }
    if (column) {
      x += thick;
      w -= thick;
    } else {
      y += thick;
      h -= thick;
    }
    i = j;
  }
  return out;
}
