// SPDX-License-Identifier: GPL-3.0-only
/**
 * Line diff by longest common subsequence. It is used to compare the snippet of two
 * history versions without a backend: they are short texts (tens of lines).
 */
export type DiffLine = {
  kind: "same" | "add" | "del";
  text: string;
  left?: number;
  right?: number;
};

/** Above this the quadratic LCS is not worth it: everything is shown as changed. */
const MAX_CELLS = 250_000;

export function diffLines(before: string, after: string): DiffLine[] {
  const a = before.split("\n");
  const b = after.split("\n");
  if (a.length * b.length > MAX_CELLS) {
    return [
      ...a.map((text, i) => ({ kind: "del" as const, text, left: i + 1 })),
      ...b.map((text, i) => ({ kind: "add" as const, text, right: i + 1 })),
    ];
  }

  const lcs: number[][] = Array.from({ length: a.length + 1 }, () =>
    new Array<number>(b.length + 1).fill(0),
  );
  for (let i = a.length - 1; i >= 0; i -= 1) {
    for (let j = b.length - 1; j >= 0; j -= 1) {
      lcs[i][j] = a[i] === b[j] ? lcs[i + 1][j + 1] + 1 : Math.max(lcs[i + 1][j], lcs[i][j + 1]);
    }
  }

  const out: DiffLine[] = [];
  let i = 0;
  let j = 0;
  while (i < a.length && j < b.length) {
    if (a[i] === b[j]) {
      out.push({ kind: "same", text: a[i], left: i + 1, right: j + 1 });
      i += 1;
      j += 1;
    } else if (lcs[i + 1][j] >= lcs[i][j + 1]) {
      out.push({ kind: "del", text: a[i], left: i + 1 });
      i += 1;
    } else {
      out.push({ kind: "add", text: b[j], right: j + 1 });
      j += 1;
    }
  }
  while (i < a.length) {
    out.push({ kind: "del", text: a[i], left: i + 1 });
    i += 1;
  }
  while (j < b.length) {
    out.push({ kind: "add", text: b[j], right: j + 1 });
    j += 1;
  }
  return out;
}

/** Summary for the button: how many lines are added and removed. */
export function diffSummary(lines: DiffLine[]) {
  let added = 0;
  let removed = 0;
  for (const line of lines) {
    if (line.kind === "add") added += 1;
    if (line.kind === "del") removed += 1;
  }
  return { added, removed };
}
