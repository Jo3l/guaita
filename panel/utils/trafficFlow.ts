// SPDX-License-Identifier: GPL-3.0-only
// Model of the Traffic flow diagram: ranking the busiest values of each dimension, folding the
// rest into Other, and computing the bands between columns. The shapes mirror the Rust cell
// payload after the panel has resolved every address to a country and an ASN.

export type Dimension = "country" | "asn" | "host" | "status";
export type StatusClass = "2xx" | "3xx" | "4xx" | "5xx" | "other";

export const FLOW_DIMENSIONS: Dimension[] = ["country", "asn", "host", "status"];
export const FLOW_CLASSES: StatusClass[] = ["2xx", "3xx", "4xx", "5xx", "other"];

export type FlowCell = {
  country: string | null;
  asn: number | null;
  host: string | null;
  status: StatusClass;
  hits: number;
  organization?: string;
};

export type FlowKey = string | number | null;
export type Pins = Partial<Record<Dimension, FlowKey>>;

export type FlowAxes = [Dimension, Dimension, Dimension];
export type FlowState = {
  axes: FlowAxes;
  side: 0 | 1;
  pins: Pins;
  hideOther: boolean;
};

export type FlowLayout = { name: string; axes: FlowAxes; group: Dimension };

export const flowLayouts: FlowLayout[] = [
  { name: "countries", axes: ["country", "host", "status"], group: "host" },
  { name: "networks", axes: ["asn", "host", "status"], group: "asn" },
  { name: "origins", axes: ["country", "asn", "host"], group: "country" },
];

export function initialFlow(): FlowState {
  return { axes: [...flowLayouts[0].axes] as FlowAxes, side: 0, pins: {}, hideOther: false };
}

export function changeAxis(axes: FlowAxes, index: number, dimension: Dimension): FlowAxes {
  const next: FlowAxes = [...axes] as FlowAxes;
  const swap = next.indexOf(dimension);
  if (swap >= 0) next[swap] = next[index];
  next[index] = dimension;
  return next;
}

export function sumCells(rows: FlowCell[]): number {
  return rows.reduce((total, row) => total + row.hits, 0);
}

export function rankValue(dimension: Dimension, key: FlowKey): string {
  if (key === null || key === undefined) return "Other";
  if (dimension === "asn") return `AS${key}`;
  return String(key);
}

export function groups(rows: FlowCell[], dimension: Dimension) {
  const buckets = new Map<FlowKey, FlowCell[]>();
  for (const row of rows) {
    const key = row[dimension] as FlowKey;
    const bucket = buckets.get(key);
    if (bucket) bucket.push(row);
    else buckets.set(key, [row]);
  }
  return Array.from(buckets, ([key, cells]) => ({ key, cells, hits: sumCells(cells) })).sort(
    (left, right) => {
      if (dimension === "status") return String(left.key).localeCompare(String(right.key));
      if (left.key === null) return 1;
      if (right.key === null) return -1;
      return right.hits - left.hits || String(left.key).localeCompare(String(right.key));
    },
  );
}

export function matchesExcept(cell: FlowCell, pins: Pins, except: Dimension): boolean {
  return FLOW_DIMENSIONS.every(
    (axis) => axis === except || pins[axis] === undefined || cell[axis] === pins[axis],
  );
}

export function visibleCells(cells: FlowCell[], state: FlowState): FlowCell[] {
  if (!state.hideOther) return cells;
  return cells.filter(
    (cell) =>
      cell.status !== "other" && state.axes.every((axis) => cell[axis] !== null),
  );
}

/// Folds a cell list: keeps the five busiest values of each dimension, everything else (and
/// missing values) becomes `null` / `other`.
export function foldCells(input: FlowCell[]): FlowCell[] {
  const top = new Map<Dimension, Set<FlowKey>>();
  for (const dimension of FLOW_DIMENSIONS) {
    const ranked = groups(input, dimension)
      .filter((entry) => entry.key !== null && !(dimension === "status" && entry.key === "other"))
      .slice(0, 5);
    top.set(dimension, new Set(ranked.map((entry) => entry.key)));
  }
  const folded = new Map<string, FlowCell>();
  for (const cell of input) {
    const country = top.get("country")!.has(cell.country) ? cell.country : null;
    const asn = top.get("asn")!.has(cell.asn) ? cell.asn : null;
    const host = top.get("host")!.has(cell.host) ? cell.host : null;
    const status = cell.status;
    const key = JSON.stringify([country, asn, host, status]);
    const existing = folded.get(key);
    if (existing) {
      existing.hits += cell.hits;
      if (!existing.organization && cell.organization) existing.organization = cell.organization;
    } else {
      folded.set(key, {
        country: country as string | null,
        asn: asn as number | null,
        host: host as string | null,
        status,
        hits: cell.hits,
        organization: cell.organization,
      });
    }
  }
  return Array.from(folded.values());
}

export function columnGroups(
  cells: FlowCell[],
  selected: ReadonlySet<FlowCell>,
  axis: Dimension,
  pins: Pins,
) {
  return groups(cells, axis).map(({ key, cells: groupCells }) => {
    const matching = groupCells.filter((cell) => selected.has(cell));
    const hits = sumCells(matching);
    const count =
      pins[axis] !== undefined && pins[axis] !== key
        ? sumCells(cells.filter((cell) => matchesExcept(cell, pins, axis)))
        : hits;
    return { key, cells: groupCells, matching, hits, count };
  });
}

export function summarize(cells: FlowCell[], state: FlowState) {
  const { axes, pins, hideOther } = state;
  const classes: StatusClass[] = hideOther ? FLOW_CLASSES.slice(0, 4) : FLOW_CLASSES;
  const layout = flowLayouts.find((option) =>
    option.axes.every((axis, index) => axes[index] === axis),
  );
  const group: Dimension = layout?.group ?? axes.find((axis) => axis !== "status") ?? "host";
  const all = cells.filter((cell) => matchesExcept(cell, pins, "status"));
  const rows = pins.status !== undefined ? all.filter((cell) => cell.status === pins.status) : all;
  const totals = classes.map((status) => ({
    status,
    hits: sumCells(all.filter((cell) => cell.status === status)),
  }));
  const target =
    (pins.status as StatusClass | undefined) ??
    totals.find((entry) => entry.status === "5xx" && entry.hits)?.status ??
    [...totals].sort((left, right) => right.hits - left.hits)[0]?.status ??
    "2xx";
  const breakdown = groups(all, group).map((row) => ({
    ...row,
    matching: sumCells(row.cells.filter((cell) => cell.status === target)),
    mix: classes.map((status) => ({
      status,
      hits: sumCells(row.cells.filter((cell) => cell.status === status)),
    })),
  }));
  const top = [...breakdown].sort((left, right) => right.matching - left.matching)[0];
  return {
    cells,
    layout,
    group,
    rows,
    total: sumCells(rows),
    baseline: sumCells(cells),
    target,
    breakdown,
    top,
    outOf: breakdown.reduce((count, row) => count + row.matching, 0),
  };
}

/// Query string for Access logs from the selected pins, so "Access Logs" lands with the same
/// filters the diagram shows.
export function pinsQuery(pins: Pins): Record<string, string> {
  const query: Record<string, string> = {};
  if (typeof pins.country === "string") query.country = pins.country;
  if (typeof pins.asn === "number") query.asn = String(pins.asn);
  if (typeof pins.host === "string") query.host = pins.host;
  if (typeof pins.status === "string" && pins.status !== "other") query.status = pins.status;
  return query;
}
