// SPDX-License-Identifier: GPL-3.0-only
// One line of a monitoring chart: a name, its colour and the value for each point.

export type ChartSeries = {
  name: string;
  color: string;
  values: (number | null)[];
};
