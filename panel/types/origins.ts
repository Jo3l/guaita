// SPDX-License-Identifier: GPL-3.0-only
// One country in the monitoring origins map: where its markers go and how much traffic it
// carries. Built in the page from the top IPs; the map only draws it.
export type Origin = {
  code: string;
  name: string;
  flag: string;
  lat: number;
  lon: number;
  requests: number;
  ips: number;
};
