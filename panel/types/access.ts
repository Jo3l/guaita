// SPDX-License-Identifier: GPL-3.0-only
/** Users and access lists: mirror of `core/src/access.rs`. */

export type AccessUser = {
  id: string;
  name: string;
  created_at_ms: number;
};

export type AccessList = {
  id: string;
  name: string;
  users: string[];
  /** IPs or networks that pass without a password. */
  allow: string[];
  /** IPs or networks that are always rejected. */
  deny: string[];
};

export type AccessOverview = {
  users: AccessUser[];
  lists: AccessList[];
};
