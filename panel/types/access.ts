// SPDX-License-Identifier: GPL-3.0-only
/** Usuarios y listas de acceso: espejo de `core/src/access.rs`. */

export type AccessUser = {
  id: string;
  name: string;
  created_at_ms: number;
};

export type AccessList = {
  id: string;
  name: string;
  users: string[];
  /** IPs o redes que pasan sin contraseña. */
  allow: string[];
  /** IPs o redes que se rechazan siempre. */
  deny: string[];
};

export type AccessOverview = {
  users: AccessUser[];
  lists: AccessList[];
};
