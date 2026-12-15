// SPDX-License-Identifier: GPL-3.0-only
/** Labels for the host's three-step ban ladder. */
import type { BanStep } from "~/types/hosts";

export const BAN_STEPS: BanStep[] = ["challenge", "profile", "ip"];

/** Normalizes what the core sends (or an older panel wrote) to exactly three steps. */
export function normalizeSteps(steps?: BanStep[] | null): BanStep[] {
  const list = (steps ?? []).filter(Boolean);
  if (!list.length) return [...BAN_STEPS];
  const output = list.slice(0, 3);
  while (output.length < 3) output.push(output[output.length - 1] ?? "ip");
  return output;
}

export function banStepLabelKey(step: BanStep): string {
  const map: Record<BanStep, string> = {
    challenge: "hosts.banStepChallenge",
    profile: "hosts.banStepProfile",
    ip: "hosts.banStepIp",
  };
  return map[step];
}

export function banStepShortKey(step: BanStep): string {
  const map: Record<BanStep, string> = {
    challenge: "hosts.banStepChallengeShort",
    profile: "hosts.banStepProfileShort",
    ip: "hosts.banStepIpShort",
  };
  return map[step];
}

export function banLadderText(
  steps: BanStep[],
  t: (key: string) => string,
): string {
  return normalizeSteps(steps)
    .map((step) => t(banStepShortKey(step)))
    .join(" → ");
}
