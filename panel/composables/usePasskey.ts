// SPDX-License-Identifier: GPL-3.0-only
// Passkeys in the browser: `navigator.credentials` speaks ArrayBuffer and the core speaks
// base64url JSON, so every conversion between the two lives here.

export type Passkey = { id: string; name: string; created_ms: number };

type ChallengeOptions = { publicKey: Record<string, any> };

function base64url(buffer: ArrayBuffer): string {
  let binary = "";
  for (const byte of new Uint8Array(buffer)) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function unbase64url(value: string): ArrayBuffer {
  const padded = value.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(padded + "=".repeat((4 - (padded.length % 4)) % 4));
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) bytes[index] = binary.charCodeAt(index);
  return bytes.buffer;
}

function creationOptions(options: ChallengeOptions): PublicKeyCredentialCreationOptions {
  const publicKey = options.publicKey;
  return {
    ...publicKey,
    challenge: unbase64url(publicKey.challenge),
    user: { ...publicKey.user, id: unbase64url(publicKey.user.id) },
    excludeCredentials: (publicKey.excludeCredentials ?? []).map((credential: any) => ({
      ...credential,
      id: unbase64url(credential.id),
    })),
  } as PublicKeyCredentialCreationOptions;
}

function requestOptions(options: ChallengeOptions): PublicKeyCredentialRequestOptions {
  const publicKey = options.publicKey;
  return {
    ...publicKey,
    challenge: unbase64url(publicKey.challenge),
    allowCredentials: (publicKey.allowCredentials ?? []).map((credential: any) => ({
      ...credential,
      id: unbase64url(credential.id),
    })),
  } as PublicKeyCredentialRequestOptions;
}

function credentialJson(credential: PublicKeyCredential): unknown {
  const base = {
    id: credential.id,
    rawId: base64url(credential.rawId),
    type: credential.type,
    clientExtensionResults: credential.getClientExtensionResults(),
  };
  const response = credential.response;
  if (response instanceof AuthenticatorAttestationResponse) {
    return {
      ...base,
      response: {
        clientDataJSON: base64url(response.clientDataJSON),
        attestationObject: base64url(response.attestationObject),
        transports: response.getTransports?.() ?? [],
      },
    };
  }
  const assertion = response as AuthenticatorAssertionResponse;
  return {
    ...base,
    response: {
      clientDataJSON: base64url(assertion.clientDataJSON),
      authenticatorData: base64url(assertion.authenticatorData),
      signature: base64url(assertion.signature),
      userHandle: assertion.userHandle ? base64url(assertion.userHandle) : null,
    },
  };
}

/// A label the user can recognise: the platform the panel is open on.
export function deviceName(): string {
  if (typeof navigator === "undefined") return "Passkey";
  const agent = navigator.userAgent;
  if (/iPhone/i.test(agent)) return "iPhone";
  if (/iPad/i.test(agent)) return "iPad";
  if (/Android/i.test(agent)) return "Android";
  if (/Macintosh/i.test(agent)) return "Mac";
  if (/Windows/i.test(agent)) return "Windows";
  if (/Linux/i.test(agent)) return "Linux";
  return "Passkey";
}

async function post(path: string, body: unknown): Promise<{ ok: boolean; data: any }> {
  const res = await fetch(path, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });
  return { ok: res.ok, data: await res.json().catch(() => ({})) };
}

export function usePasskey() {
  const { t } = useI18n();
  const { refresh } = useAuth();
  const keys = useState<Passkey[]>("guaita-passkeys", () => []);
  const busy = useState<boolean>("guaita-passkeys-busy", () => false);

  /// WebAuthn needs a secure context, and the RP ID has to be a name: an IP never works.
  const supported = computed(() => {
    if (typeof window === "undefined" || !window.PublicKeyCredential) return false;
    return window.isSecureContext;
  });

  async function reload(): Promise<void> {
    try {
      const res = await fetch("/admin/api/auth/passkeys", { headers: { accept: "application/json" } });
      if (!res.ok) return;
      const data = (await res.json()) as { passkeys?: Passkey[] };
      keys.value = data.passkeys ?? [];
    } catch {
      // The core is down: the account page shows what it already had.
    }
  }

  /// Registers a passkey on this device. Returns an error to show, or null.
  async function add(name: string): Promise<string | null> {
    busy.value = true;
    try {
      const start = await post("/admin/api/auth/passkey/register/start", {});
      if (!start.ok) return start.data.error ?? t("settings.passkeyFailed");
      let credential: Credential | null = null;
      try {
        credential = await navigator.credentials.create({
          publicKey: creationOptions(start.data.options),
        });
      } catch {
        return t("settings.passkeyCancelled");
      }
      if (!credential) return t("settings.passkeyCancelled");
      const finish = await post("/admin/api/auth/passkey/register/finish", {
        flow: start.data.flow,
        name,
        credential: credentialJson(credential as PublicKeyCredential),
      });
      if (!finish.ok) return finish.data.error ?? t("settings.passkeyFailed");
      await reload();
      return null;
    } catch (err) {
      return err instanceof Error ? err.message : t("settings.passkeyFailed");
    } finally {
      busy.value = false;
    }
  }

  /// Signs in with a passkey. Returns an error to show, or null.
  async function signIn(email: string): Promise<string | null> {
    try {
      const start = await post("/admin/api/auth/passkey/login/start", { email: email.trim() });
      if (!start.ok) return start.data.error ?? t("auth.passkeyFailed");
      let credential: Credential | null = null;
      try {
        credential = await navigator.credentials.get({
          publicKey: requestOptions(start.data.options),
        });
      } catch {
        return t("auth.passkeyCancelled");
      }
      if (!credential) return t("auth.passkeyCancelled");
      const finish = await post("/admin/api/auth/passkey/login/finish", {
        flow: start.data.flow,
        credential: credentialJson(credential as PublicKeyCredential),
      });
      if (!finish.ok) return finish.data.error ?? t("auth.passkeyFailed");
      await refresh();
      return null;
    } catch (err) {
      return err instanceof Error ? err.message : t("auth.passkeyFailed");
    }
  }

  async function remove(id: string): Promise<string | null> {
    busy.value = true;
    try {
      const finish = await post("/admin/api/auth/passkey/remove", { id });
      if (!finish.ok) return finish.data.error ?? t("settings.passkeyFailed");
      await reload();
      return null;
    } finally {
      busy.value = false;
    }
  }

  return { keys, busy, supported, reload, add, signIn, remove };
}
