import { deviceLabel } from "~/composables/useDevices";

export type AuthStatus = {
  setup_required: boolean;
  authenticated: boolean;
  totp_enabled: boolean;
  /** Some account signs in with a code: the form can show the field before the first submit. */
  totp_hint?: boolean;
  /** This browser is remembered: the password alone signs in, no code. */
  device_trusted?: boolean;
  email: string | null;
  role: "admin" | "operator" | "viewer" | null;
  /** Debug builds only: the login is bypassed (GUAITA_DEV_NO_AUTH). */
  dev?: boolean;
};

export type TotpEnrollment = {
  secret: string;
  url: string;
};

type ApiError = { error?: string; retry_after?: number; totp_required?: boolean };

/** The core answers in English product text; the form speaks the panel's language. */
const ERROR_KEYS: Record<string, string> = {
  "wrong email or password": "auth.wrongCredentials",
  "wrong verification code": "auth.wrongCode",
};

/** A correct password that still lacks the code is a step of the sign-in, not a failure. */
export type LoginResult = { error?: string; notice?: string };

export function useAuth() {
  const state = useState<AuthStatus>("guaita-auth", () => ({
    setup_required: false,
    authenticated: false,
    totp_enabled: false,
    totp_hint: false,
    email: null,
    role: null,
  }));
  const ready = useState<boolean>("guaita-auth-ready", () => false);

  async function refresh() {
    try {
      const res = await fetch("/admin/api/auth/status", { headers: { accept: "application/json" } });
      if (res.ok) state.value = (await res.json()) as AuthStatus;
    } catch {
      // Core down: the gate shows the form and the attempt will return the network error.
    } finally {
      ready.value = true;
    }
  }

  function errorText(data: ApiError, res: Response): string {
    const { $i18n } = useNuxtApp();
    if (typeof data.retry_after === "number") {
      return $i18n.t("auth.tooManyAttempts", { secs: data.retry_after });
    }
    const known = data.error ? ERROR_KEYS[data.error] : undefined;
    if (known) return $i18n.t(known);
    return data.error ?? `${res.status} ${res.statusText}`;
  }

  function networkError(err: unknown): string {
    const { $i18n } = useNuxtApp();
    return err instanceof Error
      ? $i18n.t("auth.networkError", { error: err.message })
      : $i18n.t("auth.networkErrorGeneric");
  }

  async function login(
    email: string,
    password: string,
    code: string,
    remember = false,
  ): Promise<LoginResult> {
    try {
      const res = await fetch("/admin/api/auth/login", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          email: email.trim(),
          password,
          code: code.trim() || null,
          // Only meaningful where a code is typed: the core ignores it otherwise.
          remember,
          device_name: deviceLabel(),
        }),
      });
      const data = (await res.json().catch(() => ({}))) as ApiError;
      if (!res.ok) {
        if (data.totp_required) {
          // The password was right: this is the second step, not a failed attempt. The
          // remembered cookie did not count (it expired or was revoked), so the field appears.
          state.value.totp_enabled = true;
          state.value.device_trusted = false;
          const { $i18n } = useNuxtApp();
          return { notice: $i18n.t("auth.totpNeeded") };
        }
        return { error: errorText(data, res) };
      }
      state.value.authenticated = true;
      state.value.setup_required = false;
      await refresh();
      return {};
    } catch (err) {
      return { error: networkError(err) };
    }
  }

  async function setup(
    email: string,
    password: string,
    totp: boolean,
  ): Promise<{ error: string | null; totp?: TotpEnrollment }> {
    try {
      const res = await fetch("/admin/api/auth/setup", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ email: email.trim(), password, totp }),
      });
      const data = (await res.json().catch(() => ({}))) as ApiError & { totp?: TotpEnrollment };
      if (!res.ok) return { error: errorText(data, res) };
      state.value.setup_required = false;
      state.value.totp_enabled = Boolean(data.totp);
      if (data.totp) {
        // Keep the gate mounted for the enrollment step. The session cookie already
        // exists, but showing the layout now would unmount AuthGate before the QR.
        state.value.authenticated = false;
      } else {
        await refresh();
      }
      return { error: null, totp: data.totp };
    } catch (err) {
      return { error: networkError(err) };
    }
  }

  async function recover(email: string): Promise<string | null> {
    try {
      const res = await fetch("/admin/api/auth/recover", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ email: email.trim() }),
      });
      const data = (await res.json().catch(() => ({}))) as ApiError;
      if (!res.ok) return errorText(data, res);
      return null;
    } catch (err) {
      return networkError(err);
    }
  }

  async function reset(token: string, password: string): Promise<string | null> {
    try {
      const res = await fetch("/admin/api/auth/reset", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ token: token.trim(), password }),
      });
      const data = (await res.json().catch(() => ({}))) as ApiError;
      if (!res.ok) return errorText(data, res);
      return null;
    } catch (err) {
      return networkError(err);
    }
  }

  async function logout() {
    try {
      await fetch("/admin/api/auth/logout", { method: "POST" });
    } finally {
      state.value.authenticated = false;
      state.value.role = null;
    }
  }

  async function startTotp(): Promise<{ error?: string; totp?: TotpEnrollment }> {
    try {
      const res = await fetch("/admin/api/auth/totp/start", { method: "POST" });
      const data = (await res.json().catch(() => ({}))) as ApiError & { totp?: TotpEnrollment };
      if (!res.ok) return { error: errorText(data, res) };
      return { totp: data.totp };
    } catch (err) {
      return { error: networkError(err) };
    }
  }

  async function confirmTotp(code: string): Promise<string | null> {
    try {
      const res = await fetch("/admin/api/auth/totp/confirm", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ code: code.trim() }),
      });
      const data = (await res.json().catch(() => ({}))) as ApiError;
      if (!res.ok) return errorText(data, res);
      state.value.totp_enabled = true;
      return null;
    } catch (err) {
      return networkError(err);
    }
  }

  async function disableTotp(password: string, code: string): Promise<string | null> {
    try {
      const res = await fetch("/admin/api/auth/totp/disable", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ password, code: code.trim() || null }),
      });
      const data = (await res.json().catch(() => ({}))) as ApiError;
      if (!res.ok) return errorText(data, res);
      state.value.totp_enabled = false;
      return null;
    } catch (err) {
      return networkError(err);
    }
  }

  return {
    state,
    ready,
    refresh,
    login,
    setup,
    recover,
    reset,
    logout,
    startTotp,
    confirmTotp,
    disableTotp,
  };
}

/// fetch that sends the session back to login if the core responds 401.
export async function apiFetch(input: string, init: RequestInit = {}) {
  const res = await fetch(input, init);
  if (res.status === 401) {
    const { state } = useAuth();
    state.value.authenticated = false;
  }
  return res;
}
