<script setup lang="ts">
import type { TotpEnrollment } from "~/composables/useAuth";

const { state, login, setup, recover, reset, refresh } = useAuth();
const { t } = useI18n();

type Step = "login" | "setup" | "totp" | "recover" | "reset";

const resetToken = ref("");
const step = ref<Step>("login");
const email = ref("");
const password = ref("");
const confirm = ref("");
const code = ref("");
const withTotp = ref(true);
const enrollment = ref<TotpEnrollment | null>(null);
const error = ref<string | null>(null);
const notice = ref<string | null>(null);
const noticeKind = ref<"success" | "info">("success");
const busy = ref(false);
// Remembered browser: the code is asked once and the cookie replaces it for 30 days. Off by
// default — skipping the second factor is a decision, not something to inherit by clicking.
const remember = ref(false);

// Passkeys: the browser talks to the authenticator, the core checks the answer.
const { supported: passkeySupported, signIn: passkeySignIn } = usePasskey();
const passkeyBusy = ref(false);

onMounted(() => {
  const params = new URLSearchParams(window.location.search);
  const token = params.get("reset");
  if (token) {
    resetToken.value = token;
    step.value = "reset";
    return;
  }
  step.value = state.value.setup_required ? "setup" : "login";
});

function clearMessages() {
  error.value = null;
  notice.value = null;
  noticeKind.value = "success";
}

/** The code field is already on screen when the status says a code is part of the sign-in, and
 * it is not shown at all in a browser that is remembered. */
const codeVisible = computed(
  () => !state.value.device_trusted && (state.value.totp_enabled || Boolean(state.value.totp_hint)),
);

function go(target: Step) {
  clearMessages();
  step.value = target;
}

async function submitLogin() {
  clearMessages();
  busy.value = true;
  try {
    const result = await login(email.value, password.value, code.value, remember.value);
    if (result.error) {
      error.value = result.error;
      return;
    }
    if (result.notice) {
      // A step of the sign-in, not a failure: keep the password and move the focus to the code.
      notice.value = result.notice;
      noticeKind.value = "info";
      await nextTick();
      document.querySelector<HTMLInputElement>(".auth input[inputmode='numeric']")?.focus();
      return;
    }
    password.value = "";
    code.value = "";
    await navigateTo("/");
  } finally {
    busy.value = false;
  }
}

async function submitPasskey() {
  clearMessages();
  if (!email.value.trim()) {
    error.value = t("auth.passkeyEmailFirst");
    return;
  }
  passkeyBusy.value = true;
  try {
    const message = await passkeySignIn(email.value);
    if (message) {
      error.value = message;
      return;
    }
    password.value = "";
    code.value = "";
    await navigateTo("/");
  } finally {
    passkeyBusy.value = false;
  }
}

async function submitSetup() {
  clearMessages();
  if (password.value !== confirm.value) {
    error.value = t("auth.passwordsMismatch");
    return;
  }
  busy.value = true;
  try {
    const result = await setup(email.value, password.value, withTotp.value);
    if (result.error) {
      error.value = result.error;
      return;
    }
    password.value = "";
    confirm.value = "";
    if (result.totp) {
      enrollment.value = result.totp;
      step.value = "totp";
      return;
    }
    state.value.authenticated = true;
    await navigateTo("/");
  } finally {
    busy.value = false;
  }
}

async function submitRecover() {
  clearMessages();
  busy.value = true;
  try {
    const message = await recover(email.value);
    if (message) {
      error.value = message;
      return;
    }
    notice.value = t("auth.recoverSent");
    step.value = "login";
  } finally {
    busy.value = false;
  }
}

async function submitReset() {
  clearMessages();
  if (password.value !== confirm.value) {
    error.value = t("auth.passwordsMismatch");
    return;
  }
  busy.value = true;
  try {
    const message = await reset(resetToken.value, password.value);
    if (message) {
      error.value = message;
      return;
    }
    password.value = "";
    confirm.value = "";
    resetToken.value = "";
    history.replaceState(null, "", window.location.pathname);
    notice.value = t("auth.passwordChanged");
    step.value = "login";
  } finally {
    busy.value = false;
  }
}

async function finishTotp() {
  enrollment.value = null;
  state.value.authenticated = true;
  await refresh();
  await navigateTo("/");
}

async function copySecret() {
  if (enrollment.value) {
    await navigator.clipboard?.writeText(enrollment.value.secret).catch(() => {});
  }
}
</script>

<template>
  <div class="auth">
    <section class="card">
      <header class="brand">
        <GuaitaLogo class="logo" />
        <div>
          <p class="muted small">
            <template v-if="step === 'setup'">{{ $t("auth.taglineSetup") }}</template>
            <template v-else-if="step === 'totp'">{{ $t("auth.taglineTotp") }}</template>
            <template v-else-if="step === 'recover'">{{ $t("auth.taglineRecover") }}</template>
            <template v-else-if="step === 'reset'">{{ $t("auth.taglineReset") }}</template>
            <template v-else>{{ $t("auth.taglineLogin") }}</template>
          </p>
        </div>
      </header>

      <form v-if="step === 'login'" class="form" @submit.prevent="submitLogin">
        <SFormItem :label="$t('auth.email')">
          <SInput v-model="email" type="email" placeholder="you@example.com" autocomplete="username" />
        </SFormItem>
        <SFormItem :label="$t('auth.password')">
          <SInput
            v-model="password"
            type="password"
            placeholder="••••••••"
            autocomplete="current-password"
          />
        </SFormItem>
        <SFormItem v-if="codeVisible" :label="$t('auth.totpCode')">
          <SInput v-model="code" placeholder="123456" inputmode="numeric" autocomplete="one-time-code" />
        </SFormItem>
        <template v-if="codeVisible">
          <SCheckbox v-model="remember" :label="$t('auth.rememberDevice')" />
          <p class="muted small">{{ $t("auth.rememberHint") }}</p>
        </template>
        <p v-else-if="state.device_trusted" class="muted small">{{ $t("auth.deviceTrusted") }}</p>
        <SAlert v-if="error" variant="error">{{ error }}</SAlert>
        <SAlert v-if="notice" :variant="noticeKind">{{ notice }}</SAlert>
        <SButton :label="$t('auth.signIn')" variant="primary" native-type="submit" :loading="busy" />
        <button type="button" class="link" @click="go('recover')">{{ $t("auth.forgot") }}</button>
        <template v-if="passkeySupported">
          <div class="divider"><span>{{ $t("auth.or") }}</span></div>
          <SButton
            :label="$t('auth.passkeySignIn')"
            icon="mdi-fingerprint"
            :loading="passkeyBusy"
            @click="submitPasskey"
          />
          <p class="muted small">{{ $t("auth.passkeyHint") }}</p>
        </template>
      </form>

      <form v-else-if="step === 'setup'" class="form" @submit.prevent="submitSetup">
        <SFormItem :label="$t('auth.emailRecovery')">
          <SInput v-model="email" type="email" placeholder="you@example.com" />
        </SFormItem>
        <SFormItem :label="$t('auth.passwordMin')">
          <SInput v-model="password" type="password" />
        </SFormItem>
        <SFormItem :label="$t('auth.repeatPassword')">
          <SInput v-model="confirm" type="password" />
        </SFormItem>
        <SFormItem :label="$t('auth.requireTotp')">
          <SSwitch v-model="withTotp" />
        </SFormItem>
        <p class="muted small">{{ $t("auth.totpSetupHint") }}</p>
        <SAlert v-if="error" variant="error">{{ error }}</SAlert>
        <SButton :label="$t('auth.createAccount')" variant="primary" native-type="submit" :loading="busy" />
      </form>

      <form v-else-if="step === 'recover'" class="form" @submit.prevent="submitRecover">
        <SFormItem :label="$t('auth.accountEmail')">
          <SInput v-model="email" type="email" placeholder="you@example.com" />
        </SFormItem>
        <SAlert v-if="error" variant="error">{{ error }}</SAlert>
        <SButton :label="$t('auth.sendLink')" variant="primary" native-type="submit" :loading="busy" />
        <button type="button" class="link" @click="go('login')">{{ $t("auth.backToSignIn") }}</button>
      </form>

      <form v-else-if="step === 'reset'" class="form" @submit.prevent="submitReset">
        <SFormItem :label="$t('auth.newPasswordMin')">
          <SInput v-model="password" type="password" />
        </SFormItem>
        <SFormItem :label="$t('auth.repeatPassword')">
          <SInput v-model="confirm" type="password" />
        </SFormItem>
        <SAlert v-if="error" variant="error">{{ error }}</SAlert>
        <SButton :label="$t('auth.changePassword')" variant="primary" native-type="submit" :loading="busy" />
      </form>

      <div v-else class="form">
        <SAlert variant="success">
          {{ $t("auth.accountCreated") }}
        </SAlert>
        <div v-if="enrollment" class="qr-wrap">
          <QrCode :value="enrollment.url" :label="$t('auth.qrAlt')" />
        </div>
        <p class="muted small qr-help">{{ $t("auth.scanQr") }}</p>
        <SFormItem :label="$t('auth.secret')">
          <SInput :model-value="enrollment?.secret ?? ''" readonly />
        </SFormItem>
        <SButton size="sm" :label="$t('auth.copySecret')" @click="copySecret" />
        <SFormItem :label="$t('auth.otpauthUrl')">
          <SInput :model-value="enrollment?.url ?? ''" readonly />
        </SFormItem>
        <SButton :label="$t('auth.saved')" variant="primary" @click="finishTotp" />
      </div>
    </section>
  </div>
</template>

<style scoped>
.auth {
  min-height: 100vh;
  display: grid;
  place-items: center;
  padding: 24px;
  /* Transparent on purpose: the ambient layer behind it already paints the background. */
  background: transparent;
}
.card {
  width: min(420px, 100%);
  background: var(--s-bg-surface);
  border: 1px solid var(--s-border);
  border-radius: 10px;
  padding: 22px;
  box-shadow: 0 10px 40px rgb(0 0 0 / 25%);
}
.brand { display: flex; align-items: center; gap: 14px; margin-bottom: 18px; }
.logo {
  display: block;
  height: 46px;
  width: auto;
  max-width: 180px;
  flex: 0 0 auto;
}
h1 { margin: 0 0 2px; font-size: 18px; }
.form { display: grid; gap: 12px; }
.small { font-size: 12px; }
.muted { color: var(--s-text-secondary); }
.qr-help { text-align: center; margin: 0 0 12px; }
.link {
  justify-self: start;
  background: none;
  border: 0;
  padding: 0;
  color: var(--s-accent);
  font-size: 12px;
  cursor: pointer;
}
.link:hover { text-decoration: underline; }
.divider {
  display: flex;
  align-items: center;
  gap: 10px;
  color: var(--s-text-secondary);
  font-size: 12px;
}
.divider::before,
.divider::after {
  content: "";
  flex: 1;
  height: 1px;
  background: var(--s-border);
}
</style>
