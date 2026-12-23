<script setup lang="ts">
// SPDX-License-Identifier: GPL-3.0-only
/**
 * The repository, in a card: what it is, how it is doing and the two links that matter.
 *
 * The numbers come from `api.github.com` asked **from the browser**, so the core never talks to
 * anybody for a decoration and nothing is proxied through the host. Unauthenticated GitHub allows
 * 60 requests an hour per address, which a person on an About tab will not reach; the answer is
 * kept in `sessionStorage` for ten minutes anyway. When GitHub cannot be reached — an installation
 * with no way out, or the browser offline — the card falls back to the links, which still work
 * wherever the operator has a network.
 */
const { t, locale } = useI18n();

const REPO_URL = "https://github.com/Jo3l/guaita";
const API_URL = "https://api.github.com/repos/Jo3l/guaita";
const CACHE_KEY = "guaita-repo-card";
const CACHE_MS = 10 * 60_000;

type Repo = {
  full_name: string;
  description: string | null;
  stargazers_count: number;
  forks_count: number;
  open_issues_count: number;
  language: string | null;
  license: { spdx_id: string | null } | null;
  pushed_at: string;
};

const repo = ref<Repo | null>(null);
const failed = ref(false);
const loading = ref(true);

function cached(): Repo | null {
  try {
    const raw = window.sessionStorage.getItem(CACHE_KEY);
    if (!raw) return null;
    const entry = JSON.parse(raw) as { at: number; repo: Repo };
    if (Date.now() - entry.at > CACHE_MS) return null;
    return entry.repo;
  } catch {
    return null;
  }
}

async function load() {
  const hit = cached();
  if (hit) {
    repo.value = hit;
    loading.value = false;
    return;
  }
  try {
    const res = await fetch(API_URL, { headers: { Accept: "application/vnd.github+json" } });
    if (!res.ok) throw new Error(String(res.status));
    const data = (await res.json()) as Repo;
    repo.value = data;
    window.sessionStorage.setItem(CACHE_KEY, JSON.stringify({ at: Date.now(), repo: data }));
  } catch {
    failed.value = true;
  } finally {
    loading.value = false;
  }
}

onMounted(load);

/** `1234` reads worse than `1.2k` in a stat row. */
function formatNum(value: number | undefined): string {
  if (!value) return "0";
  if (value >= 1000) return `${(value / 1000).toFixed(1).replace(/\.0$/, "")}k`;
  return String(value);
}

const LANGUAGE_COLORS: Record<string, string> = {
  Rust: "#dea584",
  TypeScript: "#3178c6",
  JavaScript: "#f1e05a",
  Vue: "#41b883",
  SCSS: "#c6538c",
  Shell: "#89e051",
  Dockerfile: "#384d54",
};

function langColor(language: string): string {
  return LANGUAGE_COLORS[language] ?? "var(--s-text-muted)";
}

/** "hace 2 días", in the panel's language, without a catalogue entry per unit. */
const updated = computed(() => {
  const stamp = repo.value?.pushed_at;
  if (!stamp) return "";
  const minutes = Math.max(0, Math.round((Date.now() - new Date(stamp).getTime()) / 60_000));
  const format = new Intl.RelativeTimeFormat(locale.value, { numeric: "auto" });
  if (minutes < 60) return format.format(-minutes, "minute");
  const hours = Math.round(minutes / 60);
  if (hours < 24) return format.format(-hours, "hour");
  const days = Math.round(hours / 24);
  if (days < 30) return format.format(-days, "day");
  return format.format(-Math.round(days / 30), "month");
});
</script>

<template>
  <div class="repo-card">
    <header class="repo-head">
      <span class="mdi mdi-github repo-mark" aria-hidden="true" />
      <a class="repo-name" :href="REPO_URL" target="_blank" rel="noopener noreferrer">
        {{ repo?.full_name ?? "Jo3l/guaita" }}
      </a>
      <span class="repo-tag">public</span>
    </header>

    <p v-if="repo?.description" class="repo-desc">{{ repo.description }}</p>
    <p v-else-if="failed" class="repo-desc muted">{{ t("settings.aboutRepoOffline") }}</p>
    <p v-else-if="loading" class="repo-desc muted">{{ t("settings.aboutRepoLoading") }}</p>
    <p v-else class="repo-desc muted">{{ t("settings.aboutRepoDescription") }}</p>

    <div v-if="repo" class="repo-stats">
      <span class="repo-stat" :title="t('settings.aboutStars')">
        <span class="mdi mdi-star" aria-hidden="true" />{{ formatNum(repo.stargazers_count) }}
        <span class="sr-only">{{ t("settings.aboutStars") }}</span>
      </span>
      <span class="repo-stat" :title="t('settings.aboutForks')">
        <span class="mdi mdi-source-fork" aria-hidden="true" />{{ formatNum(repo.forks_count) }}
        <span class="sr-only">{{ t("settings.aboutForks") }}</span>
      </span>
      <span class="repo-stat" :title="t('settings.aboutIssues')">
        <span class="mdi mdi-alert-circle-outline" aria-hidden="true" />{{
          formatNum(repo.open_issues_count)
        }}
        <span class="sr-only">{{ t("settings.aboutIssues") }}</span>
      </span>
    </div>

    <div class="repo-meta">
      <span v-if="repo?.language" class="repo-meta-item">
        <span class="repo-dot" :style="{ background: langColor(repo.language) }" aria-hidden="true" />{{
          repo.language
        }}
      </span>
      <span v-if="repo?.license?.spdx_id" class="repo-meta-item">
        <span class="mdi mdi-scale-balance" aria-hidden="true" />{{ repo.license.spdx_id }}
      </span>
      <span v-if="updated" class="repo-meta-item">
        <span class="mdi mdi-clock-outline" aria-hidden="true" />{{ t("settings.aboutUpdated", { when: updated }) }}
      </span>
    </div>

    <footer class="repo-actions">
      <a class="repo-link" :href="REPO_URL" target="_blank" rel="noopener noreferrer">
        {{ t("settings.aboutView") }}
        <span class="mdi mdi-open-in-new" aria-hidden="true" />
      </a>
      <a class="repo-star" :href="`${REPO_URL}`" target="_blank" rel="noopener noreferrer">
        <span class="mdi mdi-star-outline" aria-hidden="true" />
        {{ t("settings.aboutStar") }}
      </a>
    </footer>
  </div>
</template>

<style scoped>
.repo-card {
  display: flex;
  flex-direction: column;
  gap: 10px;
  min-width: 0;
  padding: 14px 16px;
  border: 1px solid var(--s-border);
  border-radius: 12px;
  background: var(--s-bg-surface);
}

.repo-head {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
}

.repo-mark {
  font-size: 18px;
  color: var(--s-text-secondary);
}

.repo-name {
  font-family: var(--s-font-display, inherit);
  font-size: 15px;
  font-weight: 650;
  color: var(--s-text);
  text-decoration: none;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.repo-name:hover {
  color: var(--s-accent);
  text-decoration: underline;
}

.repo-tag {
  font-size: 10px;
  font-weight: 700;
  letter-spacing: 0.06em;
  text-transform: uppercase;
  padding: 1px 6px;
  border: 1px solid var(--s-border);
  border-radius: 4px;
  color: var(--s-text-muted);
}

.repo-desc {
  margin: 0;
  font-size: 12.5px;
  line-height: 1.45;
  color: var(--s-text-secondary);
}

.repo-stats {
  display: flex;
  gap: 14px;
  font-size: 12.5px;
  color: var(--s-text-secondary);
}

.repo-stat {
  display: inline-flex;
  align-items: center;
  gap: 4px;
}

.repo-stat .mdi {
  font-size: 14px;
  color: var(--s-text-muted);
}

.repo-meta {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 12px;
  font-size: 11.5px;
  color: var(--s-text-muted);
}

.repo-meta-item {
  display: inline-flex;
  align-items: center;
  gap: 4px;
}

.repo-dot {
  width: 9px;
  height: 9px;
  border-radius: 50%;
}

.repo-actions {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  margin-top: auto;
  padding-top: 10px;
  border-top: 1px solid var(--s-border);
}

.repo-link {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  font-size: 12.5px;
  color: var(--s-text);
  text-decoration: none;
  padding: 5px 10px;
  border: 1px solid var(--s-border);
  border-radius: 7px;
}

.repo-link:hover {
  border-color: var(--s-accent);
  color: var(--s-accent);
}

.repo-star {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  margin-left: auto;
  font-size: 12.5px;
  font-weight: 600;
  text-decoration: none;
  padding: 5px 11px;
  border-radius: 7px;
  border: 1px solid var(--s-accent);
  color: var(--s-accent);
}

.repo-star:hover {
  background: color-mix(in srgb, var(--s-accent) 14%, transparent);
}

.sr-only {
  position: absolute;
  width: 1px;
  height: 1px;
  overflow: hidden;
  clip-path: inset(50%);
  white-space: nowrap;
}
</style>
