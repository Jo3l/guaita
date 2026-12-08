import { APP_VERSION } from "~/utils/constants";

/** What the core answers on `/api/system/update`; it only reports, it never updates anything. */
export type UpdateStatus = {
  current: string;
  image: string;
  latest: string | null;
  error: string | null;
  checked_s: number | null;
  notes_url: string;
};

/**
 * Once per session: is the registry publishing a newer image than this build?
 *
 * The answer comes from the core, which asks the registry the image actually comes from — `main`
 * can carry a version whose image is still building, and a pinned older tag is a decision, not a
 * mistake. The notice is a sticky warning on purpose: it asks for something on the host, so it
 * stays until it is read.
 */
/** The release this browser has already been told about. */
const SEEN_KEY = "guaita-update-seen";

export function useVersionCheck() {
  const { showToast } = useToast();
  const { t } = useI18n();
  const asked = useState("version-checked", () => false);
  const fresh = ref<UpdateStatus | null>(null);

  onMounted(async () => {
    if (asked.value) return;
    asked.value = true;
    try {
      const status = await apiJson<UpdateStatus>("/admin/api/system/update");
      fresh.value = status;
      if (!status.latest) return;
      // Once per release and browser: a sticky notice that returns on every reload is noise, and
      // the next version brings it back on its own.
      if (window.localStorage.getItem(SEEN_KEY) === status.latest) return;
      window.localStorage.setItem(SEEN_KEY, status.latest);
      showToast(
        t("app.updateAvailable", { latest: status.latest, current: status.current }) +
          "\n" +
          t("app.updateInstructions", { image: status.image }),
        "warning",
        0,
        true,
      );
    } catch {
      // The panel works without knowing about the next release.
    }
  });

  return { status: fresh };
}
