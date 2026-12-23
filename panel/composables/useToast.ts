/**
 * Small notices that appear on top of everything and go away on their own.
 *
 * `showToast(message, "warning", 0, true)` is the sticky shape: it stays until the operator closes
 * it, which is what a message that asks them to do something (an update, a reboot) needs.
 */
export interface Toast {
  id: number;
  message: string;
  type: "success" | "error" | "warning" | "info";
  persistent?: boolean;
  /** Optional callback invoked when the toast is clicked. */
  onClick?: (id: number) => void;
}

const toasts = ref<Toast[]>([]);
let nextId = 0;

export function useToast() {
  function showToast(
    message: string,
    type: Toast["type"] = "info",
    duration = 3000,
    persistent = false,
    onClick?: (id: number) => void,
  ) {
    const id = nextId++;
    toasts.value.push({ id, message, type, persistent, onClick });
    if (!persistent && duration > 0) {
      setTimeout(() => {
        toasts.value = toasts.value.filter((toast) => toast.id !== id);
      }, duration);
    }
    return id;
  }

  function removeToast(id: number) {
    toasts.value = toasts.value.filter((toast) => toast.id !== id);
  }

  return { toasts, showToast, removeToast };
}
