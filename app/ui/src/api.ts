import type { DaemonRequest, DaemonResponse, TauriEvent } from "./types";

const tauri = window.__TAURI__;

export const invoke = tauri.core.invoke as <T = unknown>(
  cmd: string,
  args?: Record<string, unknown>,
) => Promise<T>;

export const listen = tauri.event.listen as <T = unknown>(
  event: string,
  handler: (ev: TauriEvent<T>) => void,
) => Promise<() => void>;

export async function call<T = unknown>(request: DaemonRequest): Promise<T> {
  const r = await invoke<DaemonResponse<T>>("gmgo", { request });
  if (r.status === "error") {
    const e = Object.assign(new Error(r.message), { code: r.code });
    throw e;
  }
  return r.result;
}
