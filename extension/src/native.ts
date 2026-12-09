// The parts of the WebExtension runtime the host connection uses, as
// interfaces both chrome.runtime and the tests' fakes satisfy.

interface ErrorDetail {
  readonly message?: string;
}

interface Event<Listener> {
  readonly addListener: (callback: Listener) => void;
}

/** The runtime.Port members used here; Chromium and Firefox both provide them. */
export interface NativePort {
  /** Firefox reports why a port closed here; Chromium uses runtime.lastError. */
  readonly error?: ErrorDetail | null;
  readonly onMessage: Event<(message: unknown) => void>;
  readonly onDisconnect: Event<() => void>;
  readonly postMessage: (message: unknown) => void;
}

/** The runtime members used here. */
export interface NativeRuntime {
  readonly lastError?: ErrorDetail | undefined;
  readonly connectNative: (application: string) => NativePort;
}

export interface Logger {
  readonly info: (message: string) => void;
  readonly warn: (message: string) => void;
}

/** Chromium explains a closed port in runtime.lastError, Firefox in port.error. */
export function disconnectReason(runtime: NativeRuntime, port: NativePort): string {
  return runtime.lastError?.message ?? port.error?.message ?? "no reason given";
}

export function describe(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}
