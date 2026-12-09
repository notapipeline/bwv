// Ambient types for exactly the WebExtension APIs this extension uses, written
// here instead of taking a dependency on @types/chrome. Firefox provides the
// same chrome.runtime members for MV3 extensions.

declare namespace chrome.runtime {
  interface LastError {
    readonly message?: string;
  }

  interface Event<Listener> {
    readonly addListener: (callback: Listener) => void;
  }

  interface Port {
    readonly name: string;
    /** Firefox only: why the port closed. */
    readonly error?: LastError | null;
    readonly onMessage: Event<(message: unknown, port: Port) => void>;
    readonly onDisconnect: Event<(port: Port) => void>;
    readonly postMessage: (message: unknown) => void;
    readonly disconnect: () => void;
  }

  interface Manifest {
    readonly version: string;
  }

  /** Set while a callback for a failed call runs, Chromium's onDisconnect included. */
  const lastError: LastError | undefined;
  const onStartup: Event<() => void>;
  const onInstalled: Event<(details: unknown) => void>;

  function connectNative(application: string): Port;
  function getManifest(): Manifest;
}
