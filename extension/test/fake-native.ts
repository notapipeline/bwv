import type { NativePort, NativeRuntime } from "../src/native.js";

type Listener<T extends unknown[]> = (...args: T) => void;

export class FakePort implements NativePort {
  public readonly posted: unknown[] = [];
  public error: { readonly message: string } | null = null;

  public readonly onMessage = {
    addListener: (callback: Listener<[unknown]>): void => {
      this.#onMessage.push(callback);
    },
  };

  public readonly onDisconnect = {
    addListener: (callback: Listener<[]>): void => {
      this.#onDisconnect.push(callback);
    },
  };

  readonly #onMessage: Listener<[unknown]>[] = [];
  readonly #onDisconnect: Listener<[]>[] = [];

  public postMessage(message: unknown): void {
    this.posted.push(message);
  }

  public receive(message: unknown): void {
    this.#onMessage.forEach((listener) => {
      listener(message);
    });
  }

  public drop(): void {
    this.#onDisconnect.forEach((listener) => {
      listener();
    });
  }
}

export class FakeRuntime implements NativeRuntime {
  public readonly ports: FakePort[] = [];
  public readonly names: string[] = [];
  public lastError: { readonly message?: string } | undefined = undefined;
  public isRefusing = false;

  public connectNative(application: string): FakePort {
    this.names.push(application);
    if (this.isRefusing) {
      throw new Error("nativeMessaging permission missing");
    }
    const port = new FakePort();
    this.ports.push(port);
    return port;
  }

  public latest(): FakePort {
    const port = this.ports[this.ports.length - 1];
    if (port === undefined) {
      throw new Error("no port connected");
    }
    return port;
  }
}
