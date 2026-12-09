import type { Clock } from "./clock.js";
import type { FollowResult } from "./follow.js";
import {
  type FollowRequest,
  type InvalidMessage,
  helloMessage,
  parseHostMessage,
  resultMessage,
} from "./protocol.js";

/** The native messaging host bwv registers (contract component 5). */
export const HOST_NAME = "io.github.notapipeline.bwv";
export const INITIAL_BACKOFF_MS = 1_000;
export const MAX_BACKOFF_MS = 60_000;
const BACKOFF_FACTOR = 2;
const MS_PER_SECOND = 1_000;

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

export interface HostConnectionOptions {
  readonly runtime: NativeRuntime;
  readonly clock: Clock;
  readonly version: string;
  readonly follow: (url: URL) => Promise<FollowResult>;
  readonly log: Logger;
}

function describe(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

/** Chromium explains a closed port in runtime.lastError, Firefox in port.error. */
function disconnectReason(runtime: NativeRuntime, port: NativePort): string {
  return runtime.lastError?.message ?? port.error?.message ?? "no reason given";
}

/**
 * HostConnection keeps a native-messaging port to bwv's host open, answers
 * its follow requests, and reconnects with capped exponential backoff. The
 * open port is also what keeps a Chromium service worker alive.
 */
export class HostConnection {
  readonly #options: HostConnectionOptions;
  #port: NativePort | undefined;
  #cancelRetry: (() => void) | undefined;
  #backoff = INITIAL_BACKOFF_MS;
  #connectedAt = 0;

  public constructor(options: HostConnectionOptions) {
    this.#options = options;
  }

  /** start connects now unless already connected; a pending reconnect is brought forward. */
  public start(): void {
    if (this.#port !== undefined) {
      return;
    }
    this.#cancelRetry?.();
    this.#cancelRetry = undefined;
    this.#connect();
  }

  #connect(): void {
    const { runtime, clock, version } = this.#options;
    let port: NativePort;
    try {
      port = runtime.connectNative(HOST_NAME);
    } catch (error: unknown) {
      this.#retry(describe(error));
      return;
    }
    this.#port = port;
    this.#connectedAt = clock.now();
    port.onMessage.addListener((message) => {
      this.#receive(port, message);
    });
    port.onDisconnect.addListener(() => {
      this.#disconnected(port);
    });
    port.postMessage(helloMessage(version));
  }

  #disconnected(port: NativePort): void {
    if (port !== this.#port) {
      return;
    }
    this.#port = undefined;
    const { runtime, clock } = this.#options;
    if (clock.now() - this.#connectedAt >= MAX_BACKOFF_MS) {
      this.#backoff = INITIAL_BACKOFF_MS;
    }
    this.#retry(disconnectReason(runtime, port));
  }

  #retry(reason: string): void {
    const delay = this.#backoff;
    this.#backoff = Math.min(delay * BACKOFF_FACTOR, MAX_BACKOFF_MS);
    this.#options.log.warn(
      `native host disconnected (${reason}); reconnecting in ${String(delay / MS_PER_SECOND)} s`,
    );
    this.#cancelRetry = this.#options.clock.schedule(() => {
      this.#cancelRetry = undefined;
      this.#connect();
    }, delay);
  }

  #receive(port: NativePort, message: unknown): void {
    const parsed = parseHostMessage(message);
    switch (parsed.kind) {
      case "follow":
        this.#serve(port, parsed).catch((error: unknown) => {
          this.#options.log.warn(`follow ${parsed.id} failed: ${describe(error)}`);
        });
        break;
      case "invalid":
        this.#refuse(port, parsed);
        break;
    }
  }

  /** refuse answers an invalid follow request not ok, so the host need not wait it out. */
  #refuse(port: NativePort, message: InvalidMessage): void {
    if (message.id === undefined) {
      this.#options.log.warn(`ignored message from host: ${message.reason}`);
      return;
    }
    this.#post(port, message.id, {
      ok: false,
      detail: `invalid follow message: ${message.reason}`,
    });
  }

  async #serve(port: NativePort, request: FollowRequest): Promise<void> {
    this.#post(port, request.id, await this.#options.follow(request.url));
  }

  /** post answers on the port the request came from; if that host has gone, so has its caller. */
  #post(port: NativePort, id: string, result: FollowResult): void {
    try {
      port.postMessage(resultMessage(id, result));
    } catch (error: unknown) {
      this.#options.log.warn(`could not post result ${id}: ${describe(error)}`);
    }
  }
}
