import { Backoff } from "./backoff.js";
import type { Clock } from "./clock.js";
import { type Responder, dispatch } from "./dispatch.js";
import { type NativePort, type NativeRuntime, describe, disconnectReason } from "./native.js";
import { helloMessage } from "./protocol.js";

/** The native messaging host bwv registers (contract component 5). */
export const HOST_NAME = "io.github.notapipeline.bwv";
const MS_PER_SECOND = 1_000;

export interface HostConnectionOptions extends Responder {
  readonly runtime: NativeRuntime;
  readonly clock: Clock;
  readonly version: string;
}

/**
 * HostConnection keeps a native-messaging port to bwv's host open, answers
 * its follow requests, and reconnects with capped exponential backoff. The
 * open port is also what keeps a Chromium service worker alive.
 */
export class HostConnection {
  readonly #options: HostConnectionOptions;
  readonly #backoff = new Backoff();
  #port: NativePort | undefined;
  #cancelRetry: (() => void) | undefined;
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
    this.#connectedAt = clock.now();
    let port: NativePort;
    try {
      port = runtime.connectNative(HOST_NAME);
    } catch (error: unknown) {
      this.#retry(describe(error));
      return;
    }
    this.#port = port;
    port.onMessage.addListener((message) => {
      dispatch(port, message, this.#options);
    });
    port.onDisconnect.addListener(() => {
      this.#disconnected(port);
    });
    port.postMessage(helloMessage(version));
  }

  #disconnected(port: NativePort): void {
    if (port === this.#port) {
      this.#port = undefined;
      this.#retry(disconnectReason(this.#options.runtime, port));
    }
  }

  #retry(reason: string): void {
    const { clock, log } = this.#options;
    const delay = this.#backoff.next(clock.now() - this.#connectedAt);
    log.warn(
      `native host disconnected (${reason}); reconnecting in ${String(delay / MS_PER_SECOND)} s`,
    );
    this.#cancelRetry = clock.schedule(() => {
      this.#cancelRetry = undefined;
      this.#connect();
    }, delay);
  }
}
