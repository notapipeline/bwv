// The native-messaging messages between this extension and bwv's host
// (contract component 5). Everything from the host is unknown until checked.

import type { FollowResult } from "./follow.js";

/** A follow request from the host that passed validation. */
export interface FollowRequest {
  readonly kind: "follow";
  readonly id: string;
  readonly url: URL;
}

/** A host message that did not; id is set when a follow request can still be answered. */
export interface InvalidMessage {
  readonly kind: "invalid";
  readonly id: string | undefined;
  readonly reason: string;
}

export type HostMessage = FollowRequest | InvalidMessage;

export interface HelloMessage {
  readonly type: "hello";
  readonly version: string;
}

export interface ResultMessage {
  readonly type: "result";
  readonly id: string;
  readonly ok: boolean;
  readonly detail: string;
}

type Fields = Readonly<Record<string, unknown>>;

function isFields(value: unknown): value is Fields {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isHttpUrl(value: unknown): value is string {
  if (typeof value !== "string" || !URL.canParse(value)) {
    return false;
  }
  const { protocol } = new URL(value);
  return protocol === "http:" || protocol === "https:";
}

const invalid = (reason: string, id?: string): InvalidMessage => ({ kind: "invalid", id, reason });

/** parseHostMessage validates one message from the host. */
export function parseHostMessage(message: unknown): HostMessage {
  if (!isFields(message)) {
    return invalid("message is not an object");
  }
  if (message["type"] !== "follow") {
    return invalid("unknown message type");
  }
  const { id, url } = message;
  if (typeof id !== "string" || id === "") {
    return invalid("id is not a non-empty string");
  }
  if (!isHttpUrl(url)) {
    return invalid("url is not an absolute http(s) URL", id);
  }
  return { kind: "follow", id, url: new URL(url) };
}

export function helloMessage(version: string): HelloMessage {
  return { type: "hello", version };
}

export function resultMessage(id: string, result: FollowResult): ResultMessage {
  return { type: "result", id, ok: result.ok, detail: result.detail };
}
