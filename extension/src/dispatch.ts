import type { FollowResult } from "./follow.js";
import { type Logger, type NativePort, describe } from "./native.js";
import { type InvalidMessage, parseHostMessage, resultMessage } from "./protocol.js";

/** What answering the host needs: a way to follow a URL, and somewhere to log. */
export interface Responder {
  readonly follow: (url: URL) => Promise<FollowResult>;
  readonly log: Logger;
}

type Reply = (id: string, result: FollowResult) => void;

/** replier answers on the port the request came from; if that host has gone, so has its caller. */
function replier(port: NativePort, log: Logger): Reply {
  return (id, result) => {
    try {
      port.postMessage(resultMessage(id, result));
    } catch (error: unknown) {
      log.warn(`could not post result ${id}: ${describe(error)}`);
    }
  };
}

/** refuse answers an invalid follow request not ok, so the host need not wait it out. */
function refuse(message: InvalidMessage, reply: Reply, log: Logger): void {
  if (message.id === undefined) {
    log.warn(`ignored message from host: ${message.reason}`);
    return;
  }
  reply(message.id, { ok: false, detail: `invalid follow message: ${message.reason}` });
}

/** dispatch answers one message from the host on the port it arrived on. */
export function dispatch(port: NativePort, message: unknown, responder: Responder): void {
  const parsed = parseHostMessage(message);
  const { follow, log } = responder;
  const reply = replier(port, log);
  switch (parsed.kind) {
    case "follow":
      follow(parsed.url)
        .then((result) => {
          reply(parsed.id, result);
        })
        .catch((error: unknown) => {
          log.warn(`follow ${parsed.id} failed: ${describe(error)}`);
        });
      break;
    case "invalid":
      refuse(parsed, reply, log);
      break;
  }
}
