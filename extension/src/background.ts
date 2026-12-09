// The extension's entry point: the Chromium service worker and the Firefox
// background script are this one module.

import { systemClock } from "./clock.js";
import { HostConnection } from "./connection.js";
import { type FollowResult, follow } from "./follow.js";
import type { Fetcher } from "./session.js";

// fetch must be called with the global as its receiver, so it is wrapped rather than passed.
const fetchWithProfile: Fetcher = async (url, init) => await fetch(url, init);
const followWithProfile = async (url: URL): Promise<FollowResult> =>
  await follow(url, fetchWithProfile, systemClock);

const connection = new HostConnection({
  runtime: chrome.runtime,
  clock: systemClock,
  version: chrome.runtime.getManifest().version,
  follow: followWithProfile,
  log: console,
});

chrome.runtime.onStartup.addListener(() => {
  connection.start();
});
chrome.runtime.onInstalled.addListener(() => {
  connection.start();
});
connection.start();
