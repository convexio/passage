// Background service worker (pure JS, zero WASM/JIT for Trivalent compatibility).
// Reads trusted `sender.origin` and `sender.tab.url` from the browser process — never trusts
// page-supplied origin strings — and relays WebAuthn ceremonies to `passage-nmh`.

const NATIVE_HOST = "de.convexio.passage";

function originFromUrl(rawUrl) {
  if (!rawUrl) return undefined;
  try {
    return new URL(rawUrl).origin;
  } catch {
    return undefined;
  }
}

function sendNative(payload) {
  return new Promise((resolve) => {
    chrome.runtime.sendNativeMessage(NATIVE_HOST, payload, (response) => {
      if (chrome.runtime.lastError) {
        resolve({
          ok: false,
          error: {
            name: "AgentUnavailable",
            message: chrome.runtime.lastError.message || "Native messaging host unavailable",
          },
        });
        return;
      }
      resolve(
        response || {
          ok: false,
          error: { name: "AgentUnavailable", message: "Empty response from passage-nmh" },
        },
      );
    });
  });
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (!msg || typeof msg.cmd !== "string") {
    return false;
  }

  if (msg.cmd === "ping") {
    sendNative({ cmd: "ping" }).then(sendResponse);
    return true;
  }

  if (msg.cmd === "getClientCapabilities") {
    sendNative({ cmd: "getClientCapabilities" }).then(sendResponse);
    return true;
  }

  const origin = sender.origin || originFromUrl(sender.url);
  if (!origin) {
    sendResponse({
      ok: false,
      error: { name: "SecurityError", message: "Cannot determine trusted sender origin" },
    });
    return false;
  }

  const topOrigin = originFromUrl(sender.tab && sender.tab.url);
  const payload = { ...msg, origin };
  if (topOrigin && topOrigin !== origin) {
    payload.topOrigin = topOrigin;
  }

  sendNative(payload).then(sendResponse);
  return true;
});
