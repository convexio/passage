// Isolated-world content script bridging page `MAIN` world <-> background service worker.
(() => {
  const REQ_EVENT = "__passage_webauthn_req__";
  const RESP_EVENT = "__passage_webauthn_resp__";

  window.addEventListener(REQ_EVENT, (ev) => {
    const detail = ev.detail;
    if (!detail || !detail.requestId || !detail.payload) {
      return;
    }
    chrome.runtime.sendMessage(detail.payload, (response) => {
      const err = chrome.runtime.lastError;
      const body = err
        ? { ok: false, error: { name: "AgentUnavailable", message: err.message } }
        : response;
      window.dispatchEvent(
        new CustomEvent(RESP_EVENT, {
          detail: { requestId: detail.requestId, response: body },
        }),
      );
    });
  });
})();
