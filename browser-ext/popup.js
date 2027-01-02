chrome.runtime.sendMessage({ cmd: "ping" }, (resp) => {
  const el = document.getElementById("status");
  if (resp && resp.ok && resp.data) {
    el.className = "ok";
    el.textContent = `Connected (v${resp.data.version}) — ${resp.data.passkeys} passkey(s) indexed.`;
  } else {
    el.className = "err";
    const msg = (resp && resp.error && resp.error.message) || "Start `passage agent`.";
    el.textContent = `Agent offline: ${msg}`;
  }
});
