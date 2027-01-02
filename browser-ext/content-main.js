// MAIN-world WebAuthn shim (pure JS, zero WASM/JIT for Trivalent & Chrome).
// Intercepts `navigator.credentials.create/get`, `PublicKeyCredential.is*Available`,
// `getClientCapabilities`, and Signal APIs, falling back transparently to the browser's
// built-in WebAuthn stack (e.g. physical YubiKey) when Passage is offline or has no match.
(() => {
  if (!navigator.credentials || typeof window.PublicKeyCredential === "undefined") {
    return;
  }

  const REQ_EVENT = "__passage_webauthn_req__";
  const RESP_EVENT = "__passage_webauthn_resp__";

  const origCreate = navigator.credentials.create.bind(navigator.credentials);
  const origGet = navigator.credentials.get.bind(navigator.credentials);
  const origUvpa =
    typeof PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable === "function"
      ? PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable.bind(PublicKeyCredential)
      : async () => false;
  const origCond =
    typeof PublicKeyCredential.isConditionalMediationAvailable === "function"
      ? PublicKeyCredential.isConditionalMediationAvailable.bind(PublicKeyCredential)
      : async () => false;

  const pending = new Map();
  let seq = 1;

  window.addEventListener(RESP_EVENT, (ev) => {
    const detail = ev.detail;
    if (!detail || !detail.requestId) return;
    const entry = pending.get(detail.requestId);
    if (!entry) return;
    pending.delete(detail.requestId);
    entry.resolve(detail.response);
  });

  function callAgent(payload) {
    const requestId = `p-${Date.now()}-${seq++}`;
    return new Promise((resolve) => {
      pending.set(requestId, { resolve });
      window.dispatchEvent(
        new CustomEvent(REQ_EVENT, { detail: { requestId, payload } }),
      );
    });
  }

  function toB64Url(buf) {
    const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf.buffer || buf);
    let bin = "";
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function fromB64Url(str) {
    const pad = "=".repeat((4 - (str.length % 4)) % 4);
    const bin = atob(str.replace(/-/g, "+").replace(/_/g, "/") + pad);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out.buffer;
  }

  function serializeCreationOptions(pk) {
    return {
      challenge: toB64Url(pk.challenge),
      rp: { id: pk.rp && pk.rp.id, name: (pk.rp && pk.rp.name) || "" },
      user: {
        id: toB64Url(pk.user.id),
        name: pk.user.name || "",
        displayName: pk.user.displayName || "",
      },
      pubKeyCredParams: (pk.pubKeyCredParams || []).map((p) => ({
        type: p.type,
        alg: p.alg,
      })),
      excludeCredentials: (pk.excludeCredentials || []).map((c) => ({
        id: toB64Url(c.id),
        type: c.type || "public-key",
      })),
      authenticatorSelection: pk.authenticatorSelection || undefined,
    };
  }

  function serializeRequestOptions(pk) {
    return {
      challenge: toB64Url(pk.challenge),
      rpId: pk.rpId || undefined,
      allowCredentials: (pk.allowCredentials || []).map((c) => ({
        id: toB64Url(c.id),
        type: c.type || "public-key",
      })),
      userVerification: pk.userVerification || undefined,
    };
  }

  function makeAttestationCredential(json) {
    const clientDataJSON = fromB64Url(json.response.clientDataJSON);
    const attestationObject = fromB64Url(json.response.attestationObject);
    const authenticatorData = fromB64Url(json.response.authenticatorData);
    const publicKey = fromB64Url(json.response.publicKey);
    const rawId = fromB64Url(json.rawId);
    const transports = json.response.transports || ["internal", "hybrid"];

    return {
      id: json.id,
      rawId,
      type: "public-key",
      authenticatorAttachment: json.authenticatorAttachment || "platform",
      response: {
        clientDataJSON,
        attestationObject,
        getAuthenticatorData: () => authenticatorData,
        getPublicKey: () => publicKey,
        getPublicKeyAlgorithm: () => json.response.publicKeyAlgorithm ?? -7,
        getTransports: () => transports,
      },
      getClientExtensionResults: () => json.clientExtensionResults || {},
      toJSON: () => json,
    };
  }

  function makeAssertionCredential(json) {
    const clientDataJSON = fromB64Url(json.response.clientDataJSON);
    const authenticatorData = fromB64Url(json.response.authenticatorData);
    const signature = fromB64Url(json.response.signature);
    const userHandle = json.response.userHandle ? fromB64Url(json.response.userHandle) : null;
    const rawId = fromB64Url(json.rawId);

    return {
      id: json.id,
      rawId,
      type: "public-key",
      authenticatorAttachment: json.authenticatorAttachment || "platform",
      response: {
        clientDataJSON,
        authenticatorData,
        signature,
        userHandle,
      },
      getClientExtensionResults: () => json.clientExtensionResults || {},
      toJSON: () => json,
    };
  }

  navigator.credentials.create = async function (options) {
    if (!options || !options.publicKey) {
      return origCreate(options);
    }
    const resp = await callAgent({
      cmd: "create",
      publicKey: serializeCreationOptions(options.publicKey),
    });
    if (resp && resp.ok && resp.data) {
      return makeAttestationCredential(resp.data);
    }
    if (resp && resp.error && resp.error.name === "AgentUnavailable") {
      return origCreate(options);
    }
    const err = resp && resp.error ? resp.error : { name: "NotAllowedError", message: "Passage failed" };
    throw new DOMException(err.message, err.name);
  };

  navigator.credentials.get = async function (options) {
    if (!options || !options.publicKey) {
      return origGet(options);
    }
    const resp = await callAgent({
      cmd: "get",
      publicKey: serializeRequestOptions(options.publicKey),
    });
    if (resp && resp.ok && resp.data) {
      return makeAssertionCredential(resp.data);
    }
    // Fall back to browser/hardware key when Passage is offline or has no passkey for this RP.
    if (
      resp &&
      resp.error &&
      (resp.error.name === "AgentUnavailable" ||
        (resp.error.name === "NotAllowedError" &&
          String(resp.error.message || "").includes("no matching passkey")))
    ) {
      return origGet(options);
    }
    const err = resp && resp.error ? resp.error : { name: "NotAllowedError", message: "Passage failed" };
    throw new DOMException(err.message, err.name);
  };

  PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable = async () => {
    const resp = await callAgent({ cmd: "ping" });
    if (resp && resp.ok) return true;
    return origUvpa();
  };

  PublicKeyCredential.isConditionalMediationAvailable = async () => {
    const resp = await callAgent({ cmd: "ping" });
    if (resp && resp.ok) return true;
    return origCond();
  };

  PublicKeyCredential.getClientCapabilities = async () => {
    const resp = await callAgent({ cmd: "getClientCapabilities" });
    if (resp && resp.ok && resp.data) return resp.data;
    return {};
  };

  PublicKeyCredential.signalUnknownCredential = async (opts) => {
    await callAgent({
      cmd: "signalUnknownCredential",
      rpId: opts.rpId,
      credentialId: opts.credentialId,
    });
  };

  PublicKeyCredential.signalAllAcceptedCredentials = async (opts) => {
    await callAgent({
      cmd: "signalAllAcceptedCredentials",
      rpId: opts.rpId,
      userId: opts.userId,
      allAcceptedCredentialIds: opts.allAcceptedCredentialIds || [],
    });
  };

  PublicKeyCredential.signalCurrentUserDetails = async (opts) => {
    await callAgent({
      cmd: "signalCurrentUserDetails",
      rpId: opts.rpId,
      userId: opts.userId,
      name: opts.name || opts.displayName || "",
    });
  };
})();
