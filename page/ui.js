// The holder page's user interface. It does no cryptography: the check-in
// itself runs in the engine (Go compiled to WebAssembly), which defines the
// global object shareCheckin.
"use strict";
(() => {
  const byId = (id) => document.getElementById(id);
  const shareText = byId("share").textContent.trim();
  const form = byId("checkin");
  const input = byId("challenge");
  const button = form.querySelector("button");
  const message = byId("message");
  const result = byId("result");
  const codeOut = byId("code");

  const damaged = "This page seems to be damaged, so it can't make a code. Tell the person who gave it to you.";

  function say(text, isError) {
    message.textContent = text;
    message.className = isError ? "error" : "";
  }

  // Keep only digits, formatted like a phone number while typing.
  input.addEventListener("input", () => {
    const d = input.value.replace(/\D/g, "").slice(0, 10);
    input.value = [d.slice(0, 3), d.slice(3, 6), d.slice(6)].filter(Boolean).join("-");
    result.hidden = true;
    say("", false);
  });

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    const digits = input.value.replace(/\D/g, "");
    if (digits.length !== 10) {
      say("The number has 10 digits. Check it and try again.", true);
      return;
    }
    const r = globalThis.shareCheckin.answer(shareText, digits);
    if (r.error) {
      say(r.badChallenge
        ? "That number doesn't look right: a digit is probably mistyped. Check it and try again."
        : damaged, true);
      return;
    }
    codeOut.textContent = r.code;
    result.hidden = false;
    say("", false);
  });

  // Called by the engine once it is running.
  globalThis.shareCheckinReady = () => {
    if (globalThis.shareCheckin.info(shareText).error) {
      say(damaged, true);
      return;
    }
    input.disabled = false;
    button.disabled = false;
    say("", false);
    input.focus();
  };

  // Start the engine, which is embedded in the page as base64.
  try {
    const raw = atob(byId("engine").textContent.trim());
    const bytes = Uint8Array.from(raw, (c) => c.charCodeAt(0));
    const go = new Go();
    WebAssembly.instantiate(bytes, go.importObject)
      .then((r) => go.run(r.instance))
      .catch(() => say("This page couldn't start in this browser. Try another one, such as Chrome, Edge, Firefox or Safari.", true));
  } catch (e) {
    say(damaged, true);
  }
})();
