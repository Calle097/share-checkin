// The holder page's user interface. It does no cryptography: check-ins and
// unlocking run in the engine (Go compiled to WebAssembly), which defines
// the global object shareCheckin.
"use strict";
(() => {
  const byId = (id) => document.getElementById(id);
  const shareText = byId("share").textContent.trim();
  const damaged = "This page seems to be damaged, so it can't work. Tell the person who gave it to you.";

  function show(el, text, isError) {
    el.textContent = text;
    el.className = isError ? "error" : "";
  }

  function size(n) {
    if (n >= 1 << 20) return (n / (1 << 20)).toFixed(1) + " MB";
    if (n >= 1 << 10) return (n / (1 << 10)).toFixed(1) + " KB";
    return n + " bytes";
  }

  // ---- Check-in ----

  const form = byId("checkin");
  const input = byId("challenge");
  const button = form.querySelector("button");
  const message = byId("message");
  const result = byId("result");
  const codeOut = byId("code");

  // Keep only digits, formatted like a phone number while typing.
  input.addEventListener("input", () => {
    const d = input.value.replace(/\D/g, "").slice(0, 10);
    input.value = [d.slice(0, 3), d.slice(3, 6), d.slice(6)].filter(Boolean).join("-");
    result.hidden = true;
    show(message, "", false);
  });

  form.addEventListener("submit", (event) => {
    event.preventDefault();
    const digits = input.value.replace(/\D/g, "");
    if (digits.length !== 10) {
      show(message, "The number has 10 digits. Check it and try again.", true);
      return;
    }
    let r;
    try {
      r = globalThis.shareCheckin.answer(shareText, digits);
    } catch (e) {
      r = { error: String(e) }; // the engine stopped working
    }
    if (r.error) {
      show(message, r.badChallenge
        ? "That number doesn't look right: a digit is probably mistyped. Check it and try again."
        : damaged, true);
      return;
    }
    codeOut.textContent = r.code;
    result.hidden = false;
    show(message, "", false);
  });

  // ---- Recovery ----

  const MAX_KIT = 330 * 1024 * 1024;
  const kitInput = byId("kit-file");
  const shareFiles = byId("share-files");
  const shareTyped = byId("share-text");
  const addTyped = byId("add-share-text");
  const shareList = byId("share-list");
  const shareStatus = byId("share-status");
  const clearShares = byId("clear-shares");
  const unlockButton = byId("unlock");
  const recMessage = byId("recovery-message");
  const recResult = byId("recovery-result");
  const fileList = byId("file-list");
  const download = byId("download");

  let own = null;           // this page's share
  const shares = new Map(); // share number -> share text
  let kitFile = null;
  let downloadURL = null;

  const reasons = {
    "too-few": "Not enough shares yet. Add more holders' pages or share files.",
    "mixed": "The shares are from different sets.",
    "duplicate": "The same share was added twice.",
    "wrong-set": "These shares belong to a different set than this locked file. Check that it's the right file.",
    "wrong-version": "This locked file belongs to a different version of the set than these pages. After a reshare, use the newest pages: the version number is at the top of each page.",
    "wrong-key": "These shares can't open this locked file, or the file has been changed. Check that it's the right file.",
    "damaged": "The locked file is damaged or incomplete. Try another copy of it.",
    "bad-signature": "This locked file was not made by the owner of this set, or it has been changed. It may be a fake, so it was not opened. Try another copy.",
    "not-a-kit": "That file isn't a locked kit. Its name should end in .sckit.",
    "too-big": "This locked file is too large for this page. Use the share-checkin program instead.",
    "unsafe": "The locked file contains files with unsafe names, so this page won't hand it over.",
  };

  // addShare adds a share from a file's text or a typed code. It returns
  // "" if the share was added, or else what went wrong, for the caller to
  // show; a share already added is not an error.
  function addShare(text, from, typed) {
    const info = globalThis.shareCheckin.parseShare(text);
    if (info.error) {
      return typed
        ? "That code isn't a valid share. Check it for typos."
        : from + " doesn't contain a share.";
    }
    if (info.setLabel !== own.setLabel) {
      return `${from} is a share for another set (${info.setLabel}), not this one (${own.setLabel}).`;
    }
    if (info.epoch !== own.epoch) {
      return `${from} is version ${info.epoch} of this set, but this page is version ${own.epoch}. Use pages of the same, newest version.`;
    }
    if (!shares.has(info.index)) {
      shares.set(info.index, info.text);
      render();
    }
    return "";
  }

  function render() {
    const numbers = [...shares.keys()].sort((a, b) => a - b);
    shareList.replaceChildren(...numbers.map((i) => {
      const li = document.createElement("li");
      li.textContent = `Share ${i} of ${own.total}` + (i === own.index ? " (this page)" : "");
      return li;
    }));
    const have = shares.size;
    const need = own.threshold;
    shareStatus.textContent = have >= need
      ? `${have} shares added: enough to unlock.`
      : `${have} of the ${need} shares needed. Add ${need - have} more.`;
    unlockButton.disabled = !(kitFile && have >= need);
    clearShares.hidden = have <= 1;
    recResult.hidden = true;
  }

  kitInput.addEventListener("change", () => {
    kitFile = kitInput.files[0] || null;
    show(recMessage, "", false);
    render();
  });

  // Every file's problem is shown, so a good file chosen after a bad one
  // doesn't hide the bad one.
  shareFiles.addEventListener("change", async () => {
    const problems = [];
    for (const f of shareFiles.files) {
      if (f.size > 16 * 1024 * 1024) {
        problems.push(`${f.name} is too large to be a share file.`);
        continue;
      }
      const problem = addShare(await f.text(), f.name, false);
      if (problem) problems.push(problem);
    }
    shareFiles.value = "";
    show(recMessage, problems.join(" "), problems.length > 0);
  });

  addTyped.addEventListener("click", () => {
    const text = shareTyped.value.trim();
    if (!text) return;
    const problem = addShare(text, "That code", true);
    show(recMessage, problem, problem !== "");
    if (!problem) shareTyped.value = "";
  });

  // Back to this page's own share only, for when a wrong page was added.
  clearShares.addEventListener("click", () => {
    shares.clear();
    shares.set(own.index, own.text);
    show(recMessage, "", false);
    render();
  });

  unlockButton.addEventListener("click", () => {
    recResult.hidden = true;
    if (kitFile.size > MAX_KIT) {
      show(recMessage, reasons["too-big"], true);
      return;
    }
    unlockButton.disabled = true;
    show(recMessage, "Unlocking… this can take a little while for large files.", false);
    // Let the message appear before the work starts.
    setTimeout(async () => {
      try {
        const bytes = new Uint8Array(await kitFile.arrayBuffer());
        const r = globalThis.shareCheckin.unlock(bytes, [...shares.values()]);
        if (r.error) {
          show(recMessage, reasons[r.reason] || "Unlocking failed: " + r.error, true);
          return;
        }
        if (downloadURL) URL.revokeObjectURL(downloadURL);
        downloadURL = URL.createObjectURL(new Blob([r.zip], { type: "application/zip" }));
        download.href = downloadURL;
        download.download = `set-${own.setLabel}-files.zip`;
        fileList.replaceChildren(...r.files.map((f) => {
          const li = document.createElement("li");
          li.textContent = `${f.name} (${size(f.size)})`;
          return li;
        }));
        recResult.hidden = false;
        show(recMessage, "", false);
      } catch (e) {
        show(recMessage, "Something went wrong while unlocking. If it keeps happening, try another browser.", true);
      } finally {
        unlockButton.disabled = !(kitFile && shares.size >= own.threshold);
      }
    }, 50);
  });

  // ---- Start ----

  // Called by the engine once it is running.
  globalThis.shareCheckinReady = () => {
    own = globalThis.shareCheckin.parseShare(shareText);
    if (own.error) {
      show(message, damaged, true);
      return;
    }
    shares.set(own.index, own.text);
    for (const el of [input, button, kitInput, shareFiles, shareTyped, addTyped]) {
      el.disabled = false;
    }
    render();
    show(message, "", false);
    input.focus();
  };

  // Start the engine, which is embedded in the page as base64.
  try {
    const raw = atob(byId("engine").textContent.trim());
    const bytes = Uint8Array.from(raw, (c) => c.charCodeAt(0));
    const go = new Go();
    WebAssembly.instantiate(bytes, go.importObject)
      .then((r) => go.run(r.instance))
      .catch(() => show(message, "This page couldn't start in this browser. Try another one, such as Chrome, Edge, Firefox or Safari.", true));
  } catch (e) {
    show(message, damaged, true);
  }
})();
