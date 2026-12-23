// The interface. Asks the background script for decrypted data, never
// handles keys itself.

// Every element with an id, by that id.
const els = Object.fromEntries([...document.querySelectorAll("[id]")].map((el) => [el.id, el]));

const MIN_PASSPHRASE_CHARS = 8;
const MAX_BACKUP_BYTES = 40 * 1024 * 1024;
const DEFAULT_FOLDER = "General";

let allItems = [];
let activeTab = "recent";
let currentState = null;
let allowRecentWithoutPassphrase = false;
let paused = false;
let expandedFolders = new Set();
let folderTarget = null; // the item the folder picker is open for
let pendingImport = null;
let pendingAction = null; // what to carry on with after unlocking
let countdownInterval = null;
let toastTimer = null;

async function send(msg) {
  try {
    return (await chrome.runtime.sendMessage(msg)) ?? { ok: false, reason: "error" };
  } catch (e) {
    return { ok: false, reason: "error" };
  }
}

function describeFailure(res) {
  switch (res.reason) {
    case "needs-unlock":
      return "SafeClip is locked. Unlock it and try again.";
    case "saved-full":
      return `Saved is full (${res.limit} items). Delete something there first.`;
    case "storage-full":
      return "Storage is full. Delete some items and try again.";
    default:
      return "Something went wrong. Nothing was changed.";
  }
}

// ---- Small UI helpers ----

function showView(name) {
  els["view-setup"].classList.toggle("hidden", name !== "setup");
  els["view-unlock"].classList.toggle("hidden", name !== "unlock");
  els["view-main"].classList.toggle("hidden", name !== "main");
}

function showError(el, text) {
  el.ariaLive = "assertive";
  el.textContent = text;
  el.classList.remove("hidden");
}

function hideError(el) {
  clearInterval(el.lockoutTimer);
  el.classList.add("hidden");
}

// Counts down in place, and keeps the button off until another try can work.
function showLockout(el, button, lockedUntil) {
  clearInterval(el.lockoutTimer);
  button.lockedOut = true;
  const tick = () => {
    const seconds = Math.ceil((lockedUntil - Date.now()) / 1000);
    if (seconds <= 0) {
      button.lockedOut = false;
      button.disabled = false;
      hideError(el);
      return;
    }
    button.disabled = true;
    showError(el, `Too many attempts. Try again in ${seconds}s.`);
    el.ariaLive = "off"; // announce it once, not every second
  };
  el.lockoutTimer = setInterval(tick, 1000);
  tick();
}

// Runs the handler with the button off, so a double click can't submit twice.
function onSubmit(form, handler) {
  const button = form.querySelector('[type="submit"]');
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (button.disabled) return;
    button.disabled = true;
    try {
      await handler(button);
    } finally {
      button.disabled = !!button.lockedOut;
    }
  });
}

function showToast(text, action) {
  clearTimeout(toastTimer);
  els.toastText.textContent = text;
  els.toastAction.classList.toggle("hidden", !action);
  els.toastAction.textContent = action?.label ?? "";
  els.toastAction.onclick = action
    ? () => {
        hideToast();
        action.run();
      }
    : null;
  els.toast.classList.remove("hidden");
  toastTimer = setTimeout(hideToast, action ? 6000 : 2500);
}

function hideToast() {
  clearTimeout(toastTimer);
  els.toast.classList.add("hidden");
}

function icon(name, className = "icon") {
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  const use = document.createElementNS("http://www.w3.org/2000/svg", "use");
  svg.setAttribute("class", className);
  svg.setAttribute("aria-hidden", "true");
  use.setAttribute("href", `#icon-${name}`);
  svg.append(use);
  return svg;
}

function make(tag, className, text) {
  const el = document.createElement(tag);
  el.className = className;
  if (tag === "button") el.type = "button";
  if (text !== undefined) el.textContent = text;
  return el;
}

// ---- Dialogs ----

for (const dialog of document.querySelectorAll("dialog")) {
  // This fires a moment after closing, when another dialog may already be open,
  // so only touch its own fields.
  dialog.addEventListener("close", () => clearPassphrases(dialog));
  dialog.querySelector("[data-close]")?.addEventListener("click", () => dialog.close());
}

function closeDialogs() {
  for (const dialog of document.querySelectorAll("dialog[open]")) dialog.close();
}

function askConfirm(title, text, action) {
  els.confirmTitle.textContent = title;
  els.confirmText.textContent = text;
  els.confirmBtn.textContent = action;
  els.confirmPanel.showModal();
  return new Promise((resolve) => {
    els.confirmBtn.onclick = () => {
      resolve(true);
      els.confirmPanel.close();
    };
    els.confirmPanel.addEventListener("close", () => resolve(false), { once: true });
  });
}

// ---- Passphrase fields ----

function setPassphraseVisible(button, visible) {
  els[button.dataset.target].type = visible ? "text" : "password";
  button.querySelector("use").setAttribute("href", visible ? "#icon-eye-off" : "#icon-eye");
  button.setAttribute("aria-pressed", String(visible));
}

for (const button of document.querySelectorAll(".eye-btn")) {
  button.addEventListener("click", () => {
    setPassphraseVisible(button, els[button.dataset.target].type === "password");
  });
}

// Never leave a typed passphrase sitting in a field, hidden or not.
function clearPassphrases(root = document) {
  for (const button of root.querySelectorAll(".eye-btn")) {
    els[button.dataset.target].value = "";
    setPassphraseVisible(button, false);
  }
}

function checkNewPassphrase(first, second) {
  if (first.length < MIN_PASSPHRASE_CHARS) return `Use at least ${MIN_PASSPHRASE_CHARS} characters.`;
  if (first !== second) return "Those passphrases don't match.";
  return null;
}

// ---- State ----

function updateHeaderControls() {
  const ready = currentState === "ready";
  els.lockBtn.classList.toggle("hidden", !ready);
  els.settingsBtn.classList.toggle("hidden", !ready);
  els.unlockHeaderBtn.classList.toggle("hidden", currentState !== "ready-partial");
  if (!ready) stopCountdown();
}

// Drops everything decrypted, so a locked popup has nothing left to find.
function forgetDecrypted() {
  allItems = [];
  folderTarget = null;
  els.search.value = "";
  els.list.replaceChildren();
  els.folderChips.replaceChildren();
  closeDialogs();
  hideToast();
}

async function init() {
  const status = await send({ type: "GET_STATUS" });
  if (!status.state) {
    showToast("SafeClip didn't respond. Close this and open it again.");
    return;
  }

  currentState = status.state;
  allowRecentWithoutPassphrase = !!status.allowRecentWithoutPassphrase;
  els.autoLockSelect.value = String(status.autoLockMinutes || 0);
  els.allowRecentToggle.checked = allowRecentWithoutPassphrase;
  updateRecording(!!status.paused);
  clearPassphrases();
  updateHeaderControls();
  if (currentState !== "ready") forgetDecrypted();

  if (currentState === "needs-setup") {
    showView("setup");
    els.setupPass1.focus();
    return;
  }

  // Saved can't be shown once locked, so don't leave its tab selected.
  if (currentState !== "ready") selectTab("recent");

  if (currentState === "needs-unlock") {
    showUnlock(status.lockedUntil);
    return;
  }

  // "ready" or "ready-partial"
  showView("main");
  if (currentState === "ready" && status.lockAt) startCountdown(status.lockAt);
  else stopCountdown();
  await loadHistory();
  els.search.focus();
  if (currentState === "ready") resolvePendingAction();
}

// ---- Setup ----

onSubmit(els.setupForm, async () => {
  hideError(els.setupError);
  const problem = checkNewPassphrase(els.setupPass1.value, els.setupPass2.value);
  if (problem) return showError(els.setupError, problem);

  const res = await send({
    type: "SETUP_PASSPHRASE",
    passphrase: els.setupPass1.value,
    allowRecentWithoutPassphrase: els.setupAllowRecent.checked,
  });
  if (!res.ok) return showError(els.setupError, describeFailure(res));
  await init();
});

// ---- Unlock ----

function showUnlock(lockedUntil) {
  const locked = currentState === "needs-unlock";
  showView("unlock");
  els.unlockCancelBtn.classList.toggle("hidden", locked);
  els.forgotBtn.classList.toggle("hidden", !locked);
  els.lockedNote.classList.toggle("hidden", !locked);
  if (lockedUntil) showLockout(els.unlockError, els.unlockBtn, lockedUntil);
  else if (!els.unlockBtn.lockedOut) hideError(els.unlockError);
  els.unlockPass.focus();
}

function requireUnlock(action) {
  pendingAction = action;
  clearPassphrases();
  showUnlock();
}

function resolvePendingAction() {
  const action = pendingAction;
  pendingAction = null;
  if (action?.type === "star") {
    const item = allItems.find((i) => i.id === action.itemId);
    if (item) openFolderPicker(item);
  } else if (action?.type === "view-saved") {
    selectTab("saved");
  }
}

onSubmit(els.unlockForm, async (button) => {
  hideError(els.unlockError);
  const res = await send({ type: "UNLOCK", passphrase: els.unlockPass.value });
  if (res.ok) return init();

  els.unlockPass.value = "";
  if (res.lockedUntil) showLockout(els.unlockError, button, res.lockedUntil);
  else showError(els.unlockError, "That passphrase didn't work.");
  els.unlockPass.focus();
});

els.unlockHeaderBtn.addEventListener("click", () => requireUnlock(null));

els.unlockCancelBtn.addEventListener("click", () => {
  pendingAction = null;
  init();
});

els.lockBtn.addEventListener("click", async () => {
  await send({ type: "LOCK_NOW" });
  init();
});

async function eraseEverything(title) {
  const sure = await askConfirm(
    title,
    "Your passphrase is never stored, so it can't be reset or recovered. The only way on without it is to delete every clip and all settings and start over. If you have a backup and know its passphrase, you can restore it afterwards.",
    "Erase everything"
  );
  if (!sure) return;
  const res = await send({ type: "ERASE_EVERYTHING" });
  if (!res.ok) return showToast(describeFailure(res));
  init();
}

els.forgotBtn.addEventListener("click", () => eraseEverything("Forgot your passphrase?"));
els.eraseBtn.addEventListener("click", () => eraseEverything("Erase everything?"));

// ---- Auto-lock countdown ----

function stopCountdown() {
  clearInterval(countdownInterval);
  countdownInterval = null;
  els.autoLockBar.classList.add("hidden");
}

function startCountdown(lockAt) {
  stopCountdown();
  const tick = () => {
    const secondsLeft = Math.ceil((lockAt - Date.now()) / 1000);
    if (secondsLeft <= 0) {
      stopCountdown();
      init(); // the background script decides whether time is really up
      return;
    }
    const minutes = Math.floor(secondsLeft / 60);
    const seconds = String(secondsLeft % 60).padStart(2, "0");
    els.autoLockCountdown.textContent = `Locks in ${minutes}:${seconds}`;
  };
  countdownInterval = setInterval(tick, 1000);
  els.autoLockBar.classList.remove("hidden");
  tick();
}

// The deadline moves with activity, so follow it instead of assuming it stays put.
chrome.storage.onChanged.addListener((changes, area) => {
  if (area !== "session" || !changes.lockAt || currentState !== "ready") return;
  if (changes.lockAt.newValue) startCountdown(changes.lockAt.newValue);
  else init();
});

els.extendBtn.addEventListener("click", () => send({ type: "EXTEND_SESSION" }));

// ---- Pausing ----

function updateRecording(isPaused) {
  paused = isPaused;
  els.recordingBar.classList.toggle("recording--paused", paused);
  els.recordingLabel.textContent = paused ? "Paused" : "Recording";
  els.pauseBtn.textContent = paused ? "Resume" : "Pause";
  els.pauseBtn.title = paused ? "Remember copies again" : "Stop remembering copies until you resume";
}

els.pauseBtn.addEventListener("click", async () => {
  const res = await send({ type: "SET_PAUSED", value: !paused });
  if (!res.ok) return showToast(describeFailure(res));
  updateRecording(!paused);
  applyFilter(); // the empty message depends on it
});

// ---- Settings ----

els.settingsBtn.addEventListener("click", async () => {
  els.settingsPanel.showModal();
  els.settingsPanel.scrollTop = 0;
  const commands = await chrome.commands.getAll();
  const shortcut = commands.find((c) => c.name === "_execute_action")?.shortcut;
  els.shortcutNote.classList.toggle("hidden", !shortcut);
  els.shortcutNote.textContent = `Open SafeClip from any tab with ${shortcut}.`;
});

els.settingsCloseBtn.addEventListener("click", () => els.settingsPanel.close());

els.autoLockSelect.addEventListener("change", async () => {
  const res = await send({
    type: "SET_AUTO_LOCK_MINUTES",
    minutes: parseInt(els.autoLockSelect.value, 10) || null,
  });
  if (!res.ok) failSetting(res);
});

els.allowRecentToggle.addEventListener("change", async () => {
  const value = els.allowRecentToggle.checked;
  els.allowRecentToggle.disabled = true;
  const res = await send({ type: "SET_ALLOW_RECENT_WITHOUT_PASSPHRASE", value });
  els.allowRecentToggle.disabled = false;
  if (res.ok) allowRecentWithoutPassphrase = value;
  else failSetting(res);
});

// Shows what is really set again, along with why the change didn't stick.
async function failSetting(res) {
  els.settingsPanel.close();
  await init();
  showToast(describeFailure(res));
}

els.clearRecentBtn.addEventListener("click", async () => {
  const sure = await askConfirm(
    "Clear Recent?",
    "This deletes everything in Recent. Saved items stay where they are. This can't be undone.",
    "Clear Recent"
  );
  if (!sure) return;
  const res = await send({ type: "CLEAR_RECENT" });
  els.settingsPanel.close();
  showToast(res.ok ? "Recent cleared" : describeFailure(res));
  loadHistory();
});

// ---- Change passphrase ----

els.changePassphraseBtn.addEventListener("click", () => {
  els.settingsPanel.close();
  if (!els.rotateSaveBtn.lockedOut) hideError(els.rotateError);
  els.rotatePanel.showModal();
  els.rotateOld.focus();
});

onSubmit(els.rotateForm, async (button) => {
  hideError(els.rotateError);
  const problem = checkNewPassphrase(els.rotateNew.value, els.rotateConfirm.value);
  if (problem) return showError(els.rotateError, problem);

  const res = await send({
    type: "ROTATE_PASSPHRASE",
    oldPassphrase: els.rotateOld.value,
    newPassphrase: els.rotateNew.value,
  });

  if (res.ok) {
    els.rotatePanel.close();
    showToast("Passphrase changed. Older backups still use the old one.");
  } else if (res.reason === "wrong-passphrase") {
    els.rotateOld.value = "";
    if (res.lockedUntil) showLockout(els.rotateError, button, res.lockedUntil);
    else showError(els.rotateError, "Current passphrase didn't match.");
    els.rotateOld.focus();
  } else {
    showError(els.rotateError, describeFailure(res));
  }
});

// ---- Tabs ----

const tabButtons = [...document.querySelectorAll(".tab")];

function selectTab(tab) {
  activeTab = tab;
  for (const button of tabButtons) {
    const active = button.dataset.tab === tab;
    button.classList.toggle("active", active);
    button.setAttribute("aria-selected", String(active));
  }
  applyFilter();
}

for (const button of tabButtons) {
  button.addEventListener("click", () => {
    if (button.dataset.tab === "saved" && currentState !== "ready") {
      requireUnlock({ type: "view-saved" });
    } else {
      selectTab(button.dataset.tab);
    }
  });
}

// ---- History rendering ----

function timeAgo(ts) {
  const seconds = Math.floor((Date.now() - ts) / 1000);
  if (seconds < 60) return "just now";
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  const days = Math.floor(hours / 24);
  return `${days}d ago`;
}

function preview(text) {
  // Skip blank lines up front, but keep the indentation of the first real one.
  const trimmed = text.replace(/^\s*\n/, "").trimEnd();
  return trimmed.length > 220 ? trimmed.slice(0, 220) + "…" : trimmed;
}

function buildAction(iconName, label, modifier, onClick) {
  const button = make("button", `clip__action ${modifier}`);
  button.title = label;
  button.setAttribute("aria-label", label);
  button.append(icon(iconName));
  button.addEventListener("click", (e) => {
    e.stopPropagation(); // the card itself copies
    onClick();
  });
  return button;
}

function buildItemRow(item) {
  const li = make("li", "clip");
  li.title = "Click to copy";

  const textEl = make("button", "clip__text", preview(item.text));

  const timeEl = make("span", "clip__time", timeAgo(item.ts));
  timeEl.title = new Date(item.ts).toLocaleString();
  if (item.truncated) {
    timeEl.textContent += " · cut short";
    timeEl.title = `Too long to keep whole, only the first ${item.text.length.toLocaleString()} characters are here`;
  }

  const actionsEl = make("span", "clip__actions");
  if (item.starred) {
    actionsEl.append(
      buildAction("folder", "Move to another folder", "", () => openFolderPicker(item)),
      buildAction("star", "Unstar", "clip__action--star clip__action--on", () => unstar(item))
    );
  } else {
    actionsEl.append(
      buildAction("star", "Star to keep this permanently", "clip__action--star", () => star(item))
    );
  }
  actionsEl.append(
    buildAction("trash", "Delete", "clip__action--delete", () => deleteItem(item))
  );

  const metaEl = make("div", "clip__meta");
  metaEl.append(timeEl, actionsEl);
  li.append(textEl, metaEl);

  li.addEventListener("click", () => copyItem(item, li));
  textEl.addEventListener("keydown", (e) => {
    if (e.key === "Delete") deleteItem(item);
  });
  return li;
}

function buildFolder(name, items, expanded) {
  const li = make("li", "folder");
  const row = make("button", "folder-row");
  row.setAttribute("aria-expanded", String(expanded));
  row.append(
    icon("folder", "icon folder-icon"),
    make("span", "folder-name", name),
    make("span", "folder-count", String(items.length)),
    icon("chevron", "icon folder-chevron")
  );
  row.addEventListener("click", () => {
    if (expandedFolders.has(name)) expandedFolders.delete(name);
    else expandedFolders.add(name);
    applyFilter();
  });
  row.dataset.folder = name;
  li.append(row);

  if (expanded) {
    const container = make("ul", "folder-items");
    container.append(...items.map(buildItemRow));
    li.append(container);
  }
  return li;
}

function emptyMessage(searching) {
  if (searching) return "No matches.";
  if (activeTab === "saved") return "Nothing saved yet. Star something in Recent to keep it here.";
  if (paused) return "SafeClip is paused. Copies aren't being remembered.";
  return "Nothing copied yet. Select text on any page and copy it, it'll show up here.\n\nPages that were open before SafeClip was installed or updated need a reload first.";
}

function applyFilter() {
  const query = els.search.value.trim().toLowerCase();
  const saved = activeTab === "saved";
  const folderOf = (item) => item.folder || DEFAULT_FOLDER;

  const items = allItems
    .filter((item) => item.starred === saved)
    .filter(
      (item) =>
        !query ||
        item.text.toLowerCase().includes(query) ||
        (saved && folderOf(item).toLowerCase().includes(query))
    )
    .sort((a, b) => b.ts - a.ts);

  els.empty.classList.toggle("hidden", items.length > 0);
  els.list.classList.toggle("hidden", items.length === 0);
  els.empty.textContent = emptyMessage(!!query);

  const focusedFolder = document.activeElement?.dataset?.folder;
  if (saved) {
    const folders = groupBy(items, folderOf);
    const names = [...folders.keys()].sort((a, b) => a.localeCompare(b));
    els.list.replaceChildren(
      ...names.map((name) =>
        buildFolder(name, folders.get(name), !!query || expandedFolders.has(name))
      )
    );
  } else {
    els.list.replaceChildren(...items.map(buildItemRow));
  }
  // Rebuilding the list drops focus, which would strand anyone on a keyboard.
  if (focusedFolder !== undefined) {
    listStops().find((el) => el.dataset.folder === focusedFolder)?.focus();
  }

  const savedCount = allItems.filter((item) => item.starred).length;
  els.recentCount.textContent = allItems.length - savedCount || "";
  els.savedCount.textContent = savedCount || "";
  els.savedLock.classList.toggle("hidden", currentState === "ready");
}

function groupBy(items, keyOf) {
  const groups = new Map();
  for (const item of items) {
    const key = keyOf(item);
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(item);
  }
  return groups;
}

async function loadHistory() {
  const res = await send({ type: "DECRYPT_ALL" });
  allItems = res.history || [];
  applyFilter();
}

els.search.addEventListener("input", applyFilter);

// ---- Item actions ----

async function copyItem(item, li) {
  try {
    await navigator.clipboard.writeText(item.text);
    li.classList.add("copied");
    setTimeout(() => li.classList.remove("copied"), 450);
    showToast("Copied");
  } catch (e) {
    // popup lost focus before the write landed, nothing to do
  }
}

// Sends a change and shows its result, whether it worked or not.
async function changeItem(msg, toast, undo) {
  const res = await send(msg);
  await loadHistory();
  if (res.ok) showToast(toast, undo && { label: "Undo", run: () => undo(res) });
  else showToast(describeFailure(res));
  return res;
}

function star(item) {
  if (currentState === "ready") openFolderPicker(item);
  else requireUnlock({ type: "star", itemId: item.id });
}

function unstar(item) {
  changeItem({ type: "SET_ITEM_META", id: item.id, starred: false }, "Moved back to Recent", () =>
    saveToFolder(item.id, item.folder)
  );
}

function saveToFolder(id, folder) {
  expandedFolders.add(folder);
  return changeItem({ type: "SET_ITEM_META", id, starred: true, folder }, `Saved to ${folder}`);
}

async function deleteItem(item) {
  if (item.starred) {
    const sure = await askConfirm("Delete this saved item?", preview(item.text), "Delete");
    if (!sure) return;
  }
  const stops = listStops();
  const position = stops.indexOf(document.activeElement);
  await changeItem({ type: "DELETE_ITEM", id: item.id }, "Deleted", ({ removed }) =>
    changeItem({ type: "RESTORE_ITEM", entry: removed }, "Put back")
  );
  if (position !== -1) (listStops()[position] || listStops().at(-1) || els.search).focus();
}

// ---- Keyboard: arrows walk the list, Enter in search copies the top result ----

function listStops() {
  return [...els.list.querySelectorAll(".clip__text, .folder-row")];
}

els["view-main"].addEventListener("keydown", (e) => {
  const inSearch = e.target === els.search;
  if (e.key === "Enter" && inSearch) {
    els.list.querySelector(".clip__text")?.click();
    return;
  }
  if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;

  const stops = listStops();
  const position = stops.indexOf(e.target);
  if (position === -1 && !inSearch) return;
  const next = position + (e.key === "ArrowDown" ? 1 : -1);
  if (inSearch && e.key === "ArrowUp") return;
  e.preventDefault();
  if (next < 0) els.search.focus();
  else stops[next]?.focus();
});

// ---- Folder picker ----

function openFolderPicker(item) {
  folderTarget = item;
  els.folderTitle.textContent = item.starred ? "Move to folder" : "Save to folder";

  const folders = new Set(allItems.filter((i) => i.starred && i.folder).map((i) => i.folder));
  els.folderChips.replaceChildren(
    ...[...folders]
      .sort((a, b) => a.localeCompare(b))
      .map((folder) => {
        const current = item.starred && item.folder === folder;
        const chip = make("button", current ? "chip chip--current" : "chip", folder);
        chip.addEventListener("click", () => confirmFolder(folder));
        return chip;
      })
  );

  els.newFolderInput.value = "";
  els.folderPicker.showModal();
  els.newFolderInput.focus();
}

async function confirmFolder(name) {
  const item = folderTarget;
  folderTarget = null;
  els.folderPicker.close();
  if (!item || (item.starred && item.folder === name)) return;
  await saveToFolder(item.id, name);
}

onSubmit(els.folderForm, () => confirmFolder(els.newFolderInput.value.trim() || DEFAULT_FOLDER));

// ---- Export / import ----

els.exportBtn.addEventListener("click", async () => {
  const res = await send({ type: "EXPORT_BACKUP" });
  if (!res.ok) return failSetting(res);

  const blob = new Blob([JSON.stringify(res.backup, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `safeclip-backup-${new Date().toISOString().slice(0, 10)}.json`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 2000);

  els.settingsPanel.close();
  showToast("Backup exported. It opens with your current passphrase.");
});

els.importBtn.addEventListener("click", () => els.importFile.click());
els.setupRestoreBtn.addEventListener("click", () => els.importFile.click());

els.importFile.addEventListener("change", async () => {
  const file = els.importFile.files[0];
  els.importFile.value = "";
  if (!file) return;

  let backup = null;
  try {
    if (file.size <= MAX_BACKUP_BYTES) backup = JSON.parse(await file.text());
  } catch (e) {
    // not JSON, reported below
  }
  const info = backup ? await send({ type: "INSPECT_BACKUP", backup }) : { ok: false };
  els.settingsPanel.close();
  if (!info.ok) return showToast("That doesn't look like a valid SafeClip backup file.");

  pendingImport = { backup, needsBackupPassphrase: info.needsBackupPassphrase };
  const items = info.count === 1 ? "1 item" : `${info.count} items`;
  const date = info.exportedAt ? `, exported ${new Date(info.exportedAt).toLocaleDateString()}` : "";
  els.importSummary.textContent = `${items}${date}.`;
  els.importForm.reset();
  if (!els.importSubmitBtn.lockedOut) hideError(els.importError);
  updateImportFields();
  els.importPanel.showModal();
  focusImportField();
});

function importMode() {
  // A fresh install has no vault to add to or replace.
  if (currentState === "needs-setup") return "restore";
  return els.importForm.elements.importMode.value;
}

function updateImportFields() {
  els.importModes.classList.toggle("hidden", importMode() === "restore");
  els.importBackupField.classList.toggle("hidden", !pendingImport?.needsBackupPassphrase);
  els.importCurrentField.classList.toggle("hidden", importMode() !== "replace");
}

function focusImportField() {
  if (pendingImport?.needsBackupPassphrase) els.importBackupPass.focus();
  else if (importMode() === "replace") els.importCurrentPass.focus();
  else els.importSubmitBtn.focus();
}

els.importModes.addEventListener("change", updateImportFields);
els.importPanel.addEventListener("close", () => {
  pendingImport = null;
});

onSubmit(els.importForm, async (button) => {
  if (!pendingImport) return;
  hideError(els.importError);
  const res = await send({
    type: "IMPORT_BACKUP",
    backup: pendingImport.backup,
    mode: importMode(),
    backupPassphrase: els.importBackupPass.value,
    currentPassphrase: els.importCurrentPass.value,
  });

  if (res.ok) {
    els.importPanel.close();
    await init();
    showToast(describeImport(res));
    return;
  }

  switch (res.reason) {
    case "backup-passphrase-required":
      showError(els.importError, "Enter the passphrase this backup was made with.");
      els.importBackupPass.focus();
      break;
    case "wrong-backup-passphrase":
      showError(els.importError, "That passphrase doesn't open this backup.");
      els.importBackupPass.value = "";
      els.importBackupPass.focus();
      break;
    case "passphrase-required":
      showError(els.importError, "Enter your current passphrase to replace your vault.");
      els.importCurrentPass.focus();
      break;
    case "wrong-passphrase":
      els.importCurrentPass.value = "";
      if (res.lockedUntil) showLockout(els.importError, button, res.lockedUntil);
      else showError(els.importError, "Your current passphrase didn't match.");
      els.importCurrentPass.focus();
      break;
    case "invalid":
      showError(els.importError, "This backup file is damaged. Nothing was changed.");
      break;
    default:
      showError(els.importError, describeFailure(res));
  }
});

function describeImport({ added, overLimit, unreadable }) {
  const parts = [added === 0 ? "Nothing new to add" : `Imported ${added} ${added === 1 ? "item" : "items"}`];
  if (overLimit) parts.push(`${overLimit} left out because Saved is full`);
  if (unreadable) parts.push(`${unreadable} couldn't be read`);
  return parts.join(", ") + ".";
}

init();
