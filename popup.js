// The interface. Asks the background script for decrypted data, never
// handles keys itself.

// Every element with an id, by that id.
const els = Object.fromEntries([...document.querySelectorAll("[id]")].map((el) => [el.id, el]));

const MIN_PASSPHRASE_CHARS = 8;
const MAX_BACKUP_BYTES = 40 * 1024 * 1024;
const DEFAULT_FOLDER = "General";
const EXTEND_EVERY_MS = 10 * 1000;

let status = {}; // the last answer to GET_STATUS
let page; // the site the popup was opened on, null if SafeClip can't hear it, undefined until known
let allItems = [];
let activeTab = "recent";
let openItems = new Set(); // ids shown in full
let closedFolders = new Set();
let saveTarget = null; // what the save dialog is open for
let renameTarget = null;
let pendingImport = null;
let pendingAction = null; // what to carry on with after unlocking
let countdownInterval = null;
let toastTimer = null;
let changing = false; // a change to an item is on its way
let lastExtended = 0;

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
    case "too-long":
      return `That's too long. A clip can hold ${res.limit.toLocaleString()} characters.`;
    case "empty":
      return "There is no text in it yet.";
    case "not-a-site":
      return "That doesn't look like a site. Try something like example.com.";
    default:
      return "Something went wrong. Nothing was changed.";
  }
}

// ---- Small UI helpers ----

function showView(name) {
  els["view-setup"].classList.toggle("hidden", name !== "setup");
  els["view-unlock"].classList.toggle("hidden", name !== "unlock");
  els["view-main"].classList.toggle("hidden", name !== "main");
  els.statusBar.classList.toggle("hidden", name === "setup");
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
    if (seconds <= 0) return endLockout(el, button);
    button.disabled = true;
    showError(el, `Too many attempts. Try again in ${seconds}s.`);
    el.ariaLive = "off"; // announce it once, not every second
  };
  el.lockoutTimer = setInterval(tick, 1000);
  tick();
}

function endLockout(el, button) {
  if (!button.lockedOut) return;
  button.lockedOut = false;
  button.disabled = false;
  hideError(el);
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

// Undo holds on to the item, and the text can name a folder, so drop both.
function hideToast() {
  clearTimeout(toastTimer);
  els.toast.classList.add("hidden");
  els.toastText.textContent = "";
  els.toastAction.onclick = null;
}

function make(tag, className, text) {
  const el = document.createElement(tag);
  el.className = className;
  if (tag === "button") el.type = "button";
  if (text !== undefined) el.textContent = text;
  return el;
}

function plural(count, one, many) {
  return `${count} ${count === 1 ? one : many}`;
}

// ---- Dialogs ----

for (const dialog of document.querySelectorAll("dialog")) {
  // This fires a moment after closing, when another dialog may already be open,
  // so only touch its own fields.
  dialog.addEventListener("close", () => clearPassphrases(dialog));
  dialog.querySelector("[data-close]").addEventListener("click", () => dialog.close());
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

// Drops everything decrypted, so a locked popup has nothing left to find.
function forgetDecrypted() {
  allItems = [];
  saveTarget = null;
  renameTarget = null;
  openItems.clear();
  closedFolders.clear();
  for (const field of [els.search, els.saveText, els.saveLabel, els.saveFolder, els.renameInput]) {
    field.value = "";
  }
  els.list.replaceChildren();
  els.folderChips.replaceChildren();
  els.confirmText.textContent = "";
  closeDialogs();
  hideToast();
}

// Asks the content script of the current tab. No answer means Chrome keeps
// extensions out of that page, or it was open before SafeClip was.
async function findPage() {
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    const answer = await chrome.tabs.sendMessage(tab.id, { type: "GET_PAGE" }, { frameId: 0 });
    return new URL(answer.page).hostname.replace(/^www\.|\.$/g, "");
  } catch (e) {
    return null;
  }
}

// Fetches the status and updates everything that shows it, except for the clips.
async function refreshStatus() {
  const answer = await send({ type: "GET_STATUS", page });
  if (!answer.state) {
    showToast("SafeClip didn't respond. Close this and open it again.");
    return false;
  }
  status = answer;

  const ready = status.state === "ready";
  els.lockBtn.classList.toggle("hidden", !ready);
  els.settingsBtn.classList.toggle("hidden", !ready);
  els.newBtn.classList.toggle("hidden", !ready);
  els.unlockHeaderBtn.classList.toggle("hidden", status.state !== "ready-partial");
  els.savedLock.classList.toggle("hidden", ready);
  if (ready && status.lockAt) startCountdown(status.lockAt);
  else stopCountdown();

  // Everything that takes the passphrase shares one lockout.
  for (const [el, button] of [
    [els.unlockError, els.unlockBtn],
    [els.rotateError, els.rotateSaveBtn],
    [els.importError, els.importSubmitBtn],
  ]) {
    if (status.lockedUntil) showLockout(el, button, status.lockedUntil);
    else endLockout(el, button);
  }

  if (status.state !== "needs-setup") {
    els.autoLockSelect.value = String(status.autoLockMinutes || 0);
    els.allowRecentToggle.checked = status.allowRecentWithoutPassphrase;
    renderRecording();
    renderSites();
  }
  return true;
}

async function init() {
  if (!(await refreshStatus())) return;
  clearPassphrases();
  if (status.state !== "ready") {
    forgetDecrypted();
    selectTab("recent"); // Saved can't be shown once locked
  }

  if (status.state === "needs-setup") {
    showView("setup");
    els.setupPass1.focus();
  } else if (status.state === "needs-unlock") {
    showUnlock();
  } else {
    showView("main");
    await loadHistory();
    els.search.focus();
    if (status.state === "ready") resolvePendingAction();
  }
}

// ---- Setup ----

onSubmit(els.setupForm, async () => {
  hideError(els.setupError);
  const problem = checkNewPassphrase(els.setupPass1.value, els.setupPass2.value);
  if (problem) return showError(els.setupError, problem);

  const res = await send({ type: "SETUP_PASSPHRASE", passphrase: els.setupPass1.value });
  if (!res.ok) return showError(els.setupError, describeFailure(res));
  await init();
});

// ---- Unlock ----

function describeWaiting() {
  if (status.waiting) {
    return `${plural(status.waiting, "copy", "copies")} made while locked. Unlock to see ${status.waiting === 1 ? "it" : "them"}.`;
  }
  return "Copies you make meanwhile are sealed until you unlock.";
}

function showUnlock() {
  const locked = status.state === "needs-unlock";
  showView("unlock");
  els.unlockTitle.textContent = locked ? "SafeClip is locked" : "Enter your passphrase";
  els.unlockNote.textContent = locked ? describeWaiting() : "Saved items need it, every time.";
  els.unlockCancelBtn.classList.toggle("hidden", locked);
  els.forgotBtn.classList.toggle("hidden", !locked);
  if (!els.unlockBtn.lockedOut) hideError(els.unlockError);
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
    if (item) openSaveDialog(item);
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
  else if (res.reason) showError(els.unlockError, describeFailure(res)); // says nothing about the passphrase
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

// Follows what happens elsewhere: the deadline moving with activity, or the vault
// being locked, by the background script or by SafeClip open in another tab.
chrome.storage.onChanged.addListener((changes, area) => {
  if (area !== "session" || status.state !== "ready") return;
  if (changes.activeKeySalt && !changes.activeKeySalt.newValue) init();
  else if (changes.lockAt?.newValue) startCountdown(changes.lockAt.newValue);
  else if (changes.lockAt) stopCountdown(); // set to never
});

function extendSession() {
  lastExtended = Date.now();
  return send({ type: "EXTEND_SESSION" });
}

els.extendBtn.addEventListener("click", extendSession);

// Typing and clicking in here is activity too. Without this, a long note could be
// locked away, and lost, halfway through a sentence.
for (const type of ["keydown", "pointerdown"]) {
  document.addEventListener(
    type,
    () => {
      if (status.state === "ready" && Date.now() - lastExtended >= EXTEND_EVERY_MS) extendSession();
    },
    true
  );
}

// ---- Recording: pausing, and sites to leave alone ----

function renderRecording() {
  const time = (ts) => new Date(ts).toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });
  let label = "Recording";
  let dot = "dot";
  if (status.paused) {
    label = status.pausedUntil ? `Paused until ${time(status.pausedUntil)}` : "Paused";
    dot = "dot dot--off";
  } else if (page === null) {
    label = "Can't hear this page";
    dot = "dot dot--unheard";
  } else if (status.pageIgnored) {
    label = `Not recording on ${page}`;
    dot = "dot dot--off";
  }
  els.recordLabel.textContent = label;
  els.recordDot.className = dot;

  const menu = [];
  const add = (text, msg) => {
    const button = make("button", "", text);
    button.addEventListener("click", () => changeRecording(msg));
    menu.push(button);
  };
  if (page === null) {
    menu.push(
      make("p", "", "If this page was open before SafeClip was installed or updated, reload it. Chrome's own pages can never be heard.")
    );
  }
  if (status.paused) {
    add("Resume recording", { type: "SET_PAUSED", value: false });
  } else {
    add("Pause for 1 hour", { type: "SET_PAUSED", value: true, minutes: 60 });
    add("Pause until I resume", { type: "SET_PAUSED", value: true });
  }
  if (page && status.pageIgnored) {
    // Settings may hold a parent of this site instead, those are managed there.
    if (status.ignoredSites.includes(page)) {
      add(`Record on ${page} again`, { type: "SET_SITE_IGNORED", site: page, value: false });
    }
  } else if (page) {
    add(`Never record on ${page}`, { type: "SET_SITE_IGNORED", site: page, value: true });
  }
  els.recordMenu.replaceChildren(...menu);
}

async function changeRecording(msg) {
  els.recordMenu.hidePopover();
  const res = await send(msg);
  if (!res.ok) return showToast(describeFailure(res));
  await refreshStatus();
  if (!els["view-main"].classList.contains("hidden")) renderList(); // the empty message depends on it
}

function renderSites() {
  els.siteChips.replaceChildren(
    ...status.ignoredSites.map((site) => {
      const chip = make("button", "chip");
      chip.title = chip.ariaLabel = `Record on ${site} again`;
      chip.append(make("span", "", site), icon("close", "icon icon--small"));
      chip.addEventListener("click", async () => {
        const res = await send({ type: "SET_SITE_IGNORED", site, value: false });
        if (!res.ok) return failSetting(res);
        await refreshStatus();
        els.siteInput.focus();
      });
      return chip;
    })
  );
}

onSubmit(els.siteForm, async () => {
  hideError(els.siteError);
  if (!els.siteInput.value.trim()) return;
  const res = await send({ type: "SET_SITE_IGNORED", site: els.siteInput.value, value: true });
  if (!res.ok) return showError(els.siteError, describeFailure(res));
  els.siteInput.value = "";
  await refreshStatus();
});

// ---- Settings ----

els.settingsBtn.addEventListener("click", async () => {
  hideError(els.siteError);
  els.siteInput.value = page && !status.pageIgnored ? page : "";
  els.settingsPanel.showModal();
  els.settingsPanel.scrollTop = 0;
  const commands = await chrome.commands.getAll();
  const shortcut = commands.find((c) => c.name === "_execute_action")?.shortcut;
  const about = [
    "Encrypted on this device. Nothing is ever sent anywhere.",
    shortcut && `Open SafeClip from any tab with ${shortcut}.`,
    `Version ${chrome.runtime.getManifest().version}.`,
  ];
  els.about.textContent = about.filter(Boolean).join(" ");
});

els.autoLockSelect.addEventListener("change", async () => {
  const res = await send({
    type: "SET_AUTO_LOCK_MINUTES",
    minutes: parseInt(els.autoLockSelect.value, 10) || null,
  });
  if (!res.ok) failSetting(res);
});

els.allowRecentToggle.addEventListener("change", async () => {
  hideToast(); // an Undo in it holds an entry under the key this is about to replace
  els.allowRecentToggle.disabled = true;
  const res = await send({
    type: "SET_ALLOW_RECENT_WITHOUT_PASSPHRASE",
    value: els.allowRecentToggle.checked,
  });
  els.allowRecentToggle.disabled = false;
  if (!res.ok) failSetting(res);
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
    button.setAttribute("aria-selected", String(button.dataset.tab === tab));
  }
  renderList();
  els.list.scrollTop = 0;
}

for (const button of tabButtons) {
  button.addEventListener("click", () => {
    if (button.dataset.tab === "saved" && status.state !== "ready") {
      requireUnlock({ type: "view-saved" });
    } else {
      selectTab(button.dataset.tab);
    }
  });
}

// ---- The list ----

const PREVIEW_CHARS = 200;

function timeAgo(ts) {
  const minutes = Math.floor((Date.now() - ts) / 60000);
  if (minutes < 1) return "now";
  if (minutes < 60) return `${minutes}m`;
  if (minutes < 60 * 24) return `${Math.floor(minutes / 60)}h`;
  return `${Math.floor(minutes / (60 * 24))}d`;
}

const folderOf = (item) => item.folder || DEFAULT_FOLDER;

// Prose reads better in the normal font. Code, links and numbers don't.
function looksLikeCode(text) {
  return /\n[ \t]+\S/.test(text) || !/[^\S\n]/.test(text.trim());
}

// Two lines' worth, starting near the first match when searching.
function preview(text, query) {
  let start = 0;
  if (query) {
    const match = text.toLowerCase().indexOf(query);
    if (match > 60) start = match - 30;
  }
  // Skip blank lines up front, but keep the indentation of the first real one.
  const from = text.slice(start).replace(/^\s*\n/, "").trimEnd();
  const shown = from.length > PREVIEW_CHARS ? from.slice(0, PREVIEW_CHARS) + "…" : from;
  return start > 0 ? "…" + shown : shown;
}

function highlight(text, query) {
  const lower = text.toLowerCase();
  // Lowercasing can change the length of some alphabets, then positions don't line up.
  if (!query || lower.length !== text.length) return [text];
  const parts = [];
  let from = 0;
  for (let at = lower.indexOf(query); at !== -1; at = lower.indexOf(query, from)) {
    parts.push(text.slice(from, at), make("mark", "", text.slice(at, at + query.length)));
    from = at + query.length;
  }
  return [...parts, text.slice(from)];
}

function buildClip(item, query) {
  const li = els.clipTemplate.content.firstElementChild.cloneNode(true);
  const [copyBtn, timeEl, actions] = li.children;
  const [labelEl, textEl] = copyBtn.children;
  const [expandBtn, editBtn, starBtn] = actions.children;
  const open = openItems.has(item.id);
  const short = preview(item.text, query);
  li.dataset.id = item.id;
  li.classList.toggle("clip--open", open);

  labelEl.append(...highlight(item.label || "", query));
  if (item.hidden && !open) textEl.textContent = "••••••••••";
  else textEl.append(...highlight(open ? item.text : short, query));
  textEl.classList.toggle("clip__text--mono", looksLikeCode(item.text));

  timeEl.textContent = timeAgo(item.ts);
  timeEl.title = new Date(item.ts).toLocaleString();
  if (item.truncated) {
    timeEl.textContent = `cut short · ${timeEl.textContent}`;
    timeEl.title = `Too long to keep whole, only the first ${item.text.length.toLocaleString()} characters are here`;
  }

  // Roughly what doesn't fit on the two lines a row has.
  const long = item.text.trim().length > 90 || item.text.trim().split("\n", 3).length > 2;
  expandBtn.classList.toggle("hidden", !item.hidden && !long);
  expandBtn.title = expandBtn.ariaLabel = open ? "Show less" : "Show all";
  if (item.hidden) setIcon(expandBtn, open ? "eye-off" : "eye");
  editBtn.classList.toggle("hidden", !item.starred);
  starBtn.classList.toggle("action--on", item.starred);
  starBtn.title = starBtn.ariaLabel = item.starred ? "Move back to Recent" : "Save";
  return li;
}

function buildFolder(name, items, query) {
  const li = els.folderTemplate.content.firstElementChild.cloneNode(true);
  const [row, list] = li.children;
  const [, nameEl, countEl] = row.firstElementChild.children;
  const open = !!query || !closedFolders.has(name);
  li.dataset.folder = name;
  row.firstElementChild.setAttribute("aria-expanded", String(open));
  nameEl.append(...highlight(name, query));
  countEl.textContent = items.length;
  if (open) list.append(...items.map((item) => buildClip(item, query)));
  return li;
}

function setIcon(button, name) {
  button.querySelector("use").setAttribute("href", `#icon-${name}`);
}

function icon(name, className) {
  const svg = els.clipTemplate.content.querySelector("svg").cloneNode(true);
  svg.setAttribute("class", className);
  svg.firstElementChild.setAttribute("href", `#icon-${name}`);
  return svg;
}

function emptyMessage(query) {
  if (query) return "Nothing matches.";
  if (activeTab === "saved") {
    return "Nothing saved yet.\n\nStar something in Recent to keep it, or write something down with the plus at the top.";
  }
  if (status.paused) return "SafeClip is paused. Copies aren't being remembered.";
  return "Nothing copied yet.\n\nCopy some text on any page and it shows up here. Pages that were already open need a reload first.";
}

function getQuery() {
  return els.search.value.trim().toLowerCase();
}

function renderList() {
  const query = getQuery();
  const saved = activeTab === "saved";
  const matches = (item) =>
    !query ||
    item.text.toLowerCase().includes(query) ||
    item.label?.toLowerCase().includes(query) ||
    (saved && folderOf(item).toLowerCase().includes(query));
  const items = allItems.filter((item) => item.starred === saved && matches(item));

  let rows;
  if (saved) {
    const folders = new Map();
    for (const item of items) {
      if (!folders.has(folderOf(item))) folders.set(folderOf(item), []);
      folders.get(folderOf(item)).push(item);
    }
    rows = [...folders.keys()]
      .sort((a, b) => a.localeCompare(b))
      .map((name) => buildFolder(name, folders.get(name), query));
  } else {
    rows = items.map((item) => buildClip(item, query));
  }

  // Rebuilding the list drops focus, which would strand anyone on a keyboard.
  const position = listStops().indexOf(document.activeElement);
  els.list.replaceChildren(...rows);
  if (position !== -1) (listStops()[position] || listStops().at(-1) || els.search).focus();

  els.empty.classList.toggle("hidden", items.length > 0);
  els.list.classList.toggle("hidden", items.length === 0);
  els.empty.textContent = emptyMessage(query);
  const savedCount = allItems.filter((item) => item.starred).length;
  els.recentCount.textContent = allItems.length - savedCount || "";
  els.savedCount.textContent = savedCount || "";
}

async function loadHistory() {
  const res = await send({ type: "DECRYPT_ALL" });
  allItems = (res.history || []).sort((a, b) => b.ts - a.ts);
  renderList();
}

els.search.addEventListener("input", () => {
  renderList();
  els.list.scrollTop = 0;
});

// One listener for the whole list, instead of a handful on every row.
els.list.addEventListener("click", (e) => {
  const action = e.target.closest("[data-action]")?.dataset.action;
  const folder = e.target.closest(".folder__row")?.parentElement.dataset.folder;
  if (folder !== undefined) {
    if (action === "rename") openRenameDialog(folder);
    else toggleFolder(folder);
    return;
  }

  const li = e.target.closest(".clip");
  const item = allItems.find((i) => i.id === li?.dataset.id);
  if (!item) return;
  if (action === "expand") toggleItem(item);
  else if (action && e.detail > 1) return; // a double click, and by now this can be the next item
  else if (action === "edit") openSaveDialog(item);
  else if (action === "star") star(item);
  else if (action === "delete") deleteItem(item);
  else if (!getSelection().toString()) copyItem(item, li, e.detail === 0);
});

function toggleFolder(name) {
  if (!closedFolders.delete(name)) closedFolders.add(name);
  renderList();
}

function toggleItem(item) {
  if (!openItems.delete(item.id)) openItems.add(item.id);
  const li = els.list.querySelector(`[data-id="${item.id}"]`);
  const focused = document.activeElement;
  const index = [...li.querySelectorAll("button")].indexOf(focused);
  const fresh = buildClip(item, getQuery());
  li.replaceWith(fresh);
  if (index !== -1) fresh.querySelectorAll("button")[index].focus();
}

// ---- Item actions ----

// From the keyboard, copying is the last thing you do here: close, so that
// focus is back on the page and ready to paste.
async function copyItem(item, li, close) {
  try {
    await navigator.clipboard.writeText(item.text);
  } catch (e) {
    return showToast("Chrome didn't allow the copy. Try again.");
  }
  li.classList.add("copied");
  setTimeout(() => li.classList.remove("copied"), 450);
  showToast("Copied");
  if (close) setTimeout(() => window.close(), 250);
}

// Sends a change and shows its result, whether it worked or not. One at a time,
// since the list may look different afterwards.
async function changeItem(msg, toast, undo) {
  if (changing) return;
  changing = true;
  let res;
  try {
    res = await send(msg);
    await loadHistory();
  } finally {
    changing = false;
  }
  if (res.ok) showToast(toast, undo && { label: "Undo", run: () => undo(res) });
  else showToast(describeFailure(res));
}

function star(item) {
  if (status.state !== "ready") {
    requireUnlock({ type: "star", itemId: item.id });
  } else if (item.starred) {
    changeItem({ type: "UNSTAR_ITEM", id: item.id }, "Moved back to Recent", () =>
      changeItem({ type: "SAVE_ITEM", id: item.id, folder: item.folder }, `Back in ${folderOf(item)}`)
    );
  } else {
    openSaveDialog(item);
  }
}

async function deleteItem(item) {
  if (item.starred) {
    const what = item.label || (item.hidden ? "A hidden clip" : preview(item.text));
    if (!(await askConfirm("Delete this saved item?", what, "Delete"))) return;
  }
  await changeItem({ type: "DELETE_ITEM", id: item.id }, "Deleted", ({ removed }) =>
    changeItem({ type: "RESTORE_ITEM", entry: removed }, "Put back")
  );
}

// ---- Keyboard: up and down walk the list, left and right close and open ----

function listStops() {
  return [...els.list.querySelectorAll(".clip__copy, .folder__toggle")];
}

els["view-main"].addEventListener("keydown", (e) => {
  if (e.isComposing) return; // Enter and the arrows are choosing a character
  // Holding one of these down would go through the whole list.
  if (e.repeat && (e.key === "Delete" || e.key === "Enter")) return e.preventDefault();

  const inSearch = e.target === els.search;
  if (inSearch && e.key === "Enter") {
    els.list.querySelector(".clip__copy")?.click(); // the top result
    return;
  }

  const stops = listStops();
  const position = stops.indexOf(e.target);
  if (!inSearch && position === -1) return;

  if (e.key === "ArrowDown" || (e.key === "ArrowUp" && !inSearch)) {
    e.preventDefault();
    const next = position + (e.key === "ArrowDown" ? 1 : -1);
    if (next < 0) els.search.focus();
    else stops[next]?.focus();
    return;
  }
  if (inSearch) return;

  const item = allItems.find((i) => i.id === e.target.parentElement.dataset.id);
  const folder = e.target.closest(".folder__row")?.parentElement.dataset.folder;
  if (e.key === "Delete" && item) {
    deleteItem(item);
  } else if (e.key === "ArrowRight" || e.key === "ArrowLeft") {
    const open = item ? openItems.has(item.id) : !closedFolders.has(folder);
    if (open === (e.key === "ArrowRight")) return;
    if (item) toggleItem(item);
    else toggleFolder(folder);
  }
});

// ---- Save dialog: starring, editing, and writing something new ----

function openSaveDialog(item) {
  const starring = item && !item.starred;
  els.saveTitle.textContent = !item ? "New clip" : starring ? "Save clip" : "Edit clip";
  els.saveText.value = item?.text ?? "";
  // A text area normalizes line endings, so compare against what it made of it.
  saveTarget = { id: item?.id, text: els.saveText.value };
  els.saveLabel.value = item?.label ?? "";
  els.saveHidden.checked = !!item?.hidden;

  const saved = allItems.filter((i) => i.starred);
  const lastUsed = saved.length > 0 ? folderOf(saved[0]) : DEFAULT_FOLDER;
  const folders = [...new Set(saved.map(folderOf))].sort((a, b) => a.localeCompare(b));
  els.saveFolder.value = item?.starred ? folderOf(item) : lastUsed;
  els.folderChips.replaceChildren(
    ...folders.map((folder) => {
      const chip = make("button", "chip");
      chip.append(make("span", "", folder));
      chip.addEventListener("click", () => {
        els.saveFolder.value = folder;
        markFolderChip();
      });
      return chip;
    })
  );
  markFolderChip();

  hideError(els.saveError);
  els.savePanel.showModal();
  if (starring) els.saveFolder.select();
  else (item ? els.saveLabel : els.saveText).focus();
}

function markFolderChip() {
  for (const chip of els.folderChips.children) {
    chip.setAttribute("aria-pressed", String(chip.textContent === els.saveFolder.value.trim()));
  }
}

els.newBtn.addEventListener("click", () => openSaveDialog(null));
els.saveFolder.addEventListener("input", markFolderChip);
els.saveText.addEventListener("keydown", (e) => {
  if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) els.saveForm.requestSubmit();
});

onSubmit(els.saveForm, async () => {
  if (!saveTarget) return;
  hideError(els.saveError);
  const { id, text } = saveTarget;
  const folder = els.saveFolder.value.trim() || DEFAULT_FOLDER;
  const res = await send({
    type: "SAVE_ITEM",
    id,
    text: els.saveText.value === text && id ? undefined : els.saveText.value,
    label: els.saveLabel.value,
    folder,
    hidden: els.saveHidden.checked,
  });
  if (!res.ok) return showError(els.saveError, describeFailure(res));
  closedFolders.delete(folder);
  els.savePanel.close();
  await loadHistory();
  showToast(`Saved in ${folder}`);
});

els.savePanel.addEventListener("close", () => {
  saveTarget = null;
  els.saveText.value = "";
});

// ---- Rename folder ----

function openRenameDialog(folder) {
  renameTarget = folder;
  els.renameInput.value = folder;
  els.renameNote.classList.add("hidden");
  els.renamePanel.showModal();
  els.renameInput.select();
}

els.renameInput.addEventListener("input", () => {
  const name = els.renameInput.value.trim();
  const taken = allItems.some((item) => item.starred && folderOf(item) === name);
  els.renameNote.classList.toggle("hidden", !taken || name === renameTarget);
});

onSubmit(els.renameForm, async () => {
  const from = renameTarget;
  const to = els.renameInput.value.trim();
  if (!from || !to) return;
  els.renamePanel.close();
  if (from !== to) await changeItem({ type: "RENAME_FOLDER", from, to }, `Renamed to ${to}`);
});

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
  const items = plural(info.count, "item", "items");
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
  if (status.state === "needs-setup") return "restore";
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

function describeImport({ added, savedOverLimit, recentOverLimit, unreadable }) {
  const leftOut = savedOverLimit || recentOverLimit;
  const nothing = leftOut ? "Nothing added" : "Nothing new to add";
  const parts = [added === 0 ? nothing : `Imported ${plural(added, "item", "items")}`];
  if (savedOverLimit) parts.push(`${savedOverLimit} left out because Saved is full`);
  if (recentOverLimit) parts.push(`${recentOverLimit} left out because Recent is full`);
  if (unreadable) parts.push(`${unreadable} couldn't be read`);
  return parts.join(", ") + ".";
}

// Usually the page answers right away. A busy one can take forever, so don't keep
// the clips waiting for it.
async function start() {
  const found = findPage().then((site) => {
    page = site;
  });
  await Promise.race([found, new Promise((resolve) => setTimeout(resolve, 150))]);
  const late = page === undefined;
  await init();
  if (!late) return;
  await found;
  await refreshStatus();
}

start();
