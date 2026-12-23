// All encryption, key management, and storage lives here, in the
// background service worker. The popup never touches raw storage or
// keys directly. It only ever talks to this file via messages.
//
// Two independent encryption keys exist:
//  - The PASSPHRASE key (derived from what you type in, never stored).
//    Saved items are ALWAYS under this key, no matter what. Starring
//    something requires having this key available (i.e. being unlocked).
//  - The RECENT key (a random key stored locally, no passphrase needed).
//    Only ever used for unstarred Recent items, and only if the person
//    has explicitly turned that convenience on. Never used for Saved.

const RECENT_LIMIT = 30;
const SAVED_LIMIT = 300;
const MAX_CLIP_CHARS = 20000; // content.js sends one more than this, so a cut-off clip can be flagged
const MAX_FOLDER_CHARS = 60;
const MIN_PASSPHRASE_CHARS = 8;

const KDF_ITERATIONS = 600000;
const LEGACY_KDF_ITERATIONS = 300000; // vaults from 1.0.x, which didn't record a count
const MAX_KDF_ITERATIONS = 10000000; // a backup file asking for more than this would only hang the browser

const VERIFY_PLAINTEXT = "safeclip-verify-v1";
const VERIFY_AAD = "safeclip-verifier";
const PADDING_BLOCK = 256;

const AUTO_LOCK_ALARM = "safeclip-auto-lock";
const DEFAULT_AUTO_LOCK_MINUTES = 15;

const MAX_ATTEMPTS_BEFORE_LOCKOUT = 5;
const BASE_LOCKOUT_MS = 30 * 1000;
const MAX_LOCKOUT_MS = 5 * 60 * 1000;

// Chrome lets content scripts read storage.local by default. Ours never needs
// to, and the Recent key lives there, so shut that off.
chrome.storage.local.setAccessLevel?.({ accessLevel: "TRUSTED_CONTEXTS" })?.catch(() => {});

// Every operation reads the vault, changes it, and writes it back. Two of those
// overlapping would drop one of the changes, so they run strictly one at a time.
let queue = Promise.resolve();
function enqueue(task) {
  const run = queue.then(task);
  queue = run.catch(() => {});
  return run;
}

// Base64 is most of the work of opening a vault. Chrome 140 and up do it
// natively, which is far quicker than going through atob() and btoa().
function bufToBase64(buf) {
  const bytes = new Uint8Array(buf);
  if (bytes.toBase64) return bytes.toBase64();
  let binary = "";
  for (let i = 0; i < bytes.length; i += 8192) {
    binary += String.fromCharCode(...bytes.subarray(i, i + 8192));
  }
  return btoa(binary);
}

function base64ToBytes(b64) {
  if (Uint8Array.fromBase64) return Uint8Array.fromBase64(b64);
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

// ---------- Config / settings / unlock-attempt state ----------

async function getConfig() {
  const { config } = await chrome.storage.local.get("config");
  return config || null;
}

async function getSettings() {
  const { settings } = await chrome.storage.local.get("settings");
  return { autoLockMinutes: DEFAULT_AUTO_LOCK_MINUTES, paused: false, ...settings };
}

async function saveSettings(changes) {
  await chrome.storage.local.set({ settings: { ...(await getSettings()), ...changes } });
}

async function getUnlockState() {
  const { unlockState } = await chrome.storage.local.get("unlockState");
  return unlockState || { failedAttempts: 0, lockoutUntil: null };
}

async function saveUnlockState(state) {
  await chrome.storage.local.set({ unlockState: state });
}

async function readHistory() {
  const { history = [] } = await chrome.storage.local.get("history");
  return history;
}

// Ids are random, so sorting by them keeps the stored order from revealing
// which items are newest or starred.
function sortForStorage(entries) {
  return [...entries].sort((a, b) => (a.id < b.id ? -1 : 1));
}

async function writeHistory(entries) {
  await chrome.storage.local.set({ history: sortForStorage(entries) });
}

// ---------- Key derivation & crypto primitives ----------

async function deriveKeyFromPassphrase(passphrase, saltB64, iterations) {
  const baseKey = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(passphrase),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt: base64ToBytes(saltB64), iterations, hash: "SHA-256" },
    baseKey,
    { name: "AES-GCM", length: 256 },
    true, // cacheSessionKey() has to export it
    ["encrypt", "decrypt"]
  );
}

function importAesKey(jwk) {
  return crypto.subtle.importKey("jwk", jwk, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
}

async function encryptBytes(key, bytes, aad) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const additionalData = new TextEncoder().encode(aad);
  const cipherBuf = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData }, key, bytes);
  return { iv: bufToBase64(iv), data: bufToBase64(cipherBuf) };
}

async function decryptText(key, { iv, data }, aad) {
  const params = {
    name: "AES-GCM",
    iv: base64ToBytes(iv),
    additionalData: new TextEncoder().encode(aad),
  };
  return new TextDecoder().decode(await crypto.subtle.decrypt(params, key, base64ToBytes(data)));
}

// ---------- Entries ----------

async function sealEntry(envelope, key, id) {
  // Pad with spaces, which JSON.parse ignores, so the stored size doesn't give
  // away the length of a short clip such as a password or a PIN.
  const json = new TextEncoder().encode(JSON.stringify(envelope));
  const padded = new Uint8Array(Math.ceil(json.length / PADDING_BLOCK) * PADDING_BLOCK).fill(0x20);
  padded.set(json);
  return { id, ...(await encryptBytes(key, padded, id)) };
}

// Opens one entry with whichever key fits. An entry none of them opens (e.g.
// Saved while locked) comes back with a null envelope, so that anything
// rewriting the vault can carry it over instead of dropping it.
async function openEntry(entry, keys) {
  for (const key of keys) {
    if (!key) continue;
    try {
      const raw = JSON.parse(await decryptText(key, entry, entry.id));
      if (typeof raw.text !== "string") continue;
      const envelope = {
        text: raw.text,
        ts: Number.isFinite(raw.ts) ? raw.ts : 0,
        starred: !!raw.starred,
        folder: typeof raw.folder === "string" ? raw.folder : null,
      };
      if (raw.truncated) envelope.truncated = true;
      return { entry, envelope, key };
    } catch (e) {
      // try the next key
    }
  }
  return { entry, envelope: null, key: null };
}

function openHistory(history, keys) {
  return Promise.all(history.map((entry) => openEntry(entry, keys)));
}

// Puts every entry under the key its tier calls for. Entries already there, or
// that no key opens, pass through untouched.
async function rekeyHistory(history, readKeys, passKey, recentKey) {
  const items = await openHistory(history, readKeys);
  return Promise.all(
    items.map(({ entry, envelope, key }) => {
      if (!envelope) return entry;
      const target = envelope.starred ? passKey : recentKey || passKey;
      return key === target ? entry : sealEntry(envelope, target, entry.id);
    })
  );
}

const isSaved = (item) => !!item.envelope?.starred;
const isRecent = (item) => !!item.envelope && !item.envelope.starred;

// Only Recent is ever pruned. Saved items are kept until they are deleted.
function pruneRecent(items) {
  const recent = items
    .filter(isRecent)
    .sort((a, b) => b.envelope.ts - a.envelope.ts)
    .slice(0, RECENT_LIMIT);
  return [...items.filter((item) => !isRecent(item)), ...recent].map((item) => item.entry);
}

// ---------- Session key cache (memory-only, wiped when Chrome fully closes) ----------

async function cacheSessionKey(key, config) {
  const jwk = await crypto.subtle.exportKey("jwk", key);
  await chrome.storage.session.set({ activeKeyJwk: jwk, activeKeySalt: config.saltB64 });
}

async function getSessionKey(config) {
  const { activeKeyJwk, activeKeySalt, lockAt } = await chrome.storage.session.get([
    "activeKeyJwk",
    "activeKeySalt",
    "lockAt",
  ]);
  // The salt ties the key to one vault. Encrypting under a key that doesn't
  // match the stored config would leave items nothing can open again.
  if (!activeKeyJwk || activeKeySalt !== config.saltB64) return null;
  // Alarms don't fire while the computer sleeps, so check the deadline too.
  if (lockAt && Date.now() >= lockAt) {
    await lockNow();
    return null;
  }
  return importAesKey(activeKeyJwk);
}

// ---------- The Recent-tier key (only used if explicitly allowed) ----------

async function generateRecentKey() {
  const key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, [
    "encrypt",
    "decrypt",
  ]);
  return { key, jwk: await crypto.subtle.exportKey("jwk", key) };
}

async function loadRecentKey() {
  const { recentKeyJwk } = await chrome.storage.local.get("recentKeyJwk");
  return recentKeyJwk ? importAesKey(recentKeyJwk) : null;
}

async function getOrCreateRecentKey() {
  const existing = await loadRecentKey();
  if (existing) return existing;
  const { key, jwk } = await generateRecentKey();
  await chrome.storage.local.set({ recentKeyJwk: jwk });
  return key;
}

async function getActiveKeys(config) {
  return {
    passKey: await getSessionKey(config),
    recentKey: config.allowRecentWithoutPassphrase ? await getOrCreateRecentKey() : null,
  };
}

// ---------- Auto-lock ----------

async function scheduleAutoLock() {
  const { autoLockMinutes } = await getSettings();
  if (!autoLockMinutes) {
    await chrome.alarms.clear(AUTO_LOCK_ALARM);
    await chrome.storage.session.remove("lockAt");
    return;
  }
  const lockAt = Date.now() + autoLockMinutes * 60000;
  await chrome.alarms.create(AUTO_LOCK_ALARM, { when: lockAt }); // replaces the previous one
  await chrome.storage.session.set({ lockAt });
}

async function lockNow() {
  await chrome.storage.session.remove(["activeKeyJwk", "activeKeySalt", "lockAt"]);
  await chrome.alarms.clear(AUTO_LOCK_ALARM);
}

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name !== AUTO_LOCK_ALARM) return;
  enqueue(async () => {
    // Activity may have pushed the deadline out while this was waiting its turn.
    const { lockAt } = await chrome.storage.session.get("lockAt");
    if (!lockAt || Date.now() >= lockAt) await lockNow();
  });
});

// ---------- Passphrase verify / throttle (shared by everything that takes one) ----------

async function createPassphraseConfig(passphrase) {
  const saltB64 = bufToBase64(crypto.getRandomValues(new Uint8Array(16)));
  const key = await deriveKeyFromPassphrase(passphrase, saltB64, KDF_ITERATIONS);
  const verify = await encryptBytes(key, new TextEncoder().encode(VERIFY_PLAINTEXT), VERIFY_AAD);
  return {
    key,
    fields: {
      saltB64,
      iterations: KDF_ITERATIONS,
      verifyIv: verify.iv,
      verifyData: verify.data,
    },
  };
}

async function keyOpensVault(key, config) {
  try {
    const verifier = { iv: config.verifyIv, data: config.verifyData };
    return (await decryptText(key, verifier, VERIFY_AAD)) === VERIFY_PLAINTEXT;
  } catch (e) {
    return false;
  }
}

async function verifyPassphrase(passphrase, config) {
  const iterations = config.iterations || LEGACY_KDF_ITERATIONS;
  const key = await deriveKeyFromPassphrase(passphrase, config.saltB64, iterations);
  return (await keyOpensVault(key, config)) ? key : null;
}

// Unlocking, changing the passphrase and replacing the vault are all ways to
// guess a passphrase, so all of them have to hit the same throttle, or one
// becomes a bypass of the others.
async function attemptPassphrase(passphrase, config) {
  const state = await getUnlockState();
  if (state.lockoutUntil && Date.now() < state.lockoutUntil) {
    return { key: null, lockedUntil: state.lockoutUntil };
  }

  const key = await verifyPassphrase(passphrase, config);

  if (key) {
    await saveUnlockState({ failedAttempts: 0, lockoutUntil: null });
    return { key, lockedUntil: null };
  }

  const attempts = state.failedAttempts + 1;
  let lockoutUntil = null;
  if (attempts >= MAX_ATTEMPTS_BEFORE_LOCKOUT) {
    const extra = attempts - MAX_ATTEMPTS_BEFORE_LOCKOUT;
    lockoutUntil = Date.now() + Math.min(BASE_LOCKOUT_MS * 2 ** extra, MAX_LOCKOUT_MS);
  }
  await saveUnlockState({ failedAttempts: attempts, lockoutUntil });
  return { key: null, lockedUntil: lockoutUntil };
}

function isAcceptablePassphrase(passphrase) {
  return typeof passphrase === "string" && passphrase.length >= MIN_PASSPHRASE_CHARS;
}

// ---------- Setup / unlock / rotate / erase ----------

async function setupPassphrase(passphrase, allowRecentWithoutPassphrase) {
  // Running setup over an existing vault would orphan everything in it.
  if (await getConfig()) return { ok: false, reason: "already-set-up" };
  if (!isAcceptablePassphrase(passphrase)) return { ok: false, reason: "weak-passphrase" };

  const { key, fields } = await createPassphraseConfig(passphrase);
  const config = { ...fields, allowRecentWithoutPassphrase };
  await chrome.storage.local.set({
    config,
    unlockState: { failedAttempts: 0, lockoutUntil: null },
  });
  await cacheSessionKey(key, config);
  await scheduleAutoLock();
  return { ok: true };
}

// Derives a new passphrase key and moves the vault onto it.
async function moveVaultToNewKey(config, oldKey, passphrase) {
  const { key, fields } = await createPassphraseConfig(passphrase);
  // 1.0.x could leave a Recent key behind after the setting was turned off, so
  // read with whatever is stored, but only write with it if it's still wanted.
  const storedRecentKey = await loadRecentKey();
  const recentKey = config.allowRecentWithoutPassphrase ? storedRecentKey : null;
  const history = await rekeyHistory(await readHistory(), [oldKey, storedRecentKey], key, recentKey);

  // One write on purpose. If the config and the entries were saved separately,
  // being interrupted in between would leave a vault that can't be opened.
  const newConfig = { ...config, ...fields };
  await chrome.storage.local.set({ config: newConfig, history: sortForStorage(history) });
  if (!config.allowRecentWithoutPassphrase) await chrome.storage.local.remove("recentKeyJwk");
  await cacheSessionKey(key, newConfig);
}

async function unlockWithPassphrase(passphrase) {
  const config = await getConfig();
  if (!config) return { ok: false };

  const { key, lockedUntil } = await attemptPassphrase(passphrase, config);
  if (!key) return { ok: false, lockedUntil };

  await cacheSessionKey(key, config);
  await scheduleAutoLock();

  // The passphrase is only at hand right now, so this is the moment to bring
  // a vault from an older version up to the current iteration count.
  if ((config.iterations || LEGACY_KDF_ITERATIONS) < KDF_ITERATIONS) {
    try {
      await moveVaultToNewKey(config, key, passphrase);
    } catch (e) {
      // Nothing was written, the vault still works as it is. Retried next unlock.
    }
  }
  return { ok: true };
}

async function rotatePassphrase(oldPassphrase, newPassphrase) {
  const config = await getConfig();
  if (!config) return { ok: false, reason: "no-passphrase" };
  if (!isAcceptablePassphrase(newPassphrase)) return { ok: false, reason: "weak-passphrase" };

  const { key: oldKey, lockedUntil } = await attemptPassphrase(oldPassphrase, config);
  if (!oldKey) return { ok: false, reason: "wrong-passphrase", lockedUntil };

  await moveVaultToNewKey(config, oldKey, newPassphrase);
  await scheduleAutoLock();
  return { ok: true };
}

async function setAllowRecentWithoutPassphrase(allow) {
  const config = await getConfig();
  if (!config) return { ok: false };
  if (!!config.allowRecentWithoutPassphrase === allow) return { ok: true };

  // Changing this requires being unlocked either way: turning it on means
  // moving existing Recent items OFF the passphrase key, turning it off
  // means moving them BACK onto it, and both directions need the real key.
  const passKey = await getSessionKey(config);
  if (!passKey) return { ok: false, reason: "needs-unlock" };

  const oldRecentKey = await loadRecentKey();
  const fresh = allow ? await generateRecentKey() : null;
  const history = await rekeyHistory(
    await readHistory(),
    [passKey, oldRecentKey],
    passKey,
    fresh?.key
  );

  const changes = {
    config: { ...config, allowRecentWithoutPassphrase: allow },
    history: sortForStorage(history),
  };
  if (fresh) changes.recentKeyJwk = fresh.jwk;
  await chrome.storage.local.set(changes);
  if (!fresh) await chrome.storage.local.remove("recentKeyJwk");
  return { ok: true };
}

async function eraseEverything() {
  await lockNow();
  await chrome.storage.local.clear();
  await refreshBadge();
  return { ok: true };
}

async function getStatus() {
  const config = await getConfig();
  if (!config) return { state: "needs-setup" };

  const allowRecentWithoutPassphrase = !!config.allowRecentWithoutPassphrase;
  const { autoLockMinutes, paused } = await getSettings();
  const shared = { allowRecentWithoutPassphrase, autoLockMinutes, paused };

  if (await getSessionKey(config)) {
    const { lockAt } = await chrome.storage.session.get("lockAt");
    return { ...shared, state: "ready", lockAt: lockAt || null };
  }

  const { lockoutUntil } = await getUnlockState();
  return {
    ...shared,
    state: allowRecentWithoutPassphrase ? "ready-partial" : "needs-unlock",
    lockedUntil: lockoutUntil && Date.now() < lockoutUntil ? lockoutUntil : null,
  };
}

// ---------- Settings ----------

async function setAutoLockMinutes(minutes) {
  const valid = Number.isInteger(minutes) && minutes > 0;
  await saveSettings({ autoLockMinutes: valid ? minutes : null });
  return extendSession();
}

async function extendSession() {
  const config = await getConfig();
  if (!config || !(await getSessionKey(config))) return { ok: false, reason: "needs-unlock" };
  await scheduleAutoLock();
  return { ok: true };
}

async function setPaused(paused) {
  await saveSettings({ paused });
  await refreshBadge();
  return { ok: true };
}

// The badge is the only sign of a paused SafeClip while the popup is closed.
async function refreshBadge() {
  const { paused } = await getSettings();
  await chrome.action.setBadgeBackgroundColor({ color: "#5b6472" });
  await chrome.action.setBadgeText({ text: paused ? "off" : "" });
  await chrome.action.setTitle({ title: paused ? "SafeClip (paused)" : "SafeClip" });
}

// Nobody is looking at the popup when a copy fails to save, so say it here.
// Deleting something puts the normal badge back.
async function showFullBadge() {
  await chrome.action.setBadgeBackgroundColor({ color: "#b3403a" });
  await chrome.action.setBadgeText({ text: "full" });
  await chrome.action.setTitle({ title: "SafeClip is full. The last copy was not saved." });
}

chrome.runtime.onStartup.addListener(() => enqueue(refreshBadge));
chrome.runtime.onInstalled.addListener(() => enqueue(refreshBadge));

// ---------- Clip storage ----------

async function addClip(rawText) {
  if (typeof rawText !== "string" || !rawText.trim()) return { ok: false };
  const config = await getConfig();
  if (!config || (await getSettings()).paused) return { ok: false };

  const { passKey, recentKey } = await getActiveKeys(config);
  if (passKey) await scheduleAutoLock();

  const writeKey = recentKey || passKey; // fixed by the setting, not by current lock state
  if (!writeKey) return { ok: false }; // locked, and Recent isn't allowed without unlocking

  const text = rawText.slice(0, MAX_CLIP_CHARS);
  const items = await openHistory(await readHistory(), [recentKey, passKey]);

  const readable = items.filter((item) => item.envelope);
  if (readable.length > 0) {
    const newest = readable.reduce((a, b) => (a.envelope.ts > b.envelope.ts ? a : b));
    if (newest.envelope.text === text) return { ok: true };
  }

  const envelope = { text, ts: Date.now(), starred: false, folder: null };
  if (rawText.length > MAX_CLIP_CHARS) envelope.truncated = true;
  const entry = await sealEntry(envelope, writeKey, crypto.randomUUID());

  // Copying something that is already in Recent moves it to the top.
  const others = items.filter((item) => !(isRecent(item) && item.envelope.text === text));
  await writeHistory(pruneRecent([...others, { entry, envelope }]));
  return { ok: true };
}

async function decryptAll() {
  const config = await getConfig();
  if (!config) return { history: [] };

  const { passKey, recentKey } = await getActiveKeys(config);
  if (passKey) await scheduleAutoLock();
  if (!passKey && !recentKey) return { history: [] };

  const items = await openHistory(await readHistory(), [passKey, recentKey]);
  return {
    history: items
      .filter((item) => item.envelope)
      .map((item) => ({ id: item.entry.id, ...item.envelope })),
  };
}

async function setItemMeta(id, starred, folder) {
  const config = await getConfig();
  if (!config) return { ok: false };

  // Any change to starred status needs the real passphrase key. Saved
  // always lives there, so there's nothing to promote to or read from
  // without it.
  const { passKey, recentKey } = await getActiveKeys(config);
  if (!passKey) return { ok: false, reason: "needs-unlock" };

  const items = await openHistory(await readHistory(), [passKey, recentKey]);
  const item = items.find((i) => i.entry.id === id);
  if (!item?.envelope) return { ok: false, reason: "not-found" };

  const { envelope } = item;
  if (starred && !envelope.starred && items.filter(isSaved).length >= SAVED_LIMIT) {
    return { ok: false, reason: "saved-full", limit: SAVED_LIMIT };
  }

  const folderName = typeof folder === "string" ? folder.trim().slice(0, MAX_FOLDER_CHARS) : "";
  envelope.starred = starred;
  if (starred) envelope.folder = folderName || envelope.folder || "General";
  // An unstarred item rejoins Recent, where the oldest entries are pruned.
  // Keeping its original timestamp would delete it right away once Recent is full.
  else envelope.ts = Date.now();

  item.entry = await sealEntry(envelope, starred ? passKey : recentKey || passKey, id);
  await writeHistory(pruneRecent(items));
  return { ok: true };
}

// Hands back the encrypted entry, so the popup can offer to undo.
async function deleteItem(id) {
  const history = await readHistory();
  const removed = history.find((entry) => entry.id === id);
  if (!removed) return { ok: false, reason: "not-found" };
  await writeHistory(history.filter((entry) => entry !== removed));
  await refreshBadge();
  return { ok: true, removed };
}

async function restoreItem(entry) {
  const config = await getConfig();
  if (!config || !isWellFormedEntry(entry)) return { ok: false };

  const { passKey, recentKey } = await getActiveKeys(config);
  const history = await readHistory();
  if (history.some((existing) => existing.id === entry.id)) return { ok: true };
  const { envelope } = await openEntry(entry, [passKey, recentKey]);
  if (!envelope) return { ok: false, reason: "needs-unlock" };

  await writeHistory([...history, { id: entry.id, iv: entry.iv, data: entry.data }]);
  return { ok: true };
}

async function clearRecent() {
  const config = await getConfig();
  if (!config) return { ok: false };
  const { passKey, recentKey } = await getActiveKeys(config);
  if (!passKey) return { ok: false, reason: "needs-unlock" };

  const items = await openHistory(await readHistory(), [passKey, recentKey]);
  await writeHistory(items.filter((item) => !isRecent(item)).map((item) => item.entry));
  await refreshBadge();
  return { ok: true };
}

// ---------- Backup export / import ----------

function isWellFormedEntry(entry) {
  return [entry?.id, entry?.iv, entry?.data].every((field) => typeof field === "string");
}

async function exportBackup() {
  const config = await getConfig();
  if (!config) return { ok: false };
  const { passKey, recentKey } = await getActiveKeys(config);
  if (!passKey) return { ok: false, reason: "needs-unlock" };

  // Recent goes into the file under the passphrase key too, whatever the
  // setting says, so the file is useless without the passphrase.
  const history = await rekeyHistory(await readHistory(), [passKey, recentKey], passKey, null);
  return {
    ok: true,
    backup: { format: "safeclip-backup", version: 4, exportedAt: Date.now(), config, history },
  };
}

// Backup files can come from anywhere. Keep only the fields we know, and only
// if they make sense.
function parseBackup(backup) {
  const c = backup?.config;
  const history = backup?.history ?? [];
  if (backup?.format !== "safeclip-backup" || !c || !Array.isArray(history)) return null;
  if (![c.saltB64, c.verifyIv, c.verifyData].every((field) => typeof field === "string")) return null;

  // Never accept a weaker key than we would have made ourselves back then.
  const iterations = c.iterations ?? LEGACY_KDF_ITERATIONS;
  if (!Number.isInteger(iterations)) return null;
  if (iterations < LEGACY_KDF_ITERATIONS || iterations > MAX_KDF_ITERATIONS) return null;

  try {
    if (base64ToBytes(c.saltB64).length < 16) return null;
  } catch (e) {
    return null;
  }

  return {
    config: {
      saltB64: c.saltB64,
      iterations,
      verifyIv: c.verifyIv,
      verifyData: c.verifyData,
      allowRecentWithoutPassphrase: !!c.allowRecentWithoutPassphrase,
    },
    history: history.filter(isWellFormedEntry),
    recentKeyJwk: backup.recentKeyJwk, // only in files from 1.0.x
    exportedAt: Number.isFinite(backup.exportedAt) ? backup.exportedAt : null,
  };
}

function isSameVaultKey(a, b) {
  const iterations = (config) => config.iterations || LEGACY_KDF_ITERATIONS;
  return !!a && !!b && a.saltB64 === b.saltB64 && iterations(a) === iterations(b);
}

async function inspectBackup(backup) {
  const parsed = parseBackup(backup);
  if (!parsed) return { ok: false, reason: "invalid" };
  return {
    ok: true,
    count: parsed.history.length,
    exportedAt: parsed.exportedAt,
    needsBackupPassphrase: !isSameVaultKey(parsed.config, await getConfig()),
  };
}

async function importBackup({ backup, mode, backupPassphrase, currentPassphrase }) {
  const parsed = parseBackup(backup);
  if (!parsed) return { ok: false, reason: "invalid" };

  const config = await getConfig();
  const replacing = !config || mode === "replace";

  // Replacing a vault takes its current passphrase, even while unlocked.
  let currentKey = null;
  if (config && replacing) {
    if (!currentPassphrase) return { ok: false, reason: "passphrase-required" };
    const { key, lockedUntil } = await attemptPassphrase(currentPassphrase, config);
    if (!key) return { ok: false, reason: "wrong-passphrase", lockedUntil };
    currentKey = key;
  } else if (config) {
    currentKey = await getSessionKey(config);
    if (!currentKey) return { ok: false, reason: "needs-unlock" };
  }

  // Prove the backup opens before touching anything. Otherwise a forgotten
  // passphrase would swap a working vault for one nobody can read.
  let backupKey;
  if (isSameVaultKey(parsed.config, config)) {
    if (!(await keyOpensVault(currentKey, parsed.config))) return { ok: false, reason: "invalid" };
    backupKey = currentKey;
  } else {
    if (!backupPassphrase) return { ok: false, reason: "backup-passphrase-required" };
    backupKey = await verifyPassphrase(backupPassphrase, parsed.config);
    if (!backupKey) return { ok: false, reason: "wrong-backup-passphrase" };
  }

  let backupRecentKey = null;
  try {
    if (parsed.recentKeyJwk) backupRecentKey = await importAesKey(parsed.recentKeyJwk);
  } catch (e) {
    // damaged key, the entries under it are counted as unreadable below
  }

  const opened = await openHistory(parsed.history, [backupKey, backupRecentKey]);
  const readable = opened.filter((item) => item.envelope);
  const unreadable = opened.length - readable.length;

  if (!replacing) return { ...(await mergeItems(readable, config, currentKey)), unreadable };

  // The file may have been lying around for a while with its Recent key in it,
  // so don't adopt that key, make a new one.
  const fresh = parsed.config.allowRecentWithoutPassphrase ? await generateRecentKey() : null;
  const history = await rekeyHistory(
    readable.map((item) => item.entry),
    [backupKey, backupRecentKey],
    backupKey,
    fresh?.key
  );
  const changes = {
    config: parsed.config,
    history: sortForStorage(history),
    unlockState: { failedAttempts: 0, lockoutUntil: null },
  };
  if (fresh) changes.recentKeyJwk = fresh.jwk;
  await chrome.storage.local.set(changes);
  if (!fresh) await chrome.storage.local.remove("recentKeyJwk");
  await cacheSessionKey(backupKey, parsed.config);
  await scheduleAutoLock();
  return { ok: true, added: history.length, unreadable };
}

// Adds what the vault doesn't have yet, re-encrypted under its own keys.
async function mergeItems(incoming, config, passKey) {
  const recentKey = config.allowRecentWithoutPassphrase ? await getOrCreateRecentKey() : null;
  const items = await openHistory(await readHistory(), [passKey, recentKey]);
  const savedKey = ({ folder, text }) => JSON.stringify([folder || "General", text]);

  const knownSaved = new Set(items.filter(isSaved).map((item) => savedKey(item.envelope)));
  const knownTexts = new Set(items.filter((i) => i.envelope).map((item) => item.envelope.text));
  let savedCount = items.filter(isSaved).length;
  let overLimit = 0;
  const addedIds = new Set();

  // Saved first, so something both starred and recent in the file isn't added twice.
  for (const { envelope } of [...incoming.filter(isSaved), ...incoming.filter(isRecent)]) {
    if (envelope.starred ? knownSaved.has(savedKey(envelope)) : knownTexts.has(envelope.text)) continue;
    if (envelope.starred && savedCount >= SAVED_LIMIT) {
      overLimit++;
      continue;
    }
    const target = envelope.starred ? passKey : recentKey || passKey;
    const entry = await sealEntry(envelope, target, crypto.randomUUID());
    items.push({ entry, envelope });
    addedIds.add(entry.id);
    knownTexts.add(envelope.text);
    if (envelope.starred) {
      knownSaved.add(savedKey(envelope));
      savedCount++;
    }
  }

  const history = pruneRecent(items);
  await writeHistory(history);
  return { ok: true, added: history.filter((entry) => addedIds.has(entry.id)).length, overLimit };
}

// ---------- Message router ----------

// A content script runs inside the web page's process, so a compromised page
// could send anything a content script can. All it may do is hand in a copy.
const CONTENT_SCRIPT_HANDLERS = {
  CLIP_COPY: (msg) => addClip(msg.text),
};

const POPUP_HANDLERS = {
  GET_STATUS: () => getStatus(),
  SETUP_PASSPHRASE: (msg) => setupPassphrase(msg.passphrase, !!msg.allowRecentWithoutPassphrase),
  UNLOCK: (msg) => unlockWithPassphrase(msg.passphrase),
  LOCK_NOW: () => lockNow().then(() => ({ ok: true })),
  EXTEND_SESSION: () => extendSession(),
  ROTATE_PASSPHRASE: (msg) => rotatePassphrase(msg.oldPassphrase, msg.newPassphrase),
  ERASE_EVERYTHING: () => eraseEverything(),

  SET_AUTO_LOCK_MINUTES: (msg) => setAutoLockMinutes(msg.minutes),
  SET_ALLOW_RECENT_WITHOUT_PASSPHRASE: (msg) => setAllowRecentWithoutPassphrase(!!msg.value),
  SET_PAUSED: (msg) => setPaused(!!msg.value),

  DECRYPT_ALL: () => decryptAll(),
  SET_ITEM_META: (msg) => setItemMeta(msg.id, !!msg.starred, msg.folder),
  DELETE_ITEM: (msg) => deleteItem(msg.id),
  RESTORE_ITEM: (msg) => restoreItem(msg.entry),
  CLEAR_RECENT: () => clearRecent(),

  EXPORT_BACKUP: () => exportBackup(),
  INSPECT_BACKUP: (msg) => inspectBackup(msg.backup),
  IMPORT_BACKUP: (msg) => importBackup(msg),
};

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (sender.id !== chrome.runtime.id) return false;
  // Chrome fills in the origin itself, a page can't forge it.
  const fromPopup = sender.origin === self.location.origin;
  const handlers = fromPopup ? POPUP_HANDLERS : CONTENT_SCRIPT_HANDLERS;
  if (!Object.hasOwn(handlers, msg?.type)) return false;

  enqueue(() => handlers[msg.type](msg)).then(sendResponse, async (error) => {
    const full = /quota/i.test(error?.message);
    if (full && msg.type === "CLIP_COPY") await showFullBadge();
    sendResponse({ ok: false, reason: full ? "storage-full" : "error" });
  });
  return true;
});
