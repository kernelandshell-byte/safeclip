// Runs the real background.js against an in-memory stand-in for Chrome's APIs.
// No dependencies: node --test tests/*.test.js

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const SOURCE = fs.readFileSync(path.join(__dirname, "..", "background.js"), "utf8");
const ORIGIN = "chrome-extension://safeclip";
const POPUP = { id: "safeclip", origin: ORIGIN };
const PAGE = { id: "safeclip", origin: "https://example.com", tab: { id: 1 } };
const PASS = "correct horse battery";

function createArea(initial = {}) {
  let data = structuredClone(initial);
  const area = {
    quota: Infinity,
    writes: [],
    dump: () => structuredClone(data),
    async get(keys) {
      const wanted = keys === null ? Object.keys(data) : [keys].flat();
      return structuredClone(Object.fromEntries(wanted.filter((k) => k in data).map((k) => [k, data[k]])));
    },
    async set(changes) {
      const next = { ...data, ...JSON.parse(JSON.stringify(changes)) };
      if (JSON.stringify(next).length > area.quota) throw new Error("Resource::kQuotaBytes quota exceeded");
      area.writes.push(Object.keys(changes));
      data = next;
    },
    async remove(keys) {
      for (const key of [keys].flat()) delete data[key];
    },
    async clear() {
      data = {};
    },
  };
  return area;
}

function startSafeClip(stored) {
  const clock = { offset: 0 };
  const listeners = {};
  const on = (name) => ({ addListener: (fn) => (listeners[name] = fn) });
  const badge = {};
  const local = createArea(stored);
  const session = createArea();
  const chrome = {
    storage: { local, session },
    alarms: { onAlarm: on("alarm"), create: async () => {}, clear: async () => {} },
    action: {
      setBadgeText: async ({ text }) => (badge.text = text),
      setBadgeBackgroundColor: async () => {},
      setTitle: async () => {},
    },
    runtime: {
      id: "safeclip",
      onMessage: on("message"),
      onStartup: on("startup"),
      onInstalled: on("installed"),
    },
  };
  class FakeDate extends Date {
    static now() {
      return Date.now() + clock.offset;
    }
  }
  const context = { chrome, crypto, URL, TextEncoder, TextDecoder, btoa, atob, Date: FakeDate, console };
  context.self = { location: { origin: ORIGIN } };
  vm.runInNewContext(SOURCE, context);

  const send = (msg, sender = POPUP) =>
    new Promise((resolve) => {
      const answers = listeners.message(msg, sender, (res) => resolve(structuredClone(res)));
      if (!answers) resolve(undefined);
    });
  const app = {
    clock,
    badge,
    local,
    session,
    send,
    handIn: (text, page = PAGE.origin, sender = PAGE) => send({ type: "CLIP_COPY", text, page }, sender),
    // Someone copying takes a moment each time. Without that it looks like a page doing it.
    copy: (...args) => {
      clock.offset += 1000;
      return app.handIn(...args);
    },
    setup: (allowRecent = false) =>
      send({ type: "SETUP_PASSPHRASE", passphrase: PASS, allowRecentWithoutPassphrase: allowRecent }),
    unlock: (passphrase = PASS) => send({ type: "UNLOCK", passphrase }),
    lock: () => send({ type: "LOCK_NOW" }),
    ringAlarm: (name = "safeclip-auto-lock") => listeners.alarm({ name }),
    items: async () => (await send({ type: "DECRYPT_ALL" })).history.sort((a, b) => b.ts - a.ts),
    texts: async () => (await app.items()).map((item) => item.text),
    find: async (text) => (await app.items()).find((item) => item.text === text),
    star: async (text, folder = "Work") => send({ type: "SAVE_ITEM", id: (await app.find(text)).id, folder }),
    copyAll: async (texts) => {
      for (const text of texts) await app.copy(text);
    },
  };
  return app;
}

const numbered = (prefix, count) => Array.from({ length: count }, (_, i) => `${prefix} ${i}`);

// ---------- Fixtures in the exact format 1.0.1 wrote ----------

const b64 = (buf) => Buffer.from(buf).toString("base64");

async function legacySeal(key, text, aad) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const additionalData = new TextEncoder().encode(aad);
  const data = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData }, key, new TextEncoder().encode(text));
  return { iv: b64(iv), data: b64(data) };
}

async function legacyVault(allowRecentWithoutPassphrase, savedCount = 1) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const base = await crypto.subtle.importKey("raw", new TextEncoder().encode(PASS), "PBKDF2", false, ["deriveKey"]);
  const aes = { name: "AES-GCM", length: 256 };
  const passKey = await crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations: 300000, hash: "SHA-256" }, base, aes, true, ["encrypt", "decrypt"]
  );
  const recentKey = await crypto.subtle.generateKey(aes, true, ["encrypt", "decrypt"]);
  const entry = async (key, envelope) => {
    const id = crypto.randomUUID();
    return { id, ...(await legacySeal(key, JSON.stringify(envelope), id)) };
  };
  const verify = await legacySeal(passKey, "safeclip-verify-v1", "safeclip-verifier");
  return {
    config: { saltB64: b64(salt), verifyIv: verify.iv, verifyData: verify.data, allowRecentWithoutPassphrase },
    history: [
      ...(await Promise.all(
        Array.from({ length: savedCount }, (_, i) =>
          entry(passKey, { text: i ? `old saved ${i}` : "old saved", ts: 1000 - i, starred: true, folder: "Work" })
        )
      )),
      await entry(recentKey, { text: "old recent", ts: 2000, starred: false, folder: null }),
    ],
    recentKeyJwk: await crypto.subtle.exportKey("jwk", recentKey),
  };
}

// ---------- Tests ----------

test("copies survive a lock and unlock, exactly as copied", async () => {
  const app = startSafeClip();
  await app.setup();
  await app.copy("  indented code\n    more\n");
  await app.lock();
  assert.deepEqual(await app.texts(), []);
  assert.equal((await app.unlock()).ok, true);
  assert.deepEqual(await app.texts(), ["  indented code\n    more\n"]);
});

test("copies made while locked are sealed, and show up after unlocking", async () => {
  const app = startSafeClip();
  await app.setup();
  await app.copy("before");
  await app.lock();
  await app.copyAll(["pin 4821", "before", "pin 4821"]);

  assert.equal((await app.send({ type: "GET_STATUS" })).waiting, 3);
  assert.deepEqual(await app.texts(), []);
  const { inbox, config } = app.local.dump();
  assert.ok(!inbox.some((sealed) => /4821/.test(atob(sealed.data))));
  assert.equal(new Set(inbox.map((sealed) => sealed.senderKey)).size, 3);
  assert.ok(config.inboxPublicKey && !JSON.stringify(config).includes('"d"'));

  await app.unlock();
  assert.deepEqual(await app.texts(), ["pin 4821", "before"]);
  assert.deepEqual(app.local.dump().inbox, []);
});

test("the inbox keeps the newest 100, skips damaged ones, and survives a failed write", async () => {
  const app = startSafeClip();
  await app.setup();
  await app.lock();
  await app.copyAll(numbered("clip", 103));
  const { inbox } = app.local.dump();
  assert.equal(inbox.length, 100);
  inbox[0].data = inbox[1].data;
  await app.local.set({ inbox });

  const set = app.local.set;
  app.local.set = async (changes) => {
    if (changes.history) throw new Error("quota");
    return set(changes);
  };
  assert.equal((await app.unlock()).ok, true);
  assert.equal(app.local.dump().inbox.length, 100);
  app.local.set = set;
  await app.lock();
  await app.unlock();
  const texts = await app.texts();
  assert.deepEqual([texts.length, texts[0], texts.at(-1)], [99, "clip 102", "clip 4"]);
});

test("copies arriving at the same time are all kept", async () => {
  const app = startSafeClip();
  await app.setup();
  const fromTab = (id) => ({ ...PAGE, tab: { id } });
  await Promise.all(numbered("burst", 10).map((text, i) => app.handIn(text, PAGE.origin, fromTab(i))));
  assert.equal((await app.texts()).length, 10);
});

for (const locked of [false, true]) {
  test(`a page firing off copies can't push out the rest (locked: ${locked})`, async () => {
    const app = startSafeClip();
    await app.setup();
    if (locked) await app.lock();
    await app.copyAll(numbered("mine", 99));
    app.clock.offset += 1000;
    for (let i = 0; i < 120; i++) {
      app.clock.offset += 40;
      await app.handIn(`junk ${i}`);
    }
    if (locked) await app.unlock();
    const texts = await app.texts();
    assert.deepEqual([texts.length, texts[0], texts.at(-1)], [100, "junk 119", "mine 0"]);
  });
}

test("a burst never replaces something that was already there", async () => {
  const app = startSafeClip();
  await app.setup();
  await app.copyAll(["old", "other"]);
  await app.copy("old");
  await app.handIn("junk");
  assert.deepEqual(await app.texts(), ["junk", "old", "other"]);
  await app.star("junk");
  await app.handIn("more junk");
  assert.equal((await app.texts()).length, 4, "and not something that was starred meanwhile");
});

test("handing in the same text over and over doesn't keep the vault open", async () => {
  const app = startSafeClip();
  await app.setup();
  await app.copy("same");
  const { lockAt } = app.session.dump();
  app.clock.offset += 10 * 60 * 1000;
  await app.copy("same");
  assert.equal(app.session.dump().lockAt, lockAt);
  await app.copy("new");
  assert.ok(app.session.dump().lockAt > lockAt);
});

for (const locked of [false, true]) {
  test(`clips from when the clock ran ahead don't push out new ones (locked: ${locked})`, async () => {
    const app = startSafeClip();
    await app.setup();
    const month = 30 * 24 * 3600 * 1000;
    app.clock.offset += month;
    await app.unlock();
    await app.copyAll(numbered("early", 100));
    app.clock.offset -= month;
    if (locked) await app.lock();
    await app.copyAll(["new 1", "new 2", "new 3"]);
    if (locked) await app.unlock();
    const texts = await app.texts();
    assert.deepEqual(texts.slice(0, 5), ["new 3", "new 2", "new 1", "early 99", "early 98"]);
    assert.equal(texts.length, 100);
  });
}

test("copying something again moves it to the top instead of adding it twice", async () => {
  const app = startSafeClip();
  await app.setup();
  await app.copyAll(["a", "b", "a"]);
  assert.deepEqual(await app.texts(), ["a", "b"]);
});

test("Recent keeps the newest 100 and never pushes out Saved", async () => {
  const app = startSafeClip();
  await app.setup();
  await app.copy("keep me");
  await app.star("keep me");
  await app.copyAll(numbered("clip", 105));
  const texts = await app.texts();
  assert.equal(texts.length, 101);
  assert.ok(texts.includes("keep me") && texts.includes("clip 104") && !texts.includes("clip 4"));
  // An unstarred item is old, but must not be pruned on the spot.
  await app.send({ type: "UNSTAR_ITEM", id: (await app.find("keep me")).id });
  assert.deepEqual([(await app.texts())[0], (await app.texts()).length], ["keep me", 100]);
});

test("a clip over the limit is cut and marked as such", async () => {
  const app = startSafeClip();
  await app.setup();
  await app.copyAll(["x".repeat(20000), "y".repeat(20001)]);
  const [long, exact] = await app.items();
  assert.deepEqual([long.text.length, long.truncated], [20000, true]);
  assert.deepEqual([exact.text.length, exact.truncated], [20000, undefined]);
  // Written by hand it can wait for an answer, so nothing has to be cut.
  const refused = await app.send({ type: "SAVE_ITEM", text: "z".repeat(20001) });
  assert.deepEqual([refused.reason, refused.limit, (await app.items()).length], ["too-long", 20000, 2]);
});

test("a full Saved refuses another item instead of deleting it", async () => {
  const app = startSafeClip(await legacyVault(false, 299));
  await app.unlock();
  await app.copyAll(["number 300", "one too many"]);
  assert.equal((await app.star("number 300")).ok, true);
  assert.equal((await app.star("one too many")).reason, "saved-full");
  assert.equal((await app.find("one too many")).starred, false);
  assert.equal((await app.items()).filter((item) => item.starred).length, 300);
});

test("setup can't overwrite an existing vault", async () => {
  const app = startSafeClip();
  const [first, second] = await Promise.all([app.setup(), app.setup()]);
  assert.deepEqual([first.ok, second.reason], [true, "already-set-up"]);
  await app.copy("still here");
  await app.lock();
  await app.unlock();
  assert.deepEqual(await app.texts(), ["still here"]);
});

test("a web page can hand in a copy and nothing else", async () => {
  const app = startSafeClip();
  await app.setup(true);
  await app.copy("secret");
  for (const type of [
    "GET_STATUS", "DECRYPT_ALL", "EXPORT_BACKUP", "SETUP_PASSPHRASE", "UNLOCK", "LOCK_NOW", "ERASE_EVERYTHING",
    "CLEAR_RECENT", "DELETE_ITEM", "SAVE_ITEM", "SET_PAUSED", "SET_SITE_IGNORED", "IMPORT_BACKUP", "toString", "__proto__",
  ]) {
    assert.equal(await app.send({ type }, PAGE), undefined, type);
  }
  assert.equal(await app.send({ type: "DECRYPT_ALL" }, { ...POPUP, id: "another-extension" }), undefined);
  assert.deepEqual(await app.texts(), ["secret"]);
});

test("wrong passphrases are throttled, also when fired all at once", async () => {
  const app = startSafeClip();
  await app.setup();
  await app.lock();
  const results = await Promise.all(numbered("wrong guess", 8).map(app.unlock));
  assert.equal(results.filter((r) => !r.lockedUntil).length, 4);
  assert.equal(app.local.dump().unlockState.failedAttempts, 5);
  assert.equal((await app.unlock()).ok, false, "even the right one has to wait");
  app.clock.offset += 31 * 1000;
  assert.equal((await app.unlock()).ok, true);
});

test("a full disk doesn't keep the right passphrase out", async () => {
  const app = startSafeClip();
  await app.setup();
  await app.copy("a");
  await app.lock();
  await app.unlock("wrong guess");
  app.local.set = async () => {
    throw new Error("Resource::kQuotaBytes quota exceeded");
  };
  assert.equal((await app.unlock("wrong guess")).reason, "storage-full");
  assert.equal((await app.unlock()).ok, true);
  assert.deepEqual(await app.texts(), ["a"]);
});

test("a session never exists without its deadline", async () => {
  const app = startSafeClip();
  const set = app.session.set;
  app.session.set = async (changes) => {
    await set(changes);
    const { activeKeyJwk, lockAt } = app.session.dump();
    assert.ok(!activeKeyJwk || lockAt);
  };
  assert.equal((await app.setup()).ok, true);
  await app.lock();
  assert.equal((await app.unlock()).ok, true);
  await app.lock();
  assert.equal(
    (await app.send({ type: "ROTATE_PASSPHRASE", oldPassphrase: PASS, newPassphrase: "a brand new one" })).ok,
    true
  );
});

test("sealed copies left behind by an interrupted unlock still turn up", async () => {
  const start = async () => {
    const app = startSafeClip();
    await app.setup();
    await app.copy("before");
    await app.lock();
    await app.copyAll(["sealed"]);
    const set = app.local.set;
    app.local.set = async (changes) => {
      if (changes.history) throw new Error("killed");
      return set(changes);
    };
    await app.unlock();
    assert.equal(app.local.dump().inbox.length, 1);
    return { app, repair: () => (app.local.set = set) };
  };

  const listed = await start();
  assert.deepEqual(await listed.app.texts(), ["before"], "reading works, whatever happens to the write");
  const { backup } = await listed.app.send({ type: "EXPORT_BACKUP" });
  assert.equal(backup.history.length, 2, "a backup has them, even if they can't be moved");
  listed.repair();
  assert.deepEqual(await listed.app.texts(), ["sealed", "before"]);
  assert.deepEqual(listed.app.local.dump().inbox, []);

  const cleared = await start();
  cleared.repair();
  await cleared.app.send({ type: "CLEAR_RECENT" });
  assert.deepEqual(cleared.app.local.dump().inbox, []);
  assert.deepEqual(await cleared.app.texts(), []);
});

test("the deadline locks the vault even if the alarm never fires", async () => {
  const app = startSafeClip();
  await app.setup();
  await app.copy("a");
  app.clock.offset += 15 * 60 * 1000 + 1;
  assert.equal((await app.send({ type: "GET_STATUS" })).state, "needs-unlock");
  assert.equal(app.session.dump().activeKeyJwk, undefined);
  assert.equal((await app.send({ type: "EXTEND_SESSION" })).ok, false);
});

test("the alarm locks the vault, unless activity moved the deadline first", async () => {
  const app = startSafeClip();
  await app.setup();
  app.ringAlarm();
  assert.equal((await app.send({ type: "GET_STATUS" })).state, "ready");
  await app.send({ type: "SET_AUTO_LOCK_MINUTES", minutes: 1 });
  app.clock.offset += 60 * 1000;
  app.ringAlarm();
  await app.send({ type: "SET_PAUSED", value: false }); // waits its turn, but never looks at the key
  assert.equal(app.session.dump().activeKeyJwk, undefined);
});

test("changing the passphrase keeps everything, with config and items in one write", async () => {
  const app = startSafeClip();
  await app.setup(true);
  await app.copyAll(["recent one", "saved one"]);
  await app.star("saved one");
  app.local.writes.length = 0;
  const [rotated] = await Promise.all([
    app.send({ type: "ROTATE_PASSPHRASE", oldPassphrase: PASS, newPassphrase: "a brand new one" }),
    app.copy("copied meanwhile"),
  ]);
  assert.equal(rotated.ok, true);
  assert.ok(app.local.writes.some((keys) => keys.includes("config") && keys.includes("history")));
  assert.ok(app.local.writes.every((keys) => !keys.includes("config") || keys.includes("history")));
  await app.lock();
  assert.equal((await app.unlock()).ok, false);
  assert.equal((await app.unlock("a brand new one")).ok, true);
  assert.deepEqual((await app.texts()).sort(), ["copied meanwhile", "recent one", "saved one"]);
});

test("Recent without a passphrase shows Recent only, and leaves no key behind when turned off", async () => {
  const app = startSafeClip();
  await app.setup(true);
  await app.copyAll(["saved", "recent"]);
  await app.star("saved");
  await app.lock();
  assert.equal((await app.send({ type: "GET_STATUS" })).state, "ready-partial");
  await app.copy("while locked");
  assert.deepEqual((await app.texts()).sort(), ["recent", "while locked"]);

  await app.unlock();
  assert.equal((await app.send({ type: "SET_ALLOW_RECENT_WITHOUT_PASSPHRASE", value: false })).ok, true);
  assert.equal(app.local.dump().recentKeyJwk, undefined);
  assert.equal((await app.texts()).length, 3);
  await app.lock();
  assert.deepEqual(await app.texts(), []);
});

test("paused means nothing is recorded", async () => {
  const app = startSafeClip();
  await app.setup();
  await app.send({ type: "SET_PAUSED", value: true });
  assert.equal(app.badge.text, "off");
  await app.copy("private");
  await app.send({ type: "SET_PAUSED", value: false });
  await app.copy("public");
  assert.deepEqual(await app.texts(), ["public"]);
});

test("a timed pause ends by itself", async () => {
  const app = startSafeClip();
  await app.setup();
  await app.send({ type: "SET_PAUSED", value: true, minutes: 10 });
  await app.copy("private");
  app.clock.offset += 10 * 60 * 1000;
  assert.equal((await app.send({ type: "GET_STATUS" })).paused, false);
  app.ringAlarm("safeclip-resume");
  await app.copy("public");
  assert.equal(app.badge.text, "");
  assert.deepEqual(await app.texts(), ["public"]);
});

test("ignored sites are never recorded, wherever the copy happens in them", async () => {
  const app = startSafeClip();
  await app.setup();
  const ignore = (site, value = true) => app.send({ type: "SET_SITE_IGNORED", site, value });
  assert.equal((await ignore("https://www.Bank.nl/login?x=1")).ok, true);
  await ignore("bank.nl");
  assert.equal((await ignore("not a site")).reason, "not-a-site");
  const status = await app.send({ type: "GET_STATUS", page: "my.bank.nl" });
  assert.deepEqual([status.ignoredSites, status.pageIgnored], [["bank.nl"], true]);

  const frame = (origin) => ({ ...PAGE, origin });
  await app.copy("on the site", "https://bank.nl", frame("https://bank.nl"));
  await app.copy("on a subdomain", "https://my.bank.nl", frame("https://my.bank.nl"));
  await app.copy("in a frame on the site", "https://bank.nl", frame("https://widgets.com"));
  await app.copy("in a frame of the site", "https://shop.com", frame("https://bank.nl"));
  await app.copy("in a sandboxed frame", "https://bank.nl", frame("null"));
  await app.copy("with a trailing dot", "https://bank.nl.", frame("https://bank.nl."));
  assert.deepEqual(await app.texts(), []);
  await app.copy("lookalike", "https://notbank.nl", frame("https://notbank.nl"));
  await ignore("bank.nl", false);
  await app.copy("allowed again", "https://bank.nl", frame("https://bank.nl"));
  assert.deepEqual((await app.texts()).sort(), ["allowed again", "lookalike"]);
});

test("saved items can be written, edited, hidden and moved", async () => {
  const app = startSafeClip();
  await app.setup();
  const save = (changes) => app.send({ type: "SAVE_ITEM", ...changes });
  const { id } = await save({ text: "1234", folder: " Codes ", label: "Front door", hidden: true });
  assert.equal((await save({ text: "  " })).reason, "empty");
  assert.equal((await save({ id: "nope", folder: "x" })).reason, "not-found");

  const [item] = await app.items();
  const { ts, ...fields } = item;
  assert.deepEqual(fields, { id, text: "1234", starred: true, folder: "Codes", label: "Front door", hidden: true });
  await save({ id, folder: "Home" });
  assert.deepEqual(await app.items(), [{ ...item, folder: "Home" }], "fields left out stay as they were");
  await save({ id, text: "5678", label: "", hidden: false });
  assert.deepEqual(await app.items(), [{ id, ts, text: "5678", starred: true, folder: "Home" }]);

  await app.lock();
  assert.equal((await save({ text: "x" })).reason, "needs-unlock");
});

test("renaming a folder moves everything in it, into an existing one too", async () => {
  const app = startSafeClip();
  await app.setup();
  for (const [text, folder] of [["a", "Work"], ["b", "Work"], ["c", "Home"]]) {
    await app.send({ type: "SAVE_ITEM", text, folder });
  }
  await app.copy("recent");
  assert.equal((await app.send({ type: "RENAME_FOLDER", from: "Work", to: " " })).reason, "empty");
  await app.send({ type: "RENAME_FOLDER", from: "Work", to: "Home" });
  const folders = Object.fromEntries((await app.items()).map((item) => [item.text, item.folder]));
  assert.deepEqual(folders, { a: "Home", b: "Home", c: "Home", recent: null });
});

test("delete can be undone, clear and erase do what they say", async () => {
  const app = startSafeClip();
  await app.setup();
  await app.copyAll(["a", "b", "c"]);
  await app.star("a");
  const { removed } = await app.send({ type: "DELETE_ITEM", id: (await app.find("b")).id });
  assert.equal((await app.texts()).length, 2);
  await app.send({ type: "RESTORE_ITEM", entry: removed });
  assert.equal((await app.texts()).length, 3);
  await app.send({ type: "CLEAR_RECENT" });
  assert.deepEqual(await app.texts(), ["a"]);
  await app.send({ type: "ERASE_EVERYTHING" });
  assert.deepEqual([app.local.dump(), app.session.dump()], [{}, {}]);
  assert.equal((await app.send({ type: "GET_STATUS" })).state, "needs-setup");
});

test("what is on disk gives away neither text, length, nor order", async () => {
  const app = startSafeClip();
  await app.setup();
  await app.copyAll(["1234", "a much longer clip than the first one", ...numbered("n", 12)]);
  await app.star("1234", "Bank");
  await app.send({ type: "SAVE_ITEM", id: (await app.find("1234")).id, label: "Pincode" });
  const { history } = app.local.dump();
  assert.equal(new Set(history.map((entry) => entry.data.length)).size, 1);
  assert.deepEqual(history.map((e) => e.id), history.map((e) => e.id).sort());
  assert.ok(!/1234|Bank|Pincode|starred/.test(JSON.stringify(history.map((e) => atob(e.data)))));
});

test("a failed write changes nothing and is reported", async () => {
  const app = startSafeClip();
  await app.setup();
  await app.copy("a");
  app.local.quota = JSON.stringify(app.local.dump()).length + 100;
  assert.equal((await app.copy("b")).reason, "storage-full");
  assert.equal(app.badge.text, "full");
  assert.deepEqual(await app.texts(), ["a"]);
});

for (const allowRecent of [true, false]) {
  test(`a 1.0.1 vault opens and is upgraded on unlock (Recent without passphrase: ${allowRecent})`, async () => {
    const app = startSafeClip(await legacyVault(allowRecent));
    assert.equal((await app.unlock()).ok, true);
    assert.equal(app.local.dump().config.iterations, 600000);
    assert.equal("recentKeyJwk" in app.local.dump(), allowRecent);
    assert.deepEqual(await app.texts(), ["old recent", "old saved"]);
    await app.lock();
    assert.equal((await app.unlock()).ok, true);
    assert.deepEqual(await app.texts(), ["old recent", "old saved"]);
  });
}

test("an upgrade that can't be written leaves the old vault working", async () => {
  const vault = await legacyVault(true);
  const app = startSafeClip(vault);
  const set = app.local.set;
  app.local.set = async (changes) => {
    if (changes.config) throw new Error("quota");
    return set(changes);
  };
  assert.equal((await app.unlock()).ok, true);
  assert.deepEqual(app.local.dump().config, vault.config);
  assert.deepEqual(await app.texts(), ["old recent", "old saved"]);
});

async function backupWith(texts, savedTexts, allowRecent = false) {
  const app = startSafeClip();
  await app.send({ type: "SETUP_PASSPHRASE", passphrase: "backup passphrase", allowRecentWithoutPassphrase: allowRecent });
  await app.copyAll([...texts, ...savedTexts]);
  for (const text of savedTexts) await app.star(text);
  return (await app.send({ type: "EXPORT_BACKUP" })).backup;
}

test("a backup never contains the Recent key, and needs an unlocked vault", async () => {
  const app = startSafeClip();
  await app.setup(true);
  await app.copy("scratch");
  const { backup } = await app.send({ type: "EXPORT_BACKUP" });
  assert.ok(!JSON.stringify(backup).includes(app.local.dump().recentKeyJwk.k));
  assert.ok(!/inbox/i.test(JSON.stringify(backup)));
  await app.lock();
  assert.equal((await app.send({ type: "EXPORT_BACKUP" })).reason, "needs-unlock");
});

test("merging adds what is missing and keeps the rest", async () => {
  const backup = await backupWith(["shared", "theirs"], ["their saved"]);
  const app = startSafeClip();
  await app.setup(true);
  await app.copyAll(["shared", "mine"]);
  const merge = (backupPassphrase) => app.send({ type: "IMPORT_BACKUP", mode: "merge", backup, backupPassphrase });

  assert.equal((await app.send({ type: "INSPECT_BACKUP", backup })).needsBackupPassphrase, true);
  assert.equal((await merge("nope nope")).reason, "wrong-backup-passphrase");
  assert.equal((await merge("backup passphrase")).added, 2);
  assert.equal((await merge("backup passphrase")).added, 0, "importing twice adds nothing");
  assert.deepEqual((await app.texts()).sort(), ["mine", "shared", "their saved", "theirs"]);
  assert.equal((await app.find("their saved")).folder, "Work");
  await app.lock();
  assert.deepEqual((await app.texts()).sort(), ["mine", "shared", "theirs"]);
});

test("merging never pushes out what is already in Recent", async () => {
  const older = await backupWith(numbered("theirs", 100), []);
  const app = startSafeClip();
  await app.setup();
  app.clock.offset += 3600 * 1000;
  await app.unlock();
  await app.copyAll(numbered("mine", 40));
  const merge = (backup) =>
    app.send({ type: "IMPORT_BACKUP", mode: "merge", backup, backupPassphrase: "backup passphrase" });

  const res = await merge(older);
  assert.deepEqual([res.added, res.recentOverLimit], [60, 40]);
  const texts = await app.texts();
  assert.equal(texts.length, 100);
  assert.equal(texts.filter((text) => text.startsWith("mine")).length, 40);
  assert.ok(texts.includes("theirs 99") && !texts.includes("theirs 39"), "the newest of theirs go first");

  await app.send({ type: "CLEAR_RECENT" });
  await app.copyAll(numbered("mine", 40));
  app.clock.offset -= 7 * 24 * 3600 * 1000; // now everything in the file is newer
  assert.equal((await merge(older)).added, 60);
  assert.equal((await app.texts()).filter((text) => text.startsWith("mine")).length, 40);
});

test("merging a backup of this same vault needs no passphrase", async () => {
  const app = startSafeClip();
  await app.setup();
  await app.copyAll(["a", "b"]);
  const { backup } = await app.send({ type: "EXPORT_BACKUP" });
  await app.send({ type: "CLEAR_RECENT" });
  assert.equal((await app.send({ type: "INSPECT_BACKUP", backup })).needsBackupPassphrase, false);
  assert.equal((await app.send({ type: "IMPORT_BACKUP", mode: "merge", backup })).added, 2);
});

test("replacing takes both passphrases, and changes nothing if either is wrong", async () => {
  const backup = await backupWith(["theirs"], ["their saved"], true);
  const app = startSafeClip();
  await app.setup();
  await app.copy("mine");
  assert.equal((await app.send({ type: "SET_SITE_IGNORED", site: "bank.nl", value: true })).ok, true);
  const before = app.local.dump().history;
  const replace = (currentPassphrase, backupPassphrase) =>
    app.send({ type: "IMPORT_BACKUP", mode: "replace", backup, currentPassphrase, backupPassphrase });

  assert.equal((await replace("", "backup passphrase")).reason, "passphrase-required");
  assert.equal((await replace("wrong one", "backup passphrase")).reason, "wrong-passphrase");
  assert.equal((await replace(PASS, "wrong one")).reason, "wrong-backup-passphrase");
  assert.deepEqual(app.local.dump().history, before);

  assert.equal((await replace(PASS, "backup passphrase")).ok, true);
  assert.deepEqual((await app.texts()).sort(), ["their saved", "theirs"]);
  // The backup had Recent open without a passphrase. This vault didn't, so it stays that way.
  assert.equal(app.local.dump().recentKeyJwk, undefined);
  await app.lock();
  assert.deepEqual(await app.texts(), []);
  assert.equal((await app.unlock("backup passphrase")).ok, true);
  assert.equal((await app.texts()).length, 2);
});

test("copies made while locked still work after restoring, and after a new passphrase", async () => {
  const backup = await backupWith(["theirs"], []);
  const app = startSafeClip();
  await app.send({ type: "IMPORT_BACKUP", backup, backupPassphrase: "backup passphrase" });
  await app.lock();
  await app.copy("sealed 1");
  await app.unlock("backup passphrase");
  await app.send({ type: "ROTATE_PASSPHRASE", oldPassphrase: "backup passphrase", newPassphrase: PASS });
  await app.lock();
  await app.copy("sealed 2");
  await app.unlock();
  assert.deepEqual((await app.texts()).sort(), ["sealed 1", "sealed 2", "theirs"]);
});

test("a vault without inbox keys gets them on the next unlock", async () => {
  const app = startSafeClip();
  await app.setup();
  await app.lock();
  const { inboxPublicKey, inboxPrivateKey, ...config } = app.local.dump().config;
  await app.local.set({ config });
  await app.copy("nowhere to go");
  await app.unlock();
  await app.lock();
  await app.copy("sealed");
  await app.unlock();
  assert.deepEqual(await app.texts(), ["sealed"]);
});

test("a 1.0.1 backup restores on a fresh install, without reusing its Recent key", async () => {
  const vault = await legacyVault(true);
  const backup = { format: "safeclip-backup", version: 3, exportedAt: 1, ...vault };
  const app = startSafeClip();
  assert.equal((await app.send({ type: "IMPORT_BACKUP", backup, backupPassphrase: PASS })).added, 2);
  assert.deepEqual(await app.texts(), ["old recent", "old saved"]);
  assert.notEqual(app.local.dump().recentKeyJwk.k, vault.recentKeyJwk.k);
});

test("broken or hostile backup files are refused", async () => {
  const good = await backupWith(["a"], []);
  const app = startSafeClip();
  const broken = {
    "not a backup": { format: "something else" },
    "no config": { ...good, config: null },
    "history isn't a list": { ...good, history: "x" },
    "weak key": { ...good, config: { ...good.config, iterations: 1 } },
    "endless key": { ...good, config: { ...good.config, iterations: 1e12 } },
    "broken salt": { ...good, config: { ...good.config, saltB64: "%%%" } },
    "short salt": { ...good, config: { ...good.config, saltB64: "AAAA" } },
  };
  for (const [name, backup] of Object.entries(broken)) {
    const res = await app.send({ type: "IMPORT_BACKUP", backup, backupPassphrase: "backup passphrase" });
    assert.equal(res.reason, "invalid", name);
  }
  const junk = { ...good, history: [null, {}, { id: 1 }, { id: "x", iv: "%", data: "%" }, ...good.history] };
  const res = await app.send({ type: "IMPORT_BACKUP", backup: junk, backupPassphrase: "backup passphrase" });
  assert.deepEqual([res.ok, res.added, res.unreadable], [true, 1, 1]);
});
