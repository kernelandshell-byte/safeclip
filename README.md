# SafeClip

Encrypted clipboard history for Chrome. Everything stays on your device.

Copy something on a web page and SafeClip remembers it. Star the things worth
keeping and file them into folders. All of it is encrypted with AES-256 before
it touches disk, behind a passphrase only you know. There is no account, no
server, and no sync, because there is nowhere for your data to go.

## Why this exists

Most clipboard managers store your history in plain text. Some sync it to a
server you have no visibility into. Neither is great when the things you copy
include tokens, addresses, order numbers, and the occasional password.

SafeClip does one thing: keep that history readable by you and nobody else.

## Install

**From the Chrome Web Store:** [link goes here once published]

**From source:**

1. Download or clone this repo.
2. Open `chrome://extensions` and turn on Developer mode.
3. Click "Load unpacked" and pick the project folder.
4. Pin it from the puzzle piece icon in the toolbar.

On first run you set a passphrase. That is required, not optional. Tabs that
were already open need a reload before SafeClip can hear copies made in them.

## Using it

- Click a clip to copy it back. Star it to keep it, in a folder of your choice.
- The plus writes a new clip, which is also the way to keep text from outside
  Chrome. Saved clips can be edited, given a label, or shown as dots.
- The bottom left corner says whether SafeClip hears the page you are on. Click it
  to pause for an hour, to pause until you resume, or to never record on that
  site. The toolbar icon shows "off" while paused.

From the keyboard, the quickest way to paste something older is `Alt+Shift+V`,
type a few letters, `Enter`, `Ctrl+V`. Enter copies the top result and closes the
popup, so you are right back where you were.

| Key | Does |
|---|---|
| `Alt+Shift+V` | Opens SafeClip. Change it at `chrome://extensions/shortcuts`. |
| `Up` `Down` | Walk the list |
| `Right` `Left` | Show a clip in full or not, open or close a folder |
| `Enter` | Copy and close |
| `Delete` | Delete, with a moment to undo |

Recent holds the last 100 clips. Saved holds up to 300, and nothing there is ever
removed to make room. A clip can be 20,000 characters long. A longer copy is cut
there and marked "cut short".

## How it works

Three files do the work:

| File | Job |
|---|---|
| `content.js` | Listens for the browser's native `copy` and `cut` events on http/https pages. It does not poll or watch the clipboard, it only reacts when you actually copy or cut something. Password fields and copy events faked by a page are ignored. |
| `background.js` | The only place that touches keys or storage. Handles all encryption and decryption, one operation at a time. |
| `popup.js` | The interface. Asks the background script for decrypted data, never handles keys itself. |

Content scripts run inside the web page's process, so they are not trusted. The
background script accepts exactly one message from them, "this text was copied on
this site", and Chrome is told to keep them away from the extension's storage.

A single click lets a page copy as often as it likes for a few seconds, which
could push everything else out of Recent. So when copies from one tab follow each
other within half a second, only the last one is kept.

### The keys, and what each one promises

**The passphrase key** is derived from what you type using PBKDF2 with 600,000
iterations and a random salt. Vaults made with 1.0.x used 300,000 and are
upgraded the next time you unlock. The key is never written to disk. While you
are unlocked it is kept in `chrome.storage.session`, which lives in memory and is
gone once you lock or close Chrome. Saved items are always encrypted under this
key, regardless of any other setting. Starring something, opening Saved, or
changing a security setting all require it.

**The Recent key** is a random key stored locally, no passphrase involved. It
only ever encrypts unstarred Recent items, and only if you turn on "let me view
Recent without entering my passphrase." It is never used for Saved. Recent is
still genuinely encrypted at rest this way, just with a key that lives on the
device instead of in your head. That keeps clips from sitting on disk as plain
text, but it does not stop someone who has your computer or a copy of its disk.

The practical result: turn the toggle on and your recent scratchpad stays
visible across restarts without a prompt, while starring something or opening
Saved still asks for the passphrase right there.

**The inbox key pair** is what lets SafeClip keep recording while it is locked. It
can't use the passphrase key then, because it doesn't have it. So every vault has
a P-256 key pair: the public half is stored in the open and can only seal, the
private half is stored encrypted under your passphrase key and is the only thing
that can open. Each copy made while locked is sealed with a fresh throwaway key
(ECDH, HKDF, AES-256-GCM), and moved into Recent the moment you unlock. Until then
nobody can read it, SafeClip included.

### What an attacker with disk access sees

Every stored item is `{ id, iv, data }`. The `id` is a random UUID carrying no
information. The clip text, its timestamp, its starred flag, and its folder name
all live inside the encrypted blob. Blobs are padded to a multiple of 256 bytes
and stored in random order. Without the passphrase, someone with your Chrome
profile on disk learns how many blobs exist and roughly how big each one is. Not
your folder names, not when you copied things, not what is starred.

Copies made while locked are the exception to the random order. SafeClip can't
look inside them to see which is oldest, so they are kept in the order they came.

Your settings (the auto lock time, whether SafeClip is paused, whether Recent
needs a passphrase, the sites you chose to never record on) and the count of
failed unlock attempts are not encrypted.
If you let Recent open without a passphrase, its key is on that disk too, so
Recent is readable to them.

Each blob is also bound to its own `id` through AES-GCM's additional
authenticated data. Swapping two entries' ciphertext between storage slots fails
the authentication check instead of quietly succeeding under the wrong label.

### Locking

Wrong passphrases are throttled in the background script, not just in the UI.
Five failures triggers a 30 second lockout, doubling on each further failure up
to five minutes. The same counter covers unlocking, changing the passphrase and
replacing the vault, since all of those are ways of guessing a passphrase.

Auto lock runs on `chrome.alarms`, so it fires on schedule even when the popup
is closed and the service worker has gone to sleep. Pick 1, 5, 15, 30, 60
minutes or never. Alarms don't run while the computer sleeps, so the deadline is
checked again every time the key is needed. Copying something new and using the
popup push the deadline out. While the popup is open you get a live countdown and
an Extend button.

Locking doesn't stop the recording. Copies made while locked are sealed as
described above, and the unlock screen tells you how many are waiting. If you
don't want something recorded, pause instead.

There is no way to recover a forgotten passphrase. You can erase everything from
the unlock screen and start over, or restore a backup if you know its passphrase.

### Changing your passphrase

Settings has a change passphrase flow: current passphrase, new one, confirm. On
success every Saved item is decrypted under the old key and re-encrypted under a
fresh key and salt, and saved together with them in a single write, so being
interrupted halfway can't leave you with a vault that doesn't open. Recent items
under the Recent key are untouched, since they were never tied to the passphrase.

Backups you made earlier still open with the passphrase you had at the time.

## Backup and restore

Export writes a single JSON file holding your encrypted vault. Everything in it,
Recent included, is encrypted under your passphrase, whatever your settings are.

Import can do two things with such a file:

- **Add to my vault** decrypts the backup, skips what you already have, and
  encrypts the rest under your own key. Nothing you have makes way for it. If
  there isn't room for everything, SafeClip says how much was left out.
- **Replace my vault** deletes what you have and puts the backup in its place.
  Your settings stay as they are.

Both need the backup's passphrase, unless it is the one you use now. It is
checked before anything changes, so you can't end up with a vault you are unable
to open. Replacing also asks for your current passphrase, even while unlocked.

## What this is not

Not a password manager. No per site autofill, no password generation, no breach
checking, no cross device sync. Folders make it reasonable to keep a handful of
secrets here, but your primary vault should be a real password manager.

## Known limits

**It only sees copies made on http/https pages.** Chrome does not let extensions
touch its own interface, so anything copied from the address bar or bookmarks
bar is invisible to every extension, not just this one. There is no permission
that changes this and that is a good thing.

**It does not see "Copy" buttons.** Many sites have a button that writes straight
to the clipboard. That never fires a copy event, so SafeClip doesn't know about
it. Select the text and copy it yourself if you want it remembered.

**Very long copies are cut short.** SafeClip keeps the first 20,000 characters
and marks the clip as cut short.

**The encryption key is marked extractable in WebCrypto.** Chrome stops an idle
Manifest V3 service worker after about 30 seconds, so the key has to be kept
somewhere it can be picked up again. `chrome.storage.session` is memory only, but
can't hold a key object, just its exported form. IndexedDB could hold a
non-extractable key, but it would put that key on disk, which is worse. The real
defense against a compromised library reading your key is having zero
dependencies, which this project does.

**PBKDF2 rather than Argon2id.** Argon2id would raise the bar against offline
brute force, but it means pulling in a WASM dependency. Given the point above,
that trade did not seem worth it. 600,000 iterations is what OWASP recommends for
PBKDF2 with SHA-256. A long passphrase does more for you than either.

## Permissions

| Permission | Why |
|---|---|
| `storage` | Saving your encrypted clips and settings locally. |
| `alarms` | Firing the auto lock on schedule when the popup is closed. |
| `http://*/*`, `https://*/*` | The content script needs to hear the copy event on whatever page you are on. It reads only the text you copied or cut. |

No `tabs`, no `webRequest`, no host permissions beyond what the copy listener
needs, and no network access of any kind.

## Verifying the privacy claim yourself

Do not take my word for it:

```bash
grep -rn "fetch(\|XMLHttpRequest\|new WebSocket\|sendBeacon" *.js
```

That returns nothing. There is no code in this extension that can send data
anywhere. The `content_security_policy` in `manifest.json` goes a step further:
`connect-src 'none'` makes Chrome itself refuse network requests from the popup
and the background script. You can also open `chrome://extensions`, click "service worker" under
SafeClip, and watch the Network tab stay empty while you use it.

## Tests

```bash
node --test tests/*.test.js
```

They run the real `background.js` against a small stand-in for Chrome's APIs.
Node 22 or newer, nothing to install.

## Contributing

Issues and pull requests are welcome. If you are reporting something security
related, please open an issue rather than emailing, since there is nothing
confidential to protect here and a public discussion is more useful to everyone.

Things I would genuinely like help with:

- A session expiring warning while the popup is closed, via `chrome.notifications`.
- Real world testing on unusual sites where the copy event behaves oddly.

## License

MIT. See [LICENSE](LICENSE).
