# SafeClip Privacy Policy

Last updated: December 2026

## The short version

SafeClip does not collect, transmit, store remotely, or share any user data.
There is no server. There is no account. There is no analytics, telemetry,
crash reporting, or advertising code. Nothing you copy ever leaves your
computer.

## What SafeClip stores

SafeClip stores the text you copy or cut on web pages and the text you type into
it yourself, along with its timestamp, whether you starred it, and the folder and
label you gave it. It keeps doing so while it is locked, unless you pause it. All
of this is encrypted with AES-256-GCM before being written to disk, using a key derived
from a passphrase you choose. If you choose to view Recent without entering your
passphrase, those items are encrypted with a key stored on your device instead.

Your settings and the number of failed unlock attempts are stored unencrypted.
They contain nothing you copied, but they do include the list of sites you told
SafeClip to never record on.

This data is written to Chrome's local extension storage on your own device.
It is not synced to a Google account, not uploaded anywhere, and not readable
by the developer or anyone else.

## What SafeClip does not do

- It does not send network requests. The extension contains no code capable of
  making one, which you can verify yourself in the public source, and its manifest
  tells Chrome to block any from its popup and background script.
- It does not read page content. The content script listens for the copy and cut
  events and reads only the text you copied or cut. Password fields are skipped.
- It does not track browsing history, visited URLs, or page contents. A copy is
  checked against the sites you chose to never record on, and while the popup is
  open it shows the name of the site you are on. Neither is stored.
- It does not use cookies, fingerprinting, or identifiers of any kind.
- It does not share data with third parties, because it has no data to share
  and no way to send it.

## Deleting your data

Deleting individual clips, erasing everything from the settings, or removing the
extension from Chrome removes the stored data from your device. Since nothing was
ever transmitted, there is no copy anywhere else to request deletion of.

## Backup files

If you use the export feature, SafeClip writes an encrypted backup file to
wherever you choose to save it. Handling of that file is up to you. It is
useless to anyone without your passphrase.

## Permissions

- `storage` is used to save your encrypted clips and settings locally.
- `alarms` is used to trigger the auto lock timer.
- Host access to http/https pages is used solely to listen for the copy and cut events.

## Changes

Any change to this policy will be published in this file in the public
repository, with the change visible in the commit history.

## Contact

Open an issue on the GitHub repository.
