// Runs on every page. Listens for the browser's native "copy" and "cut" events.
// It does NOT poll or watch the clipboard, it only reacts when the user
// actually presses Ctrl/Cmd+C or X, or uses the context menu.
(function () {
  const MAX_CLIP_CHARS = 20000; // same limit as background.js

  function isEditable(el) {
    if (!el) return false;
    if (el.tagName === "TEXTAREA" || el.tagName === "INPUT") return !el.readOnly && !el.disabled;
    return el.isContentEditable;
  }

  function getSelectedText(active) {
    // Never pick up a password field, whatever the browser does with it.
    if (active?.tagName === "INPUT" && active.type === "password") return "";

    // Text selected in an <input> or <textarea> isn't reliably part of
    // window.getSelection(), so read it from the field directly.
    if (
      (active?.tagName === "TEXTAREA" || active?.tagName === "INPUT") &&
      typeof active.selectionStart === "number" &&
      active.selectionEnd > active.selectionStart
    ) {
      return active.value.substring(active.selectionStart, active.selectionEnd);
    }
    return window.getSelection()?.toString() || "";
  }

  function sendClip(text) {
    if (!text.trim()) return;
    try {
      // One character over the limit tells the background script it was longer.
      const clipped = text.slice(0, MAX_CLIP_CHARS + 1);
      const msg = { type: "CLIP_COPY", text: clipped, page: getPageOrigin() };
      chrome.runtime.sendMessage(msg).catch(() => {});
    } catch (e) {
      // SafeClip was updated or removed while this page was open, which cuts
      // this script off until the page reloads. Nothing to recover.
    }
  }

  // The site in the address bar, also when this runs in a frame inside it.
  function getPageOrigin() {
    const parents = location.ancestorOrigins;
    return parents?.length ? parents[parents.length - 1] : location.origin;
  }

  // The popup asks this to offer ignoring the site, and to tell whether
  // SafeClip can hear this page at all.
  chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
    if (msg?.type === "GET_PAGE") sendResponse({ page: getPageOrigin() });
  });

  let clip = { text: "" };
  let timer = null;

  for (const type of ["copy", "cut"]) {
    // First in line, before the page can stop the event from getting here.
    window.addEventListener(
      type,
      (event) => {
        if (!event.isTrusted) return; // made up by the page, nobody copied anything
        const target = event.composedPath()[0];
        const active = target?.nodeType === Node.ELEMENT_NODE ? target : document.activeElement;
        // Cutting from text that can't be edited doesn't do anything.
        const works = type === "copy" || isEditable(active);
        clip = { text: works ? getSelectedText(active) : "" };
        // A page can set off a whole series at once. Only the last one counts,
        // since that is what ends up on the clipboard.
        clearTimeout(timer);
        timer = setTimeout(() => sendClip(clip.text));
      },
      true
    );

    // Last in line. A page that cancels the event is putting its own text on
    // the clipboard (online editors, spreadsheets), so take that instead.
    window.addEventListener(type, (event) => {
      if (!event.isTrusted || !event.defaultPrevented) return;
      clip.text = event.clipboardData?.getData("text/plain") || clip.text;
    });
  }
})();
