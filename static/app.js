// Keyring browser extras. Hand-written, no dependencies.
// Every page works without this file; it only adds small conveniences.
// tests/js/app.test.mjs runs it in Node against stub DOM objects.
"use strict";

(function () {
  // Set a live region's text so it is announced even when the words are the
  // same as last time: empty it, then fill it a moment later.
  function say(region, text) {
    if (!region) {
      return;
    }
    clearTimeout(region.keyringSay);
    region.textContent = "";
    region.keyringSay = setTimeout(function () {
      region.textContent = text;
    }, 100);
  }

  // Filter table rows as you type. The form still works without JS: it
  // submits and the server filters. Only rows on this page are filtered.
  function liveFilter(form) {
    var table = document.getElementById(form.getAttribute("data-live-filter"));
    var input = form.querySelector('input[type="search"]');
    if (!table || !input) {
      return;
    }
    var wrap = table.parentNode;
    var empty = wrap.nextElementSibling;
    if (empty && !empty.hasAttribute("data-live-filter-empty")) {
      empty = null;
    }
    // The empty message stays blank until it is needed, so it is spoken
    // once when the count reaches zero.
    var emptyText = "";
    if (empty) {
      emptyText = empty.textContent;
      empty.textContent = "";
    }
    var paged = !!(wrap.parentNode && wrap.parentNode.querySelector(".pager"));
    var caption = table.querySelector("caption");
    var plural = caption ? caption.textContent.trim().split(/\s+/)[0].toLowerCase() : "rows";
    var rows = table.querySelectorAll("tbody tr[data-filter-text]");
    var noun = rows.length === 1 ? plural.replace(/s$/, "") : plural;
    // One quiet status line, spoken once typing pauses, not on every key.
    var count = document.createElement("p");
    count.className = "visually-hidden";
    count.setAttribute("role", "status");
    wrap.insertBefore(count, table);
    var pause = null;
    input.addEventListener("input", function () {
      var q = input.value.trim().toLowerCase();
      var shown = 0;
      rows.forEach(function (row) {
        var hit = row.getAttribute("data-filter-text").indexOf(q) !== -1;
        row.hidden = !hit;
        if (hit) {
          shown += 1;
        }
      });
      if (empty) {
        empty.hidden = shown !== 0;
        if (shown !== 0) {
          empty.textContent = "";
        }
      }
      clearTimeout(pause);
      pause = setTimeout(function () {
        // At zero only the visible message speaks.
        count.textContent = q && shown !== 0
          ? shown + " of " + rows.length + " " + noun + " on this page " +
            (shown === 1 ? "matches." : "match.") +
            (paged ? " Choose Apply to search every page." : "")
          : "";
        if (empty && shown === 0) {
          empty.textContent = emptyText;
        }
      }, 300);
    });
  }

  // A revealed secret: copy to clipboard, then after a delay clear the
  // clipboard (only if it still holds our value) and hide the value.
  function reveal(panel) {
    // Several values (a typed secret's fields) each have their own Copy.
    var fields = Array.prototype.slice.call(panel.querySelectorAll("[data-secret-value]"));
    var field = fields[0];
    var copies = Array.prototype.slice.call(panel.querySelectorAll("[data-copy]"));
    var extend = panel.querySelector("[data-extend]");
    var use = panel.querySelector("[data-use-value]");
    var status = panel.querySelector("[data-copy-status]");
    var countdown = panel.querySelector("[data-countdown]");
    var secs = panel.querySelector("[data-countdown-secs]");
    var announce = panel.querySelector("[data-countdown-announce]");
    var hideLink = panel.querySelector("[data-hide-link]");
    var delay = parseInt(panel.getAttribute("data-clear-after"), 10);
    if (!(delay > 0)) delay = 30;
    var value = field.value;
    var deadline = 0;
    var warned = false;
    var copied = false; // We wrote the value and haven't cleared it yet.
    var pending = 0;
    var copyWait = Promise.resolve();
    var clearing = null;
    var gone = false;
    // Count from a fixed deadline, because background tabs slow timers.
    function restart() {
      deadline = Date.now() + delay * 1000;
      warned = delay <= 20;
      secs.textContent = String(delay);
    }
    // Overwrite the clipboard if it still holds our value. If it can't be
    // read, overwrite anyway: we wrote it moments ago. Browsers refuse this
    // in a background tab, so a failure is tried again when the page is back.
    function clearClipboard(message) {
      if (clearing) {
        return clearing;
      }
      var clip = navigator.clipboard;
      var ours = clip.readText
        ? clip.readText().then(function (now) {
            return now.replace(/\r\n/g, "\n") === value; // Windows keeps LF as CRLF.
          }, function () {
            return true;
          })
        : Promise.resolve(true);
      clearing = ours.then(function (mine) {
        if (!mine) {
          copied = false;
          say(status, message);
          return;
        }
        return navigator.clipboard.writeText("").then(function () {
          copied = false;
          say(status, message + " Clipboard cleared.");
        });
      }).then(null, function () {
        say(status, message + " Keyring couldn't clear the clipboard yet. " +
          "It will try again when you come back to this page or click on it, or clear it yourself.");
      }).then(function () {
        clearing = null;
      });
      return clearing;
    }
    function hide(message) {
      message = message || "Value hidden.";
      if (!gone) {
        gone = true;
        clearInterval(timer);
        if (status) clearTimeout(status.keyringSay);
        // Don't strand keyboard focus on a button that's about to vanish.
        var hadFocus = panel.contains(document.activeElement);
        fields.forEach(function (f) {
          f.value = "";
          f.textContent = "";
          f.defaultValue = "";
        });
        fields.concat(copies, [extend, use, countdown]).forEach(function (el) {
          if (el) {
            el.hidden = true;
          }
        });
        if (hadFocus && hideLink) {
          hideLink.focus();
        }
      }
      if (pending) return copyWait.then(function () { return copied ? clearClipboard(message) : say(status, message); });
      if (!copied) { say(status, message); return Promise.resolve(); }
      return clearClipboard(message);
    }
    function tick() {
      var left = Math.max(0, Math.ceil((deadline - Date.now()) / 1000));
      secs.textContent = String(left);
      if (left <= 0) hide();
      else if (left <= 20 && !warned) {
        warned = true;
        say(announce, "Hiding in " + left + " seconds." + (extend ? " Choose Show for longer to keep it." : ""));
      }
    }
    restart();
    countdown.hidden = false;
    say(announce, "Shown for " + delay + " seconds, then hidden." +
      (extend ? " Choose Show for longer to keep it." : ""));
    var timer = setInterval(tick, 1000);
    // Anyone can ask for more time, as often as they need.
    if (extend) {
      extend.hidden = false;
      extend.addEventListener("click", function () {
        restart();
        say(announce, "Shown for another " + delay + " seconds.");
      });
    }
    copies.forEach(function (copy) {
      if (!navigator.clipboard || !navigator.clipboard.writeText) {
        return;
      }
      var own = document.getElementById(copy.getAttribute("data-copy") || "") || field;
      copy.hidden = false;
      copy.addEventListener("click", function () {
        var next = own.value; // Kept only once copied: a failed copy leaves the old one.
        pending++;
        var done = navigator.clipboard.writeText(next).then(function () {
          pending--;
          value = next;
          copied = true;
          if (gone) return;
          restart();
          say(status, "Copied. Keyring will try to clear the clipboard in " + delay + " seconds.");
        }, function () {
          pending--;
          if (!gone) say(status, "Couldn't copy. Let this page use the clipboard and try again, or select the value if it's shown.");
        });
        copyWait = copyWait.then(function () { return done; });
      });
    });
    // From the generator, opened by a secret form: hand the value back.
    var sameOrigin = false;
    try {
      sameOrigin = !!window.opener && window.opener.location.origin === window.location.origin;
    } catch (e) {
      sameOrigin = false;
    }
    if (use && sameOrigin) {
      use.hidden = false;
      use.addEventListener("click", function () {
        var target = null;
        try {
          target = !window.opener.closed &&
            window.opener.document.getElementById(use.getAttribute("data-use-value") || "value");
        } catch (e) {
          target = null;
        }
        if (!target) {
          say(status, "The secret form isn't open any more. Copy the value instead.");
          return;
        }
        target.value = value;
        waitClear("Added to the secret form.", function () { window.close(); });
      });
    }
    // After a copy, any way off the page in this tab (Hide, Back, the nav,
    // Sign out) clears the clipboard first, then leaves: once the clear is
    // done, or after 1.5 s if the browser waits on a paste prompt. A clear
    // started on `pagehide` is too late, since nothing waits for it.
    function waitClear(message, go) {
      var left = false;
      var once = function () {
        if (!left) { left = true; go(); }
      };
      hide(message).then(once);
      setTimeout(once, 1500);
    }
    function leaveAfterClear(event, go) {
      if (!copied && !pending) { hide(); return; }
      event.preventDefault();
      waitClear(null, go);
    }
    document.querySelectorAll("a[href]").forEach(function (link) {
      // A new tab or a jump within the page leaves this page where it is.
      if (link.hasAttribute("target") || link.hasAttribute("download") ||
          link.getAttribute("href").charAt(0) === "#") {
        return;
      }
      link.addEventListener("click", function (event) {
        var newTab = event.ctrlKey || event.metaKey || event.shiftKey ||
          event.altKey || (event.button !== undefined && event.button !== 0);
        if (!newTab && (link === hideLink || copied || pending)) {
          leaveAfterClear(event, function () { window.location.assign(link.href); });
        }
      });
    });
    document.querySelectorAll("form").forEach(function (form) {
      form.addEventListener("submit", function (event) {
        if ((copied || pending) && !panel.contains(form)) {
          leaveAfterClear(event, function () { form.submit(); });
        }
      });
    });
    // Back on the page: catch up on an overdue hide, or retry a failed clear.
    function back() {
      if (!gone) tick();
      else if (copied) clearClipboard("Value hidden.");
    }
    // Safari and Firefox allow a clipboard write only in a click or key
    // press, so a refused clear is tried again on the next one too.
    ["focus", "pointerdown", "keydown"].forEach(function (type) {
      (type === "focus" ? window : document).addEventListener(type, back, true);
    });
    document.addEventListener("visibilitychange", function () {
      if (document.visibilityState === "visible") back();
    });
    window.addEventListener("pagehide", function () { hide(); });
  }

  // Copy something that isn't secret, such as a public key. No clearing.
  function copyPlain(button) {
    var field = document.getElementById(button.getAttribute("data-copy-plain"));
    var status = document.querySelector("[data-copy-plain-status]");
    if (!field || !navigator.clipboard || !navigator.clipboard.writeText) {
      return;
    }
    var what = button.textContent.replace(/^\s*Copy\s*/, "").trim() || "value";
    button.hidden = false;
    button.addEventListener("click", function () {
      navigator.clipboard.writeText(field.value).then(function () {
        say(status, "Copied the " + what + ".");
      }, function () {
        say(status, "Couldn't copy the " + what + ". Select it and copy it yourself.");
      });
    });
  }

  // Warn a few minutes before the idle sign-out, and offer more time.
  // Does nothing unless the page says how long the limit is.
  function idleNotice(body) {
    var limit = parseInt(body.getAttribute("data-idle-seconds"), 10);
    if (!(limit > 0) || !window.fetch) {
      return;
    }
    var lead = Math.min(300, Math.floor(limit / 5));
    var deadline = 0;
    var state = "";
    function make(tag, attrs, inside) {
      var el = document.createElement(tag);
      Object.keys(attrs).forEach(function (a) { el.setAttribute(a, attrs[a]); });
      if (inside) inside.appendChild(el);
      return el;
    }
    var region = make("div", { "class": "idle-status", role: "status" });
    var box = make("div", { "class": "notice notice-warn idle-notice" }, region);
    var text = make("p", { tabindex: "-1" }, box);
    var stay = make("button", { type: "button" }, box);
    stay.textContent = "Stay signed in";
    // Where focus goes once the notice closes, so it isn't lost. Outside the
    // live region, so it is read once.
    var done = make("p", { "class": "visually-hidden", tabindex: "-1" });
    var main = document.getElementById("main") || body;
    main.insertBefore(done, main.firstChild);
    main.insertBefore(region, done);
    function reset(at) {
      deadline = at + limit * 1000;
      state = "";
      box.hidden = true;
      clearTimeout(text.keyringSay);
      text.textContent = "";
      done.textContent = "";
    }
    // A page loaded in any tab keeps the session going. Each says when, and for
    // which one: a tab signed out stays so when another signs in anew. One that
    // was asleep is told late: count from then.
    var mine = body.getAttribute("data-session");
    var tabs = window.BroadcastChannel ? new window.BroadcastChannel("keyring-idle") : null;
    function used() {
      reset(Date.now());
      if (tabs) tabs.postMessage({ at: Date.now(), session: mine });
    }
    if (tabs) tabs.onmessage = function (e) {
      if (e.data.at + limit * 1000 > deadline && (state !== "out" || e.data.session === mine)) {
        reset(e.data.at);
        check();
      }
    };
    // A download leaves its page open, and keeps the session going all the same.
    function asked(e) {
      var ours = e.type === "submit" || (e.target.closest && e.target.closest("a[href^='/']:not([href*='#'])"));
      if (ours && state !== "out") setTimeout(used, 2000);
    }
    document.addEventListener("click", asked);
    document.addEventListener("submit", asked);
    function signedOut() {
      document.dispatchEvent(new window.Event("keyring-signed-out")); // static/pins.js forgets its names.
      if (document.activeElement === stay) text.focus();
      state = "out";
      stay.hidden = true;
      box.hidden = false;
      say(text, "You have been signed out because nothing happened for a while. " +
        "Reload the page to sign in again.");
    }
    function check() {
      var left = deadline - Date.now();
      if (left <= 0 && state !== "out") {
        signedOut();
      } else if (left > 0 && left <= lead * 1000 && state === "") {
        state = "warned";
        stay.hidden = false;
        box.hidden = false;
        var mins = Math.max(1, Math.round(left / 60000));
        say(text, "You will be signed out in about " + mins +
          (mins === 1 ? " minute" : " minutes") +
          " because nothing has happened. Choose Stay signed in to keep working.");
      }
    }

    var failed = function () { say(text, "Couldn't reach Keyring. Choose Stay signed in to try again."); };
    stay.addEventListener("click", function () {
      window.fetch("/auth/keepalive", { credentials: "same-origin", cache: "no-store" })
        .then(function (res) {
          // An ended session is redirected to the sign-in page instead.
          if (res.status === 204) {
            used();
            done.textContent = "You're still signed in.";
            done.focus();
          } else if (res.redirected || res.status === 401) {
            signedOut();
          } else {
            failed();
          }
        }, failed);
    });

    used();
    setInterval(check, 15000);
    document.addEventListener("visibilitychange", check);
  }

  // After a failed form, focus the list of problems; otherwise a flash
  // such as "Saved". Both are there at load, so neither has a live role.
  var summary = document.querySelector("[data-error-summary]") ||
    document.querySelector("[data-flash]");
  if (summary) {
    summary.focus();
  }

  // Characters left under a field with maxlength. Without the script the
  // line says the limit; the server checks it either way.
  document.querySelectorAll("[data-count-for]").forEach(function (line) {
    var box = document.getElementById(line.getAttribute("data-count-for"));
    var max = box ? parseInt(box.getAttribute("maxlength"), 10) : 0;
    function show() {
      line.textContent = (max - box.value.length) + " of " + max + " characters left.";
    }
    if (max > 0) {
      show();
      box.addEventListener("input", show);
    }
  });
  document.querySelectorAll("form[data-live-filter]").forEach(liveFilter);
  document.querySelectorAll("[data-copy-plain]").forEach(copyPlain);
  document.querySelectorAll("[data-reveal]").forEach(reveal);
  // Back to a shown value would post its form, and read the secret, again.
  // Once it is left, its place in the history is where Hide goes. No sooner,
  // or Safari would reload it by posting to the new address.
  document.querySelectorAll("[data-hide-link]").forEach(function (link) {
    if (window.history) window.addEventListener("pagehide", function () {
      window.history.replaceState(null, "", link.href);
    });
  });
  idleNotice(document.body);
})();
