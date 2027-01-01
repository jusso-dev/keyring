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
    return hide;
  }

  // Copy something that isn't secret, such as a public key. No clearing.
  function copyPlain(button) {
    var field = document.getElementById(button.getAttribute("data-copy-plain"));
    var status = document.querySelector("[data-copy-plain-status]");
    if (!field || !navigator.clipboard || !navigator.clipboard.writeText) return;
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

  var staying = false; // Keep a signed-out reveal tab available for clipboard retries.
  function idleNotice(body) {
    function seconds(name) { return parseInt(body.getAttribute("data-" + name), 10); }
    var limit = seconds("idle-seconds");
    if (!(limit > 0) || !window.fetch) return;
    var lead = Math.min(300, Math.floor(limit / 5)) * 1000;
    var proof = body.getAttribute("data-activity"), continuity = body.getAttribute("data-continuity");
    var start = Date.now(), remaining = seconds("remaining"), lifetime = seconds("lifetime");
    var maximum = Number.isFinite(lifetime) ? start + lifetime * 1000 : Infinity;
    var deadline = -Infinity, timer, grace, pending = 0, lastSent = -Infinity, state = "", signingOut = false;
    var mine = body.getAttribute("data-session");
    var tabs = window.BroadcastChannel ? new window.BroadcastChannel("keyring-idle") : null;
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
    var done = make("p", { "class": "visually-hidden", role: "status", tabindex: "-1" });
    var from = null;
    stay.addEventListener("focus", function (e) { from = e.relatedTarget; });
    function leaveButton() {
      if (document.activeElement !== stay) return;
      (from && document.contains(from) ? from : done).focus({ preventScroll: true });
    }
    var main = document.getElementById("main") || body;
    main.insertBefore(done, main.firstChild);
    main.insertBefore(region, done);
    // Share server-confirmed use with other tabs of this session only.
    function used(at, received) {
      var next = Math.min(maximum, at + limit * 1000);
      if (state === "out" || state === "renewed" || next <= deadline) return;
      deadline = next;
      body.hidden = false;
      state = "";
      leaveButton();
      box.hidden = true;
      clearTimeout(text.keyringSay);
      text.textContent = done.textContent = "";
      if (tabs && !received) tabs.postMessage({ at: at, session: mine });
      check();
    }
    function message(kind, words) {
      state = kind;
      stay.hidden = true;
      box.hidden = false;
      say(text, words);
    }
    // Only the server can decide if a new cookie belongs to the same person.
    function request(active, success, failed) {
      var headers = { "X-Keyring-Continuity": continuity };
      headers[active ? "X-Keyring-Activity" : "X-Keyring-Check"] = proof;
      return window.fetch("/auth/keepalive", {
        credentials: "same-origin", cache: "no-store", keepalive: active, headers: headers
      }).then(function (res) {
        if (signingOut || state === "out") return;
        if (res.status === 401) return signedOut();
        if (res.redirected) return signedOut(!active);
        if (res.status !== 409) return res.status === 204 ? success() : failed();
        if (!active) success(); // A sign-out POST may still be in flight.
        if (state === "renewed") return;
        leaveButton();
        message("renewed", "Your sign-in was renewed in another tab. Reload before saving. Reloading clears your edits, so you will need to enter them again.");
      }, failed);
    }
    // A broadcast can arrive before the sign-out POST finishes.
    function ended(waits) {
      if (!waits.length || state === "out") return;
      function retry() { ended(waits.slice(1)); }
      setTimeout(() => request(false, retry, retry), waits[0]);
    }
    document.addEventListener("submit", function (e) {
      if (!e.target.hasAttribute("data-signs-out")) return;
      signingOut = true;
      if (tabs) tabs.postMessage({ out: true });
    });
    if (tabs) tabs.onmessage = function (e) {
      if (e.data.out) ended([2000, 4000, 10000, 20000]);
      else if (e.data.session === mine) used(e.data.at, true);
      else if (continuity) ended([0]);
    };
    function signedOut(elsewhere) {
      if (state === "out") return;
      document.dispatchEvent(new window.Event("keyring-signed-out"));
      if (document.activeElement === stay) text.focus();
      body.hidden = false;
      message("out", "You have been signed out " + (elsewhere ? "in another tab." : "because your session ended.") +
        " Reload the page to sign in again.");
      if (elsewhere && !hides.length) return window.location.replace("/auth/signed-out");
      function leave() {
        body.hidden = true;
        window.location.replace("/auth/sign-in?reason=expired");
      }
      if (!hides.length) return leave();
      // Wipe immediately. Clipboard access may require returning to this tab.
      staying = !!elsewhere;
      function clearAndLeave() {
        var cleanup = Promise.all(hides.map(function (hide) { return hide(); }));
        if (staying) return;
        if (document.visibilityState !== "visible")
          return document.addEventListener("visibilitychange", clearAndLeave, { once: true });
        var timeout = new Promise(function (resolve) { setTimeout(resolve, 1500); });
        Promise.race([cleanup, timeout]).then(leave);
      }
      clearAndLeave();
    }
    function check() {
      clearTimeout(timer);
      if (state === "out") return;
      var left = deadline - Date.now();
      if (left <= 0) {
        if (hides.length) return signedOut();
        if (!body.hidden) grace = Date.now() + 1000;
        body.hidden = true;
        // Allow queued tab messages or a delayed reply, at most until the
        // latest possible deadline. Only confirmed activity restores the page.
        var until = pending ? Math.max(grace, lastSent + limit * 1000) : grace;
        var wait = Math.min(maximum, until) - Date.now();
        if (wait <= 0) return signedOut();
        timer = setTimeout(check, wait);
        return;
      }
      timer = setTimeout(check, left > lead ? left - lead : left);
      if (left > lead || state) return;
      state = "warned";
      stay.hidden = deadline === maximum;
      box.hidden = false;
      var at = new Date(deadline).toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });
      say(text, "You will be signed out at " + at + (stay.hidden
        ? " because your session is reaching its time limit. Save your work now."
        : " because nothing has happened. Choose Stay signed in to keep working."));
    }
    function activity(explicit) {
      var at = Date.now();
      if (!proof || state === "out" || at >= deadline || deadline === maximum) return;
      if (!explicit && at - lastSent < Math.min(30000, limit * 100)) return;
      lastSent = at;
      pending++;
      request(true, function () {
        if (Date.now() >= Math.min(maximum, at + limit * 1000)) return;
        used(at);
        if (explicit) say(done, "You're still signed in.");
      }, function () {
        if (explicit) say(text, "Couldn't reach Keyring. Choose Stay signed in to try again.");
      }).finally(function () {
        pending--;
        if (body.hidden && !signingOut) check();
      });
    }
    stay.addEventListener("click", function () { activity(true); });
    ["keydown", "input", "pointerdown", "wheel", "click", "submit"].forEach(function (type) {
      document.addEventListener(type, function (e) {
        if (!e.isTrusted || document.visibilityState !== "visible" || e.target === stay) return;
        if (signingOut || (e.target.form && e.target.form.hasAttribute("data-signs-out"))) return;
        if (type === "click" && !(e.target.closest && e.target.closest("a[href^='/']:not([href*='#'])"))) return;
        activity(false);
      }, { passive: true });
    });

    used(start + (Number.isFinite(remaining) ? remaining - limit : 0) * 1000);
    // A suspended browser may resume with its timers behind the wall clock.
    window.addEventListener("pageshow", check);
    setInterval(check, 15000);
    document.addEventListener("visibilitychange", check);
  }

  // Prioritise form errors over flash messages on page load.
  var summary = document.querySelector("[data-error-summary]") || document.querySelector("[data-flash]");
  if (summary) summary.focus();

  // Count remaining characters. The server always checks the limit.
  document.querySelectorAll("[data-count-for]").forEach(function (line) {
    var box = document.getElementById(line.getAttribute("data-count-for"));
    var max = box ? parseInt(box.getAttribute("maxlength"), 10) : 0;
    if (!(max > 0)) return;
    function show() { line.textContent = (max - box.value.length) + " of " + max + " characters left."; }
    show();
    box.addEventListener("input", show);
  });
  document.querySelectorAll("[data-copy-plain]").forEach(copyPlain);
  // Expiry must be able to wait for the same cleanup as a normal exit.
  var hides = Array.from(document.querySelectorAll("[data-reveal]"), reveal);
  window.addEventListener("pagehide", () => hides.forEach(hide => hide()));
  // Prevent Back/Forward from posting the reveal form again. Safari needs
  // the original URL before unload and the Hide destination on pagehide.
  document.querySelectorAll("[data-hide-link]").forEach(function (link) {
    function become(event, url) {
      if (window.history) window.addEventListener(event, function () {
        if (!staying) window.history.replaceState(null, "", url());
      });
    }
    become("beforeunload", function () { return window.location.href; });
    become("pagehide", function () { return link.href; });
  });
  idleNotice(document.body);
})();
