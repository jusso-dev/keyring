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

  // Signed out in another tab, with a value here that this page is to clear.
  var staying = false;

  // Warn a few minutes before the idle sign-out, and offer more time.
  // Does nothing unless the page says how long the limit is.
  function idleNotice(body) {
    var limit = parseInt(body.getAttribute("data-idle-seconds"), 10);
    if (!(limit > 0) || !window.fetch) {
      return;
    }
    var lead = Math.min(300, Math.floor(limit / 5));
    var proof = body.getAttribute("data-activity");
    var continuity = body.getAttribute("data-continuity");
    var start = Date.now();
    var remaining = parseInt(body.getAttribute("data-remaining"), 10);
    var lifetime = parseInt(body.getAttribute("data-lifetime"), 10);
    var maximum = Number.isFinite(lifetime) ? start + lifetime * 1000 : Infinity;
    var deadline = 0;
    var timer;
    var warning;
    var lastSent = -Infinity;
    var state = "";
    var late = 0; // When it was first seen to be over.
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
    // Says that the session goes on. When the button goes, focus goes back to
    // where it came from, or here, and the page stays where it was scrolled to.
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
    function reset(at) {
      deadline = Math.min(maximum, at + limit * 1000);
      clearTimeout(warning);
      warning = setTimeout(check, Math.max(0, deadline - lead * 1000 - Date.now()));
      clearTimeout(timer);
      timer = setTimeout(check, Math.max(0, deadline - Date.now()));
      body.hidden = false;
      state = "";
      late = 0;
      leaveButton();
      box.hidden = true;
      clearTimeout(text.keyringSay);
      text.textContent = "";
      done.textContent = "";
    }
    // Share only activity acknowledged by the server, with its original
    // timestamp. A passive page load can have very little time left.
    var mine = body.getAttribute("data-session");
    var tabs = window.BroadcastChannel ? new window.BroadcastChannel("keyring-idle") : null;
    function used(at) {
      reset(at);
      if (tabs) tabs.postMessage({ at: at, session: mine });
    }
    function renewed() {
      if (state === "out" || state === "renewed") return;
      state = "renewed";
      leaveButton();
      stay.hidden = true;
      box.hidden = false;
      say(text, "Your sign-in was renewed in another tab. Reload before saving. Reloading clears your edits, so you will need to enter them again.");
    }
    // Signed out in another tab: what is on this page, typed or shown, goes
    // too. Keyring says whether it is so, which can take it a while.
    function ended(waits) {
      if (!waits.length || staying || state === "out") return;
      setTimeout(function () {
        window.fetch("/auth/keepalive", {
          credentials: "same-origin", cache: "no-store", headers: { "X-Keyring-Check": proof, "X-Keyring-Continuity": continuity }
        }).then(function (res) {
          if (res.status === 409) return renewed();
          if (res.status === 401) return signedOut();
          if (!res.redirected) return ended(waits.slice(1));
          if (!document.querySelector("[data-reveal]")) return window.location.replace("/auth/signed-out");
          // Only this page can clear what was copied from it, and browsers let
          // it once somebody is back here. So it hides the value and stays.
          staying = true;
          window.dispatchEvent(new window.Event("pagehide"));
          signedOut("You have been signed out in another tab.");
        }, function () { ended(waits.slice(1)); });
      }, waits[0]);
    }
    var signingOut = false;
    document.addEventListener("submit", function (e) {
      if (!e.target.hasAttribute("data-signs-out")) return;
      // The form owns the next navigation, even if a pending keepalive
      // returns after the server has already removed this session.
      signingOut = true;
      if (tabs) tabs.postMessage({ out: true });
    });
    if (tabs) tabs.onmessage = function (e) {
      if (e.data.out) ended([2000, 4000, 10000, 20000]);
      // A new login can replace the cookie before the next keystroke.
      // Verify the change with the server even during the activity throttle.
      else if (e.data.session !== mine && continuity) ended([0]);
      else if (state !== "out" && state !== "renewed" && e.data.session === mine &&
               Math.min(maximum, e.data.at + limit * 1000) > deadline) {
        reset(e.data.at);
        check();
      }
    };
    function signedOut(why) {
      if (state === "out") return;
      document.dispatchEvent(new window.Event("keyring-signed-out")); // static/pins.js forgets its names.
      if (document.activeElement === stay) text.focus();
      state = "out";
      stay.hidden = true;
      box.hidden = false;
      say(text, (why || "You have been signed out because nothing happened for a while.") +
        " Reload the page to sign in again.");
      body.hidden = false;
      if (staying) return;
      function leave() {
        body.hidden = true;
        window.location.replace("/auth/sign-in?reason=expired");
      }
      if (!hides.length) return leave();
      // Wipe synchronously, even in a background tab. Clipboard access may
      // only be allowed once this document is visible again.
      function clearAndLeave() {
        var cleanup = Promise.all(hides.map(function (hide) { return hide(); }));
        if (document.visibilityState !== "visible") {
          document.addEventListener("visibilitychange", clearAndLeave, { once: true });
          return;
        }
        var timeout = new Promise(function (resolve) { setTimeout(resolve, 1500); });
        Promise.race([cleanup, timeout]).then(leave);
      }
      clearAndLeave();
    }
    function check() {
      var left = deadline - Date.now();
      if (left <= 0 && state !== "out") {
        // A tab that was asleep hears a moment later that another one kept the
        // session going.
        if (hides.length) return signedOut();
        body.hidden = true;
        if (!late) setTimeout(check, 1000);
        else if (Date.now() - late >= 1000) signedOut();
        late = late || Date.now();
      } else if (left > 0 && left <= lead * 1000 && state === "") {
        state = "warned";
        stay.hidden = deadline === maximum;
        box.hidden = false;
        // The time and not how long is left, which this wouldn't keep up with.
        var at = new Date(deadline).toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });
        say(text, "You will be signed out at " + at + (stay.hidden
          ? " because your session is reaching its time limit. Save your work now."
          : " because nothing has happened. Choose Stay signed in to keep working."));
      }
    }

    function activity(explicit) {
      var at = Date.now();
      if (!proof || state === "out" || at >= deadline || deadline === maximum) return;
      if (!explicit && at - lastSent < Math.min(30000, limit * 100)) return;
      lastSent = at;
      function failed() {
        if (explicit) say(text, "Couldn't reach Keyring. Choose Stay signed in to try again.");
      }
      window.fetch("/auth/keepalive", {
        credentials: "same-origin", cache: "no-store", keepalive: true,
        headers: { "X-Keyring-Activity": proof, "X-Keyring-Continuity": continuity }
      }).then(function (res) {
        if (signingOut || state === "out") return;
        if (res.status === 409) return renewed();
        if (res.status === 204) {
          if (state === "renewed") return;
          if (at + limit * 1000 > deadline) used(at);
          if (explicit) say(done, "You're still signed in.");
        } else if (res.redirected || res.status === 401) {
          signedOut();
        } else {
          failed();
        }
      }, failed);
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
    check();
    // A suspended browser may resume with its timers behind the wall clock.
    window.addEventListener("pageshow", check);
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
  document.querySelectorAll("[data-copy-plain]").forEach(copyPlain);
  // Expiry must be able to wait for the same cleanup as a normal exit.
  var hides = Array.from(document.querySelectorAll("[data-reveal]"), reveal);
  window.addEventListener("pagehide", function () {
    hides.forEach(function (hide) { hide(); });
  });
  // Back or Forward to a shown value would post its form, and read the secret,
  // again. Once it is left, its place in the history is where Hide goes. No
  // sooner, or Safari would reload it by posting to the new address. Safari
  // has a place of its own for Forward by then: before it leaves, the page
  // becomes one that was asked for, not posted, which leads to the secret too.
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
