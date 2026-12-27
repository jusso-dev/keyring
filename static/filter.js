// Keyring's filter as you type, on pages with a list, and one box to tick every
// row that shows. Hand-written, no dependencies. Without it the form submits
// and the server filters, and each row is ticked by itself.
// tests/js/filter.test.mjs runs it in Node against stub DOM objects.
"use strict";

(function () {
  // Only rows on this page are filtered, and those may be some of what the
  // server would find: Apply asks it.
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
    // Rows that aren't here are on another page, or were left out by the last
    // search. Another filter stays on when Apply asks again.
    var paged = wrap.parentNode && wrap.parentNode.querySelector(".pager");
    var searched = /[?&]q=[^&]/.test(window.location.search || "");
    var apply = paged ? " Choose Apply to search every page."
      : searched ? " Choose Apply to look past the last search." : "";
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
            (shown === 1 ? "matches." : "match.") + apply
          : "";
        if (empty && shown === 0) {
          empty.textContent = emptyText + apply;
        }
      }, 300);
    });
  }

  // "With selected" is for rows ticked one by one. This adds a box to the
  // heading for those that show, and says how many are ticked: a row that the
  // filter hides stays ticked.
  function tickAll(summary) {
    var boxes = Array.prototype.slice.call(document.querySelectorAll('tbody input[name="item"]'));
    if (boxes.length < 2) {
      return;
    }
    var words = summary.textContent;
    var all = document.createElement("input");
    all.setAttribute("type", "checkbox");
    all.setAttribute("aria-label", "Select all that show on this page");
    boxes[0].closest("table").querySelector("thead th").appendChild(all);
    function on(box) { return box.checked; }
    function showing() {
      return boxes.filter(function (box) { return !box.closest("tr").hidden; });
    }
    function count() {
      var ticked = boxes.filter(on).length;
      var here = showing();
      all.checked = here.length > 0 && here.every(on);
      all.indeterminate = !all.checked && here.some(on);
      summary.textContent = words + (ticked ? " (" + ticked + " ticked)" : "");
    }
    all.addEventListener("change", function () {
      showing().forEach(function (box) { box.checked = all.checked; });
      count();
    });
    boxes.forEach(function (box) { box.addEventListener("change", count); });
    // The filter has done its part by then. This box says `input` as well, before
    // its `change`. Back brings old ticks with it.
    document.addEventListener("input", function (event) {
      if (event.target !== all) count();
    });
    window.addEventListener("pageshow", count);
    count();
  }

  document.querySelectorAll("form[data-live-filter]").forEach(liveFilter);
  document.querySelectorAll("details.bulk summary").forEach(tickAll);
})();
