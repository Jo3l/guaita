/* Guaita — the only script on the site.
   Two jobs, both optional:
     1. collapse the menu behind a button on narrow screens (the list stays
        visible and usable when this file never runs);
     2. fill the benchmark table from assets/bench.json, so the numbers on that
        page come from the harness and never from markup.
   No framework, no dependencies, no build step, no network calls except the
   same-origin JSON file. */
(function () {
  "use strict";

  /* ---- 1. Menu ------------------------------------------------------- */

  var toggle = document.querySelector(".nav-toggle");
  var nav = document.getElementById("site-nav");

  if (toggle && nav) {
    toggle.hidden = false;
    nav.classList.add("can-collapse");

    toggle.addEventListener("click", function () {
      var open = nav.classList.toggle("is-open");
      toggle.setAttribute("aria-expanded", open ? "true" : "false");
    });

    nav.addEventListener("click", function (event) {
      if (event.target.closest("a")) {
        nav.classList.remove("is-open");
        toggle.setAttribute("aria-expanded", "false");
      }
    });
  }

  /* ---- 2. Benchmark table ------------------------------------------- */

  var table = document.querySelector("[data-bench-table]");
  if (!table) {
    return;
  }

  var body = table.querySelector("tbody");
  var meta = document.querySelector("[data-bench-meta]");
  var src = table.getAttribute("data-bench-src") || "assets/bench.json";
  var columns = table.querySelectorAll("thead th").length;

  function setMeta(text) {
    if (meta) {
      meta.textContent = text;
    }
  }

  function cell(text, tag) {
    var el = document.createElement(tag || "td");
    el.textContent = text;
    return el;
  }

  function message(text) {
    body.textContent = "";
    var tr = document.createElement("tr");
    tr.className = "bench-empty";
    var td = cell(text);
    td.colSpan = columns;
    tr.appendChild(td);
    body.appendChild(tr);
  }

  fetch(src, { cache: "no-store" })
    .then(function (response) {
      if (!response.ok) {
        throw new Error("HTTP " + response.status);
      }
      return response.json();
    })
    .then(function (data) {
      var runs = Array.isArray(data.runs) ? data.runs : [];
      if (runs.length === 0) {
        message(
          "No runs published yet. This table is filled by the harness output; until the first run is written, it stays empty on purpose."
        );
        setMeta("Source: " + src + " · loaded · 0 runs");
        return;
      }
      body.textContent = "";
      runs.forEach(function (run) {
        var tr = document.createElement("tr");
        tr.appendChild(cell(String(run.scenario || "—"), "th"));
        tr.appendChild(cell(String(run.platform || "—")));
        tr.appendChild(cell(String(run.rps || "—")));
        tr.appendChild(cell(String(run.p50 || "—")));
        tr.appendChild(cell(String(run.p95 || "—")));
        tr.appendChild(cell(String(run.p99 || "—")));
        tr.appendChild(cell(String(run.date || "—")));
        body.appendChild(tr);
      });
      setMeta(
        "Source: " +
          src +
          " · loaded · " +
          runs.length +
          (runs.length === 1 ? " run" : " runs") +
          (data.updated ? " · last update " + data.updated : "")
      );
    })
    .catch(function () {
      message(
        "The results file could not be read from here, so nothing is claimed. The methodology above describes exactly how a row is produced."
      );
      setMeta("Source: " + src + " · not available from this page");
    });
})();
