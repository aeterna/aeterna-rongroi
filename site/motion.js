// SPDX-FileCopyrightText: 2026 aeterna-rongroi contributors
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of aeterna-rongroi, a cheat-detection tool. Using it to evade detection is out of scope — see AGENTS.md.
// Progressive enhancement: each of the three promise cards takes a soft light under the pointer, and the two
// reports' events rise into place once when they come into view. Both are off when motion is reduced.

(function () {
  "use strict";

  if (typeof window.matchMedia !== "function") return;
  var reduce = window.matchMedia("(prefers-reduced-motion: reduce)");

  Array.prototype.forEach.call(document.querySelectorAll(".ledger li"), function (card) {
    card.addEventListener("pointermove", function (event) {
      if (event.pointerType !== "mouse" || reduce.matches) return;
      var box = card.getBoundingClientRect();
      card.style.setProperty("--mx", (event.clientX - box.left) + "px");
      card.style.setProperty("--my", (event.clientY - box.top) + "px");
    });
  });

  var lanes = document.querySelector("[data-pair] .pair-lanes");
  if (!lanes || reduce.matches || typeof window.IntersectionObserver !== "function") return;
  // Without this class the events simply stand there, so a script that never runs hides nothing.
  lanes.classList.add("is-waiting");
  var seen = new window.IntersectionObserver(function (entries) {
    if (!entries[entries.length - 1].isIntersecting) return;
    seen.disconnect();
    lanes.classList.remove("is-waiting");
    lanes.classList.add("is-in");
  }, { threshold: 0.4 });
  seen.observe(lanes);
})();
