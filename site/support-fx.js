// SPDX-FileCopyrightText: 2026 aeterna-rongroi contributors
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of aeterna-rongroi, a cheat-detection tool. Using it to evade detection is out of scope — see AGENTS.md.
// The support button and the support page's ticket. Progressive enhancement: without this script the
// links, the buttons and the first ticket still work. It makes no request.
(function () {
  "use strict";
  var reduce = window.matchMedia("(prefers-reduced-motion: reduce)");
  function all(selector, root) { return Array.prototype.slice.call((root || document).querySelectorAll(selector)); }

  // Pieces in the site's own shapes leave the pressed button once. A popover keeps them above the dialog.
  function burst(el) {
    if (reduce.matches || typeof el.animate !== "function") return;
    var box = el.getBoundingClientRect(), layer = document.createElement("div");
    layer.className = "fx-layer";
    layer.setAttribute("aria-hidden", "true");
    layer.setAttribute("popover", "manual");
    document.body.appendChild(layer);
    if (typeof layer.showPopover === "function") layer.showPopover();
    for (var i = 0; i < 16; i++) {
      var piece = document.createElement("i"), turn = (i / 16) * Math.PI * 2 + (i % 3) * 0.1, far = 34 + ((i * 7) % 16) * 3;
      var x = Math.cos(turn) * far, y = Math.sin(turn) * far, spin = ((i * 53) % 220) - 110;
      piece.className = "fx-bit fx-" + "abc".charAt(i % 3);
      piece.style.left = box.left + box.width / 2 + Math.cos(turn) * box.width * 0.42 + "px";
      piece.style.top = box.top + box.height / 2 + Math.sin(turn) * box.height * 0.42 + "px";
      layer.appendChild(piece);
      piece.animate([
        { transform: "translate(-50%,-50%) scale(.3)", opacity: 1 },
        { transform: "translate(calc(-50% + " + x + "px),calc(-50% + " + (y - 14) + "px)) rotate(" + spin + "deg)", opacity: 1, offset: 0.55 },
        { transform: "translate(calc(-50% + " + x * 1.15 + "px),calc(-50% + " + (y + 26) + "px)) scale(.7) rotate(" + spin * 1.4 + "deg)", opacity: 0 }
      ], { duration: 900, easing: "cubic-bezier(.2,.7,.2,1)", fill: "forwards" });
    }
    setTimeout(function () { layer.remove(); }, 950);
  }

  all(".sup-btn, .btn[data-pack]").forEach(function (el) {
    // A link leaves the page on click, so its pieces start on press; a buy button's start after its dialog opens.
    if (el.matches("a")) el.addEventListener("pointerdown", function (event) { if (event.button === 0) burst(el); });
    else el.addEventListener("click", function () { setTimeout(function () { burst(el); }, 0); });
    el.addEventListener("pointermove", function (event) {
      if (event.pointerType !== "mouse" || reduce.matches) return;
      var box = el.getBoundingClientRect();
      el.style.setProperty("--dx", ((event.clientX - box.left) / box.width - 0.5) * 6 + "px");
      el.style.setProperty("--dy", ((event.clientY - box.top) / box.height - 0.5) * 4 + "px");
    });
    el.addEventListener("pointerleave", function () { el.style.removeProperty("--dx"); el.style.removeProperty("--dy"); });
  });

  // The ticket shows what the pack under the pointer gives.
  var ticket = document.querySelector(".tk"), stage = document.querySelector(".tk-stage");
  if (!ticket || !stage) return;
  var tabs = all(".tk-tabs button", ticket);
  var cards = all(".btn[data-pack]").map(function (button) { return button.closest(".card, .pack"); });
  function show(index) {
    var tab = tabs[index];
    if (!tab) return;
    tabs.forEach(function (other, n) { other.setAttribute("aria-pressed", String(n === index)); });
    cards.forEach(function (card, n) { if (card) card.classList.toggle("is-on", n === index); });
    ticket.dataset.on = String(index);
    all("[data-role]", ticket).forEach(function (node) { node.textContent = tab.dataset.name; });
    ticket.querySelector("[data-price]").textContent = tab.dataset.price;
    all(".tk-row", ticket).forEach(function (row, n) {
      row.classList.toggle("is-in", n <= index);
      row.querySelector(".sr").textContent = n <= index ? ticket.dataset.yes : ticket.dataset.no;
    });
  }
  tabs.forEach(function (tab, index) { tab.addEventListener("click", function () { show(index); }); });
  cards.forEach(function (card, index) {
    if (!card) return;
    card.addEventListener("pointerenter", function () { show(index); });
    card.addEventListener("focusin", function () { show(index); });
  });
  show(0);
  ticket.querySelector(".tk-tabs").hidden = false;
  stage.addEventListener("pointermove", function (event) {
    if (event.pointerType !== "mouse" || reduce.matches) return;
    var box = stage.getBoundingClientRect(), x = (event.clientX - box.left) / box.width, y = (event.clientY - box.top) / box.height;
    stage.style.setProperty("--rx", (0.5 - y) * 10 + "deg");
    stage.style.setProperty("--ry", (x - 0.5) * 14 + "deg");
    stage.style.setProperty("--px", String(x - 0.5));
    stage.style.setProperty("--py", String(y - 0.5));
    stage.style.setProperty("--sx", x * 100 + "%");
  });
  stage.addEventListener("pointerleave", function () {
    ["--rx", "--ry", "--px", "--py", "--sx"].forEach(function (name) { stage.style.removeProperty(name); });
  });
})();
