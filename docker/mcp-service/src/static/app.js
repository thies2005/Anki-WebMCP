(function () {
  "use strict";

  function fallbackCopy(text) {
    var area = document.createElement("textarea");
    area.value = text;
    area.setAttribute("readonly", "");
    area.style.position = "fixed";
    area.style.left = "-9999px";
    document.body.appendChild(area);
    area.select();
    var ok = false;
    try {
      ok = document.execCommand("copy");
    } catch (_err) {
      ok = false;
    }
    document.body.removeChild(area);
    return ok;
  }

  function showCopied(btn) {
    var statusId = btn.getAttribute("data-copy-status");
    var status = statusId ? document.getElementById(statusId) : null;
    if (status) {
      status.textContent = "Copied!";
      window.setTimeout(function () {
        if (status.textContent === "Copied!") {
          status.textContent = "";
        }
      }, 2000);
    } else {
      if (!btn.dataset.origLabel) {
        btn.dataset.origLabel = btn.textContent || "";
      }
      btn.textContent = "Copied!";
      window.setTimeout(function () {
        btn.textContent = btn.dataset.origLabel;
      }, 2000);
    }
  }

  document.querySelectorAll("[data-copy-target]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var targetId = btn.getAttribute("data-copy-target");
      var el = targetId ? document.getElementById(targetId) : null;
      if (!el) return;
      var text = el.textContent || "";
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(
          function () { showCopied(btn); },
          function () { if (fallbackCopy(text)) showCopied(btn); }
        );
      } else if (fallbackCopy(text)) {
        showCopied(btn);
      }
    });
  });

  // Auto-populate endpoint-aware MCP snippets with current origin.
  var origin = window.location.origin;
  document.querySelectorAll("[data-origin-template]").forEach(function (el) {
    var tpl = el.getAttribute("data-origin-template") || "";
    el.textContent = tpl.replaceAll("__ORIGIN__", origin);
  });

  // Pending-state helper for slow POST forms (UX-05).
  function markFormPending(form) {
    var label = form.getAttribute("data-pending-label");
    if (!label) return;
    form.setAttribute("aria-busy", "true");
    form.querySelectorAll('button[type="submit"], button:not([type])').forEach(function (btn) {
      btn.disabled = true;
      btn.textContent = label;
    });
  }

  // Native <dialog> confirmation for high-impact POST actions.
  var dialog = document.getElementById("confirm-dialog");
  if (dialog && typeof dialog.showModal === "function") {
    var dlgTitle = document.getElementById("confirm-dialog-title");
    var dlgMsg = document.getElementById("confirm-dialog-message");
    var dlgOk = document.getElementById("confirm-dialog-ok");
    var dlgCancel = document.getElementById("confirm-dialog-cancel");
    var pendingForm = null;

    document.querySelectorAll("form[data-confirm-message]").forEach(function (form) {
      form.addEventListener("submit", function (ev) {
        if (form.dataset.confirmed === "1") {
          delete form.dataset.confirmed;
          markFormPending(form);
          return;
        }
        ev.preventDefault();
        pendingForm = form;
        if (dlgTitle) dlgTitle.textContent = form.getAttribute("data-confirm-title") || "Confirm action";
        if (dlgMsg) dlgMsg.textContent = form.getAttribute("data-confirm-message") || "";
        if (dlgOk) dlgOk.textContent = form.getAttribute("data-confirm-cta") || "Confirm";
        dialog.showModal();
      });
    });

    dialog.addEventListener("close", function () {
      pendingForm = null;
    });

    if (dlgCancel) {
      dlgCancel.addEventListener("click", function () {
        pendingForm = null;
        dialog.close();
      });
    }
    if (dlgOk) {
      dlgOk.addEventListener("click", function () {
        var form = pendingForm;
        pendingForm = null;
        dialog.close();
        if (form) {
          form.dataset.confirmed = "1";
          markFormPending(form);
          form.submit();
          delete form.dataset.confirmed;
        }
      });
    }
  }

  // Non-confirm slow forms also show pending state and prevent double submit.
  document.querySelectorAll("form[data-pending-label]:not([data-confirm-message])").forEach(function (form) {
    form.addEventListener("submit", function (ev) {
      if (ev.defaultPrevented) return;
      markFormPending(form);
    });
  });

  // Prevent leaf deck <details> from toggling open/closed.
  document.querySelectorAll(".decknode.leaf > summary").forEach(function (summary) {
    summary.addEventListener("click", function (ev) {
      ev.preventDefault();
    });
  });

  // Deck tree filter and expand/collapse controls (UX-02).
  var deckFilter = document.getElementById("deck-filter");
  var deckFilterEmpty = document.getElementById("deck-filter-empty");
  var deckNodes = Array.prototype.slice.call(document.querySelectorAll(".decknode"));

  function getDeckFullPath(node) {
    var attr = node.getAttribute("data-deck-path");
    if (attr) return attr;
    var parts = [];
    var cur = node;
    while (cur) {
      if (cur.classList && cur.classList.contains("decknode")) {
        var nameEl = cur.querySelector(":scope > summary .deckname, :scope > .deckrow .deckname");
        if (nameEl) parts.unshift(nameEl.textContent || "");
      }
      cur = cur.parentElement;
    }
    return parts.join("::");
  }

  if (deckFilter && deckNodes.length > 0) {
    deckFilter.addEventListener("input", function () {
      var q = deckFilter.value.trim().toLowerCase();
      if (!q) {
        deckNodes.forEach(function (node) {
          node.classList.remove("hidden");
        });
        if (deckFilterEmpty) deckFilterEmpty.classList.add("hidden");
        return;
      }
      // Reveal nodes matching query, their ancestors, AND descendants of matched parents.
      deckNodes.forEach(function (node) {
        var fullPath = getDeckFullPath(node).toLowerCase();
        var matchSelf = fullPath.indexOf(q) !== -1;
        node.dataset.matchSelf = matchSelf ? "1" : "0";
        node.classList.add("hidden");
      });
      var visibleCount = 0;
      deckNodes.forEach(function (node) {
        if (node.dataset.matchSelf === "1") {
          node.classList.remove("hidden");
          visibleCount += 1;
          // Reveal descendants of matched parent nodes.
          var descendants = node.querySelectorAll(".decknode");
          if (descendants.length > 0 && !node.classList.contains("leaf")) {
            node.open = true;
          }
          descendants.forEach(function (child) {
            child.classList.remove("hidden");
          });
          // Reveal and open ancestor nodes.
          var cur = node.parentElement;
          while (cur) {
            if (cur.classList && cur.classList.contains("decknode")) {
              cur.classList.remove("hidden");
              if (!cur.classList.contains("leaf")) cur.open = true;
            }
            cur = cur.parentElement;
          }
        }
      });
      if (deckFilterEmpty) {
        deckFilterEmpty.classList.toggle("hidden", visibleCount > 0);
      }
    });
  }

  var expandAllBtn = document.getElementById("deck-expand-all");
  var collapseAllBtn = document.getElementById("deck-collapse-all");
  if (expandAllBtn) {
    expandAllBtn.addEventListener("click", function () {
      deckNodes.forEach(function (node) {
        if (!node.classList.contains("leaf")) node.open = true;
      });
    });
  }
  if (collapseAllBtn) {
    collapseAllBtn.addEventListener("click", function () {
      deckNodes.forEach(function (node) {
        node.open = false;
      });
    });
  }

  // Self-service password confirmation check (progressive enhancement).
  var pwNew = document.getElementById("pw-new");
  var pwConfirm = document.getElementById("pw-confirm");
  if (pwNew && pwConfirm) {
    var syncPwValidity = function () {
      if (pwConfirm.value && pwConfirm.value !== pwNew.value) {
        pwConfirm.setCustomValidity("Passwords do not match.");
      } else {
        pwConfirm.setCustomValidity("");
      }
    };
    pwNew.addEventListener("input", syncPwValidity);
    pwConfirm.addEventListener("input", syncPwValidity);
  }

  // Tool rules preset buttons and interactive tool toggles synced to #patterns (UX-03, UX-L2).
  var patternsBox = document.getElementById("patterns");
  if (patternsBox) {
    var initialPatternsValue = patternsBox.value;
    var dirtyIndicator = document.getElementById("patterns-dirty");

    var readLines = function () {
      return patternsBox.value
        .split(/\r?\n/)
        .map(function (s) { return s.trim(); })
        .filter(Boolean);
    };
    var updateDirtyState = function () {
      if (dirtyIndicator) {
        var isDirty = patternsBox.value !== initialPatternsValue;
        dirtyIndicator.classList.toggle("hidden", !isDirty);
      }
    };
    var writeLines = function (lines) {
      var seen = {};
      var uniq = [];
      lines.forEach(function (item) {
        if (!seen[item]) {
          seen[item] = true;
          uniq.push(item);
        }
      });
      patternsBox.value = uniq.join("\n");
      syncToggleButtons();
    };
    var matchWildcardRule = function (toolName, lines) {
      for (var i = 0; i < lines.length; i++) {
        var pat = lines[i];
        if (pat.endsWith("*") && toolName.startsWith(pat.slice(0, -1))) {
          return pat;
        }
      }
      return null;
    };
    var toggleButtons = Array.prototype.slice.call(document.querySelectorAll("[data-tool-toggle]"));
    var syncToggleButtons = function () {
      var lines = readLines();
      var active = new Set(lines);
      toggleButtons.forEach(function (btn) {
        var name = btn.getAttribute("data-tool-toggle");
        var exactOff = active.has(name);
        var wildcardRule = exactOff ? null : matchWildcardRule(name, lines);
        var isOff = exactOff || wildcardRule !== null;
        btn.setAttribute("aria-pressed", isOff ? "true" : "false");
        if (exactOff) {
          btn.disabled = false;
          btn.textContent = "Unstage enable";
          btn.removeAttribute("title");
        } else if (wildcardRule !== null) {
          btn.disabled = true;
          btn.textContent = "Matched by " + wildcardRule;
          btn.title = "Matched by wildcard rule " + wildcardRule + " in the rules box above.";
        } else {
          btn.disabled = false;
          btn.textContent = "Stage disable";
          btn.removeAttribute("title");
        }
      });
      updateDirtyState();
    };

    toggleButtons.forEach(function (btn) {
      btn.addEventListener("click", function () {
        if (btn.disabled) return;
        var name = btn.getAttribute("data-tool-toggle");
        var lines = readLines();
        if (lines.indexOf(name) !== -1) {
          writeLines(lines.filter(function (x) { return x !== name; }));
        } else {
          lines.push(name);
          writeLines(lines);
        }
      });
    });

    document.querySelectorAll("[data-rule-preset]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        var mode = btn.getAttribute("data-rule-preset");
        if (mode === "clear") {
          writeLines([]);
        } else if (mode === "destructive") {
          writeLines(readLines().concat(["delete_*", "restore_note_type_to_stock", "change_note_type"]));
        } else if (mode === "no-sync") {
          writeLines(readLines().concat(["sync_collection"]));
        }
      });
    });

    patternsBox.addEventListener("input", syncToggleButtons);
    syncToggleButtons();
  }
})();
