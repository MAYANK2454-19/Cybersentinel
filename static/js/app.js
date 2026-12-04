/* CyberSentinel — client-side behaviour
   Theme, sidebar, scan overlay, tool search, sample targets,
   report export and small per-page helpers. */

(function () {
    "use strict";

    const root = document.documentElement;

    function store(key, value) {
        try {
            if (value === undefined) return localStorage.getItem(key);
            localStorage.setItem(key, value);
        } catch (e) {
            return null;
        }
    }

    /* ---------------- Theme ---------------- */

    const themeBtn = document.getElementById("theme-toggle");

    if (themeBtn) {
        themeBtn.addEventListener("click", () => {
            const next = root.dataset.theme === "light" ? "dark" : "light";
            root.dataset.theme = next;
            store("theme", next);
        });
    }

    /* ---------------- Mobile sidebar ---------------- */

    const menuBtn = document.getElementById("menu-toggle");
    const sidebar = document.getElementById("sidebar");
    const scrim = document.getElementById("scrim");

    function setSidebar(open) {
        if (!sidebar) return;
        sidebar.classList.toggle("show-sidebar", open);
        if (scrim) scrim.classList.toggle("show", open);
        if (menuBtn) menuBtn.setAttribute("aria-expanded", String(open));
    }

    if (menuBtn) {
        menuBtn.addEventListener("click", () => {
            setSidebar(!sidebar.classList.contains("show-sidebar"));
        });
    }

    if (scrim) scrim.addEventListener("click", () => setSidebar(false));

    document.addEventListener("keydown", (e) => {
        if (e.key === "Escape") setSidebar(false);
    });

    /* ---------------- Scan overlay ---------------- */

    const overlay = document.getElementById("loading-overlay");
    const steps = overlay ? overlay.querySelectorAll(".step") : [];
    const elapsedEl = document.getElementById("scan-elapsed");
    let stepTimer = null;
    let clockTimer = null;

    function startOverlay(form) {
        if (!overlay) return;

        const label = form.dataset.scanLabel;
        const titleEl = document.getElementById("scan-title");
        if (label && titleEl) titleEl.textContent = label;

        overlay.classList.add("active");
        steps.forEach((s) => s.classList.remove("active", "done"));

        let index = 0;
        if (steps[0]) steps[0].classList.add("active");

        stepTimer = setInterval(() => {
            if (index < steps.length - 1) {
                steps[index].classList.remove("active");
                steps[index].classList.add("done");
                index++;
                steps[index].classList.add("active");
            }
        }, 900);

        const started = Date.now();
        clockTimer = setInterval(() => {
            if (elapsedEl) elapsedEl.textContent = ((Date.now() - started) / 1000).toFixed(1) + "s";
        }, 100);
    }

    function stopOverlay() {
        if (!overlay) return;
        overlay.classList.remove("active");
        clearInterval(stepTimer);
        clearInterval(clockTimer);
    }

    document.querySelectorAll("form[data-scan]").forEach((form) => {
        form.addEventListener("submit", (e) => {
            if (!form.checkValidity()) return;
            if (form.dataset.requireModule !== undefined &&
                !form.querySelector('input[name="modules"]:checked')) {
                e.preventDefault();
                alert("Select at least one module to run.");
                return;
            }
            startOverlay(form);
        });
    });

    // Coming back with the browser's Back button restores the page from
    // cache with the overlay still visible — hide it again.
    window.addEventListener("pageshow", stopOverlay);

    /* ---------------- Sample target chips ---------------- */

    document.querySelectorAll("[data-fill]").forEach((chip) => {
        chip.addEventListener("click", () => {
            const target = document.getElementById(chip.dataset.target || "target-input");
            if (!target) return;
            target.value = chip.dataset.fill;
            target.focus();
        });
    });

    /* ---------------- Dashboard tool search ---------------- */

    const search = document.getElementById("toolSearch");

    if (search) {
        const cards = document.querySelectorAll(".tool-card[data-search]");
        const empty = document.getElementById("no-results");

        search.addEventListener("input", function () {
            const keyword = this.value.trim().toLowerCase();
            let shown = 0;

            cards.forEach((card) => {
                const match = card.dataset.search.toLowerCase().includes(keyword);
                card.style.display = match ? "" : "none";
                if (match) shown++;
            });

            if (empty) empty.style.display = shown ? "none" : "block";
        });

        document.addEventListener("keydown", (e) => {
            if (e.key === "/" && document.activeElement.tagName !== "INPUT") {
                e.preventDefault();
                search.focus();
            }
        });
    }

    /* ---------------- Unified scanner module picker ---------------- */

    const moduleBoxes = document.querySelectorAll('input[name="modules"]');
    const countEl = document.getElementById("selectedCount");
    const portRange = document.getElementById("port-range");

    function updateCount() {
        const checked = document.querySelectorAll('input[name="modules"]:checked');
        if (countEl) {
            countEl.textContent = `${checked.length} of ${moduleBoxes.length} selected`;
        }
        if (portRange) {
            const portsOn = !!document.querySelector('input[name="modules"][value="ports"]:checked');
            portRange.classList.toggle("disabled", !portsOn);
        }
    }

    if (moduleBoxes.length) {
        moduleBoxes.forEach((box) => box.addEventListener("change", updateCount));

        const selectAll = document.getElementById("selectAll");
        const clearAll = document.getElementById("clearAll");

        if (selectAll) selectAll.addEventListener("click", () => {
            moduleBoxes.forEach((b) => (b.checked = true));
            updateCount();
        });

        if (clearAll) clearAll.addEventListener("click", () => {
            moduleBoxes.forEach((b) => (b.checked = false));
            updateCount();
        });

        updateCount();
    }

    /* ---------------- Long header values: click to expand ---------------- */

    document.querySelectorAll(".check-row.pass .val").forEach((val) => {
        val.title = "Click to expand / collapse";
        val.addEventListener("click", () => val.classList.toggle("expanded"));
    });

    /* ---------------- Subdomain filter ---------------- */

    const subFilter = document.getElementById("sub-filter");

    if (subFilter) {
        const rows = document.querySelectorAll("#sub-table tbody tr");
        const segButtons = document.querySelectorAll("[data-sub-state]");
        const shownEl = document.getElementById("sub-shown");
        let state = "all";

        function applySubFilter() {
            const q = subFilter.value.trim().toLowerCase();
            let shown = 0;
            rows.forEach((row) => {
                const okText = row.dataset.name.includes(q);
                const okState = state === "all" || row.dataset.state === state;
                const visible = okText && okState;
                row.style.display = visible ? "" : "none";
                if (visible) shown++;
            });
            if (shownEl) shownEl.textContent = shown;
        }

        subFilter.addEventListener("input", applySubFilter);

        segButtons.forEach((btn) => {
            btn.addEventListener("click", () => {
                segButtons.forEach((b) => b.classList.remove("on"));
                btn.classList.add("on");
                state = btn.dataset.subState;
                applySubFilter();
            });
        });
    }
})();

/* ---------------- Report export (used by result pages) ---------------- */

function downloadReport(filename) {
    const source = document.getElementById("report-data");
    if (!source) return;

    const data = JSON.parse(source.textContent);
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);

    const a = document.createElement("a");
    a.href = url;
    a.download = filename || "cybersentinel_report.json";
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
}

// Name kept for compatibility with older templates.
function downloadUnifiedReport() {
    downloadReport("CyberSentinel_Unified_Report.json");
}
