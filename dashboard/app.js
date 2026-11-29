(() => {
  const SESSION_KEY = "antijudol_dash_key";
  const PAGE_SIZE = 50;

  let DATA = null;
  let FILTERED = [];
  let currentPage = 1;
  const charts = {};

  const $ = (id) => document.getElementById(id);

  function b64ToBytes(b64) {
    const bin = atob(b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return bytes;
  }

  async function decryptEnvelope(env, passphrase) {
    const enc = new TextEncoder();
    const keyMat = await crypto.subtle.importKey(
      "raw",
      enc.encode(passphrase),
      "PBKDF2",
      false,
      ["deriveKey"]
    );
    const key = await crypto.subtle.deriveKey(
      {
        name: "PBKDF2",
        salt: b64ToBytes(env.salt),
        iterations: env.iter || 210000,
        hash: "SHA-256",
      },
      keyMat,
      { name: "AES-GCM", length: 256 },
      false,
      ["decrypt"]
    );
    const plainBuf = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: b64ToBytes(env.iv) },
      key,
      b64ToBytes(env.ct)
    );
    return JSON.parse(new TextDecoder().decode(plainBuf));
  }

  function showToast(msg) {
    const el = $("toast");
    el.textContent = msg;
    el.hidden = false;
    clearTimeout(el._t);
    el._t = setTimeout(() => (el.hidden = true), 2200);
  }

  function fmtNum(n) {
    return Number(n || 0).toLocaleString("id-ID");
  }

  function escHtml(s) {
    return String(s || "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function renderKPIs(d) {
    const st = d.by_status || {};
    const verified = (st.VERIFIED_ILLEGAL || 0) + (st.SUBMITTED || 0);
    const processed = d.total - (st.PENDING || 0);
    const yieldPct = processed > 0 ? ((verified / processed) * 100).toFixed(1) : "0.0";
    const judol = (d.by_category || {}).JUDOL || 0;
    const judolPct = verified > 0 ? ((judol / verified) * 100).toFixed(1) : "0.0";
    const isp = d.isp_summary || {};

    $("tag-yield").textContent = `Yield Ilegal ${yieldPct}%`;

    const cards = [
      { label: "Total Kandidat", value: fmtNum(d.total), sub: `${fmtNum(processed)} sudah diverifikasi`, cls: "accent-blue" },
      { label: "Terverifikasi Ilegal", value: fmtNum(verified), sub: `${yieldPct}% dari total diproses`, cls: "accent-red" },
      { label: "Kategori Judol", value: fmtNum(judol), sub: `${judolPct}% dari situs ilegal`, cls: "accent-red" },
      { label: "Tembus ISP ID", value: fmtNum(isp.isp_ok || 0), sub: `Diblokir: ${fmtNum(isp.isp_blocked || 0)} · Belum cek: ${fmtNum(isp.isp_unchecked || 0)}`, cls: "accent-amber" },
      { label: "Sudah Disubmit", value: fmtNum(st.SUBMITTED || 0), sub: `Siap submit: ${fmtNum(st.VERIFIED_ILLEGAL || 0)}`, cls: "accent-green" },
      { label: "Antrean Pending", value: fmtNum(st.PENDING || 0), sub: `Safe: ${fmtNum(st.SAFE || 0)} · Dead: ${fmtNum(st.DEAD || 0)}`, cls: "" },
    ];

    $("kpi-grid").innerHTML = cards
      .map(
        (c) => `
        <div class="kpi ${c.cls}">
          <div class="kpi-label">${c.label}</div>
          <div class="kpi-value">${c.value}</div>
          <div class="kpi-sub">${c.sub}</div>
        </div>`
      )
      .join("");
  }

  function makeChart(id, config) {
    if (charts[id]) charts[id].destroy();
    charts[id] = new Chart($(id).getContext("2d"), config);
  }

  function renderCharts(d) {
    Chart.defaults.color = "#94a3b8";
    Chart.defaults.borderColor = "rgba(148, 163, 184, 0.12)";
    Chart.defaults.font.family = "Inter, system-ui, sans-serif";

    // 1. Daily Trend
    const trend = d.daily_trend || [];
    makeChart("chart-trend", {
      type: "line",
      data: {
        labels: trend.map((r) => r.day),
        datasets: [
          {
            label: "Total Dipanen",
            data: trend.map((r) => r.total),
            borderColor: "#38bdf8",
            backgroundColor: "rgba(56, 189, 248, 0.12)",
            fill: true,
            tension: 0.3,
          },
          {
            label: "Terverifikasi Ilegal",
            data: trend.map((r) => r.illegal),
            borderColor: "#f43f5e",
            backgroundColor: "rgba(244, 63, 94, 0.15)",
            fill: true,
            tension: 0.3,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { position: "top" } },
        scales: { y: { beginAtZero: true } },
      },
    });

    // 2. Status Funnel
    const st = d.by_status || {};
    const statusOrder = ["VERIFIED_ILLEGAL", "SUBMITTED", "SAFE", "DEAD", "PARKED", "PENDING", "LOW_CONFIDENCE"];
    const statusColors = {
      VERIFIED_ILLEGAL: "#f43f5e",
      SUBMITTED: "#10b981",
      SAFE: "#38bdf8",
      DEAD: "#64748b",
      PARKED: "#a78bfa",
      PENDING: "#f59e0b",
      LOW_CONFIDENCE: "#eab308",
    };
    const stLabels = statusOrder.filter((k) => (st[k] || 0) > 0);
    makeChart("chart-status", {
      type: "doughnut",
      data: {
        labels: stLabels,
        datasets: [{ data: stLabels.map((k) => st[k]), backgroundColor: stLabels.map((k) => statusColors[k] || "#475569"), borderWidth: 0 }],
      },
      options: { responsive: true, maintainAspectRatio: false, cutout: "62%", plugins: { legend: { position: "right" } } },
    });

    // 3. ISP Block Status
    const isp = d.isp_summary || {};
    makeChart("chart-isp", {
      type: "doughnut",
      data: {
        labels: ["Tembus ISP ID", "Diblokir Komdigi", "Belum Dicek"],
        datasets: [
          {
            data: [isp.isp_ok || 0, isp.isp_blocked || 0, isp.isp_unchecked || 0],
            backgroundColor: ["#f43f5e", "#10b981", "#475569"],
            borderWidth: 0,
          },
        ],
      },
      options: { responsive: true, maintainAspectRatio: false, cutout: "62%", plugins: { legend: { position: "right" } } },
    });

    // 4. OSINT Source Yield
    const src = d.by_source || [];
    makeChart("chart-source", {
      type: "bar",
      data: {
        labels: src.map((s) => s.source),
        datasets: [
          { label: "Total", data: src.map((s) => s.total), backgroundColor: "rgba(56, 189, 248, 0.55)", borderRadius: 6 },
          { label: "Ilegal", data: src.map((s) => s.illegal), backgroundColor: "#f43f5e", borderRadius: 6 },
          { label: "Dead", data: src.map((s) => s.dead), backgroundColor: "#64748b", borderRadius: 6 },
        ],
      },
      options: { responsive: true, maintainAspectRatio: false, scales: { y: { beginAtZero: true } } },
    });

    // 5. Classification Engine
    const eng = Object.entries(d.by_engine || {});
    makeChart("chart-engine", {
      type: "bar",
      data: {
        labels: eng.map(([k]) => k),
        datasets: [
          {
            label: "Keputusan",
            data: eng.map(([, v]) => v),
            backgroundColor: eng.map(([k]) => (k === "prefilter" ? "#10b981" : "#38bdf8")),
            borderRadius: 6,
          },
        ],
      },
      options: { indexAxis: "y", responsive: true, maintainAspectRatio: false, plugins: { legend: { display: false } } },
    });

    // 6. Top TLDs / Hosting
    const tlds = d.top_tlds || [];
    makeChart("chart-tld", {
      type: "bar",
      data: {
        labels: tlds.map((t) => t.tld),
        datasets: [{ label: "Situs Ilegal", data: tlds.map((t) => t.count), backgroundColor: "#a78bfa", borderRadius: 6 }],
      },
      options: { indexAxis: "y", responsive: true, maintainAspectRatio: false, plugins: { legend: { display: false } } },
    });
  }

  function applyFilters() {
    const q = $("search-input").value.trim().toLowerCase();
    const cat = $("filter-category").value;
    const isp = $("filter-isp").value;
    const status = $("filter-status").value;

    FILTERED = (DATA.threats || []).filter((r) => {
      if (cat !== "ALL" && r.c !== cat) return false;
      if (status !== "ALL" && r.s !== status) return false;
      if (isp === "OK" && r.i !== true) return false;
      if (isp === "BLOCKED" && r.i !== false) return false;
      if (isp === "UNCHECKED" && r.i !== null) return false;
      if (q && !(r.d.toLowerCase().includes(q) || r.t.toLowerCase().includes(q) || r.r.toLowerCase().includes(q))) {
        return false;
      }
      return true;
    });
    currentPage = 1;
    renderTable();
  }

  function renderTable() {
    const total = FILTERED.length;
    const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));
    currentPage = Math.min(currentPage, totalPages);
    const start = (currentPage - 1) * PAGE_SIZE;
    const slice = FILTERED.slice(start, start + PAGE_SIZE);

    $("table-count").textContent = `${fmtNum(total)} situs cocok (dari ${fmtNum((DATA.threats || []).length)} dimuat)`;
    $("page-info").textContent = `Hal ${currentPage} / ${totalPages}`;
    $("prev-page").disabled = currentPage <= 1;
    $("next-page").disabled = currentPage >= totalPages;

    $("threat-tbody").innerHTML = slice
      .map((r) => {
        const catCls = r.c === "JUDOL" ? "b-judol" : r.c === "SCAM_PHISHING" ? "b-scam" : "b-pinjol";
        const ispBadge =
          r.i === true
            ? '<span class="badge b-ok">TEMBUS</span>'
            : r.i === false
            ? '<span class="badge b-blocked">DIBLOKIR</span>'
            : '<span class="badge b-unchecked">BELUM CEK</span>';
        return `
          <tr>
            <td>
              <div class="domain-cell">${escHtml(r.d)}</div>
              <div class="title-sub" title="${escHtml(r.t)}">${escHtml(r.t || "(tanpa judul)")}</div>
            </td>
            <td><span class="badge ${catCls}">${escHtml(r.c)}</span></td>
            <td>${Number(r.f || 0).toFixed(2)}</td>
            <td>${ispBadge}</td>
            <td>${escHtml(r.src)}</td>
            <td class="muted">${escHtml(r.at)}</td>
            <td><button class="btn-copy" data-url="${escHtml(r.u)}">Copy</button></td>
          </tr>`;
      })
      .join("");
  }

  function downloadFile(filename, content, mime) {
    const blob = new Blob([content], { type: mime });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = filename;
    a.click();
    URL.revokeObjectURL(a.href);
  }

  function renderAll(data) {
    DATA = data;
    const dt = new Date(data.generated_at);
    $("meta-updated").textContent = `Update terakhir: ${dt.toLocaleString("id-ID", { timeZone: "Asia/Jakarta" })} WIB`;
    $("lock-screen").hidden = true;
    $("app").hidden = false;
    renderKPIs(data);
    renderCharts(data);
    applyFilters();
  }

  async function tryUnlock(passphrase, remember) {
    const errEl = $("unlock-error");
    const btn = $("unlock-btn");
    errEl.hidden = true;
    btn.disabled = true;
    btn.textContent = "Mendekripsi...";

    try {
      const resp = await fetch("data.enc.json?t=" + Date.now(), { cache: "no-store" });
      if (!resp.ok) throw new Error("File data.enc.json tidak ditemukan. Jalankan build-dashboard dulu.");
      const env = await resp.json();
      const cleaned = passphrase.trim();
      const decrypted = await decryptEnvelope(env, cleaned);
      if (remember) sessionStorage.setItem(SESSION_KEY, cleaned);
      renderAll(decrypted);
    } catch (err) {
      sessionStorage.removeItem(SESSION_KEY);
      errEl.textContent = err.name === "OperationError" ? "Passphrase salah." : err.message;
      errEl.hidden = false;
    } finally {
      btn.disabled = false;
      btn.textContent = "Buka Dashboard";
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    $("unlock-form").addEventListener("submit", (e) => {
      e.preventDefault();
      tryUnlock($("passphrase-input").value, $("remember-session").checked);
    });

    $("btn-lock").addEventListener("click", () => {
      sessionStorage.removeItem(SESSION_KEY);
      DATA = null;
      FILTERED = [];
      $("passphrase-input").value = "";
      $("app").hidden = true;
      $("lock-screen").hidden = false;
    });

    ["search-input", "filter-category", "filter-isp", "filter-status"].forEach((id) => {
      $(id).addEventListener("input", applyFilters);
      $(id).addEventListener("change", applyFilters);
    });

    $("prev-page").addEventListener("click", () => {
      if (currentPage > 1) {
        currentPage--;
        renderTable();
      }
    });
    $("next-page").addEventListener("click", () => {
      currentPage++;
      renderTable();
    });

    $("threat-tbody").addEventListener("click", async (e) => {
      const btn = e.target.closest(".btn-copy");
      if (!btn) return;
      try {
        await navigator.clipboard.writeText(btn.dataset.url);
        showToast("URL disalin ke clipboard");
      } catch {
        showToast("Gagal menyalin URL");
      }
    });

    $("btn-export-txt").addEventListener("click", () => {
      const text = FILTERED.map((r) => r.u).join("\n") + "\n";
      downloadFile("anti-judol-filtered.txt", text, "text/plain;charset=utf-8");
      showToast(`Exported ${FILTERED.length} URL (.txt)`);
    });

    $("btn-export-csv").addEventListener("click", () => {
      const header = "original_url,domain,category,confidence,status,id_isp_accessible,source,created_wib\n";
      const rows = FILTERED.map((r) =>
        [r.u, r.d, r.c, r.f, r.s, r.i === null ? "" : r.i, r.src, r.at]
          .map((v) => `"${String(v).replace(/"/g, '""')}"`)
          .join(",")
      ).join("\n");
      downloadFile("anti-judol-filtered.csv", header + rows + "\n", "text/csv;charset=utf-8");
      showToast(`Exported ${FILTERED.length} baris (.csv)`);
    });

    const saved = sessionStorage.getItem(SESSION_KEY);
    if (saved) {
      $("passphrase-input").value = saved;
      tryUnlock(saved, true);
    }
  });
})();
