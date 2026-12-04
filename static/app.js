"use strict";

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

const familyLabels = { ipv6: "IPv6", ipv4: "IPv4" };

function verdictText(verdict) {
  switch (verdict) {
    case "ipv6": return "IPv6 连接获胜，已发出唯一下载请求";
    case "ipv4": return "IPv4 连接获胜，已发出唯一下载请求";
    case "none": return "总时限内没有可用连接，两路已关闭，本轮未发出下载请求";
    default: return "尚未运行";
  }
}

function verdictClass(verdict) {
  if (verdict === "ipv6") return "ok";
  if (verdict === "ipv4") return "warn";
  if (verdict === "none") return "bad";
  return "";
}

function fmtMs(value) {
  return value === null || value === undefined ? "—" : `${value} ms`;
}

function endpointProfile(endpoint) {
  return {
    handshake_delay: Number(endpoint.profile.handshake_delay) || 0,
    fail_handshake: endpoint.profile.fail_handshake,
    bad_certificate: endpoint.profile.bad_certificate,
    refuse_connections: endpoint.profile.refuse_connections,
  };
}

function readForm() {
  const form = $("#round-form");
  const value = (name) => form.elements[name];
  const payload = {
    backup_delay: Number(value("backup_delay").value),
    total_deadline: Number(value("total_deadline").value),
  };
  for (const name of ["ipv6", "ipv4"]) {
    payload[name] = {
      handshake_delay: Number(value(`${name}_handshake_delay`).value) || 0,
      fail_handshake: value(`${name}_fail_handshake`).checked,
      bad_certificate: value(`${name}_bad_certificate`).checked,
      refuse_connections: value(`${name}_refuse_connections`).checked,
    };
  }
  return payload;
}

function renderEndpoints(state) {
  for (const name of ["ipv6", "ipv4"]) {
    const endpoint = state[name];
    if (!endpoint) continue;
    const row = $(`tr[data-endpoint="${name}"]`);
    if (row) {
      const set = (field, text) => {
        const cell = $(`[data-field="${field}"]`, row);
        if (cell) cell.textContent = text;
      };
      set("connections_accepted", endpoint.connections_accepted);
      set("handshakes_ok", endpoint.handshakes_ok);
      set("handshakes_failed", endpoint.handshakes_failed);
      set("requests", endpoint.requests);
      const addr = $(".mono", row);
      if (addr) {
        addr.innerHTML = `[${endpoint.host}]:${endpoint.port}` +
          (endpoint.listening ? "" : ' <span class="bad">未监听</span>');
      }
    }
    const fieldset = $(`fieldset[data-endpoint="${name}"]`);
    if (fieldset && !fieldset.dataset.touched) {
      const profile = endpoint.profile;
      $('input[name="' + name + '_handshake_delay"]', fieldset).value = profile.handshake_delay;
      $('input[name="' + name + '_fail_handshake"]', fieldset).checked = profile.fail_handshake;
      $('input[name="' + name + '_bad_certificate"]', fieldset).checked = profile.bad_certificate;
      $('input[name="' + name + '_refuse_connections"]', fieldset).checked = profile.refuse_connections;
    }
  }
}

function renderAttempts(result) {
  const attempts = result ? result.attempts : [];
  for (const name of ["ipv6", "ipv4"]) {
    const card = $(`#dial-${name}`);
    if (!card) continue;
    const attempt = attempts.find((a) => a.family === name);
    const facts = $("dl", card);
    const events = $(".events", card);
    facts.innerHTML = "";
    events.innerHTML = "";
    card.classList.remove("win", "lose");
    if (!attempt) {
      facts.innerHTML = '<dt>状态</dt><dd>未运行</dd>';
      continue;
    }
    if (attempt.verdict === "won") card.classList.add("win");
    else if (attempt.scheduled) card.classList.add("lose");

    const rows = [];
    if (!attempt.scheduled) {
      rows.push(["状态", "未拨号"]);
      if (attempt.detail) rows.push(["说明", attempt.detail]);
    } else {
      rows.push(["开始于", attempt.started_after_ms === null ? "—" : `本轮 ${attempt.started_after_ms} ms`]);
      rows.push(["触发", attempt.trigger || "—"]);
      rows.push(["TCP 连接", fmtMs(attempt.connect_ms)]);
      rows.push(["TLS 握手", fmtMs(attempt.handshake_ms)]);
      rows.push(["结果", attempt.verdict]);
      if (attempt.detail) rows.push(["说明", attempt.detail]);
    }
    for (const [term, value] of rows) {
      const dt = document.createElement("dt");
      dt.textContent = term;
      const dd = document.createElement("dd");
      dd.textContent = value;
      facts.append(dt, dd);
    }
    for (const error of attempt.cert_errors || []) {
      const li = document.createElement("li");
      li.textContent = `证书错误：${error}`;
      events.append(li);
    }
  }

  const timeline = $("#timeline");
  timeline.innerHTML = "";
  for (const entry of (result && result.timeline) || []) {
    const li = document.createElement("li");
    li.textContent = `${entry.at_ms.toFixed(1).padStart(7, " ")} ms  ${entry.message}`;
    timeline.append(li);
  }

  const verdict = $("#verdict");
  const value = result ? result.verdict : null;
  verdict.textContent = verdictText(value);
  verdict.className = `verdict ${verdictClass(value)}`;
  if (result) verdict.classList.remove("hidden");
  else verdict.classList.add("hidden");
}

function renderRequests(state) {
  const body = $("#request-summary");
  body.innerHTML = "";
  for (const name of ["ipv6", "ipv4"]) {
    const endpoint = state[name];
    if (!endpoint) continue;
    const tr = document.createElement("tr");

    const nameCell = document.createElement("td");
    nameCell.textContent = familyLabels[name];
    const countCell = document.createElement("td");
    countCell.className = "requests";
    countCell.textContent = String(endpoint.requests);
    const detailCell = document.createElement("td");
    detailCell.className = "mono";
    if (endpoint.connections.length === 0) {
      detailCell.textContent = "无连接";
    } else {
      detailCell.textContent = endpoint.connections.map((c) =>
        `#${c.seq} ${c.stage}${c.handshake_ok ? " 握手成功" : ""}` +
        `${c.requests ? ` 请求×${c.requests}` : ""}` +
        `${c.tls_ms !== null ? ` ${c.tls_ms}ms` : ""}`
      ).join("；");
    }
    tr.append(nameCell, countCell, detailCell);
    body.append(tr);
  }
}

function renderAll(state) {
  renderEndpoints(state);
  renderRequests(state);
}

// -- TLS 1.2 session-resume drill -----------------------------------------
const resumeOutcomeText = {
  resumed: "实际恢复",
  full_handshake: "完整握手成功",
  cert_failed: "证书校验失败",
  handshake_failed: "握手失败",
  dial_failed: "连接失败",
};
const resumeOutcomeClass = {
  resumed: "ok",
  full_handshake: "warn",
  cert_failed: "bad",
  handshake_failed: "bad",
  dial_failed: "bad",
};

function reusedText(value) {
  if (value === true) return "是";
  if (value === false) return "否（完整握手）";
  return "—";
}

function renderResume(data) {
  if (!data) return;
  renderResumeTicket(data.ticket);
  renderResumeAttempts(data.attempts || []);
  renderResumeTimeline(data.timeline || []);
  renderCertModes(data.cert_modes || {});
}

function renderResumeTicket(ticket) {
  const box = $("#resume-ticket");
  box.innerHTML = "";
  if (!ticket) {
    box.innerHTML = "<dt>票据</dt><dd>尚未保存</dd>";
    return;
  }
  const rows = [
    ["票据来源", familyLabels[ticket.source_family] || ticket.source_family],
    ["建立目标", `[${ticket.target[0]}]:${ticket.target[1]}`],
    ["TLS 版本", ticket.tls_version],
    ["会话票据", ticket.has_ticket ? "已保存（New Session Ticket）" : "无票据"],
    ["票据提示有效期", `${ticket.ticket_lifetime_hint} 秒`],
  ];
  for (const [term, value] of rows) {
    const dt = document.createElement("dt");
    dt.textContent = term;
    const dd = document.createElement("dd");
    dd.textContent = value;
    box.append(dt, dd);
  }
}

function renderResumeAttempts(attempts) {
  const body = $("#resume-attempts");
  body.innerHTML = "";
  const latest = attempts.length ? attempts[attempts.length - 1] : null;
  const verdict = $("#resume-verdict");
  if (!latest) {
    verdict.className = "verdict hidden";
    verdict.textContent = "";
  } else {
    verdict.className = `verdict ${resumeOutcomeClass[latest.outcome] || ""}`;
    const kind = latest.kind === "establish" ? "建立票据" : "票据试连";
    verdict.textContent =
      `${familyLabels[latest.family]} 路${kind}：${resumeOutcomeText[latest.outcome] || latest.outcome}` +
      (latest.detail ? `（${latest.detail}）` : "");
  }
  for (const attempt of attempts) {
    const tr = document.createElement("tr");
    tr.className = `resume-row ${resumeOutcomeClass[attempt.outcome] || ""}`;
    const cells = [
      String(attempt.seq),
      attempt.kind === "establish" ? "建立票据" : "票据试连",
      familyLabels[attempt.family] || attempt.family,
      `[${attempt.target[0]}]:${attempt.target[1]}`,
      attempt.used_ticket ? "是" : "否",
      resumeOutcomeText[attempt.outcome] || attempt.outcome,
      reusedText(attempt.session_reused),
      reusedText(attempt.server_session_reused),
      attempt.tls_version || "—",
      attempt.handshake_ms === null ? "—" : `${attempt.handshake_ms} ms`,
      attempt.cert_verify_message
        ? `${attempt.detail}（${attempt.cert_verify_message}）`
        : attempt.detail,
    ];
    for (const text of cells) {
      const td = document.createElement("td");
      td.textContent = text;
      tr.append(td);
    }
    body.append(tr);
  }
}

function renderResumeTimeline(timeline) {
  const list = $("#resume-timeline");
  list.innerHTML = "";
  for (const entry of timeline) {
    const li = document.createElement("li");
    li.textContent = `${entry.at_ms.toFixed(1).padStart(7, " ")} ms  ${entry.message}`;
    list.append(li);
  }
}

function renderCertModes(modes) {
  for (const row of $$(".cert-switch-table tbody tr")) {
    const family = row.dataset.family;
    const bad = Boolean(modes[family]);
    const modeCell = $(".cert-mode", row);
    const button = $(".resume-cert", row);
    modeCell.textContent = bad ? "不受信任证书" : "受信任证书";
    modeCell.className = bad ? "cert-mode bad" : "cert-mode ok";
    button.textContent = bad ? "切回受信任证书" : "切到不受信任";
    button.dataset.bad = bad ? "1" : "0";
    // The server profile is authoritative after a switch; keep the dial-round
    // form in sync even if the operator had touched it earlier.
    const checkbox = $(`input[name="${family}_bad_certificate"]`);
    if (checkbox) checkbox.checked = bad;
  }
}

const resumeStatus = $("#resume-status");
const resumeButtons = [
  ...$$(".resume-establish"),
  ...$$(".resume-resume"),
  ...$$(".resume-cert"),
  $("#resume-reset"),
];

function setResumeBusy(busy, message) {
  for (const button of resumeButtons) {
    if (button) button.disabled = busy;
  }
  // Only overwrite the status line when a message was given; a bare
  // setResumeBusy(false) in a finally-block must not erase the result/error
  // text that the handler just wrote.
  if (message !== undefined) resumeStatus.textContent = message;
}

async function resumePost(url, body) {
  const response = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body || {}),
  });
  const data = await response.json();
  if (!response.ok || data.ok === false) {
    throw new Error(data.error || `HTTP ${response.status}`);
  }
  return data;
}

for (const button of $$(".resume-establish")) {
  button.addEventListener("click", async () => {
    setResumeBusy(true, "正在建立票据（完整握手）…");
    try {
      const data = await resumePost("/resume/establish", { family: button.dataset.family });
      renderResume(data.resume);
      renderAll(data);
      resumeStatus.textContent = "票据已保存，可在任一路试连";
    } catch (error) {
      resumeStatus.textContent = `建立票据失败：${error.message}`;
    } finally {
      setResumeBusy(false);
    }
  });
}

for (const button of $$(".resume-resume")) {
  button.addEventListener("click", async () => {
    setResumeBusy(true, "正在用票据新建连接…");
    try {
      const data = await resumePost("/resume/resume", { family: button.dataset.family });
      renderResume(data.resume);
      renderAll(data);
      const latest = data.resume.attempts[data.resume.attempts.length - 1];
      resumeStatus.textContent = latest
        ? `结果：${resumeOutcomeText[latest.outcome] || latest.outcome}`
        : "";
    } catch (error) {
      resumeStatus.textContent = `票据试连失败：${error.message}`;
    } finally {
      setResumeBusy(false);
    }
  });
}

for (const button of $$(".resume-cert")) {
  button.addEventListener("click", async () => {
    const row = button.closest("tr");
    const makeBad = button.dataset.bad !== "1";
    setResumeBusy(true, `正在把 ${familyLabels[row.dataset.family]} 路切到${makeBad ? "不受信任" : "受信任"}证书…`);
    try {
      const data = await resumePost("/resume/cert", {
        family: row.dataset.family,
        bad_certificate: makeBad,
      });
      renderResume(data.resume);
      renderAll(data);
      resumeStatus.textContent = "证书已切换，请用切换前的票据试连验证";
    } catch (error) {
      resumeStatus.textContent = `切证失败：${error.message}`;
    } finally {
      setResumeBusy(false);
    }
  });
}

$("#resume-reset").addEventListener("click", async () => {
  setResumeBusy(true, "正在清空演练记录…");
  try {
    const data = await resumePost("/resume/reset", {});
    renderResume(data.resume);
    resumeStatus.textContent = "票据与演练记录已清空";
  } catch (error) {
    resumeStatus.textContent = `清空失败：${error.message}`;
  } finally {
    setResumeBusy(false);
  }
});

async function postJson(url, body) {
  const response = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body || {}),
  });
  const data = await response.json();
  if (!response.ok || data.ok === false) {
    throw new Error(data.error || `HTTP ${response.status}`);
  }
  return data;
}

const runButton = $("#run");
const resetButton = $("#reset");
const statusLine = $("#status");

runButton.addEventListener("click", async () => {
  const payload = readForm();
  runButton.disabled = true;
  resetButton.disabled = true;
  statusLine.textContent = "本轮进行中…";
  try {
    const data = await postJson("/run", payload);
    renderAll(data);
    renderAttempts(data.result);
    statusLine.textContent = `本轮完成，用时 ${data.result.duration_ms} ms`;
  } catch (error) {
    statusLine.textContent = `本轮失败：${error.message}`;
  } finally {
    runButton.disabled = false;
    resetButton.disabled = false;
  }
});

resetButton.addEventListener("click", async () => {
  runButton.disabled = true;
  try {
    const data = await postJson("/reset");
    renderAll(data);
    renderAttempts(null);
    statusLine.textContent = "计数已清零";
  } catch (error) {
    statusLine.textContent = `清零失败：${error.message}`;
  } finally {
    runButton.disabled = false;
  }
});

for (const input of $$("#round-form input")) {
  input.addEventListener("input", () => {
    const fieldset = input.closest("fieldset");
    if (fieldset) fieldset.dataset.touched = "1";
  });
}

renderAll(window.REHEARSAL.initialState);
renderAttempts(window.REHEARSAL.initialResult);
renderResume(window.REHEARSAL.initialResume);
