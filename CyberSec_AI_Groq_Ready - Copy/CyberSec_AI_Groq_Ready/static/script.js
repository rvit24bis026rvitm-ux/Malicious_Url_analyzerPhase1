
const messages = document.getElementById("messages");
const welcome = document.getElementById("welcome");
const messageInput = document.getElementById("messageInput");

let currentUsername = localStorage.getItem("cybersec_user") || "";
let currentSessionId = "session_" + Date.now();
let currentScanId = null;

console.log("CYBERSEC AI JAVASCRIPT LOADED");

// ==========================================
// SCAN REPORT STYLES
// ==========================================

(function addScanAssistantStyles() {
    if (document.getElementById("scanAssistantStyles")) return;

    const style = document.createElement("style");
    style.id = "scanAssistantStyles";

    style.textContent = `
      .scan-findings {
        display:grid;
        gap:8px;
        margin:10px 0 18px;
      }

      .scan-findings .scan-detail,
      .scan-detail-card {
        padding:12px;
        border-radius:8px;
        background:rgba(120,150,190,.1);
        overflow-wrap:anywhere;
        line-height:1.5;
      }

      .scan-section {
        margin-top:22px;
      }

      .scan-section h3 {
        margin-bottom:10px;
      }

      .scan-grid {
        display:grid;
        grid-template-columns:repeat(auto-fit,minmax(190px,1fr));
        gap:9px;
      }

      .scan-detail-label {
        display:block;
        color:#8caaa2;
        font-size:10px;
        letter-spacing:1px;
        margin-bottom:5px;
      }

      .scan-detail-value {
        display:block;
        color:#e7f0ed;
        font-size:12px;
        overflow-wrap:anywhere;
      }

      .scan-status {
        display:inline-block;
        padding:4px 8px;
        border-radius:5px;
        font-size:10px;
        font-weight:700;
        letter-spacing:.5px;
      }

      .scan-status.good {
        color:#00e5a0;
        background:rgba(0,229,160,.1);
      }

      .scan-status.warning {
        color:#ffc66d;
        background:rgba(255,198,109,.1);
      }

      .scan-status.bad {
        color:#ff7777;
        background:rgba(255,80,80,.1);
      }

      .scan-report-link {
        display:inline-block;
        margin-top:9px;
        color:#00e5a0;
        font-size:12px;
        text-decoration:none;
      }

      .scan-report-link:hover {
        text-decoration:underline;
      }

      .scan-limitations {
        font-size:11px;
        opacity:.7;
        margin-top:12px;
        line-height:1.5;
      }

      .scan-empty {
        color:#82918e;
        font-size:12px;
        padding:10px;
      }

      @media(max-width:520px) {
        .scan-grid {
          grid-template-columns:1fr;
        }
      }
    `;

    document.head.appendChild(style);
})();


// ==========================================
// AUTHENTICATION & SESSION MANAGEMENT
// ==========================================

function switchAuthTab(tab) {
    const loginBtn = document.getElementById("tabLoginBtn");
    const registerBtn = document.getElementById("tabRegisterBtn");
    const submitBtn = document.getElementById("authSubmitBtn");
    const passInput = document.getElementById("authPassword");

    document.getElementById("authError").textContent = "";

    if (tab === "login") {
        loginBtn.classList.add("active");
        registerBtn.classList.remove("active");
        submitBtn.textContent = "LOGIN TO WORKSPACE →";
        passInput.placeholder = "Password";
    } else {
        registerBtn.classList.add("active");
        loginBtn.classList.remove("active");
        submitBtn.textContent = "CREATE ACCOUNT →";
        passInput.placeholder = "Password (Min 8 chars, 1 special character)";
    }
}

async function handleAuth() {
    const usernameInput = document.getElementById("authUsername").value.trim();
    const passwordInput = document.getElementById("authPassword").value;
    const errorDiv = document.getElementById("authError");
    const isRegister = document.getElementById("tabRegisterBtn").classList.contains("active");

    if (!usernameInput || !passwordInput) {
        errorDiv.textContent = "Please fill in all fields.";
        return;
    }

    const endpoint = isRegister ? "/api/register" : "/api/login";

    try {
        const response = await fetch(endpoint, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                username: usernameInput,
                password: passwordInput
            })
        });

        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.detail || "Authentication failed.");
        }

        currentUsername = usernameInput;
        localStorage.setItem("cybersec_user", currentUsername);

        loadUserSession();

    } catch (err) {
        errorDiv.style.color = "#ff5c5c";
        errorDiv.textContent = err.message;
    }
}

function loadUserSession() {
    if (!currentUsername) return;

    document.getElementById("authOverlay").classList.add("hidden");
    document.getElementById("mainApp").classList.remove("hidden");

    document.getElementById("currentUserLabel").textContent =
        `USER: ${currentUsername.toUpperCase()}`;

    currentSessionId = "session_" + Date.now();
    currentScanId = null;
    echoLoadedContext = null;

    messages.innerHTML = "";
    messages.style.display = "none";
    welcome.style.display = "flex";

    document.getElementById("scanResult").innerHTML = "";
    document.getElementById("urlInput").value = "";

    fetchUserData();
    initEchoAssistant();
    syncEchoContext();
}

function logout() {
    localStorage.removeItem("cybersec_user");

    currentUsername = "";
    currentSessionId = "session_" + Date.now();
    currentScanId = null;
    echoLoadedContext = null;

    echoPanelOpen = false;
    echoRequestVersion++;

    const panel = document.getElementById("echoPanel");
    if (panel) panel.classList.remove("echo-open");

    const launcher = document.getElementById("echoLauncher");
    if (launcher) launcher.hidden = true;

    document.getElementById("mainApp").classList.add("hidden");
    document.getElementById("authOverlay").classList.remove("hidden");

    document.getElementById("authUsername").value = "";
    document.getElementById("authPassword").value = "";
    document.getElementById("authError").textContent = "";

    messages.innerHTML = "";
    messages.style.display = "none";
    welcome.style.display = "flex";

    document.getElementById("historyList").innerHTML =
        '<p class="empty-history">Your conversations will appear here.</p>';

    document.getElementById("scanHistoryList").innerHTML =
        '<p class="empty-history">Recent scans will appear here.</p>';
}

async function fetchUserData() {
    try {
        const response = await fetch(
            `/api/history/${encodeURIComponent(currentUsername)}`
        );

        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.detail || "Unable to load history.");
        }

        const historyList = document.getElementById("historyList");

        historyList.innerHTML =
            '<p class="empty-history">Your conversations will appear here.</p>';

        const scanHistoryList = document.getElementById("scanHistoryList");

        scanHistoryList.innerHTML =
            '<p class="empty-history">Recent scans will appear here.</p>';

        if (data.sessions && data.sessions.length > 0) {
            data.sessions.forEach(sess => {
                addHistoryDOM(sess.title, sess.session_id);
            });
        }

        if (data.scans && data.scans.length > 0) {
            data.scans.forEach(scan => {
                addScanHistoryDOM(
                    scan.id,
                    scan.url,
                    scan.risk_level,
                    scan.result
                );
            });
        }

    } catch (e) {
        console.error("Failed to load user session data:", e);
    }
}

window.addEventListener("DOMContentLoaded", () => {
    if (currentUsername) {
        loadUserSession();
    }
});


// ==========================================
// MARKDOWN RENDERING
// ==========================================

function escapeHTML(text) {
    return String(text).replace(/[&<>"']/g, character => ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#039;"
    })[character]);
}

function formatInline(text) {
    let safe = escapeHTML(text);

    safe = safe.replace(/`([^`]+)`/g, "<code>$1</code>");
    safe = safe.replace(/\*\*(.*?)\*\*/g, "<strong>$1</strong>");

    return safe;
}

function renderMarkdown(text) {
    const lines = String(text).split("\n");

    let html = "";
    let paragraph = [];

    function closeParagraph() {
        if (paragraph.length) {
            html += "<p>" + formatInline(paragraph.join(" ")) + "</p>";
            paragraph = [];
        }
    }

    for (const line of lines) {
        const trimmed = line.trim();

        if (!trimmed) {
            closeParagraph();
            continue;
        }

        paragraph.push(trimmed);
    }

    closeParagraph();
    return html;
}


// ==========================================
// NAVIGATION & CHAT LOADING
// ==========================================

function showSection(section) {
    const chat = document.getElementById("chatSection");
    const scanner = document.getElementById("scannerSection");
    const pageName = document.getElementById("pageName");

    if (section === "scanner") {
        chat.classList.add("hidden");
        scanner.classList.remove("hidden");
        pageName.textContent = " URL THREAT SCANNER";
    } else {
        scanner.classList.add("hidden");
        chat.classList.remove("hidden");
        pageName.textContent = " AI ASSISTANT";
    }

    document.querySelectorAll(".nav-item").forEach(b => {
        b.classList.remove("active");
    });

    const navItems = document.querySelectorAll(".nav-item");

    if (navItems[section === "scanner" ? 1 : 0]) {
        navItems[section === "scanner" ? 1 : 0].classList.add("active");
    }
}

function addMessageDOM(role, text) {
    const message = document.createElement("div");
    message.className = "message " + role;

    const avatar = document.createElement("div");
    avatar.className = "avatar";
    avatar.textContent = role === "user" ? "YOU" : "AI";

    const content = document.createElement("div");
    content.className = "message-content";

    const heading = document.createElement("strong");
    heading.textContent = role === "user" ? "YOU" : "CYBERSEC AI";

    const body = document.createElement("div");
    body.className = "formatted-reply";

    body.innerHTML =
        role === "ai" || role === "model"
            ? renderMarkdown(text)
            : escapeHTML(text);

    content.append(heading, body);
    message.append(avatar, content);

    messages.appendChild(message);
    messages.scrollTop = messages.scrollHeight;
}

function addHistoryDOM(title, sessionId) {
    const historyList = document.getElementById("historyList");

    const empty = historyList.querySelector(".empty-history");
    if (empty) empty.remove();

    const item = document.createElement("div");
    item.className = "history-item";
    item.textContent = title;

    item.onclick = () => loadSession(sessionId);

    historyList.appendChild(item);
}

async function loadSession(sessionId) {
    currentSessionId = sessionId;

    currentScanId = null;
    syncEchoContext();

    try {
        const response = await fetch(
            `/api/session/${encodeURIComponent(currentUsername)}/${encodeURIComponent(sessionId)}`
        );

        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.detail || "Unable to load conversation.");
        }

        welcome.style.display = "none";
        messages.style.display = "block";
        messages.innerHTML = "";

        if (data.messages) {
            data.messages.forEach(m => {
                addMessageDOM(m.role, m.text);
            });
        }

        showSection("chat");

    } catch (e) {
        console.error("Failed to load session:", e);
    }
}

function addScanHistoryDOM(scanId, url, risk, resultData) {
    const scanHistoryList = document.getElementById("scanHistoryList");

    const empty = scanHistoryList.querySelector(".empty-history");
    if (empty) empty.remove();

    const item = document.createElement("div");
    item.className = "history-item";
    item.textContent = `[${risk}] ${url}`;

    item.onclick = async () => {
        currentScanId = Number(scanId);

        showSection("scanner");
        showScanResult(resultData, currentScanId);
    };

    scanHistoryList.appendChild(item);
}


// ==========================================
// GENERAL CHAT
// ==========================================

async function sendMessage() {
    const message = messageInput.value.trim();

    if (!message) return;

    welcome.style.display = "none";
    messages.style.display = "block";

    addMessageDOM("user", message);

    messageInput.value = "";
    messageInput.disabled = true;

    const typing = document.createElement("div");
    typing.className = "typing";
    typing.textContent = "CYBERSEC AI IS THINKING...";

    messages.appendChild(typing);
    messages.scrollTop = messages.scrollHeight;

    const sendButton = document.getElementById("sendButton");
    sendButton.disabled = true;

    try {
        const response = await fetch("/chat", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({
                message: message,
                username: currentUsername,
                session_id: currentSessionId
            })
        });

        const data = await response.json();

        typing.remove();

        if (!response.ok) {
            throw new Error(data.detail || "Chat request failed.");
        }

        addMessageDOM("ai", data.reply || "No response received.");

        fetchUserData();

    } catch (error) {
        typing.remove();

        addMessageDOM(
            "ai",
            "Unable to connect to chatbot server."
        );

    } finally {
        messageInput.disabled = false;
        sendButton.disabled = false;
        messageInput.focus();
    }
}

function handleKey(event) {
    if (event.key === "Enter" && !event.shiftKey) {
        event.preventDefault();
        sendMessage();
    }
}

function handleScanKey(event) {
    if (event.key === "Enter") {
        scanURL();
    }
}

function useSuggestion(text) {
    messageInput.value = text;
    sendMessage();
}

function startNewChat() {
    currentSessionId = "session_" + Date.now();

    currentScanId = null;
    syncEchoContext();

    messages.innerHTML = "";
    messages.style.display = "none";

    welcome.style.display = "flex";

    showSection("chat");
    messageInput.value = "";
}


// ==========================================
// SCANNER DISPLAY HELPERS
// ==========================================

function createReportSection(title, parent) {
    const section = document.createElement("section");
    section.className = "scan-section";

    const heading = document.createElement("h3");
    heading.textContent = title;

    section.appendChild(heading);
    parent.appendChild(section);

    return section;
}

function createDetailCard(label, value, parent) {
    const card = document.createElement("div");
    card.className = "scan-detail-card";

    const labelElement = document.createElement("span");
    labelElement.className = "scan-detail-label";
    labelElement.textContent = label;

    const valueElement = document.createElement("span");
    valueElement.className = "scan-detail-value";

    let displayValue = value;

    if (Array.isArray(value)) {
        displayValue = value.length
            ? value.join(", ")
            : "Not available";
    }

    valueElement.textContent =
        displayValue === null ||
        displayValue === undefined ||
        displayValue === ""
            ? "Not available"
            : String(displayValue);

    card.append(labelElement, valueElement);
    parent.appendChild(card);

    return card;
}

function createStatusBadge(status) {
    const badge = document.createElement("span");
    badge.className = "scan-status";

    const normalized = String(status || "unknown").toLowerCase();

    const goodStatuses = [
        "valid",
        "verified",
        "completed",
        "secure",
        "good"
    ];

    const badStatuses = [
        "invalid",
        "failed",
        "error",
        "malicious",
        "high",
        "expired",
        "verification_failed",
        "tls_error",
        "connection_failed"
    ];

    if (goodStatuses.includes(normalized)) {
        badge.classList.add("good");
    } else if (badStatuses.includes(normalized)) {
        badge.classList.add("bad");
    } else {
        badge.classList.add("warning");
    }

    badge.textContent = String(status || "UNKNOWN")
        .replaceAll("_", " ")
        .toUpperCase();

    return badge;
}

function displayList(values) {
    if (!Array.isArray(values) || values.length === 0) {
        return "Not available";
    }

    return values.map(value => {
        if (typeof value === "object" && value !== null) {
            return Object.entries(value)
                .map(([key, item]) => `${key}: ${item}`)
                .join(" ");
        }

        return String(value);
    }).join(" | ");
}


// ==========================================
// VIRUSTOTAL REPORT DISPLAY
// ==========================================


function displayVirusTotal(data, report) {
    const section = createReportSection("VIRUSTOTAL SECURITY ANALYSIS", report);

    const vt = data.virustotal || {};
    const stats = vt.stats || {};

    // Analysis status
    const statusCard = document.createElement("div");
    statusCard.className = "scan-detail-card";

    const label = document.createElement("span");
    label.className = "scan-detail-label";
    label.textContent = "ANALYSIS STATUS";

    statusCard.appendChild(label);
    statusCard.appendChild(
        createStatusBadge(vt.status || "unavailable")
    );

    section.appendChild(statusCard);

    // Detection statistics
    const grid = document.createElement("div");
    grid.className = "scan-grid";

    createDetailCard(
        "MALICIOUS",
        stats.malicious ?? 0,
        grid
    );

    createDetailCard(
        "SUSPICIOUS",
        stats.suspicious ?? 0,
        grid
    );

    createDetailCard(
        "HARMLESS",
        stats.harmless ?? 0,
        grid
    );

    createDetailCard(
        "UNDETECTED",
        stats.undetected ?? 0,
        grid
    );

    createDetailCard(
        "TIMEOUT",
        stats.timeout ?? 0,
        grid
    );

    createDetailCard(
        "TOTAL ENGINES",
        stats.total_engines ?? 0,
        grid
    );

    section.appendChild(grid);

    // Analysis message
    const note = document.createElement("p");
    note.className = "scan-limitations";
    note.textContent =
        vt.message || "VirusTotal analysis information is unavailable.";

    section.appendChild(note);

    // VirusTotal report link
    if (vt.report_url) {
        const link = document.createElement("a");

        link.href = vt.report_url;
        link.target = "_blank";
        link.rel = "noopener noreferrer";
        link.textContent = "VIEW FULL VIRUSTOTAL REPORT";

        link.className = "scan-report-link";

        section.appendChild(link);
    }
}



// ==========================================
// DNS INFORMATION DISPLAY
// ==========================================

function displayDNS(data, report) {
    const section = createReportSection(
        "DNS INFORMATION",
        report
    );

    const dns = data.dns || {};
    const records = dns.dns_records || dns;

    const grid = document.createElement("div");
    grid.className = "scan-grid";

    createDetailCard(
        "DNS STATUS",
        dns.dns_status || dns.status || "Not available",
        grid
    );

    createDetailCard(
        "A RECORDS (IPv4)",
        displayList(records.A || records.a),
        grid
    );

    createDetailCard(
        "AAAA RECORDS (IPv6)",
        displayList(records.AAAA || records.aaaa),
        grid
    );

    createDetailCard(
        "MX RECORDS",
        displayList(records.MX || records.mx),
        grid
    );

    createDetailCard(
        "NS RECORDS",
        displayList(records.NS || records.ns),
        grid
    );

    createDetailCard(
        "TXT RECORDS",
        displayList(records.TXT || records.txt),
        grid
    );

    createDetailCard(
        "PTR / REVERSE DNS",
        displayList(records.PTR || records.ptr),
        grid
    );

    section.appendChild(grid);

    const note = document.createElement("p");
    note.className = "scan-limitations";
    note.textContent =
        dns.message ||
        "DNS records are retrieved from the available DNS resolver. Some record types may not be published by the domain.";

    section.appendChild(note);
}


// ==========================================
// TLS / SSL CERTIFICATE DISPLAY
// ==========================================

function displayTLS(data, report) {
    const section = createReportSection(
        "TLS / SSL CERTIFICATE ANALYSIS",
        report
    );

    const tls = data.tls || data.ssl || {};

    const statusCard = document.createElement("div");
    statusCard.className = "scan-detail-card";

    const label = document.createElement("span");
    label.className = "scan-detail-label";
    label.textContent = "CERTIFICATE VERIFICATION STATUS";

    statusCard.appendChild(label);

    statusCard.appendChild(
        createStatusBadge(
            tls.status ||
            (tls.verified === true ? "verified" : "unavailable")
        )
    );

    section.appendChild(statusCard);

    const grid = document.createElement("div");
    grid.className = "scan-grid";

    createDetailCard(
        "HOSTNAME",
        tls.hostname || data.hostname || data.domain,
        grid
    );

    createDetailCard(
        "SERVER IP",
        tls.ip_address || data.ip_addresses?.[0],
        grid
    );

    createDetailCard(
        "TLS PORT",
        tls.port || 443,
        grid
    );

    createDetailCard(
        "TLS VERSION",
        tls.protocol || tls.version || tls.tls_version,
        grid
    );

    createDetailCard(
        "CIPHER SUITE",
        tls.cipher || tls.cipher_suite,
        grid
    );

    createDetailCard(
        "CERTIFICATE SUBJECT",
        tls.subject,
        grid
    );

    createDetailCard(
        "CERTIFICATE ISSUER",
        tls.issuer,
        grid
    );

    createDetailCard(
        "VALID FROM",
        tls.valid_from || tls.not_before,
        grid
    );

    createDetailCard(
        "VALID UNTIL",
        tls.valid_until || tls.not_after,
        grid
    );

    createDetailCard(
        "DAYS REMAINING",
        tls.days_remaining !== null &&
        tls.days_remaining !== undefined
            ? `${tls.days_remaining} days`
            : "Not available",
        grid
    );

    createDetailCard(
        "CERTIFICATE VERIFIED",
        tls.verified === true
            ? "Yes"
            : tls.verified === false
                ? "No"
                : "Not confirmed",
        grid
    );

    createDetailCard(
        "CERTIFICATE SAN",
        displayList(
            tls.subject_alt_names ||
            tls.san ||
            []
        ),
        grid
    );

    section.appendChild(grid);

    const note = document.createElement("p");
    note.className = "scan-limitations";
    note.textContent =
        tls.message ||
        "Certificate details are displayed when the scanner can retrieve them. A missing certificate detail does not mean the certificate is valid.";

    section.appendChild(note);
}


// ==========================================
// SERVER RESPONSE INFORMATION
// ==========================================

function displayServerInformation(data, report) {
    const section = createReportSection(
        "SERVER INFORMATION",
        report
    );

    const server =
        data.server_info ||
        data.server_details ||
        data.http_details ||
        {};

    const grid = document.createElement("div");
    grid.className = "scan-grid";

    createDetailCard(
        "SERVER NAME",
        server.server_header ||
        server.server ||
        data.server_name,
        grid
    );

    createDetailCard(
        "HTTP STATUS CODE",
        server.http_status_code ??
        server.status_code ??
        server.http_status,
        grid
    );

    createDetailCard(
        "HTTP STATUS MESSAGE",
        server.http_status_message ||
        server.reason ||
        server.status_message,
        grid
    );

    createDetailCard(
        "CONTENT TYPE",
        server.content_type,
        grid
    );

    createDetailCard(
        "CONTENT LENGTH",
        server.content_length,
        grid
    );

    createDetailCard(
        "DATE HEADER",
        server.date,
        grid
    );

    createDetailCard(
        "REDIRECT LOCATION",
        server.redirect_location,
        grid
    );

    createDetailCard(
        "POWERED BY",
        server.powered_by ||
        server.x_powered_by,
        grid
    );

    createDetailCard(
        "VIA HEADER",
        server.via,
        grid
    );

    section.appendChild(grid);

    const note = document.createElement("p");
    note.className = "scan-limitations";
    note.textContent =
        server.message ||
        "Server information is based on the HTTP response headers received by the scanner. Some servers intentionally hide these details.";

    section.appendChild(note);
}


// ==========================================
// URL SCANNER DISPLAY
// ==========================================

function showScanResult(data, scanId = data.scan_id || currentScanId) {
    const result = document.getElementById("scanResult");

    result.innerHTML = "";

    if (data.error) {
        const error = document.createElement("p");
        error.className = "scan-error";
        error.textContent = data.error;

        result.appendChild(error);
        return;
    }

    currentScanId = scanId ? Number(scanId) : null;

    const risk = String(data.risk_level || "low").toLowerCase();

    const safeRisk = ["low", "medium", "high"].includes(risk)
        ? risk
        : "low";

    const riskScore = Math.max(
        0,
        Math.min(100, Number(data.risk_score) || 0)
    );

    const report = document.createElement("div");
    report.className = "scan-report";

    const header = document.createElement("div");
    header.className = "scan-report-header";

    const heading = document.createElement("h2");
    heading.textContent = "URL ANALYSIS REPORT";

    const riskBadge = document.createElement("span");
    riskBadge.className = `risk-badge risk-${safeRisk}`;
    riskBadge.textContent = `${safeRisk.toUpperCase()} RISK`;

    header.append(heading, riskBadge);
    report.appendChild(header);

    const target = document.createElement("p");
    target.className = "scan-target";
    target.textContent = data.url || "Unknown URL";
    report.appendChild(target);

    const scoreArea = document.createElement("div");
    scoreArea.className = "scan-score-area";

    const scoreLabel = document.createElement("span");
    scoreLabel.textContent = "THREAT INDICATOR SCORE";

    const scoreValue = document.createElement("strong");
    scoreValue.textContent = `${riskScore} / 100`;

    const scoreBar = document.createElement("div");
    scoreBar.className = "scan-score-bar";

    const scoreFill = document.createElement("div");
    scoreFill.className = `scan-score-fill risk-fill-${safeRisk}`;
    scoreFill.style.width = `${riskScore}%`;

    scoreBar.appendChild(scoreFill);
    scoreArea.append(scoreLabel, scoreValue, scoreBar);
    report.appendChild(scoreArea);

    // Website information
    const websiteSection = createReportSection(
        "WEBSITE INFORMATION",
        report
    );

    const websiteGrid = document.createElement("div");
    websiteGrid.className = "scan-grid";

    createDetailCard(
        "DOMAIN",
        data.hostname || data.domain,
        websiteGrid
    );

    createDetailCard(
        "PROTOCOL",
        data.protocol,
        websiteGrid
    );

    createDetailCard(
        "SERVER",
        data.server_name ||
        data.server_info?.server_header,
        websiteGrid
    );

    createDetailCard(
        "IP ADDRESSES",
        displayList(data.ip_addresses),
        websiteGrid
    );

    createDetailCard(
        "LOCAL RISK SCORE",
        data.local_risk_score,
        websiteGrid
    );

    createDetailCard(
        "TOTAL DETECTED FINDINGS",
        data.total_findings ?? data.findings?.length ?? 0,
        websiteGrid
    );

    websiteSection.appendChild(websiteGrid);

    // Detailed technical information
    displayServerInformation(data, report);
    displayDNS(data, report);
    displayTLS(data, report);
    displayVirusTotal(data, report);

    // Findings
    const findingsSection = createReportSection(
        "DETECTED INDICATORS",
        report
    );

    const findings = document.createElement("div");
    findings.className = "scan-findings";

    if (Array.isArray(data.findings) && data.findings.length) {
        data.findings.forEach(finding => {
            const card = document.createElement("div");
            card.className = "scan-detail";

            card.textContent =
                `${finding.severity || "INFO"} — ${finding.category || "Indicator"}: ${finding.description || ""}`;

            findings.appendChild(card);
        });
    } else {
        findings.textContent =
            "No warning patterns were detected by the available checks.";
    }

    findingsSection.appendChild(findings);

    // Recommendation
    const recommendationSection = createReportSection(
        "SECURITY RECOMMENDATION",
        report
    );

    const recommendation = document.createElement("div");
    recommendation.className = "scan-detail-card";
    recommendation.textContent =
        data.recommendation || "No recommendation is available.";

    recommendationSection.appendChild(recommendation);

    // Assessment status
    const assessmentSection = createReportSection(
        "ASSESSMENT STATUS",
        report
    );

    const assessment = document.createElement("div");
    assessment.className = "scan-detail-card";

    const assessmentLabel = document.createElement("span");
    assessmentLabel.className = "scan-detail-label";
    assessmentLabel.textContent = "SCAN COVERAGE";

    assessment.appendChild(assessmentLabel);
    assessment.appendChild(
        createStatusBadge(data.assessment_status || "partial")
    );

    assessmentSection.appendChild(assessment);

    // Limitations
    const limitations = document.createElement("p");
    limitations.className = "scan-limitations";
    limitations.textContent =
        `LIMITATIONS: ${data.limitations || "This is an automated inspection, not a complete security assessment."}`;

    report.appendChild(limitations);

    result.appendChild(report);

    syncEchoContext();
}


// ==========================================
// START URL SCAN
// ==========================================

async function scanURL() {
    const urlInput = document.getElementById("urlInput");
    const result = document.getElementById("scanResult");

    const url = urlInput.value.trim();

    if (!url) {
        result.textContent = "Please enter a URL to analyze.";
        return;
    }

    currentScanId = null;
    syncEchoContext();

    result.textContent = "ANALYZING URL SECURITY INDICATORS...";

    try {
        const response = await fetch("/analyze-url", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({
                url: url,
                username: currentUsername
            })
        });

        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.detail || "Scan failed.");
        }

        if (data.error) {
            showScanResult(data);
            return;
        }

        currentScanId = data.scan_id || null;

        showScanResult(data, currentScanId);

        fetchUserData();

    } catch (error) {
        currentScanId = null;
        syncEchoContext();

        result.textContent =
            error.message || "Unable to connect to URL scanner.";
    }
}


// ==========================================
// ECHO — SCAN-SPECIFIC AI COMPANION
// ==========================================

let echoPanelOpen = false;
let echoLoadedContext = null;
let echoBusy = false;
let echoRequestVersion = 0;


// ==========================================
// ECHO STYLES
// ==========================================

(function addEchoStyles() {
    if (document.getElementById("echoStyles")) return;

    const style = document.createElement("style");
    style.id = "echoStyles";

    style.textContent = `
      #echoLauncher {
        position:fixed;
        right:24px;
        bottom:24px;
        z-index:9998;
        width:48px;
        height:48px;
        display:grid;
        place-items:center;
        padding:0;
        border:1px solid #00e5a0;
        border-radius:50%;
        background:#0d1215;
        color:#00e5a0;
        box-shadow:0 0 14px rgba(0,229,160,.15);
        cursor:pointer;
        transition:background .2s, box-shadow .2s, transform .2s;
      }

      #echoLauncher[hidden] {
        display:none !important;
      }

      #echoLauncher:hover {
        background:#11191c;
        box-shadow:0 0 18px rgba(0,229,160,.3);
        transform:translateY(-2px);
      }

      .echo-orb {
        display:grid;
        place-items:center;
        width:30px;
        height:30px;
        border:1px solid #00e5a0;
        border-radius:50%;
        color:#00e5a0;
        font-family:"Segoe UI",Arial,sans-serif;
        font-size:11px;
        font-weight:800;
        letter-spacing:.5px;
      }

      #echoPanel {
        position:fixed;
        right:24px;
        bottom:84px;
        z-index:9999;
        width:min(370px,calc(100vw - 28px));
        height:min(490px,calc(100vh - 110px));
        display:none;
        flex-direction:column;
        overflow:hidden;
        border:1px solid #1e292c;
        border-radius:12px;
        color:#e7f0ed;
        background:#0d1215;
        box-shadow:0 12px 40px rgba(0,0,0,.55);
        font-family:"Segoe UI",Arial,sans-serif;
      }

      #echoPanel.echo-open {
        display:flex;
      }

      .echo-topbar {
        display:flex;
        align-items:center;
        justify-content:space-between;
        padding:13px 15px;
        border-bottom:1px solid #1e292c;
        background:#11191c;
      }

      .echo-brand {
        display:flex;
        align-items:center;
        gap:10px;
      }

      .echo-avatar {
        display:grid;
        place-items:center;
        width:32px;
        height:32px;
        border:1px solid #00e5a0;
        border-radius:50%;
        color:#00e5a0;
        font-size:10px;
        font-weight:800;
      }

      .echo-brand strong {
        display:block;
        color:#e7f0ed;
        font-size:13px;
        letter-spacing:2px;
      }

      .echo-brand small {
        display:block;
        margin-top:3px;
        color:#82918e;
        font-size:9px;
        letter-spacing:.6px;
      }

      .echo-close {
        border:0;
        background:transparent;
        color:#82918e;
        font-size:22px;
        cursor:pointer;
      }

      .echo-close:hover {
        color:#00e5a0;
      }

      .echo-context {
        padding:8px 14px;
        border-bottom:1px solid #1e292c;
        color:#00e5a0;
        font-size:9px;
        letter-spacing:1px;
      }

      #echoMessages {
        display:flex;
        flex:1;
        flex-direction:column;
        gap:11px;
        overflow-y:auto;
        padding:14px;
      }

      .echo-msg {
        max-width:90%;
        padding:10px 12px;
        border:1px solid #1e292c;
        border-radius:9px;
        background:#11191c;
        color:#e7f0ed;
        font-size:12px;
        line-height:1.6;
        overflow-wrap:anywhere;
      }

      .echo-msg.user {
        align-self:flex-end;
        border-color:rgba(0,229,160,.3);
        background:rgba(0,229,160,.07);
      }

      .echo-msg.ai {
        align-self:flex-start;
        background:#11191c;
      }

      .echo-msg-label {
        display:block;
        margin-bottom:5px;
        color:#00e5a0;
        font-size:9px;
        font-weight:800;
        letter-spacing:1px;
      }

      .echo-msg p {
        margin:4px 0;
      }

      .echo-msg code {
        color:#00e5a0;
        overflow-wrap:anywhere;
      }

      .echo-compose {
        display:flex;
        gap:8px;
        padding:11px;
        border-top:1px solid #1e292c;
        background:#0d1215;
      }

      .echo-compose input {
        min-width:0;
        flex:1;
        padding:11px;
        border:1px solid #1e292c;
        border-radius:7px;
        outline:none;
        color:#e7f0ed;
        background:#080b0d;
        font-family:inherit;
        font-size:12px;
      }

      .echo-compose input:focus {
        border-color:#00e5a0;
      }

      .echo-compose input::placeholder {
        color:#82918e;
      }

      .echo-compose button {
        padding:0 13px;
        border:1px solid #00e5a0;
        border-radius:7px;
        color:#080b0d;
        background:#00e5a0;
        font-size:10px;
        font-weight:800;
        letter-spacing:.5px;
        cursor:pointer;
      }

      .echo-compose button:disabled {
        opacity:.5;
        cursor:wait;
      }

      .echo-thinking {
        align-self:flex-start;
        color:#00e5a0;
        font-size:10px;
        letter-spacing:.7px;
        padding:7px 2px;
      }

      @media(max-width:520px) {
        #echoLauncher {
          right:14px;
          bottom:14px;
        }

        #echoPanel {
          right:10px;
          bottom:72px;
          width:calc(100vw - 20px);
          height:min(500px,calc(100vh - 90px));
        }
      }
    `;

    document.head.appendChild(style);
})();


// ==========================================
// INITIALIZE ECHO
// ==========================================

function initEchoAssistant() {
    if (document.getElementById("echoLauncher")) {
        syncEchoContext();
        return;
    }

    const launcher = document.createElement("button");

    launcher.id = "echoLauncher";
    launcher.type = "button";
    launcher.hidden = true;

    launcher.innerHTML =
        '<span class="echo-orb" aria-hidden="true">E</span>';

    launcher.setAttribute("aria-label", "Open ECHO assistant");

    launcher.addEventListener("click", toggleEchoPanel);

    const panel = document.createElement("section");

    panel.id = "echoPanel";
    panel.setAttribute("aria-label", "ECHO scan assistant");

    panel.innerHTML = `
      <div class="echo-topbar">
        <div class="echo-brand">
          <span class="echo-avatar" aria-hidden="true">E</span>
          <div>
            <strong>ECHO</strong>
            <small>SCAN INTELLIGENCE</small>
          </div>
        </div>

        <button
          class="echo-close"
          type="button"
          aria-label="Close ECHO"
        >×</button>
      </div>

      <div class="echo-context"></div>

      <div id="echoMessages" aria-live="polite"></div>

      <form class="echo-compose">
        <input
          id="echoInput"
          maxlength="10000"
          autocomplete="off"
          placeholder="Ask about this scan..."
          aria-label="Ask about this scan"
        >

        <button type="submit">SEND</button>
      </form>
    `;

    document.body.append(launcher, panel);

    panel.querySelector(".echo-close").addEventListener(
        "click",
        toggleEchoPanel
    );

    panel.querySelector(".echo-compose").addEventListener(
        "submit",
        event => {
            event.preventDefault();
            sendEchoMessage();
        }
    );

    syncEchoContext();
}


// ==========================================
// OPEN / CLOSE ECHO
// ==========================================

function toggleEchoPanel() {
    if (!currentScanId) return;

    initEchoAssistant();

    echoPanelOpen = !echoPanelOpen;

    const panel = document.getElementById("echoPanel");

    panel.classList.toggle("echo-open", echoPanelOpen);

    if (echoPanelOpen) {
        syncEchoContext();
        loadEchoHistory();

        document.getElementById("echoInput").focus();
    }
}


// ==========================================
// SYNC SCAN CONTEXT
// ==========================================

function syncEchoContext() {
    const launcher = document.getElementById("echoLauncher");
    const panel = document.getElementById("echoPanel");

    if (!launcher || !panel) return;

    const scanId = currentScanId ? Number(currentScanId) : null;

    launcher.hidden = !scanId;

    if (!scanId) {
        echoPanelOpen = false;
        panel.classList.remove("echo-open");
        echoLoadedContext = null;
        echoRequestVersion++;
        return;
    }

    const contextKey = `scan:${scanId}`;

    panel.querySelector(".echo-context").textContent =
        `SCAN REPORT #${scanId} · PRIVATE CHAT`;

    if (echoLoadedContext !== contextKey) {
        echoLoadedContext = contextKey;
        echoRequestVersion++;

        const container = document.getElementById("echoMessages");

        if (container) {
            container.innerHTML = "";
            delete container.dataset.loadedContext;
        }
    }
}


// ==========================================
// LOAD SCAN-SPECIFIC CHAT HISTORY
// ==========================================

async function loadEchoHistory() {
    const scanId = currentScanId ? Number(currentScanId) : null;

    if (!scanId || !currentUsername) return;

    const contextKey = `scan:${scanId}`;
    const container = document.getElementById("echoMessages");

    if (
        !container ||
        container.dataset.loadedContext === contextKey
    ) {
        return;
    }

    const requestVersion = echoRequestVersion;

    container.innerHTML = "";

    try {
        const url =
            `/api/scans/${scanId}/messages?username=${encodeURIComponent(currentUsername)}`;

        const response = await fetch(url);
        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.detail || "History unavailable.");
        }

        if (
            Number(currentScanId) !== scanId ||
            requestVersion !== echoRequestVersion
        ) {
            return;
        }

        (data.messages || []).forEach(item => {
            addEchoMessage(item.role, item.text);
        });

        container.dataset.loadedContext = contextKey;

    } catch (error) {
        if (
            Number(currentScanId) === scanId &&
            requestVersion === echoRequestVersion
        ) {
            console.error("ECHO history error:", error);
        }
    }
}


// ==========================================
// DISPLAY ECHO MESSAGE
// ==========================================

function addEchoMessage(role, text) {
    const container = document.getElementById("echoMessages");

    if (!container) return;

    const bubble = document.createElement("div");

    bubble.className =
        `echo-msg ${role === "user" ? "user" : "ai"}`;

    const label = document.createElement("span");

    label.className = "echo-msg-label";
    label.textContent = role === "user" ? "YOU" : "ECHO";

    const body = document.createElement("div");

    body.innerHTML =
        role === "user"
            ? escapeHTML(text)
            : renderMarkdown(text);

    bubble.append(label, body);
    container.appendChild(bubble);

    container.scrollTop = container.scrollHeight;
}


// ==========================================
// SEND ECHO MESSAGE
// ==========================================

async function sendEchoMessage() {
    if (echoBusy) return;

    const scanId = currentScanId ? Number(currentScanId) : null;

    if (!scanId || !currentUsername) return;

    const input = document.getElementById("echoInput");
    const panel = document.getElementById("echoPanel");

    if (!input || !panel) return;

    const message = input.value.trim();

    if (!message) return;

    const contextKey = `scan:${scanId}`;
    const requestVersion = echoRequestVersion;

    echoBusy = true;

    const sendButton = panel.querySelector(".echo-compose button");
    const container = document.getElementById("echoMessages");

    addEchoMessage("user", message);

    input.value = "";
    input.disabled = true;
    sendButton.disabled = true;

    const thinking = document.createElement("div");

    thinking.className = "echo-thinking";
    thinking.textContent = "ECHO IS THINKING...";

    container.appendChild(thinking);
    container.scrollTop = container.scrollHeight;

    const controller = new AbortController();

    const timeoutId = setTimeout(
        () => controller.abort(),
        38000
    );

    try {
        const response = await fetch(
            `/api/scans/${scanId}/chat`,
            {
                method: "POST",
                headers: {
                    "Content-Type": "application/json"
                },
                body: JSON.stringify({
                    message,
                    username: currentUsername
                }),
                signal: controller.signal
            }
        );

        const data = await response.json();

        if (!response.ok) {
            throw new Error(
                data.detail ||
                data.reply ||
                `Server error (${response.status})`
            );
        }

        if (
            Number(currentScanId) === scanId &&
            requestVersion === echoRequestVersion &&
            echoLoadedContext === contextKey
        ) {
            if (data.reply) {
                addEchoMessage("ai", data.reply);
            } else {
                addEchoMessage(
                    "ai",
                    "ECHO received an empty response. Please try again."
                );
            }

            container.dataset.loadedContext = contextKey;
        }

    } catch (error) {
        if (
            Number(currentScanId) === scanId &&
            requestVersion === echoRequestVersion
        ) {
            const errorText = error.name === "AbortError"
                ? "The request timed out. Please try again."
                : (error.message || "ECHO couldn't connect. Please try again.");

            addEchoMessage("ai", errorText);
        }

    } finally {
        clearTimeout(timeoutId);

        thinking.remove();

        input.disabled = false;
        sendButton.disabled = false;

        echoBusy = false;

        if (echoPanelOpen && currentScanId) {
            input.focus();
        }
    }
}


// ==========================================
// CREATE ECHO WHEN APP LOADS
// ==========================================

const echoBoot = () => {
    if (currentUsername) {
        initEchoAssistant();
        syncEchoContext();
    }
};

if (document.readyState === "loading") {
    document.addEventListener(
        "DOMContentLoaded",
        echoBoot,
        { once: true }
    );
} else {
    echoBoot();
}
