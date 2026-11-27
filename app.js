const API_BASE_URL = (typeof window !== "undefined" && window.location.origin.startsWith("http")) ? window.location.origin : "http://localhost:8000";
let isBackendAvailable = false;
let importanceChart = null;

let datasetState = {
    page: 1,
    limit: 15,
    search: "",
    filter: ""
};

const POPULAR_BRANDS = [
    "paypal", "google", "apple", "microsoft", "amazon", "netflix", "facebook",
    "instagram", "twitter", "linkedin", "chase", "wellsfargo", "bankofamerica",
    "binance", "coinbase", "metamask", "dropbox", "adobe", "spotify", "steam",
    "ebay", "walmart", "target", "dhl", "fedex", "usps", "icloud", "outlook"
];

const BETTING_SCAM_BRANDS = [
    "parimatch", "1xbet", "dafabet", "stake", "lotus365", "fairplay", "mostbet",
    "melbet", "megapari", "bet365", "bwin", "winzo", "aviator", "satta", "matka",
    "colorprediction", "96in", "cricketbet", "taskearn", "telegramvip", "iplwin",
    "9kboss", "9kwin", "777boss", "888casino", "k9win", "win365"
];

const SUSPICIOUS_KEYWORDS = [
    "login", "signin", "verify", "verification", "account", "update", "secure",
    "security", "banking", "webscr", "wallet", "claim", "bonus", "confirm",
    "confirmation", "password", "authenticate", "billing", "recover", "support"
];

const GAMBLING_SCAM_KEYWORDS = [
    "bet", "betting", "casino", "aviator", "satta", "matka", "jackpot", "spin",
    "earn", "task", "recharge", "predict", "lottery", "roulette", "poker", "playwin",
    "boss", "slot", "rummy", "teenpatti", "9k", "777", "888", "365"
];

const SUSPICIOUS_TLDS = new Set([
    "xyz", "top", "tk", "ml", "ga", "cf", "gq", "work", "click", "link",
    "zip", "mov", "cc", "ru", "country", "stream", "download", "racing", "vip", "app", "bet", "club"
]);

const SHORTENER_DOMAINS = new Set([
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "buff.ly", "ow.ly", "tiny.cc"
]);

function calculateShannonEntropy(text) {
    if (!text) return 0;
    const len = text.length;
    const freqs = {};
    for (let c of text) {
        freqs[c] = (freqs[c] || 0) + 1;
    }
    let entropy = 0;
    for (let c in freqs) {
        const p = freqs[c] / len;
        entropy -= p * Math.log2(p);
    }
    return Math.round(entropy * 10000) / 10000;
}

function extractFeaturesClient(rawUrl) {
    let url = rawUrl.trim();
    let parsedUrl;
    try {
        if (!/^[a-zA-Z]+:\/\//.test(url)) {
            parsedUrl = new URL("http://" + url);
        } else {
            parsedUrl = new URL(url);
        }
    } catch (e) {
        parsedUrl = { hostname: "", pathname: "", search: "", protocol: "http:" };
    }

    const hostname = parsedUrl.hostname || "";
    const path = parsedUrl.pathname || "";
    const query = parsedUrl.search || "";
    const scheme = parsedUrl.protocol.replace(":", "").toLowerCase();

    const urlLength = url.length;
    const hostnameLength = hostname.length;
    const pathLength = path.length;
    const queryLength = query.length;

    const countDots = (url.match(/\./g) || []).length;
    const countHyphens = (url.match(/-/g) || []).length;
    const countAt = (url.match(/@/g) || []).length;
    const countQuestionMark = (url.match(/\?/g) || []).length;
    const countEqual = (url.match(/=/g) || []).length;
    const countSlash = (url.match(/\//g) || []).length;
    const countPercent = (url.match(/%/g) || []).length;
    const countDigits = (url.match(/\d/g) || []).length;
    const digitRatio = Math.round((countDigits / Math.max(urlLength, 1)) * 10000) / 10000;

    const isIp = /^(\d{1,3}\.){3}\d{1,3}$/.test(hostname) ? 1 : 0;
    const isHttps = scheme === "https" ? 1 : 0;
    const hasPort = parsedUrl.port ? 1 : 0;

    const domainParts = hostname.split(".");
    const tld = domainParts.length > 1 ? domainParts[domainParts.length - 1].toLowerCase() : "";
    const suspiciousTld = SUSPICIOUS_TLDS.has(tld) ? 1 : 0;

    const isShortened = SHORTENER_DOMAINS.has(hostname.toLowerCase()) ? 1 : 0;
    const subdomainCount = domainParts.length > 2 ? domainParts.length - 2 : 0;

    const domainEntropy = calculateShannonEntropy(hostname);
    const pathEntropy = calculateShannonEntropy(path);

    const mainDomain = domainParts.length >= 2 ? domainParts[domainParts.length - 2].toLowerCase() : hostname.toLowerCase();

    let brandSpoofDetected = 0;
    let detectedBrand = null;
    const urlLower = url.toLowerCase();

    for (let brand of POPULAR_BRANDS) {
        if (urlLower.includes(brand)) {
            if (brand !== mainDomain) {
                brandSpoofDetected = 1;
                detectedBrand = brand;
                break;
            }
        }
    }

    let bettingBrandDetected = 0;
    let detectedBettingBrand = null;

    for (let bbrand of BETTING_SCAM_BRANDS) {
        if (urlLower.includes(bbrand)) {
            bettingBrandDetected = 1;
            detectedBettingBrand = bbrand;
            break;
        }
    }

    // Casino regex pattern check
    if (/(\d+k|\d{3,4})?(boss|win|bet|casino|slot|satta|matka|play|rummy|teenpatti|jackpot)/i.test(hostname)) {
        bettingBrandDetected = 1;
    }

    const detectedKeywords = SUSPICIOUS_KEYWORDS.filter(kw => urlLower.includes(kw));
    const detectedScamKeywords = GAMBLING_SCAM_KEYWORDS.filter(kw => urlLower.includes(kw));
    
    const keywordRiskCount = detectedKeywords.length;
    const gamblingScamKeywordCount = detectedScamKeywords.length;
    const doubleSlashInPath = path.includes("//") ? 1 : 0;
    const hexObfuscation = url.includes("%") || url.includes("0x") ? 1 : 0;

    const features = {
        url_length: urlLength,
        hostname_length: hostnameLength,
        path_length: pathLength,
        query_length: queryLength,
        count_dots: countDots,
        count_hyphens: countHyphens,
        count_at: countAt,
        count_question_mark: countQuestionMark,
        count_equal: countEqual,
        count_slash: countSlash,
        count_percent: countPercent,
        count_digits: countDigits,
        digit_ratio: digitRatio,
        has_ip: isIp,
        is_https: isHttps,
        has_port: hasPort,
        suspicious_tld: suspiciousTld,
        is_shortened: isShortened,
        subdomain_count: subdomainCount,
        domain_entropy: domainEntropy,
        path_entropy: pathEntropy,
        brand_spoof_detected: brandSpoofDetected,
        keyword_risk_count: keywordRiskCount,
        double_slash_in_path: doubleSlashInPath,
        hex_obfuscation: hexObfuscation,
        gambling_pattern_detected: bettingBrandDetected,
        betting_brand_detected: bettingBrandDetected,
        gambling_scam_keyword_count: gamblingScamKeywordCount
    };

    const metadata = {
        raw_url: rawUrl,
        hostname: hostname,
        path: path,
        scheme: scheme,
        tld: tld,
        detected_brand: detectedBrand,
        detected_betting_brand: detectedBettingBrand,
        detected_keywords: detectedKeywords,
        detected_scam_keywords: detectedScamKeywords
    };

    return { features, metadata };
}

function predictUrlClient(rawUrl) {
    const extracted = extractFeaturesClient(rawUrl);
    const f = extracted.features;
    const meta = extracted.metadata;

    let weight = 0;

    if (f.brand_spoof_detected === 1) weight += 45;
    if (f.betting_brand_detected === 1) weight += 80;
    if (f.has_ip === 1) weight += 35;
    if (f.suspicious_tld === 1) weight += 25;
    if (f.count_at > 0) weight += 25;
    if (f.double_slash_in_path === 1) weight += 20;
    if (f.is_shortened === 1) weight += 20;
    if (f.domain_entropy > 4.2) weight += 15;
    if (f.keyword_risk_count > 0) weight += f.keyword_risk_count * 8;
    if (f.gambling_scam_keyword_count > 0) weight += f.gambling_scam_keyword_count * 15;
    if (f.subdomain_count >= 3) weight += 15;
    if (f.digit_ratio > 0.25) weight += 10;
    if (f.is_https === 0) weight += 10;

    const riskScore = Math.min(100, Math.round(weight));
    const phishingProb = riskScore / 100;

    let classification = "Legitimate";
    let severity = "safe";

    if (riskScore >= 70) {
        classification = "Phishing / Illegal Scam";
        severity = "danger";
    } else if (riskScore >= 35) {
        classification = "Suspicious";
        severity = "warning";
    }

    const riskFactors = [];
    if (f.betting_brand_detected === 1) {
        riskFactors.push({
            factor: "Illegal Betting / Casino Domain Detected",
            detail: `Targeted gambling domain pattern '${(meta.detected_betting_brand || "casino").toUpperCase()}' detected in URL.`,
            weight: "CRITICAL"
        });
    }
    if (f.brand_spoof_detected === 1) {
        riskFactors.push({
            factor: "Brand Impersonation Detected",
            detail: `Targeted brand '${(meta.detected_brand || "popular brand").toUpperCase()}' detected outside official domain registered root.`,
            weight: "CRITICAL"
        });
    }
    if (f.has_ip === 1) {
        riskFactors.push({
            factor: "IP Hostname Usage",
            detail: `URL uses raw IP address ('${meta.hostname}') instead of standard domain name.`,
            weight: "HIGH"
        });
    }
    if (f.suspicious_tld === 1) {
        riskFactors.push({
            factor: "High-Risk TLD Extension",
            detail: `TLD '.${meta.tld}' is frequently associated with disposable phishing campaigns.`,
            weight: "MEDIUM"
        });
    }
    if (f.keyword_risk_count > 0 || f.gambling_scam_keyword_count > 0) {
        const allKws = [...meta.detected_keywords, ...meta.detected_scam_keywords].join(", ");
        riskFactors.push({
            factor: "Sensitive Action & Scam Keywords",
            detail: `Found sensitive keywords (${allKws}) commonly used in lure pages.`,
            weight: "MEDIUM"
        });
    }
    if (f.is_https === 0) {
        riskFactors.push({
            factor: "Unencrypted HTTP Scheme",
            detail: "Connection lacks SSL/TLS encryption (HTTP protocol).",
            weight: "MEDIUM"
        });
    }
    if (riskFactors.length === 0 && classification === "Legitimate") {
        riskFactors.push({
            factor: "Clean Security Profile",
            detail: "Domain structure, SSL protocol, and lexical parameters match legitimate website patterns.",
            weight: "INFO"
        });
    }

    return {
        url: rawUrl,
        risk_score: riskScore,
        classification: classification,
        severity: severity,
        phishing_probability: phishingProb,
        features: f,
        metadata: meta,
        risk_factors: riskFactors
    };
}

document.addEventListener("DOMContentLoaded", () => {
    initNavigation();
    initScanForm();
    initPresets();
    initSandboxControls();
    initDatasetExplorer();
    checkBackendHealth();
    renderDefaultChart();
});

async function checkBackendHealth() {
    const statusLabel = document.getElementById("status-label");
    const statusDot = document.querySelector(".status-dot");

    try {
        const res = await fetch(`${API_BASE_URL}/api/v1/health`, { signal: AbortSignal.timeout(2000) });
        if (res.ok) {
            isBackendAvailable = true;
            statusLabel.textContent = "Engine: Python FastAPI (Live)";
            statusDot.classList.add("online");
            loadBackendModelInfo();
            return;
        }
    } catch (e) {}

    isBackendAvailable = false;
    statusLabel.textContent = "Engine: Client JS Heuristic (Active)";
    statusDot.classList.add("online");
}

function initNavigation() {
    const tabs = document.querySelectorAll(".nav-tab");
    tabs.forEach(tab => {
        tab.addEventListener("click", () => {
            tabs.forEach(t => t.classList.remove("active"));
            tab.classList.add("active");

            const target = tab.getAttribute("data-tab");
            document.querySelectorAll(".tab-content").forEach(content => {
                content.classList.remove("active");
            });
            document.getElementById(target).classList.add("active");
        });
    });
}

function initScanForm() {
    const form = document.getElementById("scan-form");
    const urlInput = document.getElementById("url-input");

    form.addEventListener("submit", async (e) => {
        e.preventDefault();
        const url = urlInput.value.trim();
        if (!url) return;
        await runScan(url);
    });
}

function initPresets() {
    const chips = document.querySelectorAll(".preset-chips .chip");
    const urlInput = document.getElementById("url-input");

    chips.forEach(chip => {
        chip.addEventListener("click", async () => {
            const url = chip.getAttribute("data-url");
            urlInput.value = url;
            await runScan(url);
        });
    });
}

async function runScan(url) {
    const loader = document.getElementById("scan-loader");
    const resultsContainer = document.getElementById("scan-results");

    resultsContainer.classList.add("hidden");
    loader.classList.remove("hidden");

    let resultData = null;

    if (isBackendAvailable) {
        try {
            const res = await fetch(`${API_BASE_URL}/api/v1/scan`, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ url })
            });
            const json = await res.json();
            if (json.success) {
                resultData = json.data;
            }
        } catch (e) {
            console.warn("FastAPI backend scan failed, using fallback engine.", e);
        }
    }

    if (!resultData) {
        resultData = predictUrlClient(url);
    }

    setTimeout(() => {
        loader.classList.add("hidden");
        renderScanResults(resultData);
        resultsContainer.classList.remove("hidden");
    }, 400);
}

function renderScanResults(data) {
    const scoreVal = document.getElementById("score-val");
    const verdictTag = document.getElementById("verdict-tag");
    const gaugeRing = document.getElementById("gauge-ring");
    const probVal = document.getElementById("prob-val");

    let currentScore = 0;
    const targetScore = data.risk_score;
    const interval = setInterval(() => {
        if (currentScore >= targetScore) {
            scoreVal.textContent = targetScore;
            clearInterval(interval);
        } else {
            currentScore += 1;
            scoreVal.textContent = currentScore;
        }
    }, 12);

    probVal.textContent = data.phishing_probability.toFixed(2);

    verdictTag.textContent = data.classification.toUpperCase();
    verdictTag.className = `verdict-tag ${data.severity}`;

    let color = "#10b981";
    if (data.severity === "warning") color = "#f59e0b";
    if (data.severity === "danger") color = "#ef4444";

    gaugeRing.style.background = `conic-gradient(${color} ${data.risk_score}%, rgba(255,255,255,0.05) ${data.risk_score}%)`;

    document.getElementById("meta-host").textContent = data.metadata.hostname || "N/A";
    document.getElementById("meta-tld").textContent = data.metadata.tld ? `.${data.metadata.tld}` : "N/A";
    document.getElementById("meta-scheme").textContent = (data.metadata.scheme || "http").toUpperCase();

    const ispInfo = data.isp_reachability || {};
    document.getElementById("meta-ip").textContent = ispInfo.ip || "Unresolved";
    document.getElementById("meta-isp-reason").textContent = ispInfo.reason || "Domain reachable";

    const ispPill = document.getElementById("isp-pill-val");
    if (ispPill) {
        if (ispInfo.is_blocked || ispInfo.status === "ISP_BLOCKED" || ispInfo.status === "BLOCKED_OR_UNREACHABLE") {
            ispPill.textContent = "BLOCKED / SINKHOLED";
            ispPill.style.color = "var(--status-danger)";
        } else {
            ispPill.textContent = "REACHABLE";
            ispPill.style.color = "var(--status-safe)";
        }
    }

    const riskContainer = document.getElementById("risk-factors-list");
    riskContainer.innerHTML = "";

    data.risk_factors.forEach(rf => {
        let icon = "fa-triangle-exclamation";
        if (rf.weight === "CRITICAL" || rf.weight === "HIGH") icon = "fa-circle-exclamation";
        if (rf.weight === "INFO") icon = "fa-circle-check";

        const div = document.createElement("div");
        div.className = `risk-factor-item ${rf.weight}`;
        div.innerHTML = `
            <i class="fa-solid ${icon} factor-icon"></i>
            <div class="factor-details">
                <h4>${rf.factor}</h4>
                <p>${rf.detail}</p>
            </div>
        `;
        riskContainer.appendChild(div);
    });

    const tbody = document.getElementById("feature-matrix-body");
    tbody.innerHTML = "";

    const thresholds = {
        url_length: { max: 75, label: "Length > 75 chars" },
        has_ip: { equals: 1, label: "IP Host Usage" },
        is_https: { equals: 0, label: "HTTP Unencrypted" },
        suspicious_tld: { equals: 1, label: "High Risk TLD" },
        brand_spoof_detected: { equals: 1, label: "Brand Impersonation" },
        domain_entropy: { max: 4.2, label: "Entropy > 4.2" },
        keyword_risk_count: { max: 0, label: "Sensitive Keywords" }
    };

    for (let [key, val] of Object.entries(data.features)) {
        const tr = document.createElement("tr");
        let statusClass = "normal";
        let statusText = "Normal";

        if (key in thresholds) {
            const rule = thresholds[key];
            if ((rule.max !== undefined && val > rule.max) || (rule.equals !== undefined && val === rule.equals)) {
                statusClass = "flagged";
                statusText = "Flagged";
            }
        }

        tr.innerHTML = `
            <td style="font-family: var(--font-mono);">${key}</td>
            <td style="font-weight: 700;">${val}</td>
            <td style="color: var(--text-muted);">${thresholds[key]?.label || "-"}</td>
            <td><span class="status-badge ${statusClass}">${statusText}</span></td>
        `;
        tbody.appendChild(tr);
    }
}

function initSandboxControls() {
    const inputTrees = document.getElementById("input-trees");
    const inputDepth = document.getElementById("input-depth");
    const inputSplit = document.getElementById("input-split");

    inputTrees.addEventListener("input", e => document.getElementById("val-trees").textContent = e.target.value);
    inputDepth.addEventListener("input", e => document.getElementById("val-depth").textContent = e.target.value);
    inputSplit.addEventListener("input", e => document.getElementById("val-split").textContent = `${Math.round(e.target.value * 100)}%`);

    const retrainForm = document.getElementById("retrain-form");
    retrainForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        if (!isBackendAvailable) {
            alert("Backend FastAPI server is not active. Run 'python app.py' to enable live retraining!");
            return;
        }

        const btn = document.getElementById("btn-retrain");
        btn.innerHTML = `<i class="fa-solid fa-spinner fa-spin"></i> Training Model...`;
        btn.disabled = true;

        try {
            const res = await fetch(`${API_BASE_URL}/api/v1/model/retrain`, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({
                    n_estimators: parseInt(inputTrees.value),
                    max_depth: parseInt(inputDepth.value),
                    test_size: parseFloat(inputSplit.value)
                })
            });
            const json = await res.json();
            if (json.success) {
                updateMetricsUI(json.metrics);
                updateChart(json.feature_importances);
                alert("Model successfully retrained!");
            }
        } catch (e) {
            alert("Error retraining model: " + e.message);
        } finally {
            btn.innerHTML = `<i class="fa-solid fa-arrows-rotate"></i> Retrain Random Forest Model`;
            btn.disabled = false;
        }
    });
}

async function loadBackendModelInfo() {
    if (!isBackendAvailable) return;
    try {
        const res = await fetch(`${API_BASE_URL}/api/v1/model/info`);
        const json = await res.json();
        if (json.success) {
            updateMetricsUI(json.metrics);
            updateChart(json.feature_importances);
        }
    } catch (e) {}
}

function updateMetricsUI(metrics) {
    if (!metrics || metrics.accuracy === undefined) return;
    document.getElementById("metric-acc").textContent = `${(metrics.accuracy * 100).toFixed(1)}%`;
    document.getElementById("metric-prec").textContent = `${(metrics.precision * 100).toFixed(1)}%`;
    document.getElementById("metric-rec").textContent = `${(metrics.recall * 100).toFixed(1)}%`;
    document.getElementById("metric-f1").textContent = `${(metrics.f1_score * 100).toFixed(1)}%`;
}

function renderDefaultChart() {
    const defaultImportances = {
        "brand_spoof_detected": 0.28,
        "has_ip": 0.18,
        "suspicious_tld": 0.14,
        "domain_entropy": 0.11,
        "count_at": 0.08,
        "url_length": 0.07,
        "is_https": 0.06,
        "keyword_risk_count": 0.05,
        "subdomain_count": 0.03
    };
    updateChart(defaultImportances);
}

function updateChart(importancesObj) {
    const ctx = document.getElementById("importanceChart").getContext("2d");
    const labels = Object.keys(importancesObj).slice(0, 10);
    const data = Object.values(importancesObj).slice(0, 10);

    if (importanceChart) {
        importanceChart.destroy();
    }

    importanceChart = new Chart(ctx, {
        type: "bar",
        data: {
            labels: labels,
            datasets: [{
                label: "Feature Weight",
                data: data,
                backgroundColor: "rgba(0, 242, 254, 0.6)",
                borderColor: "#00f2fe",
                borderWidth: 1,
                borderRadius: 6
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: { display: false }
            },
            scales: {
                x: {
                    ticks: { color: "#94a3b8", font: { family: "Outfit" } },
                    grid: { color: "rgba(255,255,255,0.05)" }
                },
                y: {
                    ticks: { color: "#94a3b8", font: { family: "Outfit" } },
                    grid: { color: "rgba(255,255,255,0.05)" }
                }
            }
        }
    });
}

function initDatasetExplorer() {
    const searchInput = document.getElementById("dataset-search");
    const filterSelect = document.getElementById("dataset-filter");
    const prevBtn = document.getElementById("btn-prev-page");
    const nextBtn = document.getElementById("btn-next-page");

    searchInput.addEventListener("input", (e) => {
        datasetState.search = e.target.value;
        datasetState.page = 1;
        loadDatasetPage();
    });

    filterSelect.addEventListener("change", (e) => {
        datasetState.filter = e.target.value;
        datasetState.page = 1;
        loadDatasetPage();
    });

    prevBtn.addEventListener("click", () => {
        if (datasetState.page > 1) {
            datasetState.page--;
            loadDatasetPage();
        }
    });

    nextBtn.addEventListener("click", () => {
        datasetState.page++;
        loadDatasetPage();
    });

    loadDatasetPage();
}

async function loadDatasetPage() {
    const tbody = document.getElementById("dataset-table-body");
    const pageInfo = document.getElementById("page-info");

    if (isBackendAvailable) {
        try {
            let url = `${API_BASE_URL}/api/v1/dataset?page=${datasetState.page}&limit=${datasetState.limit}`;
            if (datasetState.search) url += `&search=${encodeURIComponent(datasetState.search)}`;
            if (datasetState.filter !== "") url += `&label=${datasetState.filter}`;

            const res = await fetch(url);
            const json = await res.json();
            if (json.success) {
                renderDatasetTable(json.data, (datasetState.page - 1) * datasetState.limit + 1);
                pageInfo.textContent = `Showing page ${json.page} of ${json.total_pages} (${json.total_records} records)`;
                return;
            }
        } catch (e) {}
    }

    const sampleRows = [
        { url: "https://www.google.com/search?q=ai", url_length: 33, count_dots: 2, domain_entropy: 2.1, is_https: 1, label: 0 },
        { url: "https://www.9kboss.com/", url_length: 23, count_dots: 2, domain_entropy: 3.0, is_https: 1, label: 1 },
        { url: "http://paypal-update.xyz/verify.php", url_length: 36, count_dots: 2, domain_entropy: 3.8, is_https: 0, label: 1 },
        { url: "https://github.com/trending", url_length: 27, count_dots: 1, domain_entropy: 2.5, is_https: 1, label: 0 },
        { url: "http://192.168.1.1/admin/login", url_length: 31, count_dots: 3, domain_entropy: 1.8, is_https: 0, label: 1 }
    ];

    renderDatasetTable(sampleRows, 1);
    pageInfo.textContent = `Showing page 1 of 1 (Static Samples)`;
}

function renderDatasetTable(rows, startIdx) {
    const tbody = document.getElementById("dataset-table-body");
    tbody.innerHTML = "";

    rows.forEach((row, idx) => {
        const tr = document.createElement("tr");
        const isPhish = row.label === 1;
        const badgeClass = isPhish ? "flagged" : "normal";
        const badgeText = isPhish ? "Phishing (1)" : "Legitimate (0)";

        tr.innerHTML = `
            <td>${startIdx + idx}</td>
            <td style="font-family: var(--font-mono); max-width: 380px; word-break: break-all;">${row.url}</td>
            <td>${row.url_length || row.url.length}</td>
            <td>${row.count_dots || 0}</td>
            <td>${row.domain_entropy || "-"}</td>
            <td>${row.is_https ? "Yes" : "No"}</td>
            <td><span class="status-badge ${badgeClass}">${badgeText}</span></td>
        `;
        tbody.appendChild(tr);
    });
}
