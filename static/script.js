/**
 * PhishGuard Frontend Logic (Vanilla JavaScript)
 * Integrates with POST /api/check-url and POST /api/check-message
 * without visiting submitted URLs or saving sensitive message content.
 */

const HISTORY_STORAGE_KEY = "phishguard_scan_history_v1";
const MAX_HISTORY_ITEMS = 12;

document.addEventListener("DOMContentLoaded", () => {
    // Forms and inputs
    const urlForm = document.getElementById("url-form");
    const urlInput = document.getElementById("url-input");
    const analyzeUrlBtn = document.getElementById("analyze-url-btn");
    const clearUrlBtn = document.getElementById("clear-url-btn");

    const messageForm = document.getElementById("message-form");
    const messageInput = document.getElementById("message-input");
    const analyzeMessageBtn = document.getElementById("analyze-message-btn");
    const clearMessageBtn = document.getElementById("clear-message-btn");

    const qrForm = document.getElementById("qr-form");
    const qrDropzone = document.getElementById("qr-dropzone");
    const qrFileInput = document.getElementById("qr-file-input");
    const qrPreviewBox = document.getElementById("qr-preview-box");
    const qrPreviewImg = document.getElementById("qr-preview-img");
    const qrFileName = document.getElementById("qr-file-name");
    const qrFileSize = document.getElementById("qr-file-size");
    const qrNoFileNote = document.getElementById("qr-no-file-note");
    const analyzeQrBtn = document.getElementById("analyze-qr-btn");
    const clearQrBtn = document.getElementById("clear-qr-btn");

    const resetAllBtn = document.getElementById("reset-all-btn");
    const downloadPdfBtn = document.getElementById("download-pdf-btn");

    // Results section elements
    const resultsSection = document.getElementById("results-section");
    const errorAlert = document.getElementById("error-alert");
    const errorMessageText = document.getElementById("error-message-text");
    const loadingState = document.getElementById("loading-state");
    const emptyState = document.getElementById("empty-state");
    const resultContent = document.getElementById("result-content");

    const riskScoreNumber = document.getElementById("risk-score-number");
    const analyzedTypeBadge = document.getElementById("analyzed-type-badge");
    const riskLevelBadge = document.getElementById("risk-level-badge");
    const riskMeterFill = document.getElementById("risk-meter-fill");
    const safeCaveatNote = document.getElementById("safe-caveat-note");
    const detectedReasonsList = document.getElementById("detected-reasons-list");
    const safetyTipsList = document.getElementById("safety-tips-list");
    const urlBreakdownCard = document.getElementById("url-breakdown-card");
    const urlBreakdownGrid = document.getElementById("url-breakdown-grid");
    const urlExplanationsWrap = document.getElementById("url-explanations-wrap");
    const urlExplanationsList = document.getElementById("url-explanations-list");
    const qrExtractedBox = document.getElementById("qr-extracted-box");
    const qrPayloadTypePill = document.getElementById("qr-payload-type-pill");
    const qrExtractedText = document.getElementById("qr-extracted-text");

    let selectedQrFile = null;
    let previewObjectUrl = null;
    let lastReportRequest = null;

    // Scan history elements
    const historyList = document.getElementById("history-list");
    const historyEmpty = document.getElementById("history-empty");
    const clearHistoryBtn = document.getElementById("clear-history-btn");

    // Header navigation & mobile menu toggle
    const mobileMenuBtn = document.getElementById("mobile-menu-btn");
    const primaryNav = document.getElementById("primary-nav");
    const navLinks = document.querySelectorAll("[data-nav-link]");

    if (mobileMenuBtn && primaryNav) {
        mobileMenuBtn.addEventListener("click", () => {
            const isOpen = primaryNav.classList.toggle("is-open");
            mobileMenuBtn.setAttribute("aria-expanded", String(isOpen));
        });
    }

    navLinks.forEach((link) => {
        link.addEventListener("click", () => {
            navLinks.forEach((item) => item.classList.remove("is-active"));
            link.classList.add("is-active");
            if (primaryNav && primaryNav.classList.contains("is-open")) {
                primaryNav.classList.remove("is-open");
                mobileMenuBtn?.setAttribute("aria-expanded", "false");
            }
        });
    });

    // Example input chips
    document.querySelectorAll("[data-url-example]").forEach((btn) => {
        btn.addEventListener("click", () => {
            urlInput.value = btn.getAttribute("data-url-example") || "";
            hideError();
            urlInput.focus();
        });
    });

    document.querySelectorAll("[data-message-example]").forEach((btn) => {
        btn.addEventListener("click", () => {
            messageInput.value = btn.getAttribute("data-message-example") || "";
            hideError();
            messageInput.focus();
        });
    });

    // Clear & Reset handlers
    clearUrlBtn.addEventListener("click", () => {
        urlInput.value = "";
        hideError();
        urlInput.focus();
    });

    clearMessageBtn.addEventListener("click", () => {
        messageInput.value = "";
        hideError();
        messageInput.focus();
    });

    function clearQrSelection() {
        selectedQrFile = null;
        if (qrFileInput) {
            qrFileInput.value = "";
        }
        if (previewObjectUrl) {
            URL.revokeObjectURL(previewObjectUrl);
            previewObjectUrl = null;
        }
        if (qrPreviewImg) {
            qrPreviewImg.removeAttribute("src");
        }
        qrPreviewBox?.classList.add("hidden");
        qrNoFileNote?.classList.remove("hidden");
    }

    function setSelectedQrFile(file) {
        if (!file) {
            clearQrSelection();
            return;
        }
        hideError();
        if (file.size > 5 * 1024 * 1024) {
            clearQrSelection();
            showError("QR image exceeds the 5 MB upload limit.");
            return;
        }
        selectedQrFile = file;
        if (previewObjectUrl) {
            URL.revokeObjectURL(previewObjectUrl);
        }
        previewObjectUrl = URL.createObjectURL(file);
        if (qrPreviewImg) {
            qrPreviewImg.src = previewObjectUrl;
        }
        if (qrFileName) {
            qrFileName.textContent = file.name;
        }
        if (qrFileSize) {
            const kb = (file.size / 1024).toFixed(1);
            qrFileSize.textContent = `${kb} KB`;
        }
        qrNoFileNote?.classList.add("hidden");
        qrPreviewBox?.classList.remove("hidden");
    }

    if (qrFileInput) {
        qrFileInput.addEventListener("change", () => {
            const file = qrFileInput.files && qrFileInput.files[0];
            if (file) {
                setSelectedQrFile(file);
            }
        });
    }

    if (qrDropzone) {
        ["dragenter", "dragover"].forEach((evt) => {
            qrDropzone.addEventListener(evt, (e) => {
                e.preventDefault();
                qrDropzone.classList.add("is-dragover");
            });
        });
        ["dragleave", "drop"].forEach((evt) => {
            qrDropzone.addEventListener(evt, (e) => {
                e.preventDefault();
                qrDropzone.classList.remove("is-dragover");
            });
        });
        qrDropzone.addEventListener("drop", (e) => {
            const file = e.dataTransfer?.files && e.dataTransfer.files[0];
            if (file) {
                setSelectedQrFile(file);
            }
        });
    }

    clearQrBtn?.addEventListener("click", () => {
        clearQrSelection();
        hideError();
    });

    resetAllBtn.addEventListener("click", () => {
        urlInput.value = "";
        messageInput.value = "";
        clearQrSelection();
        hideError();
        lastReportRequest = null;
        downloadPdfBtn?.classList.add("hidden");
        renderUrlBreakdown(null);
        renderQrExtracted(null);
        loadingState.classList.add("hidden");
        resultContent.classList.add("hidden");
        emptyState.classList.remove("hidden");
    });

    downloadPdfBtn?.addEventListener("click", async () => {
        if (!lastReportRequest) {
            return;
        }
        hideError();
        downloadPdfBtn.disabled = true;
        const originalLabel = downloadPdfBtn.textContent;
        downloadPdfBtn.textContent = "Generating PDF...";

        try {
            const response = await fetch("/api/report-pdf", {
                method: "POST",
                headers: {
                    "Content-Type": "application/json",
                },
                body: JSON.stringify(lastReportRequest),
            });

            if (!response.ok) {
                const errData = await response.json().catch(() => null);
                const msg =
                    errData && typeof errData.error === "string"
                        ? errData.error
                        : `Could not generate PDF report (${response.status}).`;
                showError(msg);
                return;
            }

            const blob = await response.blob();
            const blobUrl = URL.createObjectURL(blob);
            const anchor = document.createElement("a");
            anchor.href = blobUrl;
            anchor.download = "phishguard-threat-report.pdf";
            document.body.appendChild(anchor);
            anchor.click();
            anchor.remove();
            setTimeout(() => URL.revokeObjectURL(blobUrl), 1000);
        } catch (error) {
            showError("Could not reach the Flask server to download the PDF report.");
        } finally {
            downloadPdfBtn.disabled = false;
            downloadPdfBtn.textContent = originalLabel;
        }
    });

    clearHistoryBtn.addEventListener("click", () => {
        try {
            localStorage.removeItem(HISTORY_STORAGE_KEY);
        } catch (err) {
            // Ignore storage restriction errors
        }
        renderHistory();
    });

    // Form submit handlers
    urlForm.addEventListener("submit", async (event) => {
        event.preventDefault();
        const urlValue = urlInput.value.trim();

        if (!urlValue) {
            showError("Please enter a URL before clicking Scan URL.");
            urlInput.focus();
            resultsSection?.scrollIntoView({ behavior: "smooth", block: "nearest" });
            return;
        }

        await runScan({
            endpoint: "/api/check-url",
            payload: { url: urlValue, detailed: true },
            button: analyzeUrlBtn,
            originalInput: urlValue,
            reportRequest: { type: "url", url: urlValue },
        });
    });

    messageForm.addEventListener("submit", async (event) => {
        event.preventDefault();
        const messageValue = messageInput.value.trim();

        if (!messageValue) {
            showError("Please paste or type a message before clicking Analyze Message.");
            messageInput.focus();
            resultsSection?.scrollIntoView({ behavior: "smooth", block: "nearest" });
            return;
        }

        await runScan({
            endpoint: "/api/check-message",
            payload: { message: messageValue, detailed: true },
            button: analyzeMessageBtn,
            originalInput: messageValue,
            reportRequest: { type: "message", message: messageValue },
        });
    });

    qrForm?.addEventListener("submit", async (event) => {
        event.preventDefault();
        if (!selectedQrFile) {
            showError("Please upload or drop a QR code image before clicking Scan QR Code.");
            resultsSection?.scrollIntoView({ behavior: "smooth", block: "nearest" });
            return;
        }

        const formData = new FormData();
        formData.append("file", selectedQrFile);

        hideError();
        lastReportRequest = null;
        downloadPdfBtn?.classList.add("hidden");
        setLoading(true, analyzeQrBtn);

        try {
            const response = await fetch("/api/check-qr", {
                method: "POST",
                body: formData,
            });
            const data = await response.json().catch(() => null);

            if (!response.ok) {
                const apiError =
                    data && typeof data.error === "string"
                        ? data.error
                        : `Server returned an unexpected error (${response.status}).`;
                showError(apiError);
                return;
            }

            if (!data || typeof data.risk_score !== "number") {
                showError("Received an invalid response format from the server.");
                return;
            }

            lastReportRequest = {
                type: "qr",
                payload_type: data.qr_payload_type || "text",
                extracted_payload: data.extracted_payload || "",
            };
            renderResult(data);
            saveHistoryEntry(data, data.extracted_payload || "");
            renderHistory();
            resultsSection?.scrollIntoView({ behavior: "smooth", block: "nearest" });
        } catch (error) {
            showError("Could not reach the Flask server. Make sure the backend is running.");
        } finally {
            setLoading(false, analyzeQrBtn);
        }
    });

    /**
     * Send a scan request to the Flask backend API and display results safely.
     */
    async function runScan({ endpoint, payload, button, originalInput, reportRequest }) {
        hideError();
        lastReportRequest = null;
        downloadPdfBtn?.classList.add("hidden");
        setLoading(true, button);

        try {
            const response = await fetch(endpoint, {
                method: "POST",
                headers: {
                    "Content-Type": "application/json",
                },
                body: JSON.stringify(payload),
            });

            const data = await response.json().catch(() => null);

            if (!response.ok) {
                const apiError =
                    data && typeof data.error === "string"
                        ? data.error
                        : `Server returned an unexpected error (${response.status}).`;
                showError(apiError);
                return;
            }

            if (!data || typeof data.risk_score !== "number") {
                showError("Received an invalid response format from the server.");
                return;
            }

            lastReportRequest = reportRequest || null;
            renderResult(data);
            saveHistoryEntry(data, originalInput);
            renderHistory();
            resultsSection?.scrollIntoView({ behavior: "smooth", block: "nearest" });
        } catch (error) {
            showError("Could not reach the Flask server. Make sure the backend is running.");
        } finally {
            setLoading(false, button);
        }
    }

    function setLoading(isLoading, activeButton) {
        analyzeUrlBtn.disabled = isLoading;
        analyzeMessageBtn.disabled = isLoading;
        if (analyzeQrBtn) {
            analyzeQrBtn.disabled = isLoading;
        }

        if (isLoading) {
            activeButton?.classList.add("is-loading");
            emptyState.classList.add("hidden");
            resultContent.classList.add("hidden");
            loadingState.classList.remove("hidden");
        } else {
            activeButton?.classList.remove("is-loading");
            loadingState.classList.add("hidden");
        }
    }

    function showError(message) {
        errorMessageText.textContent = message;
        errorAlert.classList.remove("hidden");
    }

    function hideError() {
        errorMessageText.textContent = "";
        errorAlert.classList.add("hidden");
    }

    /**
     * Render analysis output using textContent to prevent XSS.
     */
    function renderResult(result) {
        const score = Math.max(0, Math.min(100, Math.round(result.risk_score)));
        const riskLevel = result.risk_level || "Safe";
        const analyzedType = result.analyzed_type === "message" ? "Message Scan" : "URL Scan";

        riskScoreNumber.textContent = String(score);
        analyzedTypeBadge.textContent = analyzedType;
        riskLevelBadge.textContent = riskLevel;

        riskLevelBadge.className = "risk-pill";
        riskMeterFill.className = "meter-fill";

        if (riskLevel === "Dangerous") {
            riskLevelBadge.classList.add("risk-dangerous");
            riskMeterFill.classList.add("fill-dangerous");
            safeCaveatNote.classList.add("hidden");
        } else if (riskLevel === "Suspicious") {
            riskLevelBadge.classList.add("risk-suspicious");
            riskMeterFill.classList.add("fill-suspicious");
            safeCaveatNote.classList.add("hidden");
        } else {
            riskLevelBadge.classList.add("risk-safe");
            riskMeterFill.classList.add("fill-safe");
            safeCaveatNote.classList.remove("hidden");
        }

        riskMeterFill.style.width = `${Math.max(score, 4)}%`;

        detectedReasonsList.innerHTML = "";
        const indicatorDetails = Array.isArray(result.indicator_details)
            ? result.indicator_details
            : [];
        const reasons = Array.isArray(result.detected_reasons) ? result.detected_reasons : [];

        if (indicatorDetails.length > 0) {
            indicatorDetails.forEach((detail) => {
                const li = document.createElement("li");
                const metaRow = document.createElement("div");
                metaRow.className = "indicator-meta-row";

                const sevRaw = String(detail.severity || "Low").toLowerCase();
                const sevClass = ["low", "medium", "high", "critical"].includes(sevRaw)
                    ? `sev-${sevRaw}`
                    : "sev-low";
                const sevBadge = document.createElement("span");
                sevBadge.className = `sev-badge ${sevClass}`;
                sevBadge.textContent = String(detail.severity || "Low");

                const ptsChip = document.createElement("span");
                ptsChip.className = "points-chip";
                ptsChip.textContent = `+${Number(detail.score_contribution || 0)} pts`;

                const titleEl = document.createElement("span");
                titleEl.className = "indicator-title";
                titleEl.textContent = String(detail.indicator || "Indicator");

                metaRow.appendChild(sevBadge);
                metaRow.appendChild(ptsChip);
                metaRow.appendChild(titleEl);
                li.appendChild(metaRow);

                if (detail.explanation) {
                    const expEl = document.createElement("p");
                    expEl.className = "indicator-explanation";
                    expEl.textContent = String(detail.explanation);
                    li.appendChild(expEl);
                }

                detectedReasonsList.appendChild(li);
            });
        } else if (reasons.length === 0) {
            const li = document.createElement("li");
            li.textContent = "No obvious rule-based phishing or scam indicators were detected.";
            detectedReasonsList.appendChild(li);
        } else {
            reasons.forEach((reason) => {
                const li = document.createElement("li");
                li.textContent = String(reason);
                detectedReasonsList.appendChild(li);
            });
        }

        safetyTipsList.innerHTML = "";
        const tips = Array.isArray(result.safety_tips) ? result.safety_tips : [];
        tips.forEach((tip) => {
            const li = document.createElement("li");
            li.textContent = String(tip);
            safetyTipsList.appendChild(li);
        });

        renderQrExtracted(result);
        renderUrlBreakdown(result.url_breakdown);

        if (downloadPdfBtn) {
            downloadPdfBtn.classList.toggle("hidden", !lastReportRequest);
        }

        emptyState.classList.add("hidden");
        resultContent.classList.remove("hidden");
    }

    function renderQrExtracted(result) {
        if (!qrExtractedBox || !qrExtractedText) {
            return;
        }
        if (!result || result.source !== "qr" || !result.extracted_payload) {
            qrExtractedBox.classList.add("hidden");
            qrExtractedText.textContent = "";
            return;
        }
        if (qrPayloadTypePill) {
            qrPayloadTypePill.textContent =
                result.qr_payload_type === "url" ? "Extracted URL" : "Extracted Text";
        }
        // Strictly render as plain non-clickable text.
        qrExtractedText.textContent = String(result.extracted_payload);
        qrExtractedBox.classList.remove("hidden");
    }

    function renderUrlBreakdown(breakdown) {
        if (!urlBreakdownCard || !urlBreakdownGrid) {
            return;
        }
        urlBreakdownGrid.innerHTML = "";
        if (urlExplanationsList) {
            urlExplanationsList.innerHTML = "";
        }

        if (!breakdown || typeof breakdown !== "object") {
            urlBreakdownCard.classList.add("hidden");
            return;
        }

        const suspiciousChars = Array.isArray(breakdown.suspicious_characters)
            ? breakdown.suspicious_characters
            : [];
        const suspiciousParams = Array.isArray(breakdown.suspicious_params)
            ? breakdown.suspicious_params
            : [];

        const rows = [
            { label: "Protocol", value: breakdown.protocol || "missing", flagged: breakdown.protocol !== "https" },
            { label: "Hostname", value: breakdown.hostname || "None", flagged: !breakdown.hostname },
            { label: "Subdomain", value: breakdown.subdomain || "None", flagged: false },
            { label: "Root Domain", value: breakdown.root_domain || (breakdown.is_ip_address ? "N/A (Raw IP)" : "None"), flagged: false },
            { label: "Port", value: breakdown.port !== null && breakdown.port !== undefined ? String(breakdown.port) : "Default", flagged: breakdown.port !== null && breakdown.port !== undefined && breakdown.port !== 80 && breakdown.port !== 443 },
            { label: "Path", value: breakdown.path || "/", flagged: false },
            { label: "URL Length", value: `${breakdown.url_length ?? 0} chars`, flagged: (breakdown.url_length ?? 0) > 75 },
            {
                label: "IP Address",
                value: breakdown.is_ip_address ? `Yes (${breakdown.ip_version || "IP"})` : "No",
                flagged: Boolean(breakdown.is_ip_address),
            },
            {
                label: "Punycode / IDN",
                value: breakdown.is_punycode
                    ? `Yes (${breakdown.punycode_decoded || "invalid/malformed"})`
                    : "No",
                flagged: Boolean(breakdown.is_punycode),
            },
            {
                label: "Suspicious Structures",
                value: suspiciousChars.length > 0 ? suspiciousChars.join("; ") : "None detected",
                flagged: suspiciousChars.length > 0,
            },
            {
                label: "Suspicious Query Params",
                value: suspiciousParams.length > 0 ? `${suspiciousParams.join(", ")} (values redacted)` : "None flagged",
                flagged: suspiciousParams.length > 0,
            },
        ];

        rows.forEach((row) => {
            const box = document.createElement("div");
            box.className = `breakdown-item${row.flagged ? " is-flagged" : ""}`;

            const dt = document.createElement("dt");
            dt.textContent = row.label;

            const dd = document.createElement("dd");
            dd.textContent = row.value;

            box.appendChild(dt);
            box.appendChild(dd);
            urlBreakdownGrid.appendChild(box);
        });

        const explanations = Array.isArray(breakdown.indicator_explanations)
            ? breakdown.indicator_explanations
            : [];
        if (urlExplanationsWrap && urlExplanationsList && explanations.length > 0) {
            explanations.forEach((item) => {
                const li = document.createElement("li");
                li.textContent = `${item.indicator}: ${item.explanation}`;
                urlExplanationsList.appendChild(li);
            });
            urlExplanationsWrap.classList.remove("hidden");
        } else if (urlExplanationsWrap) {
            urlExplanationsWrap.classList.add("hidden");
        }

        urlBreakdownCard.classList.remove("hidden");
    }

    /**
     * Build a privacy-safe label so passwords, OTPs, query tokens,
     * and raw message text are NEVER stored in localStorage.
     */
    function buildPrivacySafeLabel(result, originalInput) {
        if (result.source === "qr" && result.qr_payload_type === "text") {
            return "QR text scan (content omitted)";
        }
        if (result.analyzed_type === "message") {
            return `Message scan (${originalInput.length} chars, content omitted)`;
        }

        try {
            const hasScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(originalInput);
            const parsed = new URL(hasScheme ? originalInput : `http://${originalInput}`);
            const safePath = parsed.pathname && parsed.pathname !== "/" ? parsed.pathname : "";
            const queryMarker = parsed.search ? "?[redacted]" : "";
            const prefix = result.source === "qr" ? "QR: " : "";
            return `${prefix}${parsed.hostname}${safePath}${queryMarker}` || "URL scan";
        } catch (err) {
            return result.source === "qr" ? "QR URL scan" : "URL scan (malformed input)";
        }
    }

    function loadHistory() {
        try {
            const raw = localStorage.getItem(HISTORY_STORAGE_KEY);
            const parsed = raw ? JSON.parse(raw) : [];
            return Array.isArray(parsed) ? parsed : [];
        } catch (err) {
            return [];
        }
    }

    function saveHistoryEntry(result, originalInput) {
        const entry = {
            label: buildPrivacySafeLabel(result, originalInput),
            analyzedType: result.analyzed_type === "message" ? "MSG" : "URL",
            riskScore: Math.round(result.risk_score),
            riskLevel: result.risk_level || "Safe",
            timestamp: new Date().toLocaleTimeString([], {
                hour: "2-digit",
                minute: "2-digit",
            }),
        };

        const history = loadHistory();
        history.unshift(entry);
        const trimmed = history.slice(0, MAX_HISTORY_ITEMS);

        try {
            localStorage.setItem(HISTORY_STORAGE_KEY, JSON.stringify(trimmed));
        } catch (err) {
            // Ignore storage restriction errors
        }
    }

    function renderHistory() {
        const history = loadHistory();
        historyList.innerHTML = "";

        if (history.length === 0) {
            historyEmpty.classList.remove("hidden");
            historyList.classList.add("hidden");
            return;
        }

        historyEmpty.classList.add("hidden");
        historyList.classList.remove("hidden");

        history.forEach((item) => {
            const li = document.createElement("li");
            li.className = "history-item";

            const meta = document.createElement("div");
            meta.className = "history-meta";

            const titleRow = document.createElement("div");
            titleRow.className = "history-title-row";

            const typeEl = document.createElement("span");
            typeEl.className = `history-type${item.analyzedType === "MSG" ? " is-msg" : ""}`;
            typeEl.textContent = item.analyzedType;

            const labelEl = document.createElement("span");
            labelEl.className = "history-label";
            labelEl.textContent = item.label;

            titleRow.appendChild(typeEl);
            titleRow.appendChild(labelEl);

            const timeEl = document.createElement("div");
            timeEl.className = "history-time";
            timeEl.textContent = `Scanned at ${item.timestamp}`;

            meta.appendChild(titleRow);
            meta.appendChild(timeEl);

            const scoreBox = document.createElement("div");
            scoreBox.className = "history-score";

            const pointsEl = document.createElement("span");
            pointsEl.className = "history-points";
            pointsEl.textContent = `${item.riskScore}/100`;

            const pillEl = document.createElement("span");
            pillEl.className = "risk-pill";
            if (item.riskLevel === "Dangerous") {
                pillEl.classList.add("risk-dangerous");
            } else if (item.riskLevel === "Suspicious") {
                pillEl.classList.add("risk-suspicious");
            } else {
                pillEl.classList.add("risk-safe");
            }
            pillEl.textContent = item.riskLevel;

            scoreBox.appendChild(pointsEl);
            scoreBox.appendChild(pillEl);

            li.appendChild(meta);
            li.appendChild(scoreBox);
            historyList.appendChild(li);
        });
    }

    renderHistory();
});
