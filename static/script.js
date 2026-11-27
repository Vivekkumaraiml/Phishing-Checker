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

    const resetAllBtn = document.getElementById("reset-all-btn");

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

    resetAllBtn.addEventListener("click", () => {
        urlInput.value = "";
        messageInput.value = "";
        hideError();
        loadingState.classList.add("hidden");
        resultContent.classList.add("hidden");
        emptyState.classList.remove("hidden");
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
            payload: { url: urlValue },
            button: analyzeUrlBtn,
            originalInput: urlValue,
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
            payload: { message: messageValue },
            button: analyzeMessageBtn,
            originalInput: messageValue,
        });
    });

    /**
     * Send a scan request to the Flask backend API and display results safely.
     */
    async function runScan({ endpoint, payload, button, originalInput }) {
        hideError();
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

        if (isLoading) {
            activeButton.classList.add("is-loading");
            emptyState.classList.add("hidden");
            resultContent.classList.add("hidden");
            loadingState.classList.remove("hidden");
        } else {
            activeButton.classList.remove("is-loading");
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
        const reasons = Array.isArray(result.detected_reasons) ? result.detected_reasons : [];
        if (reasons.length === 0) {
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

        emptyState.classList.add("hidden");
        resultContent.classList.remove("hidden");
    }

    /**
     * Build a privacy-safe label so passwords, OTPs, query tokens,
     * and raw message text are NEVER stored in localStorage.
     */
    function buildPrivacySafeLabel(result, originalInput) {
        if (result.analyzed_type === "message") {
            return `Message scan (${originalInput.length} chars, content omitted)`;
        }

        try {
            const hasScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(originalInput);
            const parsed = new URL(hasScheme ? originalInput : `http://${originalInput}`);
            const safePath = parsed.pathname && parsed.pathname !== "/" ? parsed.pathname : "";
            const queryMarker = parsed.search ? "?[redacted]" : "";
            return `${parsed.hostname}${safePath}${queryMarker}` || "URL scan";
        } catch (err) {
            return "URL scan (malformed input)";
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
