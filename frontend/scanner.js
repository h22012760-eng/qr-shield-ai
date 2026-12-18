// QR Code Security Scanner upload, FastAPI backend request, and result rendering
document.addEventListener("DOMContentLoaded", () => {
  const dropZone = document.getElementById("drop-zone");
  const fileInput = document.getElementById("qr-file-input");
  const previewContainer = document.getElementById("preview-container");
  const qrPreview = document.getElementById("qr-preview");
  const fileInfo = document.getElementById("file-info");
  const analyzeBtn = document.getElementById("analyze-btn");
  const scanStatus = document.getElementById("scan-status");

  const resultPlaceholder = document.getElementById("result-placeholder");
  const resultVerdict = document.getElementById("result-verdict");
  const resultRiskScore = document.getElementById("result-risk-score");
  const riskBarFill = document.getElementById("risk-bar-fill");
  const resultMlProb = document.getElementById("result-ml-prob");
  const resultDomainAge = document.getElementById("result-domain-age");
  const resultSslStatus = document.getElementById("result-ssl-status");
  const resultUrl = document.getElementById("result-url");
  const securityReasons = document.getElementById("security-reasons");
  const extractedFeatures = document.getElementById("extracted-features");
  const threatIntelSummary = document.getElementById("threat-intel-summary");
  const rawJson = document.getElementById("raw-json");

  const ALLOWED_MIME_TYPES = new Set([
    "image/png",
    "image/jpeg",
    "image/bmp",
    "image/webp",
  ]);
  const ALLOWED_EXTENSIONS = [".png", ".jpg", ".jpeg", ".bmp", ".webp"];
  const SCAN_ENDPOINT = "http://127.0.0.1:8000/scan";

  let selectedFile = null;
  let currentPreviewUrl = null;

  function setStatus(message, isError = false) {
    scanStatus.textContent = message;
    scanStatus.classList.toggle("is-error", isError);
  }

  function formatFileSize(bytes) {
    if (bytes < 1024) {
      return `${bytes} B`;
    }
    if (bytes < 1024 * 1024) {
      return `${(bytes / 1024).toFixed(1)} KB`;
    }
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  }

  function isValidImageFile(file) {
    if (!file) {
      return false;
    }
    if (ALLOWED_MIME_TYPES.has(file.type)) {
      return true;
    }
    const lowerName = file.name.toLowerCase();
    return ALLOWED_EXTENSIONS.some((ext) => lowerName.endsWith(ext));
  }

  function handleFileSelection(file) {
    if (!file) {
      return;
    }

    if (!isValidImageFile(file)) {
      setStatus(
        "Unsupported image format. Please choose a PNG, JPG, JPEG, BMP, or WEBP file.",
        true
      );
      return;
    }

    selectedFile = file;
    setStatus("");

    if (currentPreviewUrl) {
      URL.revokeObjectURL(currentPreviewUrl);
    }
    currentPreviewUrl = URL.createObjectURL(file);
    qrPreview.src = currentPreviewUrl;
    previewContainer.hidden = false;

    fileInfo.textContent = `${file.name} (${formatFileSize(file.size)})`;
  }

  fileInput.addEventListener("change", () => {
    const file = fileInput.files && fileInput.files[0];
    if (file) {
      handleFileSelection(file);
    }
  });

  dropZone.addEventListener("dragover", (event) => {
    event.preventDefault();
    dropZone.classList.add("drag-over");
  });

  dropZone.addEventListener("dragleave", () => {
    dropZone.classList.remove("drag-over");
  });

  dropZone.addEventListener("drop", (event) => {
    event.preventDefault();
    dropZone.classList.remove("drag-over");
    const file = event.dataTransfer && event.dataTransfer.files && event.dataTransfer.files[0];
    if (file) {
      handleFileSelection(file);
    }
  });

  function getVerdictKey(verdict) {
    const normalized = String(verdict || "Unknown").trim().toLowerCase();
    if (normalized === "safe") return "safe";
    if (normalized === "suspicious") return "suspicious";
    if (normalized === "malicious") return "malicious";
    return "unknown";
  }

  function renderFeatures(features) {
    extractedFeatures.innerHTML = "";

    if (!features || typeof features !== "object" || Object.keys(features).length === 0) {
      const emptyMsg = document.createElement("p");
      emptyMsg.className = "technical-empty";
      emptyMsg.textContent = "No URL features available for this payload.";
      extractedFeatures.appendChild(emptyMsg);
      return;
    }

    const dl = document.createElement("dl");
    dl.className = "features-kv-list";

    Object.entries(features).forEach(([key, value]) => {
      const row = document.createElement("div");
      row.className = "features-kv-row";

      const dt = document.createElement("dt");
      dt.className = "features-kv-key";
      dt.textContent = key;

      const dd = document.createElement("dd");
      dd.className = "features-kv-val";
      dd.textContent = String(value);

      row.appendChild(dt);
      row.appendChild(dd);
      dl.appendChild(row);
    });

    extractedFeatures.appendChild(dl);
  }

  function renderThreatIntel(intel) {
    threatIntelSummary.innerHTML = "";

    if (!intel || typeof intel !== "object") {
      const emptyMsg = document.createElement("p");
      emptyMsg.className = "technical-empty";
      emptyMsg.textContent = "No threat intelligence data available.";
      threatIntelSummary.appendChild(emptyMsg);
      return;
    }

    const dl = document.createElement("dl");
    dl.className = "features-kv-list";

    const gsbText =
      intel.gsb_status === "not_configured"
        ? "Not configured"
        : intel.gsb_match
          ? `Flagged (${(intel.gsb_threat_types || []).join(", ") || "Threat detected"})`
          : `${intel.gsb_status || "Checked"} (No match)`;

    const vtText =
      intel.vt_status === "not_configured"
        ? "Not configured"
        : `${intel.vt_status || "Checked"} — Malicious: ${intel.vt_malicious ?? 0}, Suspicious: ${intel.vt_suspicious ?? 0}, Harmless: ${intel.vt_harmless ?? 0}`;

    const rows = [
      ["Google Safe Browsing", gsbText],
      ["VirusTotal", vtText],
    ];

    rows.forEach(([label, val]) => {
      const row = document.createElement("div");
      row.className = "features-kv-row";

      const dt = document.createElement("dt");
      dt.className = "features-kv-key";
      dt.textContent = label;

      const dd = document.createElement("dd");
      dd.className = "features-kv-val";
      dd.textContent = val;

      row.appendChild(dt);
      row.appendChild(dd);
      dl.appendChild(row);
    });

    threatIntelSummary.appendChild(dl);
  }

  function renderAnalysisResult(data) {
    const verdictText = data.verdict || "Unknown";
    const verdictKey = getVerdictKey(verdictText);

    // Top banner
    resultPlaceholder.className = `result-banner verdict-${verdictKey}`;
    if (typeof data.risk_score === "number") {
      resultPlaceholder.textContent = `Verdict: ${verdictText} (Risk Score: ${data.risk_score.toFixed(1)} / 100)`;
    } else {
      resultPlaceholder.textContent = `Verdict: ${verdictText}`;
    }

    // Verdict tag
    resultVerdict.className = `verdict-tag verdict-${verdictKey}`;
    resultVerdict.textContent = verdictText;

    // Risk score + progress bar
    if (typeof data.risk_score === "number") {
      const clampedScore = Math.max(0, Math.min(100, data.risk_score));
      resultRiskScore.textContent = `${clampedScore.toFixed(1)} / 100`;
      riskBarFill.style.width = `${clampedScore}%`;
      riskBarFill.className = `risk-bar-fill verdict-${verdictKey}`;
    } else {
      resultRiskScore.textContent = "Unavailable";
      riskBarFill.style.width = "0%";
      riskBarFill.className = "risk-bar-fill";
    }

    // ML probability
    if (typeof data.ml_probability === "number") {
      resultMlProb.textContent = `${(data.ml_probability * 100).toFixed(1)}%`;
    } else {
      resultMlProb.textContent = "Unavailable";
    }

    // Domain age
    if (typeof data.domain_age_days === "number") {
      resultDomainAge.textContent = `${data.domain_age_days} days`;
    } else {
      resultDomainAge.textContent = "Unavailable";
    }

    // SSL status
    if (
      data.ssl &&
      typeof data.ssl === "object" &&
      data.ssl.ssl_valid !== undefined &&
      data.ssl.ssl_valid !== null
    ) {
      if (data.ssl.ssl_valid === 1 || data.ssl.ssl_valid === true) {
        const daysText =
          typeof data.ssl.ssl_days_left === "number"
            ? ` (${data.ssl.ssl_days_left} days left)`
            : "";
        resultSslStatus.textContent = `Valid${daysText}`;
      } else {
        resultSslStatus.textContent = "Invalid";
      }
    } else {
      resultSslStatus.textContent = "Unavailable";
    }

    // Decoded URL / Payload
    const decodedPayload = data.url || data.payload || "—";
    resultUrl.textContent = decodedPayload;

    // Security reasons
    securityReasons.innerHTML = "";
    if (Array.isArray(data.reasons) && data.reasons.length > 0) {
      data.reasons.forEach((reason) => {
        const li = document.createElement("li");
        li.textContent = reason;
        securityReasons.appendChild(li);
      });
    } else {
      const li = document.createElement("li");
      li.className = "reasons-placeholder";
      li.textContent = "No specific reasons reported.";
      securityReasons.appendChild(li);
    }

    // Technical details
    renderFeatures(data.features);
    renderThreatIntel(data.threat_intel);
    rawJson.textContent = JSON.stringify(data, null, 2);
  }

  analyzeBtn.addEventListener("click", async () => {
    if (!selectedFile) {
      setStatus("Please upload a QR code image before analyzing.", true);
      return;
    }

    analyzeBtn.disabled = true;
    setStatus("Decoding and analyzing...");

    try {
      const formData = new FormData();
      formData.append("file", selectedFile);

      const response = await fetch(SCAN_ENDPOINT, {
        method: "POST",
        body: formData,
      });

      const responseText = await response.text();
      let parsedBody = null;
      try {
        parsedBody = responseText ? JSON.parse(responseText) : null;
      } catch {
        parsedBody = null;
      }

      if (!response.ok) {
        const detail =
          (parsedBody && (parsedBody.detail || parsedBody.error || parsedBody.message)) ||
          (response.status === 422
            ? "Could not decode QR code."
            : response.status === 400
              ? "Unsupported image format."
              : `Server returned status ${response.status}.`);
        throw new Error(detail);
      }

      if (!parsedBody || typeof parsedBody !== "object") {
        throw new Error("Received an unexpected empty response from the server.");
      }

      renderAnalysisResult(parsedBody);
      setStatus("Analysis complete.");
    } catch (error) {
      const message =
        error instanceof TypeError || (error && error.message === "Failed to fetch")
          ? "Could not connect to the analysis backend at http://127.0.0.1:8000/scan."
          : error.message || "An error occurred while analyzing the QR code.";
      setStatus(message, true);
    } finally {
      analyzeBtn.disabled = false;
    }
  });
});
