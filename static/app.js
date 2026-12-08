"use strict";

(() => {
  const MAX_CHARS = 3000;
  const MAX_IMAGE_DIM = 1600;
  const MAX_IMAGE_BYTES = 4 * 1024 * 1024;
  const SLOW_NET_MS = 8000;
  const REQUEST_TIMEOUT_MS = 45000;

  const SAMPLES = {
    kyc: "Dear SBI Customer, Your YONO account will be blocked within 24 hours due to pending PAN KYC. Update immediately at http://sbi-kyc-verify.xyz/login or call 9876543210.",
    upi: "Congratulations! You won Rs. 15,000 cashback on PhonePe. Approve the collect request and enter your UPI PIN to receive the money in your bank account.",
    safe: "Your A/c XX4321 is debited for Rs. 450.00 on 08-Dec-26 at Swiggy via UPI. If not done by you, call 1800-11-2211 (official bank helpline)."
  };

  const I18N = {
    en: {
      subtitle: "Check SMS, WhatsApp, UPI & screenshots",
      tabText: "Paste Message",
      tabImage: "Upload Screenshot",
      pasteBtn: "Paste from clipboard",
      pasteHint: "Long-press the box and tap Paste",
      clearBtn: "Clear",
      samplesLabel: "Try an example:",
      chooseImage: "Choose Screenshot or Photo",
      imageHint: "PNG, JPEG, or WEBP. Large photos are compressed automatically.",
      removeImage: "Remove",
      submitBtn: "Check for scams",
      slowNetwork: "Still working… slow connection?",
      retryBtn: "Try again",
      redFlagsTitle: "Warning signs",
      whatToDoTitle: "What to do",
      extractedTitle: "Text read from screenshot",
      familyTitle: "Warn your family",
      shareBtn: "Share",
      whatsappBtn: "Send on WhatsApp",
      copyBtn: "Copy",
      copiedBtn: "Copied!",
      reportTitle: "Report cybercrime in India",
      call1930: "Call 1930 (Helpline)",
      reportPortal: "Report on cybercrime.gov.in",
      needInput: "Please paste a message or choose a screenshot first.",
      badImage: "This photo format isn't supported. Please take a screenshot instead.",
      timeoutErr: "The check took too long. Your input is still here — please try again.",
      offlineErr: "You are offline. Reconnect to check this message.",
      verdicts: { safe: "Likely Safe", suspicious: "Suspicious", likely_scam: "Likely Scam" }
    },
    hi: {
      subtitle: "SMS, WhatsApp, UPI और स्क्रीनशॉट जांचें",
      tabText: "संदेश पेस्ट करें",
      tabImage: "स्क्रीनशॉट अपलोड करें",
      pasteBtn: "क्लिपबोर्ड से पेस्ट करें",
      pasteHint: "बॉक्स को दबाकर रखें और Paste चुनें",
      clearBtn: "साफ़ करें",
      samplesLabel: "उदाहरण आज़माएं:",
      chooseImage: "स्क्रीनशॉट या फ़ोटो चुनें",
      imageHint: "PNG, JPEG या WEBP। बड़ी फ़ोटो अपने आप छोटी हो जाएंगी।",
      removeImage: "हटाएं",
      submitBtn: "स्कैम जांचें",
      slowNetwork: "जांच जारी है… नेटवर्क धीमा हो सकता है",
      retryBtn: "पुनः प्रयास करें",
      redFlagsTitle: "खतरे के संकेत",
      whatToDoTitle: "क्या करें",
      extractedTitle: "स्क्रीनशॉट से पढ़ा गया टेक्स्ट",
      familyTitle: "परिवार को सावधान करें",
      shareBtn: "शेयर करें",
      whatsappBtn: "WhatsApp पर भेजें",
      copyBtn: "कॉपी करें",
      copiedBtn: "कॉपी हो गया!",
      reportTitle: "साइबर क्राइम रिपोर्ट करें",
      call1930: "1930 पर कॉल करें (हेल्पलाइन)",
      reportPortal: "cybercrime.gov.in पर रिपोर्ट करें",
      needInput: "कृपया पहले कोई संदेश पेस्ट करें या स्क्रीनशॉट चुनें।",
      badImage: "यह फ़ोटो फ़ॉर्मेट समर्थित नहीं है। कृपया स्क्रीनशॉट लें।",
      timeoutErr: "जांच में बहुत समय लगा। आपका संदेश सुरक्षित है — कृपया पुनः प्रयास करें।",
      offlineErr: "आप ऑफ़लाइन हैं। जांच करने के लिए इंटरनेट से जुड़ें।",
      verdicts: { safe: "संभवतः सुरक्षित", suspicious: "संदिग्ध", likely_scam: "स्कैम की संभावना" }
    }
  };

  let currentLang = "en";
  let activeMode = "text";
  let compressedBlob = null;
  let previewObjectUrl = null;
  let lastWarningText = "";

  const form = document.getElementById("analyze-form");
  const offlineBanner = document.getElementById("offline-banner");
  const langButtons = document.querySelectorAll(".lang-btn");
  const tabText = document.getElementById("tab-text");
  const tabImage = document.getElementById("tab-image");
  const panelText = document.getElementById("panel-text");
  const panelImage = document.getElementById("panel-image");
  const pasteBtn = document.getElementById("paste-btn");
  const pasteHint = document.getElementById("paste-hint");
  const clearTextBtn = document.getElementById("clear-text-btn");
  const textarea = document.getElementById("message-input");
  const charCount = document.getElementById("char-count");
  const chipButtons = document.querySelectorAll(".chip-btn");
  const imageInput = document.getElementById("image-input");
  const imagePreviewBox = document.getElementById("image-preview-box");
  const imagePreview = document.getElementById("image-preview");
  const imageSizeInfo = document.getElementById("image-size-info");
  const removeImageBtn = document.getElementById("remove-image-btn");
  const formError = document.getElementById("form-error");
  const submitBtn = document.getElementById("submit-btn");
  const loadingSection = document.getElementById("loading-section");
  const slowNetworkMsg = document.getElementById("slow-network-msg");
  const errorSection = document.getElementById("error-section");
  const apiErrorText = document.getElementById("api-error-text");
  const retryBtn = document.getElementById("retry-btn");
  const resultsSection = document.getElementById("results-section");
  const resultHeading = document.getElementById("result-heading");
  const gaugeArc = document.getElementById("gauge-arc");
  const riskScoreVal = document.getElementById("risk-score-val");
  const verdictBadge = document.getElementById("verdict-badge");
  const scamTypeLabel = document.getElementById("scam-type-label");
  const explanationText = document.getElementById("explanation-text");
  const confidenceNote = document.getElementById("confidence-note");
  const redFlagsCard = document.getElementById("red-flags-card");
  const redFlagsList = document.getElementById("red-flags-list");
  const whatToDoCard = document.getElementById("what-to-do-card");
  const whatToDoList = document.getElementById("what-to-do-list");
  const extractedCard = document.getElementById("extracted-card");
  const extractedText = document.getElementById("extracted-text");
  const familyCard = document.getElementById("family-card");
  const familyWarningText = document.getElementById("family-warning-text");
  const webShareBtn = document.getElementById("web-share-btn");
  const whatsappShareLink = document.getElementById("whatsapp-share-link");
  const copyWarningBtn = document.getElementById("copy-warning-btn");
  const disclaimerText = document.getElementById("disclaimer-text");

  function t(key) {
    return I18N[currentLang][key] || I18N.en[key] || "";
  }

  function applyLanguage(lang) {
    currentLang = lang === "hi" ? "hi" : "en";
    document.documentElement.lang = currentLang;
    langButtons.forEach((btn) => {
      const active = btn.dataset.lang === currentLang;
      btn.classList.toggle("is-active", active);
      btn.setAttribute("aria-pressed", String(active));
    });
    document.querySelectorAll("[data-i18n]").forEach((el) => {
      const key = el.getAttribute("data-i18n");
      if (key && I18N[currentLang][key]) {
        el.textContent = I18N[currentLang][key];
      }
    });
  }

  function switchTab(mode) {
    activeMode = mode;
    const isText = mode === "text";
    tabText.classList.toggle("is-active", isText);
    tabText.setAttribute("aria-selected", String(isText));
    tabImage.classList.toggle("is-active", !isText);
    tabImage.setAttribute("aria-selected", String(!isText));
    panelText.hidden = !isText;
    panelImage.hidden = isText;
    hideFormError();
  }

  function updateTextareaUI() {
    const len = textarea.value.length;
    charCount.textContent = `${len} / ${MAX_CHARS}`;
    clearTextBtn.hidden = len === 0;
    textarea.style.height = "auto";
    const maxPx = Math.max(140, Math.round(window.innerHeight * 0.4));
    textarea.style.height = `${Math.min(textarea.scrollHeight, maxPx)}px`;
  }

  function showFormError(msg) {
    formError.textContent = msg;
    formError.hidden = false;
  }

  function hideFormError() {
    formError.hidden = true;
    formError.textContent = "";
  }

  function clearImage() {
    compressedBlob = null;
    imageInput.value = "";
    if (previewObjectUrl) {
      URL.revokeObjectURL(previewObjectUrl);
      previewObjectUrl = null;
    }
    imagePreview.removeAttribute("src");
    imagePreviewBox.hidden = true;
    imageSizeInfo.textContent = "";
  }

  async function compressImageFile(file) {
    let bitmap = null;
    try {
      if (typeof createImageBitmap === "function") {
        bitmap = await createImageBitmap(file, { imageOrientation: "from-image" });
      }
    } catch {
      bitmap = null;
    }

    let source = bitmap;
    let width = bitmap ? bitmap.width : 0;
    let height = bitmap ? bitmap.height : 0;

    if (!source) {
      const url = URL.createObjectURL(file);
      try {
        source = await new Promise((resolve, reject) => {
          const img = new Image();
          img.onload = () => resolve(img);
          img.onerror = () => reject(new Error("decode_failed"));
          img.src = url;
        });
        width = source.naturalWidth;
        height = source.naturalHeight;
      } finally {
        URL.revokeObjectURL(url);
      }
    }

    const longest = Math.max(width, height);
    const scale = longest > MAX_IMAGE_DIM ? MAX_IMAGE_DIM / longest : 1;
    const targetW = Math.max(1, Math.round(width * scale));
    const targetH = Math.max(1, Math.round(height * scale));

    const canvas = document.createElement("canvas");
    canvas.width = targetW;
    canvas.height = targetH;
    const ctx = canvas.getContext("2d");
    ctx.drawImage(source, 0, 0, targetW, targetH);
    if (bitmap && typeof bitmap.close === "function") {
      bitmap.close();
    }

    let quality = 0.85;
    let blob = await new Promise((resolve) => canvas.toBlob(resolve, "image/jpeg", quality));
    while (blob && blob.size > MAX_IMAGE_BYTES && quality > 0.45) {
      quality -= 0.1;
      blob = await new Promise((resolve) => canvas.toBlob(resolve, "image/jpeg", quality));
    }
    if (!blob || blob.size > MAX_IMAGE_BYTES) {
      throw new Error("too_large");
    }
    return blob;
  }

  function updateOnlineStatus() {
    offlineBanner.hidden = navigator.onLine;
  }

  async function handlePaste() {
    hideFormError();
    if (!navigator.clipboard || typeof navigator.clipboard.readText !== "function") {
      pasteHint.hidden = false;
      textarea.focus();
      return;
    }
    try {
      const clipText = await navigator.clipboard.readText();
      if (clipText) {
        textarea.value = clipText.slice(0, MAX_CHARS);
        pasteHint.hidden = true;
        updateTextareaUI();
      } else {
        pasteHint.hidden = false;
      }
    } catch {
      pasteHint.hidden = false;
      textarea.focus();
    }
  }

  function renderList(listEl, cardEl, items) {
    listEl.textContent = "";
    if (!items || items.length === 0) {
      cardEl.hidden = true;
      return;
    }
    items.forEach((item) => {
      const li = document.createElement("li");
      li.textContent = item;
      listEl.appendChild(li);
    });
    cardEl.hidden = false;
  }

  function renderResults(data) {
    const circumference = 314.16;
    const score = Math.max(0, Math.min(100, Number(data.risk_score) || 0));
    gaugeArc.style.strokeDashoffset = String(circumference * (1 - score / 100));
    gaugeArc.style.stroke =
      data.verdict === "likely_scam"
        ? "var(--danger)"
        : data.verdict === "suspicious"
          ? "var(--warn)"
          : "var(--safe)";

    riskScoreVal.textContent = String(score);
    verdictBadge.className = `verdict-badge is-${data.verdict}`;
    verdictBadge.textContent = I18N[currentLang].verdicts[data.verdict] || data.verdict;
    resultHeading.textContent = I18N[currentLang].verdicts[data.verdict] || "Result";
    scamTypeLabel.textContent = (data.scam_type || "").replaceAll("_", " ");
    explanationText.textContent = data.explanation || "";

    if (data.confidence_note) {
      confidenceNote.textContent = data.confidence_note;
      confidenceNote.hidden = false;
    } else {
      confidenceNote.hidden = true;
    }

    renderList(redFlagsList, redFlagsCard, data.red_flags);
    renderList(whatToDoList, whatToDoCard, data.what_to_do);

    if (data.extracted_text) {
      extractedText.textContent = data.extracted_text;
      extractedCard.hidden = false;
    } else {
      extractedCard.hidden = true;
    }

    if (data.family_warning) {
      lastWarningText = data.family_warning;
      familyWarningText.textContent = data.family_warning;
      whatsappShareLink.href = `https://wa.me/?text=${encodeURIComponent(data.family_warning)}`;
      webShareBtn.hidden = typeof navigator.share !== "function";
      familyCard.hidden = false;
    } else {
      lastWarningText = "";
      familyCard.hidden = true;
    }

    disclaimerText.textContent = data.disclaimer || "";
    resultsSection.hidden = false;

    const prefersReduced =
      window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    resultHeading.scrollIntoView({ behavior: prefersReduced ? "auto" : "smooth", block: "start" });
    resultHeading.focus({ preventScroll: true });

    try {
      if (typeof navigator.vibrate === "function") {
        navigator.vibrate(15);
      }
    } catch {
      // Ignore vibration errors
    }
  }

  async function submitAnalysis() {
    hideFormError();
    if (!navigator.onLine) {
      showFormError(t("offlineErr"));
      return;
    }

    const textVal = textarea.value.trim();
    if (!textVal && !compressedBlob) {
      showFormError(t("needInput"));
      return;
    }

    const body = new FormData();
    if (textVal) {
      body.append("text", textVal);
    }
    if (compressedBlob) {
      body.append("image", compressedBlob, "screenshot.jpg");
    }
    body.append("language", currentLang);

    submitBtn.disabled = true;
    resultsSection.hidden = true;
    errorSection.hidden = true;
    slowNetworkMsg.hidden = true;
    loadingSection.hidden = false;

    const slowTimer = setTimeout(() => {
      slowNetworkMsg.hidden = false;
    }, SLOW_NET_MS);

    const controller = new AbortController();
    const abortTimer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);

    try {
      const res = await fetch("/api/analyze", {
        method: "POST",
        body,
        signal: controller.signal
      });
      const payload = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(payload.error || "Unable to analyze right now. Please try again.");
      }
      renderResults(payload);
    } catch (err) {
      apiErrorText.textContent =
        err && err.name === "AbortError"
          ? t("timeoutErr")
          : err.message || "Something went wrong. Please try again.";
      errorSection.hidden = false;
    } finally {
      clearTimeout(slowTimer);
      clearTimeout(abortTimer);
      loadingSection.hidden = true;
      submitBtn.disabled = false;
    }
  }

  // Event wiring
  langButtons.forEach((btn) => {
    btn.addEventListener("click", () => applyLanguage(btn.dataset.lang));
  });

  tabText.addEventListener("click", () => switchTab("text"));
  tabImage.addEventListener("click", () => switchTab("image"));
  pasteBtn.addEventListener("click", handlePaste);

  clearTextBtn.addEventListener("click", () => {
    textarea.value = "";
    updateTextareaUI();
    textarea.focus();
  });

  textarea.addEventListener("input", () => {
    hideFormError();
    updateTextareaUI();
  });

  chipButtons.forEach((chip) => {
    chip.addEventListener("click", () => {
      const sample = SAMPLES[chip.dataset.sample];
      if (sample) {
        switchTab("text");
        textarea.value = sample;
        updateTextareaUI();
        hideFormError();
      }
    });
  });

  imageInput.addEventListener("change", async () => {
    hideFormError();
    const file = imageInput.files && imageInput.files[0];
    if (!file) {
      return;
    }
    try {
      const blob = await compressImageFile(file);
      clearImage();
      compressedBlob = blob;
      previewObjectUrl = URL.createObjectURL(blob);
      imagePreview.src = previewObjectUrl;
      imageSizeInfo.textContent = `Ready: ${Math.max(1, Math.round(blob.size / 1024))} KB`;
      imagePreviewBox.hidden = false;
    } catch {
      clearImage();
      showFormError(t("badImage"));
    }
  });

  removeImageBtn.addEventListener("click", clearImage);

  form.addEventListener("submit", (e) => {
    e.preventDefault();
    submitAnalysis();
  });

  retryBtn.addEventListener("click", submitAnalysis);

  webShareBtn.addEventListener("click", async () => {
    if (lastWarningText && typeof navigator.share === "function") {
      try {
        await navigator.share({ text: lastWarningText });
      } catch {
        // User cancelled or share failed; WhatsApp & Copy buttons remain visible
      }
    }
  });

  copyWarningBtn.addEventListener("click", async () => {
    if (!lastWarningText || !navigator.clipboard) {
      return;
    }
    try {
      await navigator.clipboard.writeText(lastWarningText);
      const orig = t("copyBtn");
      copyWarningBtn.textContent = t("copiedBtn");
      setTimeout(() => {
        copyWarningBtn.textContent = orig;
      }, 1500);
    } catch {
      // Ignore clipboard write failure
    }
  });

  window.addEventListener("online", updateOnlineStatus);
  window.addEventListener("offline", updateOnlineStatus);

  // Initial state
  if (!navigator.clipboard || typeof navigator.clipboard.readText !== "function") {
    pasteHint.hidden = false;
  }
  updateOnlineStatus();
  updateTextareaUI();
})();
