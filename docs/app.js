(function () {
  "use strict";

  const $ = (id) => document.getElementById(id);

  const els = {
    source: $("source"),
    drop: $("drop"),
    dropHint: $("dropHint"),
    file: $("file"),
    pickFile: $("pickFile"),
    clear: $("clear"),
    sourceName: $("sourceName"),
    inputStats: $("inputStats"),
    presets: $("presets"),
    lXor: $("lXor"),
    lCaesar: $("lCaesar"),
    lReverse: $("lReverse"),
    key: $("key"),
    regen: $("regen"),
    lockKey: $("lockKey"),
    pipeline: $("pipeline"),
    encrypt: $("encrypt"),
    copy: $("copy"),
    download: $("download"),
    output: $("output"),
    code: $("code"),
    bId: $("bId"),
    bLayers: $("bLayers"),
    bSize: $("bSize"),
    bCheck: $("bCheck"),
    toasts: $("toasts"),
  };

  const state = {
    preset: "heavy",
    keyHex: "",
    lockedKey: false,
    result: null,
    fileName: "protected",
  };

  const STORE = "wimshield.state.v1";

  function toast(message, kind) {
    const node = document.createElement("div");
    node.className = "toast" + (kind ? " " + kind : "");
    node.textContent = message;
    els.toasts.appendChild(node);
    setTimeout(() => {
      node.style.opacity = "0";
      node.style.transition = "opacity .2s";
      setTimeout(() => node.remove(), 220);
    }, 2600);
  }

  function layersFromUI() {
    return {
      xor: els.lXor.checked,
      caesar: els.lCaesar.checked,
      reverse: els.lReverse.checked,
    };
  }

  function setLayers(layers) {
    els.lXor.checked = !!layers.xor;
    els.lCaesar.checked = !!layers.caesar;
    els.lReverse.checked = !!layers.reverse;
  }

  function setPreset(name, opts) {
    state.preset = name;
    Array.from(els.presets.children).forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.preset === name);
    });

    const locked = name !== "custom";
    [els.lXor, els.lCaesar, els.lReverse].forEach((el) => {
      el.disabled = locked;
    });

    if (name !== "custom") {
      const preset = WimCrypt.PRESETS[name];
      if (preset) setLayers(preset);
    }

    if (!(opts && opts.silent)) saveState();
    renderPipeline();
  }

  function renderPipeline() {
    const layers = state.preset === "custom" ? layersFromUI() : WimCrypt.PRESETS[state.preset] || layersFromUI();
    const steps = [
      { key: "xor", label: "xor" },
      { key: "caesar", label: "caesar" },
      { key: "reverse", label: "reverse" },
      { key: "chunk", label: "chunk", on: true },
      { key: "base64", label: "base64", on: true },
    ];

    els.pipeline.innerHTML = "";
    steps.forEach((step, index) => {
      if (index > 0) {
        const arrow = document.createElement("span");
        arrow.className = "arrow";
        arrow.textContent = "→";
        els.pipeline.appendChild(arrow);
      }
      const chip = document.createElement("span");
      const on = step.on !== undefined ? step.on : !!layers[step.key];
      chip.className = "step" + (on ? "" : " off");
      chip.textContent = step.label;
      els.pipeline.appendChild(chip);
    });
  }

  function refreshStats() {
    const value = els.source.value;
    const bytes = new TextEncoder().encode(value).length;
    const lines = value.length === 0 ? 0 : value.split(/\r\n|\r|\n/).length;
    els.inputStats.textContent = bytes.toLocaleString() + " bytes · " + lines.toLocaleString() + " lines";
  }

  function newKey() {
    const bytes = WimCrypt.randomBytes(32);
    state.keyHex = WimCrypt.toHex(bytes);
    els.key.value = state.keyHex;
    els.key.classList.remove("invalid");
  }

  function readKey() {
    const raw = els.key.value.trim();
    if (raw.length === 0) return null;
    if (!/^[0-9a-fA-F]+$/.test(raw) || raw.length % 2 !== 0) return null;
    if (raw.length > 128) return null;
    return WimCrypt.fromHex(raw);
  }

  function validateKeyField() {
    const ok = readKey() !== null;
    els.key.classList.toggle("invalid", !ok);
    return ok;
  }

  function sizeText(bytes) {
    if (bytes < 1024) return bytes + " B";
    if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + " KB";
    return (bytes / (1024 * 1024)).toFixed(2) + " MB";
  }

  function doEncrypt() {
    const source = els.source.value;
    if (source.trim().length === 0) {
      toast("Paste a script first.", "err");
      els.source.focus();
      return;
    }

    if (!state.lockedKey) newKey();
    if (!validateKeyField()) {
      toast("Key must be an even-length hex string.", "err");
      els.key.focus();
      return;
    }

    const custom = state.preset === "custom" ? layersFromUI() : null;
    if (custom && !custom.xor && !custom.caesar && !custom.reverse) {
      toast("Pick at least one layer.", "err");
      return;
    }

    els.encrypt.disabled = true;
    const originalText = els.encrypt.textContent;

    try {
      const build = WimCrypt.encrypt(source, {
        preset: state.preset,
        layers: custom,
        keyHex: state.keyHex,
        watermark: true,
      });

      if (!build.selfTest) {
        throw new Error("internal roundtrip check failed");
      }

      state.result = build;
      els.code.textContent = build.lua;
      els.output.scrollTop = 0;

      els.bId.textContent = "build " + build.buildId;
      els.bLayers.textContent = build.layerNames.join(" · ");
      els.bSize.textContent = sizeText(build.outputBytes);
      els.bCheck.classList.remove("hidden");

      els.copy.disabled = false;
      els.download.disabled = false;

      toast("Encrypted · " + build.layerNames.length + " layers", "ok");
      saveState();
    } catch (error) {
      toast("Encrypt failed: " + error.message, "err");
    } finally {
      els.encrypt.disabled = false;
      els.encrypt.textContent = originalText;
    }
  }

  async function copyOutput() {
    if (!state.result) return;
    const text = state.result.lua;
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
      } else {
        const helper = document.createElement("textarea");
        helper.value = text;
        helper.style.position = "fixed";
        helper.style.opacity = "0";
        document.body.appendChild(helper);
        helper.select();
        document.execCommand("copy");
        helper.remove();
      }
      toast("Copied to clipboard.", "ok");
    } catch (error) {
      toast("Copy failed — select the code manually.", "err");
    }
  }

  function downloadOutput() {
    if (!state.result) return;
    const base = (state.fileName || "protected").replace(/\.(lua|luau|txt)$/i, "");
    const name = base + "_" + state.result.buildId + ".lua";
    const blob = new Blob([state.result.lua], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = name;
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1500);
    toast("Saved " + name, "ok");
  }

  function loadFile(file) {
    if (!file) return;
    if (file.size > 4 * 1024 * 1024) {
      toast("File is larger than 4 MB.", "err");
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      els.source.value = String(reader.result || "");
      state.fileName = file.name || "protected";
      els.sourceName.textContent = file.name;
      refreshStats();
      toast("Loaded " + file.name, "ok");
    };
    reader.onerror = () => toast("Could not read that file.", "err");
    reader.readAsText(file);
  }

  function saveState() {
    try {
      localStorage.setItem(
        STORE,
        JSON.stringify({ preset: state.preset, lockedKey: state.lockedKey, keyHex: state.keyHex })
      );
    } catch (error) {
      /* storage can be blocked, ignore */
    }
  }

  function restoreState() {
    let saved = null;
    try {
      saved = JSON.parse(localStorage.getItem(STORE) || "null");
    } catch (error) {
      saved = null;
    }

    if (saved && typeof saved.preset === "string" && (saved.preset in WimCrypt.PRESETS || saved.preset === "custom")) {
      state.lockedKey = !!saved.lockedKey;
      els.lockKey.checked = state.lockedKey;
      if (state.lockedKey && typeof saved.keyHex === "string" && /^[0-9a-fA-F]+$/.test(saved.keyHex)) {
        state.keyHex = saved.keyHex;
        els.key.value = saved.keyHex;
      }
      setPreset(saved.preset, { silent: true });
    } else {
      setPreset("heavy", { silent: true });
    }

    if (!els.key.value) newKey();
  }

  // ---------- wiring ----------
  els.presets.addEventListener("click", (event) => {
    const button = event.target.closest(".preset");
    if (!button) return;
    setPreset(button.dataset.preset);
  });

  [els.lXor, els.lCaesar, els.lReverse].forEach((input) => {
    input.addEventListener("change", renderPipeline);
  });

  els.source.addEventListener("input", refreshStats);

  els.key.addEventListener("input", () => {
    validateKeyField();
    state.keyHex = els.key.value.trim();
  });

  els.regen.addEventListener("click", () => {
    newKey();
    toast("New random key generated.", "ok");
  });

  els.lockKey.addEventListener("change", () => {
    state.lockedKey = els.lockKey.checked;
    saveState();
    toast(state.lockedKey ? "Key locked for reuse." : "Key will rotate on every build.");
  });

  els.encrypt.addEventListener("click", doEncrypt);
  els.copy.addEventListener("click", copyOutput);
  els.download.addEventListener("click", downloadOutput);

  els.pickFile.addEventListener("click", () => els.file.click());
  els.file.addEventListener("change", () => {
    loadFile(els.file.files && els.file.files[0]);
    els.file.value = "";
  });

  els.clear.addEventListener("click", () => {
    els.source.value = "";
    els.sourceName.textContent = "";
    state.fileName = "protected";
    refreshStats();
    els.source.focus();
  });

  ["dragenter", "dragover"].forEach((type) => {
    els.drop.addEventListener(type, (event) => {
      event.preventDefault();
      els.drop.classList.add("dragging");
    });
  });

  ["dragleave", "drop"].forEach((type) => {
    els.drop.addEventListener(type, (event) => {
      event.preventDefault();
      els.drop.classList.remove("dragging");
    });
  });

  els.drop.addEventListener("drop", (event) => {
    const files = event.dataTransfer && event.dataTransfer.files;
    if (files && files.length) loadFile(files[0]);
  });

  document.addEventListener("keydown", (event) => {
    if ((event.ctrlKey || event.metaKey) && event.key === "Enter") {
      event.preventDefault();
      doEncrypt();
    }
  });

  els.output.addEventListener("focus", () => {
    const selection = window.getSelection();
    if (!selection) return;
    const range = document.createRange();
    range.selectNodeContents(els.code);
    selection.removeAllRanges();
    selection.addRange(range);
  });

  restoreState();
  refreshStats();
  renderPipeline();
  validateKeyField();
})();
