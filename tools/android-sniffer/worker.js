// worker.js — dedicated worker for the Android-first CAN sniffer page.
//
// Only jobs: open the CANable over WebUSB in listen-only mode at
// 250 kbit/s, feed every raw frame to capture-core.js, and report small
// stats snapshots to the page twice a second. It never sends a CAN frame,
// never reads parameters and never acts as BESST: there is no send path in
// this file at all (GSUsb.writeCANFrame is never called), and start aborts
// unless the adapter confirms the listen-only feature bit.
//
// Deliberately NOT reused from the full WebUSB UI (ui/webusb/):
//   - server.js / CanBusService: Bafang parsing, multi-frame reassembly,
//     RequestManager and ACK replies on the receive path, plus per-frame
//     console logging in _handleFrameReceived/_parseAndEmitCompletedFrame.
//   - traceCanTraffic(): duplicates every frame into a second log array.
//   - console mirroring/capture into log files: replaced below by a
//     counting, rate-limited suppressor. Nothing per-frame reaches the
//     console, and nothing per-frame is posted to the page.
//
// GSUsb itself was audited for the receive path: onUSBPollData() does not
// log per frame (only on a processing exception), and canframe.js error
// decoding logs only when CAN_VERBOSE_ERRORS=1 (unset here). The console
// suppressor below is defence in depth for anything else. Real errors are
// counted and the latest one (truncated) rides along in the stats message.
'use strict';
/* global AndroidSnifferCore, NodeShim, importScripts, postMessage, onmessage, navigator, performance */

importScripts('../../ui/webusb/node-shim.js');
importScripts('capture-core.js');

const Core = AndroidSnifferCore;
const BITRATE = 250000;
const STATS_INTERVAL_MS = 500;
const USB_FILTERS = [
    { vendorId: 0x1D50, productId: 0x606F },
    { vendorId: 0x1209, productId: 0x606F },
    { vendorId: 0x1CD2, productId: 0x606F },
    { vendorId: 0x16D0, productId: 0x10B8 },
];
const isAdapter = (d) => USB_FILTERS.some((f) => f.vendorId === d.vendorId && f.productId === d.productId);

// --- console suppressor -----------------------------------------------------
// Swallows every console call (gsusb.js logs its start/stop sequence; the
// shim logs a reset() failure), counts them, and keeps only the latest
// warn/error text (reformatted at most once a second). The counts are
// merged into every stats snapshot so suppression is auditable, not silent.
const suppressed = { log: 0, info: 0, debug: 0, warn: 0, error: 0, errorLike: 0, lastError: "", lastErrorAtMs: 0 };
let lastConsoleFormatMs = 0;
function fmtArg(a) {
    if (typeof a === "string") return a;
    if (a instanceof Error) return `${a.name}: ${a.message}`;
    try { return JSON.stringify(a, (k, v) => (typeof v === "bigint" ? v.toString() : v)) || String(a); }
    catch (e) { return String(a); }
}
for (const level of ["log", "info", "debug", "warn", "error"]) {
    console[level] = (...args) => {
        suppressed[level]++;
        // Format at most once a second (never per frame). gsusb.js reports
        // some failures at log level ("Polling error", "Failed to process
        // usb data"), so promote error-looking text at any level to the
        // stats lastError; benign warns (e.g. the shim's reset() note) are
        // counted in consoleSuppressed but not mistaken for capture errors.
        const nowMs = performance.now();
        if (nowMs - lastConsoleFormatMs >= 1000) {
            const text = args.map(fmtArg).join(" ");
            const isError = level === "error" || /error|fail|stall|disconnect/i.test(text);
            if (isError || level === "warn") {
                lastConsoleFormatMs = nowMs;
                if (isError) {
                    if (level !== "error") suppressed.errorLike++;
                    suppressed.lastError = truncateText(text, 240);
                    suppressed.lastErrorAtMs = Date.now();
                }
            }
        }
    };
}
function truncateText(text, max) {
    text = String(text || "").replace(/\s+/g, " ").trim();
    return text.length > max ? text.slice(0, max - 1) + "…" : text;
}

// --- state ------------------------------------------------------------------
const core = new Core.CaptureCore({
    chunkFrames: 1000,
    chunkBytes: 64 * 1024,
    nowMs: () => Date.now(),
    hostUs: () => Math.round(performance.now() * 1000),
});
let state = "idle"; // idle | starting | capturing | stopping | stopped | error
let dev = null; // GSUsb instance (live mode only)
let GSUsb = null;
let statsTimer = null;
let simTimer = null;
let simTs32 = 0;
let simTorqueSeq = 0;
let fatalError = "";
let adapterInfo = "";
let lastIngestErrorAtMs = 0;

function isCapturing() { return state === "capturing"; }

function snapshot() {
    const s = core.getStats();
    s.errorCount += suppressed.error + suppressed.errorLike;
    s.consoleSuppressed = {
        log: suppressed.log, info: suppressed.info, debug: suppressed.debug,
        warn: suppressed.warn, error: suppressed.error, errorLike: suppressed.errorLike,
    };
    if (suppressed.lastError && suppressed.lastErrorAtMs >= (s.lastErrorAtMs || 0)) {
        s.lastError = suppressed.lastError;
        s.lastErrorAtMs = suppressed.lastErrorAtMs;
    }
    s.state = state;
    s.capturing = isCapturing();
    s.fatalError = fatalError;
    s.adapterInfo = adapterInfo || s.adapterInfo;
    return s;
}
function postStats() { postMessage({ type: "stats", stats: snapshot() }); }

function startStatsTimer() {
    stopStatsTimer();
    statsTimer = setInterval(postStats, STATS_INTERVAL_MS);
}
function stopStatsTimer() {
    if (statsTimer) { clearInterval(statsTimer); statsTimer = null; }
}

// --- devices ------------------------------------------------------------------
async function refreshDevices() {
    if (!navigator.usb) return;
    try {
        const list = (await navigator.usb.getDevices()).filter(isAdapter);
        NodeShim.setDevices(list);
        postMessage({
            type: "devices",
            count: list.length,
            devices: list.map((d) => ({
                productName: d.productName || "?", manufacturerName: d.manufacturerName || "?",
                serialNumber: d.serialNumber || "?",
                vendorId: d.vendorId, productId: d.productId,
            })),
        });
    } catch (e) { /* getDevices unavailable here; start() will surface a real error */ }
}

async function handleDisconnect() {
    if (!isCapturing() && state !== "starting") return;
    fatalError = "Adapter disconnected during capture. Buffered frames are retained - they can still be downloaded.";
    core.noteError(fatalError);
    state = "error";
    stopSim();
    stopStatsTimer();
    const d = dev;
    dev = null;
    postStats(); // page shows ERROR + Download immediately, before any slow stop
    if (d) {
        try { d.removeAllListeners(); } catch (e) { /* already gone */ }
        Promise.race([d.stop(), new Promise((r) => setTimeout(r, 1500))])
            .catch(() => {})
            .then(() => postStats());
    }
}

// --- live capture -------------------------------------------------------------
async function loadModules() {
    if (GSUsb) return;
    await NodeShim.preload("../../", ["gsusb.js", "canframe.js"]);
    GSUsb = NodeShim.require("./gsusb").GSUsb;
}

async function startLive() {
    state = "starting";
    fatalError = "";
    core.reset({
        source: "live", bitrate: BITRATE,
        listenOnlyRequested: true, listenOnlyConfirmed: null,
        adapterTimestamp: false, adapterInfo,
    });
    postStats();
    await loadModules();
    dev = new GSUsb();
    const listenOnly = GSUsb.GS_DEVICE_FLAGS.listenOnly;
    const hwTimestamp = GSUsb.GS_DEVICE_FLAGS.hwTimeStamp;
    const result = await dev.start(BITRATE, listenOnly | hwTimestamp);
    if (!result || !result.ok)
        throw new Error((result && result.msg) || "Failed to start adapter");

    const caps = dev.capabilities || {};
    const flags = dev.device_flags || 0;
    const listenOnlyConfirmed = (flags & listenOnly) === listenOnly;
    const hwTs = dev.frameLength === 24 && (flags & hwTimestamp) === hwTimestamp;
    adapterInfo = `${dev.gs_usb && dev.gs_usb.productName ? dev.gs_usb.productName : "CANable"}`
        + ` (clock ${caps.fclk_can ? caps.fclk_can / 1e6 + " MHz" : "?"}, features 0x${(caps.features || 0).toString(16)}, frame ${dev.frameLength} B)`;
    core.setMetadata({ adapterTimestamp: hwTs, listenOnlyConfirmed, adapterInfo });

    if (!listenOnlyConfirmed) {
        // Non-negotiable: without listen-only the adapter acknowledges frames
        // on the bus. Abort instead of capturing.
        const msg = "Adapter does not support listen-only mode - it would acknowledge (ACK) frames on the bus. Capture not started.";
        try { await dev.stop(); } catch (e) { /* surface the listen-only error, not this */ }
        dev = null;
        throw new Error(msg);
    }

    const adapterTimestamp = hwTs;
    dev.on("frame", (f) => {
        try { core.ingest(f, { adapterTimestamp }); }
        catch (e) {
            const now = Date.now();
            if (now - lastIngestErrorAtMs >= 1000) {
                lastIngestErrorAtMs = now;
                core.noteError(`ingest: ${(e && e.message) || e}`);
            }
            core.malformedCount++;
        }
    });
    // CAN error reports are counted, never written as frames (their IDs are
    // controller status words, not bus packets the visualizer can parse).
    dev.on("canerror", (f) => core.noteCanError(`CAN error frame ${f ? Core.formatCanId(f.can_id) : "?"} dlc ${f ? f.can_dlc : "?"}`));
    // Echo frames are host TX confirmations. We never transmit, so any echo
    // is counted for visibility and otherwise ignored.
    dev.on("echo", () => core.noteEcho());
    dev.on("error", (e) => core.noteError(`GSUsb error: ${(e && e.message) || e}`));

    await dev.startPolling();
    core.beginTiming();
    state = "capturing";
    startStatsTimer();
    postStats();
}

async function stopLive() {
    const d = dev;
    dev = null;
    if (d) {
        try { d.removeAllListeners(); } catch (e) { /* ignore */ }
        try { await Promise.race([d.stop(), new Promise((r) => setTimeout(r, 2000))]); }
        catch (e) { core.noteError(`stop: ${(e && e.message) || e}`); }
    }
}

// --- simulation (cannot transmit: no USB object is ever created) -------------
const SIM_IDS = [
    { id: 0x81F83100, dlc: 8 },
    { id: 0x82F83200, dlc: 8 },
    { id: 0x82F83201, dlc: 8 },
    { id: 0x84F83401, dlc: 5 },
    { id: 0x83F86300, dlc: 4 },
];
function startSim() {
    state = "starting";
    fatalError = "";
    core.reset({
        source: "simulation", bitrate: BITRATE,
        listenOnlyRequested: false, listenOnlyConfirmed: null,
        adapterTimestamp: true, adapterInfo: "SIMULATION - no adapter, nothing is transmitted",
    });
    // Start near the 2^32 wrap so the page/file visibly exercise unwrapping.
    simTs32 = 0xFFFF0000;
    simTorqueSeq = 0;
    let step = 0;
    simTimer = setInterval(() => {
        // 2 frames per 10 ms tick ≈ 200 fps nominal.
        for (let k = 0; k < 2; k++) {
            const spec = SIM_IDS[step % SIM_IDS.length];
            const data = new DataView(new ArrayBuffer(8));
            if (spec.id === 0x81F83100) {
                data.setUint8(0, 0xEE); data.setUint8(1, 0x02); data.setUint8(2, 0x5A);
                data.setUint8(3, simTorqueSeq & 0xff);
                simTorqueSeq++;
            } else {
                for (let i = 0; i < spec.dlc; i++) data.setUint8(i, (step + i) & 0xff);
            }
            core.ingest(
                { can_id: spec.id, can_dlc: spec.dlc, data, timestamp_us: simTs32 >>> 0 },
                { adapterTimestamp: true });
            simTs32 = (simTs32 + 5000) >>> 0; // 5 ms per frame at 200 fps
            step++;
        }
    }, 10);
    state = "capturing";
    startStatsTimer();
    postStats();
}
function stopSim() {
    if (simTimer) { clearInterval(simTimer); simTimer = null; }
}

// --- start / stop / download --------------------------------------------------
async function startCapture(sim) {
    if (isCapturing() || state === "starting" || state === "stopping") { postStats(); return; }
    try {
        if (sim) startSim();
        else await startLive();
    } catch (e) {
        state = "error";
        fatalError = truncateText((e && e.message) || e, 300);
        core.noteError(fatalError);
        stopSim();
        stopStatsTimer();
        postStats();
    }
}

async function stopCapture() {
    if (!isCapturing()) { postStats(); return; }
    state = "stopping";
    stopSim();
    await stopLive();
    core.finalize();
    state = "stopped";
    stopStatsTimer();
    postStats();
}

async function prepareDownload() {
    if (isCapturing()) await stopCapture();
    const stats = core.finalize();
    const text = core.buildLogText();
    const filename = Core.makeFilename(stats.startedAtWallMs, stats.frameCount);
    postMessage({ type: "log", text, filename, frameCount: stats.frameCount });
    postStats();
}

function discardCapture() {
    stopSim();
    state = "idle";
    fatalError = "";
    core.reset({ source: "live", bitrate: BITRATE, listenOnlyRequested: true, adapterTimestamp: false });
    stopStatsTimer();
    postStats();
}

// --- messages -----------------------------------------------------------------
onmessage = async (e) => {
    const m = e.data || {};
    switch (m.type) {
    case "refresh": refreshDevices(); break;
    case "start":
        // The chooser grant lives on the page; make sure this worker's
        // getDevices() view is fresh before GSUsb looks for the adapter.
        if (!m.sim) await refreshDevices();
        startCapture(!!m.sim);
        break;
    case "stop": stopCapture(); break;
    case "prepareDownload": prepareDownload(); break;
    case "discard": discardCapture(); break;
    case "ping": postStats(); break;
    }
};

if (navigator.usb) {
    navigator.usb.addEventListener("connect", refreshDevices);
    navigator.usb.addEventListener("disconnect", handleDisconnect);
}
refreshDevices();
postMessage({ type: "ready" });
postStats();
