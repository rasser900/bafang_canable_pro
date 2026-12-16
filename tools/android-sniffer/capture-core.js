// capture-core.js — pure capture logic for the Android-first CAN sniffer.
//
// Shared by the dedicated worker (tools/android-sniffer/worker.js) and the
// Node tests. No DOM, no USB, no console output: nothing in here logs.
//
// One line per received frame, in the existing logs/sniff format so that
// tools/sniff-visualizer/sniff-parser.js can read it unchanged:
//   [HH:MM:SS]\t[INFO]\t<monotonic_us>\tID:<8 hex>\tDLC:<n>\tData:<hex bytes>
// Repeated identical frames produce repeated identical lines (no
// "Repeated N times" compression) and every received frame is one line:
// the frame counter and the ID-line count in the file always agree.
//
// Loadable three ways, mirroring sniff-parser.js: CommonJS (Node tests),
// a plain <script>/importScripts global (AndroidSnifferCore), and worker.
"use strict";

(function (global) {
    const HEX2 = [];
    for (let i = 0; i < 256; i++) HEX2.push(i.toString(16).toUpperCase().padStart(2, "0"));
    const U32 = 4294967296;
    const HALF32 = 2147483648;
    const TORQUE_SENSOR_ID = "81F83100"; // byte3 is a rolling counter (diagnostic only)

    function pad2(n) { return String(n).padStart(2, "0"); }

    // Same rendering as utils.formatRawCanFrameData: the full 32-bit can_id
    // (including the 0x80000000 extended-frame flag bit), upper case, 8 digits.
    function formatCanId(canId) {
        return (canId >>> 0).toString(16).toUpperCase().padStart(8, "0");
    }

    // Local HH:MM:SS for a wall-clock epoch-ms value. Called only when the
    // cached per-second string is stale, never per frame.
    function formatWallTime(wallMs) {
        const d = new Date(wallMs);
        return `${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}`;
    }

    function formatDuration(totalSec) {
        totalSec = Math.max(0, Math.floor(totalSec || 0));
        const h = Math.floor(totalSec / 3600), m = Math.floor((totalSec % 3600) / 60), s = totalSec % 60;
        return h ? `${h}:${pad2(m)}:${pad2(s)}` : `${m}:${pad2(s)}`;
    }

    function makeFilename(startMs, frameCount) {
        const d = new Date(startMs);
        const stamp = `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())}`
            + `-${pad2(d.getHours())}${pad2(d.getMinutes())}${pad2(d.getSeconds())}`;
        return `android-sniff-${stamp}-n${frameCount}.log`;
    }

    // Signed difference a-b in (-2^31, 2^31], correct across a 32-bit wrap.
    function signedDelta32(a, b) {
        let d = (a - b) % U32;
        if (d < 0) d += U32;
        if (d >= HALF32) d -= U32;
        return d;
    }

    // Unwraps a wrapping 32-bit adapter timestamp (microseconds) into a
    // monotonic value, and folds in host monotonic microseconds when the
    // adapter supplies no timestamp. The two sources are anchored to each
    // other the first time they take over from one another, and the result
    // never goes backwards (a backwards jump clamps to the previous value
    // until the source catches up, e.g. a mid-capture adapter reset).
    class TimestampUnwrapper {
        constructor() {
            this.lastMono = null;
            this.lastAdapterRaw = null;
            this.hostOffset = null;
        }
        next(rawAdapter32, hostUs) {
            let mono;
            if (rawAdapter32 !== null && rawAdapter32 !== undefined) {
                const raw = rawAdapter32 >>> 0;
                if (this.lastAdapterRaw === null) {
                    mono = this.lastMono === null
                        ? raw
                        : this.lastMono + signedDelta32(raw, this.lastMono % U32);
                } else {
                    mono = this.lastMono + signedDelta32(raw, this.lastAdapterRaw);
                }
                this.lastAdapterRaw = raw;
            } else {
                const host = (typeof hostUs === "number" && Number.isFinite(hostUs)) ? hostUs : 0;
                if (this.hostOffset === null)
                    this.hostOffset = this.lastMono === null ? 0 : this.lastMono - host;
                mono = host + this.hostOffset;
            }
            if (this.lastMono !== null && mono < this.lastMono) mono = this.lastMono;
            if (mono < 0) mono = 0;
            this.lastMono = mono;
            return Math.round(mono);
        }
    }

    function dataLength(data) {
        if (data === null || data === undefined) return 0;
        if (data instanceof DataView) return data.byteLength;
        if (ArrayBuffer.isView(data)) return data.length;
        if (data instanceof ArrayBuffer) return data.byteLength;
        if (Array.isArray(data)) return data.length;
        return 0;
    }

    // One frame's payload bytes as a "AA BB ..." string. Byte access works
    // for a CanFrame DataView, a Uint8Array/Buffer, an ArrayBuffer or a
    // plain array. Returns null for data that cannot be read at all.
    function formatDataBytes(data, count) {
        if (count <= 0) return { hex: "", byte3: undefined };
        if (data === null || data === undefined) return null;
        let get;
        if (data instanceof DataView)
            get = (i) => (i < data.byteLength ? data.getUint8(i) : undefined);
        else if (ArrayBuffer.isView(data))
            get = (i) => (i < data.length ? data[i] : undefined);
        else if (data instanceof ArrayBuffer) {
            const v = new Uint8Array(data);
            get = (i) => (i < v.length ? v[i] : undefined);
        } else if (Array.isArray(data))
            get = (i) => (i < data.length ? data[i] : undefined);
        else return null;
        let hex = "", byte3;
        for (let i = 0; i < count; i++) {
            const b = get(i);
            if (b === undefined || b === null || typeof b !== "number" || !Number.isFinite(b)) return null;
            if (i === 3) byte3 = b & 0xff;
            hex += (i ? " " : "") + HEX2[b & 0xff];
        }
        return { hex, byte3 };
    }

    function truncate(text, max = 240) {
        text = String(text === null || text === undefined ? "" : text).replace(/\s+/g, " ").trim();
        return text.length > max ? text.slice(0, max - 1) + "…" : text;
    }

    // frames between two stats samples -> frames/sec (0 for a zero window).
    function fpsBetween(prevFrames, prevMs, frames, nowMs) {
        const dt = (nowMs - prevMs) / 1000;
        return dt > 0 ? Math.max(0, (frames - prevFrames) / dt) : 0;
    }

    // Big-status classification. Pure so the page and the tests agree.
    // Priority: stale worker > error > no-frames (capturing) > receiving > ready.
    function classifyStatus({ capturing = false, error = false, stale = false, frameCount = 0, lastFrameAgeSec = null } = {}) {
        if (capturing && stale) return "STALE";
        if (error) return "ERROR";
        if (capturing) {
            if (!frameCount || lastFrameAgeSec === null || lastFrameAgeSec > 3) return "NO FRAMES";
            return "RECEIVING";
        }
        return "READY";
    }

    // The capture itself. Feed it raw frames (CanFrame-shaped objects);
    // formatted lines accumulate in chunks of chunkFrames lines or
    // chunkBytes bytes so the hot path never concatenates one giant string.
    class CaptureCore {
        constructor(opts = {}) {
            this.chunkFrames = opts.chunkFrames || 1000;
            this.chunkBytes = opts.chunkBytes || 64 * 1024;
            this._nowMs = opts.nowMs || (() => Date.now());
            this._hostUs = opts.hostUs || (() => Math.round((typeof performance !== "undefined" ? performance.now() : Date.now()) * 1000));
            this._wallMs = opts.wallMs || (() => Date.now());
            this.reset(opts);
        }

        reset(opts = {}) {
            this.adapterTimestamp = !!opts.adapterTimestamp;
            this.bitrate = opts.bitrate || 250000;
            this.listenOnlyRequested = !!opts.listenOnlyRequested;
            this.listenOnlyConfirmed = (opts.listenOnlyConfirmed === undefined ? null : opts.listenOnlyConfirmed);
            this.adapterInfo = opts.adapterInfo || "";
            this.source = opts.source || "live"; // 'live' | 'simulation'
            this.startedAtMs = this._nowMs();
            this.startedAtWallMs = opts.wallMs !== undefined ? opts.wallMs : this._wallMs();
            this.active = true;
            this.hasCapture = false;
            this.frameCount = 0;
            this.malformedCount = 0;
            this.canErrorCount = 0;
            this.errorCount = 0;
            this.echoCount = 0;
            this.lastError = "";
            this.lastErrorAtMs = 0;
            this.uniqueIds = new Map();
            this.chunks = [];
            this.currentLines = [];
            this.currentBytes = 0;
            this.flushedBytes = 0;
            this.flushedLines = 0;
            this.lastFrame = null;
            this.lastFrameAtMs = null;
            this.torqueFrames = 0;
            this.torqueSeqGaps = 0;
            this.torqueMissingFrames = 0;
            this._torqueLastSeq = null;
            this._unwrapper = new TimestampUnwrapper();
            this._wallSecond = -1;
            this._wallBracket = "[00:00:00]";
            this._fpsPrevFrames = 0;
            this._fpsPrevMs = null;
            return this;
        }

        // Re-anchor elapsed/fps timing at the moment reception actually
        // starts (after the adapter open sequence, which can take seconds).
        beginTiming() {
            this.startedAtMs = this._nowMs();
            this.startedAtWallMs = this._wallMs();
            this._fpsPrevMs = null;
            this._fpsPrevFrames = this.frameCount;
        }

        setMetadata(meta = {}) {
            if (meta.adapterTimestamp !== undefined) this.adapterTimestamp = !!meta.adapterTimestamp;
            if (meta.listenOnlyConfirmed !== undefined) this.listenOnlyConfirmed = meta.listenOnlyConfirmed;
            if (meta.adapterInfo !== undefined) this.adapterInfo = meta.adapterInfo;
            if (meta.bitrate !== undefined) this.bitrate = meta.bitrate;
        }

        noteError(message) {
            this.errorCount++;
            this.lastError = truncate(message);
            this.lastErrorAtMs = this._nowMs();
        }

        noteCanError(message) {
            this.canErrorCount++;
            this.lastError = truncate(message);
            this.lastErrorAtMs = this._nowMs();
        }

        noteEcho() { this.echoCount++; }

        flushChunk() {
            if (!this.currentLines.length) return;
            const chunk = this.currentLines.join("\n") + "\n";
            this.chunks.push(chunk);
            this.flushedBytes += chunk.length;
            this.flushedLines += this.currentLines.length;
            this.currentLines = [];
            this.currentBytes = 0;
        }

        finalize() {
            this.flushChunk();
            this.active = false;
            return this.getStats();
        }

        // Returns the formatted line, or null for a malformed frame that
        // produced no line (counted in malformedCount, never in frameCount,
        // so file line count == frame counter holds exactly).
        ingest(frame, opts = {}) {
            if (!this.active) return null;
            if (!frame || typeof frame.can_id !== "number" || !Number.isFinite(frame.can_id)
                    || typeof frame.can_dlc !== "number" || !Number.isFinite(frame.can_dlc) || frame.can_dlc < 0) {
                this.malformedCount++;
                return null;
            }
            const dlc = Math.floor(frame.can_dlc);
            if ((frame.data === null || frame.data === undefined) && dlc > 0) {
                this.malformedCount++; // payload claimed but absent: no line, like INVALID in formatRawCanFrameData
                return null;
            }
            const avail = dataLength(frame.data);
            const shown = Math.min(dlc, avail);
            if (dlc > avail || dlc > 8) this.malformedCount++; // line still emitted, clamped like formatRawCanFrameData
            const formatted = formatDataBytes(frame.data, shown);
            if (formatted === null) {
                this.malformedCount++;
                return null;
            }

            const useAdapter = opts.adapterTimestamp !== undefined
                ? !!opts.adapterTimestamp
                : (frame.hasAdapterTimestamp !== undefined ? !!frame.hasAdapterTimestamp : this.adapterTimestamp);
            const rawTs = (typeof frame.timestamp_us === "number" && Number.isFinite(frame.timestamp_us))
                ? frame.timestamp_us : null;
            const hostUs = opts.hostUs !== undefined ? opts.hostUs
                : (!useAdapter && rawTs !== null ? rawTs : this._hostUs());
            const monoUs = this._unwrapper.next(useAdapter ? rawTs : null, hostUs);

            const wallMs = opts.wallMs !== undefined ? opts.wallMs : this._wallMs();
            const wallSec = Math.floor(wallMs / 1000);
            if (wallSec !== this._wallSecond) {
                this._wallSecond = wallSec;
                this._wallBracket = `[${formatWallTime(wallMs)}]`;
            }

            const idHex = formatCanId(frame.can_id);
            const line = `${this._wallBracket}\t[INFO]\t${monoUs}\tID:${idHex}\tDLC:${dlc}\tData:${formatted.hex}`;
            this.currentLines.push(line);
            this.currentBytes += line.length + 1;
            this.hasCapture = true;
            this.frameCount++;

            this.uniqueIds.set(idHex, (this.uniqueIds.get(idHex) || 0) + 1);

            const nowMs = this._nowMs();
            this.lastFrameAtMs = nowMs;
            this.lastFrame = { idHex, dlc, dataHex: formatted.hex, monoUs };

            // Torque-sensor counter (81F83100 byte3): diagnostic only.
            if (idHex === TORQUE_SENSOR_ID && formatted.byte3 !== undefined) {
                this.torqueFrames++;
                if (this._torqueLastSeq !== null) {
                    const step = (formatted.byte3 - this._torqueLastSeq) & 0xff;
                    if (step !== 1) {
                        this.torqueSeqGaps++;
                        if (step > 1 && step < 128) this.torqueMissingFrames += step - 1;
                    }
                }
                this._torqueLastSeq = formatted.byte3;
            }

            if (this.currentLines.length >= this.chunkFrames || this.currentBytes >= this.chunkBytes)
                this.flushChunk();
            return line;
        }

        // Stats snapshot for the page. Called at most ~2x/sec by the worker;
        // it also serves as the current-fps sampling point.
        getStats(nowMs) {
            const now = nowMs !== undefined ? nowMs : this._nowMs();
            let currentFps = 0;
            if (this._fpsPrevMs === null) {
                this._fpsPrevMs = now;
                this._fpsPrevFrames = this.frameCount;
            } else {
                currentFps = fpsBetween(this._fpsPrevFrames, this._fpsPrevMs, this.frameCount, now);
                this._fpsPrevMs = now;
                this._fpsPrevFrames = this.frameCount;
            }
            const elapsedSec = Math.max(0, (now - this.startedAtMs) / 1000);
            const topIds = [...this.uniqueIds.entries()]
                .sort((a, b) => b[1] - a[1])
                .slice(0, 5)
                .map(([id, count]) => ({ id, count }));
            return {
                source: this.source,
                sim: this.source === "simulation",
                hasCapture: this.hasCapture,
                active: this.active,
                frameCount: this.frameCount,
                malformedCount: this.malformedCount,
                canErrorCount: this.canErrorCount,
                errorCount: this.errorCount,
                echoCount: this.echoCount,
                lastError: this.lastError,
                lastErrorAtMs: this.lastErrorAtMs,
                elapsedSec,
                currentFps,
                avgFps: elapsedSec > 0 ? this.frameCount / elapsedSec : 0,
                lastFrameAgeSec: this.lastFrameAtMs === null ? null : Math.max(0, (now - this.lastFrameAtMs) / 1000),
                lastFrame: this.lastFrame ? { ...this.lastFrame } : null,
                uniqueIdCount: this.uniqueIds.size,
                topIds,
                torqueFrames: this.torqueFrames,
                torqueSeqGaps: this.torqueSeqGaps,
                torqueMissingFrames: this.torqueMissingFrames,
                bufferedFrames: this.frameCount,
                bufferedBytes: this.flushedBytes + this.currentBytes,
                flushedLines: this.flushedLines + this.currentLines.length,
                startedAtWallMs: this.startedAtWallMs,
                bitrate: this.bitrate,
                listenOnlyConfirmed: this.listenOnlyConfirmed,
                adapterInfo: this.adapterInfo,
            };
        }

        // Whole log text: #-prefixed header/footer around one line per
        // frame. Header/footer deliberately contain no "ID:" token, so
        // counting lines containing a tab+identifier counts frames exactly.
        buildLogText(opts = {}) {
            this.flushChunk();
            const endMs = opts.endWallMs !== undefined ? opts.endWallMs : this._wallMs();
            const iso = (ms) => new Date(ms).toISOString();
            const lines = [
                "# android-sniffer capture (listen-only raw CAN log)",
                `# source: ${this.source}`,
                `# start_wall: ${iso(this.startedAtWallMs)}`,
                `# end_wall: ${iso(endMs)}`,
                `# bitrate: ${this.bitrate}`,
                `# listen_only_requested: ${this.listenOnlyRequested ? "yes" : "no"}`,
                `# listen_only_confirmed: ${this.listenOnlyConfirmed === null ? "unknown" : (this.listenOnlyConfirmed ? "yes" : "NO - adapter may acknowledge frames")}`,
            ];
            if (this.adapterInfo) lines.push(`# adapter: ${truncate(this.adapterInfo, 200)}`);
            lines.push("# format: [HH:MM:SS] [INFO] monotonic_us identifier dlc data (tab separated)");
            const header = lines.join("\n") + "\n";
            const footer = [
                "# end of capture",
                `# frames: ${this.frameCount}`,
                `# malformed_frames: ${this.malformedCount}`,
                `# can_error_frames: ${this.canErrorCount}`,
                `# usb_errors: ${this.errorCount}`,
                `# echo_frames: ${this.echoCount}`,
                `# torque_sensor_frames: ${this.torqueFrames}`,
                `# torque_seq_gap_events: ${this.torqueSeqGaps}`,
                `# torque_missing_frames_est: ${this.torqueMissingFrames}`,
                `# unique_identifiers: ${this.uniqueIds.size}`,
                "",
            ].join("\n");
            return header + this.chunks.join("") + footer;
        }
    }

    const api = {
        HEX2,
        TORQUE_SENSOR_ID,
        formatCanId,
        formatWallTime,
        formatDuration,
        makeFilename,
        signedDelta32,
        TimestampUnwrapper,
        formatDataBytes,
        fpsBetween,
        classifyStatus,
        CaptureCore,
    };
    if (typeof module !== "undefined" && module.exports)
        module.exports = api;
    global.AndroidSnifferCore = api;
})(typeof window !== "undefined" ? window : globalThis);
