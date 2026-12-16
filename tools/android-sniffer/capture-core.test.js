// Unit tests for capture-core.js. Run:
//   node --test tools/android-sniffer/capture-core.test.js
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const C = require("./capture-core.js");

function dv(bytes) {
    const d = new DataView(new ArrayBuffer(8));
    bytes.forEach((b, i) => d.setUint8(i, b));
    return d;
}
function frame(can_id, dataBytes, dlc, timestamp_us) {
    return { can_id, can_dlc: dlc === undefined ? dataBytes.length : dlc, data: dv(dataBytes), timestamp_us };
}
function idLineCount(text) {
    return text.split("\n").filter((l) => l.includes("\tID:")).length;
}

test("identifier formatting matches formatRawCanFrameData (8 digits, EFF bit kept)", () => {
    assert.equal(C.formatCanId(0x81F83100), "81F83100");
    assert.equal(C.formatCanId(0x80000000 | 0x01F83100), "81F83100");
    assert.equal(C.formatCanId(0x00000123), "00000123");
    assert.equal(C.formatCanId(0x00000000), "00000000");
    assert.equal(C.formatCanId(0xFFFFFFFF), "FFFFFFFF");
    // Through the core, including the 0x80000000 bit:
    const core = new C.CaptureCore({ adapterTimestamp: true });
    const line = core.ingest(frame(0x80000000 | 0x1F83100, [0xEE, 0x02, 0x00, 0xA9], 4, 1000),
        { wallMs: new Date(2026, 0, 2, 9, 5, 3).getTime() });
    assert.match(line, /\tID:81F83100\tDLC:4\tData:EE 02 00 A9$/);
    assert.match(line, /^\[09:05:03\]\t\[INFO\]\t1000\t/);
});

test("DLC 0 produces an empty Data field and still counts as a frame", () => {
    const core = new C.CaptureCore({ adapterTimestamp: true });
    const line = core.ingest(frame(0x82F83200, [], 0, 42), { wallMs: 1000 });
    assert.match(line, /\tDLC:0\tData:$/);
    assert.equal(core.frameCount, 1);
    assert.equal(core.malformedCount, 0);
});

test("DLC beyond available bytes is clamped and counted malformed, line still emitted", () => {
    const core = new C.CaptureCore({ adapterTimestamp: true });
    // A genuinely truncated payload (real CanFrame views are always 8 B, so
    // in practice this case is dlc > 8; both are exercised here).
    const short = { can_id: 0x82F83200, can_dlc: 5, data: new DataView(new Uint8Array([0xAA, 0xBB]).buffer), timestamp_us: 7 };
    const line = core.ingest(short, { wallMs: 1000 });
    assert.match(line, /\tDLC:5\tData:AA BB$/);
    assert.equal(core.frameCount, 1);
    assert.equal(core.malformedCount, 1);
    // DLC > 8 likewise:
    const line2 = core.ingest(frame(0x82F83200, [1, 2, 3, 4, 5, 6, 7, 8], 15, 8), { wallMs: 1000 });
    assert.match(line2, /\tDLC:15\tData:01 02 03 04 05 06 07 08$/);
    assert.equal(core.malformedCount, 2);
    assert.equal(core.frameCount, 2);
});

test("unreadable / invalid frames count malformed and produce no line", () => {
    const core = new C.CaptureCore({ adapterTimestamp: true });
    assert.equal(core.ingest(null), null);
    assert.equal(core.ingest({ can_id: "x", can_dlc: 1, data: dv([1]) }), null);
    assert.equal(core.ingest({ can_id: 0x123, can_dlc: -1, data: dv([1]) }), null);
    assert.equal(core.ingest({ can_id: 0x123, can_dlc: 2, data: null }), null); // dlc>avail line? data null -> Data: empty
    assert.equal(core.frameCount, 0);
    assert.ok(core.malformedCount >= 3);
});

test("timestamp unwrap across the 2^32 boundary (unit)", () => {
    const u = new C.TimestampUnwrapper();
    assert.equal(u.next(0xFFFFFFF0, 0), 4294967280);
    assert.equal(u.next(16, 0), 4294967312); // 0xFFFFFFF0 + 32us, wrapped once
    assert.equal(u.next(32, 0), 4294967328);
    assert.equal(u.next(0x00010000, 0), 4294967296 + 65536);
});

test("timestamp unwrap through the core, monotonic in the file", () => {
    const core = new C.CaptureCore({ adapterTimestamp: true });
    const a = core.ingest(frame(0x81F83100, [1], 1, 0xFFFFFFF0), { wallMs: 0 });
    const b = core.ingest(frame(0x81F83100, [2], 1, 16), { wallMs: 0 });
    const mono = (l) => Number(l.split("\t")[2]);
    assert.equal(mono(a), 4294967280);
    assert.equal(mono(b), 4294967312);
    assert.ok(mono(b) > mono(a));
});

test("host fallback when the adapter timestamp is absent stays monotonic", () => {
    const core = new C.CaptureCore({ adapterTimestamp: false, hostUs: () => 0 });
    const a = core.ingest(frame(0x81F83100, [1], 1, 1875781936645), { hostUs: 5000000, wallMs: 0 });
    const b = core.ingest(frame(0x81F83100, [2], 1, 1875781936646), { hostUs: 5010000, wallMs: 0 });
    assert.equal(a.split("\t")[2], "5000000");
    assert.equal(b.split("\t")[2], "5010000");
});

test("identical repeated frames produce identical repeated lines (no compression)", () => {
    const core = new C.CaptureCore({ adapterTimestamp: true });
    const opts = { wallMs: new Date(2026, 5, 1, 12, 0, 0).getTime() };
    const lines = [];
    for (let i = 0; i < 5; i++)
        lines.push(core.ingest(frame(0x81F83100, [0xEE, 0x02, 0x00, 0xA9], 4, 123456), opts));
    assert.equal(new Set(lines).size, 1);
    assert.equal(core.frameCount, 5);
    core.finalize();
    const text = core.buildLogText();
    assert.equal(idLineCount(text), 5);
    assert.equal(text.split("\n").filter((l) => l === lines[0]).length, 5);
    assert.ok(!text.includes("Repeated"));
});

test("chunk flushing: flushed + buffered lines always equal the frame counter", () => {
    const core = new C.CaptureCore({ adapterTimestamp: true, chunkFrames: 3, chunkBytes: 1 << 30 });
    for (let i = 0; i < 10; i++)
        core.ingest(frame(0x81F83100, [i], 1, 1000 + i * 100), { wallMs: 0 });
    assert.equal(core.chunks.length, 3); // 9 flushed, 1 buffered
    let s = core.getStats(0);
    assert.equal(s.flushedLines, 10);
    assert.equal(s.bufferedFrames, 10);
    core.finalize();
    assert.equal(idLineCount(core.buildLogText()), 10);
    // Byte-based chunking also flushes:
    const core2 = new C.CaptureCore({ adapterTimestamp: true, chunkFrames: 100000, chunkBytes: 120 });
    for (let i = 0; i < 10; i++)
        core2.ingest(frame(0x81F83100, [i, i, i, i, i, i, i, i], 8, 1000 + i), { wallMs: 0 });
    core2.finalize();
    assert.ok(core2.chunks.length > 1);
    assert.equal(idLineCount(core2.buildLogText()), 10);
});

test("fps and stale/age calculations", () => {
    assert.equal(C.fpsBetween(0, 0, 50, 1000), 50);
    assert.equal(C.fpsBetween(50, 1000, 50, 1000), 0);
    assert.equal(C.fpsBetween(50, 1000, 40, 2000), 0); // never negative

    let now = 0;
    const core = new C.CaptureCore({
        adapterTimestamp: false, nowMs: () => now, hostUs: () => now * 1000, wallMs: () => now,
    });
    core.ingest(frame(0x81F83100, [1], 1, 0), { hostUs: 0, wallMs: 0 });
    let s = core.getStats(0); // first sample anchors the fps window
    assert.equal(s.currentFps, 0);
    now = 1000;
    for (let i = 0; i < 49; i++) core.ingest(frame(0x81F83100, [1], 1, i), { hostUs: i * 1000, wallMs: now });
    s = core.getStats(1000);
    assert.equal(s.frameCount, 50);
    assert.equal(s.currentFps, 49); // window opened at the first stats call, which already had 1 frame
    assert.equal(s.avgFps, 50); // 50 frames in 1.0 s elapsed
    assert.equal(s.lastFrameAgeSec, 0);
    s = core.getStats(4500);
    assert.equal(C.classifyStatus({ capturing: true, frameCount: s.frameCount, lastFrameAgeSec: s.lastFrameAgeSec }), "NO FRAMES");
    assert.equal(C.classifyStatus({ capturing: true, frameCount: 1, lastFrameAgeSec: 2.9 }), "RECEIVING");
    assert.equal(C.classifyStatus({ capturing: true, frameCount: 1, lastFrameAgeSec: 3.1 }), "NO FRAMES");
    assert.equal(C.classifyStatus({ capturing: true, frameCount: 0, lastFrameAgeSec: null }), "NO FRAMES");
    assert.equal(C.classifyStatus({ capturing: true, stale: true, frameCount: 9, lastFrameAgeSec: 0 }), "STALE");
    assert.equal(C.classifyStatus({ capturing: false, error: true }), "ERROR");
    assert.equal(C.classifyStatus({}), "READY");
    assert.equal(C.classifyStatus({ capturing: true, frameCount: 3, lastFrameAgeSec: 0.5 }), "RECEIVING");
});

test("torque-sensor counter gaps are counted (diagnostic)", () => {
    const core = new C.CaptureCore({ adapterTimestamp: true });
    const seq = (n, ts) => core.ingest(frame(0x81F83100, [0xEE, 0x02, 0, n], 4, ts), { wallMs: 0 });
    seq(7, 100); seq(8, 200); seq(10, 300); // one gap, one missing frame
    seq(10, 400); // duplicate counter: gap event, nothing missing
    seq(11, 500);
    // Other IDs never affect the counter:
    core.ingest(frame(0x82F83200, [1, 2, 3, 99], 4, 600), { wallMs: 0 });
    assert.equal(core.torqueFrames, 5);
    assert.equal(core.torqueSeqGaps, 2);
    assert.equal(core.torqueMissingFrames, 1);
});

test("header/footer metadata carries no identifier lines", () => {
    const core = new C.CaptureCore({ adapterTimestamp: true });
    core.setMetadata({ adapterInfo: "CANable (clock 48 MHz)", listenOnlyConfirmed: false });
    core.ingest(frame(0x81F83100, [1, 2], 2, 5), { wallMs: 0 });
    const text = core.buildLogText({ endWallMs: 60000 });
    assert.equal(idLineCount(text), 1);
    assert.match(text, /^# android-sniffer capture/m);
    assert.match(text, /listen_only_confirmed: NO/);
    assert.match(text, /# frames: 1\n/);
    assert.match(text, /# malformed_frames: 0\n/);
});

test("filename includes date/time and frame count", () => {
    const ms = new Date(2026, 11, 16, 8, 3, 9).getTime();
    assert.equal(C.makeFilename(ms, 123456), "android-sniff-2026-12-16-080309-n123456.log");
});

test("wall-clock bracket is cached per second (format check)", () => {
    const t0 = new Date(2026, 0, 2, 9, 5, 3).getTime();
    assert.equal(C.formatWallTime(t0), "09:05:03");
    assert.equal(C.formatWallTime(t0 + 59999).slice(0, 4), "09:0"); // still minute 05
    assert.equal(C.formatDuration(3661), "1:01:01");
    assert.equal(C.formatDuration(61), "1:01");
});

test("error counting keeps only the latest (truncated) error text", () => {
    const core = new C.CaptureCore({ nowMs: () => 5000 });
    core.noteCanError("CAN error frame 20000004 dlc 8");
    core.noteError("USB stall " + "x".repeat(500));
    const s = core.getStats(5000);
    assert.equal(s.canErrorCount, 1);
    assert.equal(s.errorCount, 1);
    assert.ok(s.lastError.length <= 240);
    assert.equal(s.lastErrorAtMs, 5000);
});
