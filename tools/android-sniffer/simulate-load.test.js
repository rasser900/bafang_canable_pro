// Simulated-load test for the capture core (no USB): 200 fps for a
// simulated 10 minutes = 120,000 frames through the exact ingest path the
// worker uses, asserting exact output counts and zero console calls.
// Run: node --test tools/android-sniffer/simulate-load.test.js
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const C = require("./capture-core.js");
const P = require("../sniff-visualizer/sniff-parser.js");

test("120k frames at 200fps simulated: exact counts, no console output", (t) => {
    const FRAMES = 120000; // 200 fps * 600 s
    const IDS = [
        { id: 0x81F83100, dlc: 4 }, // torque sensor, byte3 = counter
        { id: 0x82F83200, dlc: 8 },
        { id: 0x82F83201, dlc: 8 },
        { id: 0x84F83401, dlc: 5 },
        { id: 0x83F86300, dlc: 4 },
        { id: 0x82FF1200, dlc: 1 },
    ];
    const wall0 = new Date(2026, 11, 16, 8, 0, 0).getTime();
    let nowMs = wall0;
    const core = new C.CaptureCore({
        adapterTimestamp: true,
        chunkFrames: 1000,
        chunkBytes: 64 * 1024,
        nowMs: () => nowMs,
        wallMs: () => nowMs,
        hostUs: () => 0,
    });
    core.reset({ adapterTimestamp: true, source: "simulation", bitrate: 250000, wallMs: wall0 });
    nowMs = wall0;

    // Count every console call during the loop: the core must make none.
    let consoleCalls = 0;
    const saved = {};
    for (const lvl of ["log", "info", "warn", "error", "debug"]) {
        saved[lvl] = console[lvl];
        console[lvl] = () => { consoleCalls++; };
    }
    const heapBefore = process.memoryUsage().heapUsed;
    const t0 = process.hrtime.bigint();
    let ts32 = 0xFFFF0000; // crosses the 2^32 wrap ~6.5 s in, like a long-uptime adapter
    let torqueSeq = 0;
    try {
        for (let i = 0; i < FRAMES; i++) {
            const spec = IDS[i % IDS.length];
            const data = new DataView(new ArrayBuffer(8));
            if (spec.id === 0x81F83100) {
                data.setUint8(0, 0xEE); data.setUint8(1, 0x02); data.setUint8(2, 0x09);
                data.setUint8(3, torqueSeq & 0xff);
                torqueSeq++;
            } else {
                for (let b = 0; b < spec.dlc; b++) data.setUint8(b, (i + b) & 0xff);
            }
            nowMs = wall0 + i * 5; // 5 ms per frame = 200 fps simulated
            core.ingest(
                { can_id: spec.id, can_dlc: spec.dlc, data, timestamp_us: ts32 >>> 0 },
                { adapterTimestamp: true, wallMs: nowMs });
            ts32 = (ts32 + 5000) >>> 0;
        }
    } finally {
        for (const lvl of Object.keys(saved)) console[lvl] = saved[lvl];
    }
    const elapsedMs = Number(process.hrtime.bigint() - t0) / 1e6;
    const stats = core.finalize();
    const text = core.buildLogText({ endWallMs: wall0 + FRAMES * 5 });
    const heapAfter = process.memoryUsage().heapUsed;
    const rssMb = process.memoryUsage().rss / 1048576;
    t.diagnostic(`120000 frames ingested in ${elapsedMs.toFixed(0)} ms `
        + `(${(FRAMES / (elapsedMs / 1000)).toFixed(0)} fps core throughput, ${(elapsedMs / FRAMES * 1000).toFixed(1)} µs/frame); `
        + `heap delta ${((heapAfter - heapBefore) / 1048576).toFixed(1)} MiB, rss ${rssMb.toFixed(0)} MiB, log ${(text.length / 1048576).toFixed(1)} MiB`);

    assert.equal(consoleCalls, 0, "capture core made console calls during the hot loop");
    assert.equal(core.frameCount, FRAMES);
    assert.equal(core.malformedCount, 0);
    assert.equal(core.torqueSeqGaps, 0);
    assert.equal(stats.flushedLines, FRAMES);
    assert.equal(stats.uniqueIdCount, IDS.length);
    assert.equal(stats.lastFrameAgeSec, 0);

    const idLines = text.split("\n").filter((l) => l.includes("\tID:"));
    assert.equal(idLines.length, FRAMES, "file identifier-line count must equal the frame counter");

    // The existing visualizer parser must read it back exactly.
    const parsed = P.parseSniffLog(text);
    assert.equal(parsed.frames.length, FRAMES);
    assert.equal(parsed.stats.expandedFrames, FRAMES);
    assert.equal(parsed.stats.outOfOrderLines, 0);
    assert.equal(parsed.stats.unparsedLines, parsed.stats.totalLines - FRAMES, "only header/footer metadata is unparsed");
    assert.ok(Math.abs(parsed.stats.durationS - 599.995) < 0.01,
        `duration ${parsed.stats.durationS}s (last-first at 200fps over 120k frames)`);
    // First timestamps straddle the 2^32 adapter wrap and still sort ascending.
    assert.equal(parsed.frames[0].tsUs, 0xFFFF0000);
    assert.ok(parsed.frames.every((f, i, a) => i === 0 || f.tsUs >= a[i - 1].tsUs));
    assert.ok(parsed.frames[parsed.frames.length - 1].tsUs > 4294967296, "unwrapped past 2^32");
});
