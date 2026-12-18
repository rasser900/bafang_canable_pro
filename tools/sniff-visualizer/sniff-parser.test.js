// Tests for sniff-parser.js. Run: node --test tools/sniff-visualizer/sniff-parser.test.js
// Synthetic frames use IDs built as in bafang-parser.js generateCanFrameId:
// byte1 = (target << 3) | op. Broadcast target = 0x1f -> 0xF8|op.
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const P = require("./sniff-parser.js");

const T0 = 1875781936645; // same epoch-like base as logs/sniff
function line(tUs, idHex, dataHex, repeat) {
    const data = dataHex ? `\tData:${dataHex}` : `\tData:`;
    const rep = repeat ? `\t(Repeated ${repeat} times)` : "";
    return `[9:16:36 PM]\t[INFO]\t${tUs}\tID:${idHex}\tDLC:${dataHex ? dataHex.split(" ").length : 0}${data}${rep}`;
}
const at = (s) => T0 + Math.round(s * 1e6);

test("parses sniffer lines, repeat counts, and sorts out-of-order lines", () => {
    const text = [
        "Listeaning for frames...",
        line(at(2), "83106300", "05 00 01 01", 27),
        line(at(0), "81F83100", "EE 02 00 A9"),
        line(at(1), "81F83100", "EE 02 00 AA"),
        "garbage line",
    ].join("\n");
    const { frames, stats } = P.parseSniffLog(text);
    assert.equal(frames.length, 3);
    assert.equal(stats.unparsedLines, 2); // header + garbage
    assert.equal(stats.outOfOrderLines, 1);
    assert.equal(stats.expandedFrames, 29);
    assert.deepEqual(frames.map((f) => f.t), [0, 1, 2]);
    const disp = frames.find((f) => f.idHex === "83106300");
    assert.equal(disp.repeat, 27);
    assert.deepEqual([disp.source, disp.target, disp.cmd, disp.sub], [3, 2, 0x63, 0x00]);
});

test("decodes torque sensor, controller realtime 0/1, and battery state", () => {
    const text = [
        // Sensor itself: torque LE16 = 0x02EE = 750 mV, cadence 90, seq 7
        line(at(0), "81F83100", "EE 02 5A 07"),
        // Controller realtime0 broadcast: SOC 80, trip 12.34 km, cadence 90,
        // torque 800 (0x0320), remaining 45.67 km
        line(at(0.1), "82F83200", "50 D2 04 5A 20 03 D7 11"),
        // Controller realtime1: speed 25.00, current 10.00, voltage 48.00,
        // controller temp 65-40=25 C, motor temp 85-40=45 C
        line(at(0.2), "82F83201", "C4 09 E8 03 C0 12 41 55"),
        // Same, but motor temp invalid (0xFF)
        line(at(0.3), "82F83201", "C4 09 E8 03 C0 12 41 FF"),
        // Battery state: current -5.00 A (s16), voltage 48.00, temp 60-40=20
        line(at(0.4), "84F83401", "0C FE C0 12 3C"),
    ].join("\n");
    const ds = P.analyze(text);
    assert.deepEqual(ds.series.torque_sensor_mv.points, [{ t: 0, v: 750 }]);
    assert.deepEqual(ds.series.cadence_sensor_rpm.points, [{ t: 0, v: 90 }]);
    assert.deepEqual(ds.series.torque_controller_mv.points, [{ t: 0.1, v: 800 }]);
    assert.deepEqual(ds.series.cadence_controller_rpm.points, [{ t: 0.1, v: 90 }]);
    assert.equal(ds.series.soc_pct.points[0].v, 80);
    assert.equal(ds.series.single_trip_km.points[0].v, 12.34);
    assert.equal(ds.series.remaining_distance_km.points[0].v, 45.67);
    assert.equal(ds.series.speed_kmh.points[0].v, 25);
    assert.equal(ds.series.current_controller_a.points[0].v, 10);
    assert.equal(ds.series.voltage_controller_v.points[0].v, 48);
    assert.equal(ds.series.power_controller_w.points[0].v, 480);
    assert.equal(ds.series.temp_controller_c.points[0].v, 25);
    assert.equal(ds.series.temp_motor_c.points[0].v, 45);
    assert.equal(ds.series.temp_motor_c.points.length, 1); // 0xFF frame skipped
    assert.equal(ds.series.current_battery_a.points[0].v, -5);
    assert.equal(ds.series.voltage_battery_v.points[0].v, 48);
    assert.equal(ds.series.temp_battery_c.points[0].v, 20);
    // Difference aligned within 250 ms: 800 - 750 = 50 at sensor t=0
    assert.deepEqual(ds.series.torque_diff_mv.points, [{ t: 0, v: 50 }]);
    // Invalid motor temp summarised as one event
    const inv = ds.events.find((e) => e.type === "invalid_temperature");
    assert.ok(inv && inv.title.includes("Motor temperature"));
});

test("decodes error codes (25, 08, multi-code) into events", () => {
    const text = [
        // Display reports "25" (target BESST=5, op NORMAL_ACK=2 -> byte1 0x2A)
        line(at(1), "832A6007", "32 35"),
        line(at(2), "832A6007", "32 35"),
        // Controller then reports "2508" and later clears to "00"
        line(at(3), "822A6007", "32 35 30 38"),
        line(at(4), "822A6007", "30 30"),
    ].join("\n");
    const ds = P.analyze(text);
    assert.equal(ds.flags.hasErrorCodes, true);
    assert.deepEqual(ds.errorReports.map((r) => r.codes), [[25], [25], [25, 8], []]);
    const e25 = ds.events.find((e) => e.type === "error_code" && e.code === 25);
    const e8 = ds.events.find((e) => e.type === "error_code" && e.code === 8);
    // Times are relative to the first frame in the log (at(1) == t 0).
    assert.ok(e25.tStart === 0 && e25.tEnd === 2, JSON.stringify(e25));
    assert.ok(e25.title.includes("Torque signal fault"));
    assert.ok(e8.tStart === 2 && e8.tEnd === 2, JSON.stringify(e8));
    assert.ok(e8.title.includes("Hall sensor error"));
});

test("reassembles a multi-frame error report", () => {
    const text = [
        // START: src2 -> BESST op4, cmd 60 sub 07, length LE16 = 4
        line(at(0), "822C6007", "04 00"),
        // MF chunk seq 0: "2508"
        line(at(0.1), "822D6000", "32 35 30 38"),
    ].join("\n");
    const ds = P.analyze(text);
    assert.equal(ds.stats.assembledMultiFrames, 1);
    assert.deepEqual(ds.errorReports.map((r) => r.codes), [[25, 8]]);
});

test("raw 30/00 byte, controller state event, and sensor counter gaps", () => {
    const text = [
        line(at(0), "81F83100", "EE 02 00 07"),
        line(at(0.01), "81F83100", "EE 02 00 0A"), // seq jumps 7 -> 10
        line(at(1), "82F83000", "24 00 00 00"),
        line(at(2), "82FF1200", "03"),
        line(at(3), "82FF1200", "00"),
    ].join("\n");
    const ds = P.analyze(text);
    assert.deepEqual(ds.series.temp_ctrl3000_raw.points, [{ t: 1, v: 0x24 }]);
    assert.equal(ds.sensorSeqGaps, 1);
    assert.ok(ds.events.some((e) => e.type === "sensor_seq_gap"));
    // State byte 3 is a known error code (Brake Fault): decoded as an error.
    const st = ds.events.find((e) => e.type === "error_code" && e.code === 3);
    assert.ok(st && st.tStart === 2 && st.tEnd === 2 && st.viaState === true, JSON.stringify(st));
    assert.ok(st.title.includes("Brake Fault"));
});

test("controller-state broadcast carries error codes (no 60/07 frames needed)", () => {
    const text = [
        "# android-sniffer capture (listen-only raw CAN log)",
        "# frames: 5",
        "# can_error_frames: 2",
        line(at(0), "82FF1200", "00"),
        line(at(1), "82FF1200", "08"), // Error 8 — Hall sensor error
        line(at(2), "82FF1200", "08"),
        line(at(3), "82FF1200", "00"),
        line(at(4), "82FF1200", "08"),
        line(at(5), "82FF1200", "14"), // 20: no description -> generic warning
        line(at(6), "82FF1200", "00"),
        "# end of capture",
    ].join("\n");
    const ds = P.analyze(text);
    assert.equal(ds.stats.unparsedLines, 0);
    assert.equal(ds.stats.meta.frames, "5");
    assert.equal(ds.stats.meta.can_error_frames, "2");
    assert.equal(ds.flags.hasErrorReports, false);
    assert.equal(ds.flags.hasStateErrors, true);
    assert.equal(ds.flags.hasErrorCodes, true);
    const errs8 = ds.events.filter((e) => e.type === "error_code" && e.code === 8);
    assert.equal(errs8.length, 2);
    assert.ok(errs8[0].tStart === 1 && errs8[0].tEnd === 2, JSON.stringify(errs8[0]));
    assert.ok(errs8[1].tStart === 4 && errs8[1].tEnd === 4, JSON.stringify(errs8[1]));
    assert.ok(errs8[0].title.includes("Hall sensor error"));
    const st20 = ds.events.find((e) => e.type === "controller_state");
    assert.ok(st20 && st20.title.includes("20") && st20.tStart === 5, JSON.stringify(st20));
});

test("actual unhealthy error-08 capture in logs/ (when present)", (t) => {
    const file = path.join(__dirname, "..", "..", "logs", "unhealthy_error08_recovers.txt");
    if (!fs.existsSync(file))
        return t.skip("logs/unhealthy_error08_recovers.txt not present");
    const ds = P.analyze(fs.readFileSync(file, "utf8"));
    assert.ok(ds.stats.parsedFrames > 100000, `parsed ${ds.stats.parsedFrames}`);
    assert.equal(ds.stats.unparsedLines, 0);
    assert.equal(ds.stats.meta.frames, "111505");
    assert.equal(ds.stats.meta.can_error_frames, "3");
    assert.equal(ds.sensorSeqGaps, 0);
    const errs8 = ds.events.filter((e) => e.type === "error_code" && e.code === 8);
    assert.equal(errs8.length, 3, JSON.stringify(errs8));
    for (const [got, want] of [[errs8[0].tStart, 137.80], [errs8[1].tStart, 208.80], [errs8[2].tStart, 213.01], [errs8[2].tEnd, 309.10]])
        assert.ok(Math.abs(got - want) < 0.05, `${got} != ${want}`);
    // During the long error-8 stretches the motor draws no current at all.
    for (const e of [errs8[0], errs8[2]]) {
        const cur = ds.series.current_controller_a.points.filter((p) => p.t >= e.tStart && p.t <= e.tEnd);
        assert.ok(cur.length > 100 && cur.every((p) => p.v === 0), `current during ${e.tStart}`);
    }
    // One-frame startup transient at state 20, kept as a generic warning.
    assert.ok(ds.events.some((e) => e.type === "controller_state" && e.title.includes("20")));
});

test("parses Android can-trace format, ignoring TX lines", () => {
    // Format from ui/webusb/server-worker.js traceCanTraffic():
    // "<elapsed_s> RX|TX <id, EFF flag masked> [<dlc>] <data>"
    const text = [
        "35.9792 RX 01F83100 [4] EE 02 5A 07", // sensor: 750 mV, cadence 90
        "35.9900 TX 51132000 [0]", // tool-sent request: parsed, not decoded
        "36.0100 RX 02F83200 [8] 50 D2 04 5A 20 03 D7 11", // controller: 800 mV
        "36.0200 RX 02F83201 [8] C4 09 E8 03 C0 12 41 55", // speed/temp frame
        "36.0300 RX 03216400 [0]",
    ].join("\n");
    const ds = P.analyze(text);
    assert.equal(ds.stats.parsedFrames, 5);
    assert.equal(ds.stats.traceFrames, 5);
    assert.equal(ds.stats.txFrames, 1);
    assert.ok(ds.flags.hasTorqueSensor && ds.flags.hasTorqueController, JSON.stringify(ds.flags));
    assert.equal(ds.series.torque_sensor_mv.points[0].v, 750);
    assert.equal(ds.series.torque_controller_mv.points[0].v, 800);
    assert.ok(Math.abs(ds.series.torque_controller_mv.points[0].t - 0.0308) < 1e-9);
    assert.deepEqual(ds.series.torque_diff_mv.points, [{ t: 0, v: 50 }]);
    assert.equal(ds.series.temp_controller_c.points[0].v, 25);
    // The TX request must not appear as a decoded series point anywhere.
    assert.equal(ds.series.speed_kmh.points.length, 1);
});

test("actual Android can-trace in logs/ (when present)", (t) => {
    const logsDir = path.join(__dirname, "..", "..", "logs");
    if (!fs.existsSync(logsDir))
        return t.skip("logs/ not present");
    const file = fs.readdirSync(logsDir).find((f) => f.startsWith("can-trace-"));
    if (!file)
        return t.skip("no can-trace-*.log in logs/ (git-ignored local example)");
    const ds = P.analyze(fs.readFileSync(path.join(logsDir, file), "utf8"));
    assert.ok(ds.stats.parsedFrames > 50000, `parsed ${ds.stats.parsedFrames}`);
    assert.ok(ds.stats.durationS > 495 && ds.stats.durationS < 510, `duration ${ds.stats.durationS}`);
    assert.equal(ds.stats.unparsedLines, 0);
    assert.equal(ds.sensorSeqGaps, 0);
    assert.ok(ds.flags.hasTorqueSensor && ds.flags.hasTorqueController && ds.flags.hasTemperatures);
    assert.ok(ds.series.torque_sensor_mv.stats.max > 1600);
    assert.ok(ds.series.torque_controller_mv.stats.max > 1600);
    assert.equal(ds.series.temp_controller_c.stats.min, 22);
    assert.equal(ds.series.temp_controller_c.stats.max, 24);
    assert.equal(ds.series.temp_motor_c.stats.max, 22);
    // 30/00 byte0 counts 2 -> 50 at ~10 s intervals: a tick counter, not °C.
    assert.equal(ds.series.temp_ctrl3000_raw.stats.first, 2);
    assert.equal(ds.series.temp_ctrl3000_raw.stats.last, 50);
});

test("example logs/sniff (when present)", (t) => {
    const file = path.join(__dirname, "..", "..", "logs", "sniff");
    if (!fs.existsSync(file))
        return t.skip("logs/sniff not present (git-ignored local example)");
    const ds = P.analyze(fs.readFileSync(file, "utf8"));

    // Torque sensor dominates: ~87 Hz broadcast, idle 750 mV, pedalling peaks,
    // and the stationary ~179/183 mV segment at cadence 0.
    const tq = ds.series.torque_sensor_mv.points;
    assert.ok(tq.length > 2500, `torque points ${tq.length}`);
    assert.equal(ds.series.torque_sensor_mv.stats.min, 175);
    assert.ok(ds.series.torque_sensor_mv.stats.max > 1000, `max ${ds.series.torque_sensor_mv.stats.max}`);
    assert.equal(ds.sensorSeqGaps, 0);
    assert.ok(tq.some((p) => p.v > 1000 && p.t > 20 && p.t < 22), "pedalling peak ~21 s");

    // Controller realtime / battery / error-code frames are filtered out of
    // this capture or absent — the visualizer must say so, not invent data.
    assert.equal(ds.flags.hasTorqueController, false);
    assert.equal(ds.flags.hasControllerRealtime1, false);
    assert.equal(ds.flags.hasBatteryState, false);
    assert.equal(ds.flags.hasErrorReports, false);

    // The one temperature-like broadcast present: 82F83000 raw 36 -> 37 -> 38.
    assert.deepEqual(ds.series.temp_ctrl3000_raw.points.map((p) => p.v), [36, 37, 38]);

    // Display realtime arrived repeat-collapsed; raw assist codes are 0 and 6.
    const codes = new Set(ds.series.assist_code_raw.points.map((p) => p.v));
    assert.deepEqual([...codes].sort(), [0, 6]);
    assert.equal(ds.flags.hasDisplayRealtime, true);

    assert.ok(ds.stats.durationS > 29 && ds.stats.durationS < 30, `duration ${ds.stats.durationS}`);
    assert.ok(ds.stats.outOfOrderLines >= 1, "shutdown repeat summaries are out of order");
});
