// sniff-parser.js — parser/decoder for Bafang sniffer log files (logs/sniff).
//
// Works in Node (tests, CLI use) and in the browser (loaded as a plain
// <script>, exposes window.SniffParser). No dependencies.
//
// Log line formats (both auto-detected, may be mixed in one file):
// 1. Sniffer log (sniffer.js / sniffer-cli.js, incl. the Android session logs
//    downloaded from the full UI's Logs panel as logs/log-*.log):
//      [9:16:36 PM]\t[INFO]\t1875781936645\tID:81F83100\tDLC:4\tData:EE 02 00 A9
//      ... optionally followed by "\t(Repeated 27 times)" / "(Repeated 100 times - same data)"
// 2. Android can-trace log (ui/webusb/server-worker.js traceCanTraffic(),
//    downloaded as logs/can-trace-*.log):
//      35.9792 RX 01F83100 [4] EE 02 00 34
//    Elapsed-seconds float since trace start, RX/TX direction, ID with the
//    extended-frame flag masked off (01F83100 vs 81F83100 — the low bits the
//    Bafang decoding uses are identical). TX lines are frames this tool sent;
//    they are parsed (and counted) but excluded from decoding in analyze().
//
// Repeat semantics (sniffer.js frameAccumulator): identical consecutive
// frames are suppressed. The logged line carries the timestamp of the LAST
// frame of the run and the run length. Repeat-summary lines flushed at
// shutdown appear at the end of the file with old timestamps, so lines are
// NOT guaranteed chronological — parseSniffLog() sorts by timestamp.
// A repeated run therefore becomes one point at its end timestamp; the run
// length is kept (repeat / expanded counts) but the exact start is unknown.
//
// Decoding follows bafang-parser.js / canbus.js:
//   CAN ID bytes: [src|0x80, (target<<3)|op, cmd, sub]
//   devices: 1 torque sensor, 2 drive unit (controller), 3 display,
//            4 battery, 5 BESST (tool), 0x1f broadcast
"use strict";

(function (global) {
    const DEVICE_NAMES = {
        1: "torque sensor",
        2: "controller (drive unit)",
        3: "display",
        4: "battery",
        5: "BESST tool",
        0x1f: "broadcast",
    };

    // Copied from ui/js/shared.js errorDescriptions — keep in sync.
    const ERROR_DESCRIPTIONS = {
        "1": "Throttle fault",
        "2": "Brake sensor malfunction",
        "3": "Brake Fault",
        "4": "Throttle not in correct position",
        "7": "Over voltage protection",
        "8": "Hall sensor error",
        "9": "Motor phase winding fault",
        "10": "Motor overtemperature",
        "11": "Motor temperature sensor fault",
        "12": "Motor overcurrent",
        "13": "Battery temperature sensor fault",
        "14": "Controller overtemperature",
        "15": "Controller temperature sensor fault",
        "21": "Speed sensor error",
        "25": "Torque signal fault",
        "26": "Torque sensor speed signal fault",
        "27": "Controller overcurrent",
        "30": "Communication failed",
        "33": "Brake detection circuit fault",
        "35": "15V detection circuit error",
        "36": "Keypad detection circuit error",
        "37": "WDT circuit fault Controller",
        "41": "Total voltage from the battery is too high.",
        "42": "Total voltage from the battery is too low.",
        "43": "Total power from the battery cells is too high.",
        "45": "Temperature from the battery is too high.",
        "46": "The temperature of the battery is too low.",
        "47": "SOC of the battery is too high.",
        "48": "SOC of the battery is too low.",
        "61": "Switching detection defect.",
        "62": "Electronic derailleur cannot release.",
        "71": "Electronic lock is jammed.",
        "81": "Bluetooth module has an error.",
    };

    // Copied from ui/js/shared.js assistLevelMap — keep in sync. Note the
    // example sniff's display sends code 6 while pedalling, which this map
    // calls "walk"; the visualizer therefore charts the RAW code and only
    // shows the decoded label in tooltips/readout.
    const ASSIST_LEVEL_MAP = {
        3: { 0: 0, 12: 1, 2: 2, 3: 3, 6: "walk" },
        5: { 0: 0, 11: 1, 13: 2, 21: 3, 23: 4, 3: 5, 6: "walk" },
        9: { 0: 0, 1: 1, 11: 2, 12: 3, 13: 4, 2: 5, 21: 6, 22: 7, 23: 8, 3: 9, 6: "walk" },
    };

    function decodeAssistLevel(code, totalLevels) {
        if (code === null || code === undefined || totalLevels === null || totalLevels === undefined)
            return "N/A";
        let effective = totalLevels;
        if (!ASSIST_LEVEL_MAP[effective] && effective !== 3 && effective !== 9)
            effective = 5;
        const map = ASSIST_LEVEL_MAP[effective];
        if (map && map[code] !== undefined)
            return map[code];
        return `Code ${code}`;
    }

    const OP = { WRITE: 0x00, READ: 0x01, NORMAL_ACK: 0x02, ERROR_ACK: 0x03,
                 MF_START: 0x04, MF: 0x05, MF_END: 0x06, MF_WARNING: 0x07 };

    function decodeBafangId(idBytes) {
        return {
            source: idBytes[0] & 0x0f,
            target: (idBytes[1] >> 3) & 0x1f,
            op: idBytes[1] & 0x07,
            cmd: idBytes[2],
            sub: idBytes[3],
        };
    }

    const LINE_RE = /(\d{6,})\s+ID:([0-9A-Fa-f]{4,8})\s+DLC:(\d+)\s*Data:((?:[0-9A-Fa-f]{2}(?:[ \t]+[0-9A-Fa-f]{2})*)?)(?:[ \t]*\(Repeated\s+(\d+)\s+times[^)]*\))?/;
    // Android can-trace: "<elapsed_s> RX|TX <id8> [<dlc>] <hex bytes...>"
    const TRACE_LINE_RE = /^\s*(\d+(?:\.\d+)?)\s+(RX|TX)\s+([0-9A-Fa-f]{4,8})\s+\[(\d+)\](?:\s+([0-9A-Fa-f]{2}(?:\s+[0-9A-Fa-f]{2})*))?\s*$/;

    function parseSniffLog(text) {
        const frames = [];
        const meta = {}; // "# key: value" header/footer lines (android-sniffer captures)
        let totalLines = 0;
        let unparsedLines = 0;
        let outOfOrderLines = 0;
        let prevTs = -Infinity;
        const lines = String(text).split(/\r?\n/);
        for (let i = 0; i < lines.length; i++) {
            const line = lines[i];
            if (!line.trim())
                continue;
            totalLines++;
            if (line.startsWith("#")) {
                const mm = /^#\s*([^:]+):\s*(.*)$/.exec(line);
                if (mm)
                    meta[mm[1].trim()] = mm[2].trim();
                continue;
            }
            let tsUs, idHexRaw, dlcRaw, dataHex, repeat = 1, format = "sniffer", dir = "RX";
            const m = LINE_RE.exec(line);
            if (m) {
                tsUs = Number(m[1]);
                idHexRaw = m[2];
                dlcRaw = m[3];
                dataHex = (m[4] || "").trim();
                repeat = m[5] ? Math.max(1, parseInt(m[5], 10)) : 1;
            } else {
                const tm = TRACE_LINE_RE.exec(line);
                if (!tm) {
                    unparsedLines++;
                    continue;
                }
                format = "can-trace";
                dir = tm[2];
                tsUs = Math.round(parseFloat(tm[1]) * 1e6);
                idHexRaw = tm[3];
                dlcRaw = tm[4];
                dataHex = (tm[5] || "").trim();
            }
            if (tsUs < prevTs)
                outOfOrderLines++;
            prevTs = tsUs;
            const idHex = idHexRaw.toUpperCase().padStart(8, "0");
            const idBytes = [];
            for (let b = 0; b < 8 && b * 2 < idHex.length; b++)
                idBytes.push(parseInt(idHex.substr(b * 2, 2), 16));
            while (idBytes.length < 4)
                idBytes.push(0);
            const data = dataHex ? dataHex.split(/\s+/).map((h) => parseInt(h, 16)) : [];
            frames.push({
                tsUs,
                idHex,
                idBytes: idBytes.slice(0, 4),
                dlc: parseInt(dlcRaw, 10),
                data,
                repeat,
                dir,
                format,
                line: i + 1,
                ...decodeBafangId(idBytes.slice(0, 4)),
            });
        }
        // Repeat summaries flushed on shutdown carry old timestamps at EOF.
        frames.sort((a, b) => a.tsUs - b.tsUs);
        const t0 = frames.length ? frames[0].tsUs : 0;
        for (const f of frames)
            f.t = (f.tsUs - t0) / 1e6; // seconds since first frame
        return {
            frames,
            stats: {
                totalLines,
                unparsedLines,
                outOfOrderLines,
                parsedFrames: frames.length,
                expandedFrames: frames.reduce((s, f) => s + f.repeat, 0),
                durationS: frames.length ? frames[frames.length - 1].t : 0,
                firstTsUs: frames.length ? frames[0].tsUs : null,
                snifferFrames: frames.filter((f) => f.format === "sniffer").length,
                traceFrames: frames.filter((f) => f.format === "can-trace").length,
                txFrames: frames.filter((f) => f.dir === "TX").length,
                meta,
            },
        };
    }

    // Reassemble multi-frame transfers (mirrors canbus.js heuristics:
    // continuation chunks carry op MF/MF_END with sub = sequence number and
    // belong to the first active START for the same source->target pair).
    // Returns assembled pseudo-frames (op normalised to WRITE) in addition
    // to the original frames; incomplete transfers are dropped.
    function assembleMultiFrames(frames) {
        const assembled = [];
        const buffers = new Map(); // key -> buffer, insertion order matters
        let incomplete = 0;
        for (const f of frames) {
            const key = `${f.source}-${f.target}-${f.cmd}-${f.sub}`;
            if (f.op === OP.MF_START) {
                const expected = f.data.length >= 2
                    ? (f.data[1] << 8) | f.data[0]
                    : (f.data[0] || 0);
                if (buffers.has(key))
                    incomplete++;
                buffers.set(key, {
                    start: f,
                    expected,
                    chunks: new Array(Math.max(0, Math.ceil(expected / 8))).fill(null),
                });
                continue;
            }
            if (f.op === OP.MF || f.op === OP.MF_END) {
                let bufKey = null;
                for (const k of buffers.keys()) {
                    if (k.startsWith(`${f.source}-${f.target}-`)) {
                        bufKey = k;
                        break;
                    }
                }
                if (bufKey === null)
                    continue;
                const buf = buffers.get(bufKey);
                const seq = f.sub;
                if (seq >= 0 && seq < buf.chunks.length && (!buf.chunks[seq] || buf.chunks[seq].length < f.data.length))
                    buf.chunks[seq] = f.data;
                const complete = f.op === OP.MF_END || buf.chunks.every((c) => c !== null);
                if (complete) {
                    const data = buf.chunks.filter((c) => c !== null).flat(1).slice(0, buf.expected);
                    assembled.push({
                        ...buf.start,
                        t: f.t,
                        tsUs: f.tsUs,
                        data,
                        dlc: data.length,
                        op: OP.WRITE,
                        repeat: f.repeat,
                        assembled: true,
                        line: f.line,
                    });
                    buffers.delete(bufKey);
                }
            }
        }
        incomplete += buffers.size;
        assembled.sort((a, b) => a.tsUs - b.tsUs);
        return { assembled, incomplete };
    }

    const u16le = (d, i) => d[i] | (d[i + 1] << 8);
    const s16le = (d, i) => { const v = u16le(d, i); return v & 0x8000 ? v - 0x10000 : v; };
    const u32le = (d, i) => (d[i] | (d[i + 1] << 8) | (d[i + 2] << 16) | (d[i + 3] << 24)) >>> 0;

    const SERIES_DEFS = [
        // key, label, unit, kind ('line' | 'step')
        ["torque_sensor_mv", "Torque — sensor itself", "mV", "line"],
        ["torque_controller_mv", "Torque — controller-reported", "mV", "line"],
        ["torque_diff_mv", "Torque difference (controller − sensor)", "mV", "line"],
        ["cadence_sensor_rpm", "Cadence — sensor", "rpm", "line"],
        ["cadence_controller_rpm", "Cadence — controller", "rpm", "line"],
        ["speed_kmh", "Speed", "km/h", "line"],
        ["temp_controller_c", "Controller temperature", "°C", "line"],
        ["temp_motor_c", "Motor temperature", "°C", "line"],
        ["temp_battery_c", "Battery temperature", "°C", "line"],
        ["temp_ctrl3000_raw", "Controller 30/00 byte0 (raw counter, ~10 s ticks)", "", "step"],
        ["voltage_controller_v", "Voltage — controller", "V", "line"],
        ["current_controller_a", "Current — controller", "A", "line"],
        ["power_controller_w", "Power — controller (V×I)", "W", "line"],
        ["voltage_battery_v", "Voltage — battery", "V", "line"],
        ["current_battery_a", "Current — battery", "A", "line"],
        ["soc_pct", "Charge (controller realtime0)", "%", "line"],
        ["single_trip_km", "Single trip", "km", "line"],
        ["remaining_distance_km", "Remaining distance", "km", "line"],
        ["assist_code_raw", "Display assist code (byte1, raw)", "", "step"],
        ["assist_levels", "Display assist levels configured", "", "step"],
        ["light_on", "Light on", "", "step"],
        ["trip_active", "Display trip active", "", "step"],
        ["controller_state", "Controller state (12/00 byte0)", "", "step"],
        ["odo_km", "Odometer (32/0E)", "km", "line"],
        ["record_odo_km", "Ride-record odometer (32/13)", "km", "line"],
    ];

    function decodeErrorData(data) {
        // Error codes are ASCII digit pairs ("25", "08", "2508"...), NUL-padded.
        const chars = data.filter((b) => b !== 0);
        if (!chars.length || !chars.every((b) => b >= 0x30 && b <= 0x39))
            return { codes: [], raw: "" };
        const raw = String.fromCharCode(...chars);
        const codes = [];
        for (let i = 0; i + 1 < raw.length; i += 2) {
            const code = parseInt(raw.substr(i, 2), 10);
            if (!isNaN(code) && code !== 0)
                codes.push(code);
        }
        return { codes, raw };
    }

    function median(values) {
        if (!values.length)
            return 0;
        const s = [...values].sort((a, b) => a - b);
        const mid = Math.floor(s.length / 2);
        return s.length % 2 ? s[mid] : (s[mid - 1] + s[mid]) / 2;
    }

    function analyze(text) {
        const { frames, stats } = parseSniffLog(text);
        // Can-trace TX lines are frames this tool itself sent (echo-confirmed);
        // they are not bus reports from the bike's devices, so don't decode
        // them as sensor/controller/display data.
        const rxFrames = frames.filter((f) => f.dir !== "TX");
        const { assembled, incomplete } = assembleMultiFrames(rxFrames);
        const decodeFrames = [...rxFrames, ...assembled].sort((a, b) => a.tsUs - b.tsUs);

        const series = {};
        for (const [key, label, unit, kind] of SERIES_DEFS)
            series[key] = { key, label, unit, kind, points: [], expanded: 0 };
        const add = (key, t, v, repeat = 1) => {
            if (v === null || v === undefined || Number.isNaN(v))
                return;
            series[key].points.push({ t, v });
            series[key].expanded += repeat;
        };

        const byId = {};
        const bySrcCmd = {};
        const errorReports = [];
        const events = [];
        const invalidTempCounts = {}; // seriesKey -> {count, firstT, lastT}
        const noteInvalidTemp = (key, t) => {
            const e = invalidTempCounts[key] || (invalidTempCounts[key] = { count: 0, firstT: t, lastT: t });
            e.count++;
            e.lastT = t;
        };
        let sensorSeqPrev = null;
        let sensorSeqGaps = 0;

        for (const f of decodeFrames) {
            byId[f.idHex] = (byId[f.idHex] || 0) + 1;
            const scKey = `${f.source.toString(16)}/${f.cmd.toString(16)}/${f.sub.toString(16)} op${f.op}`;
            bySrcCmd[scKey] = (bySrcCmd[scKey] || 0) + 1;

            // Multi-frame chunks and plain read requests carry no payload data.
            if (f.op === OP.MF_START || f.op === OP.MF || f.op === OP.MF_END || f.op === OP.READ)
                continue;
            const d = f.data;
            const t = f.t;

            if (f.source === 1 && f.cmd === 0x31 && f.sub === 0x00) {
                // Torque sensor itself (BafangCanSensorParser.package0)
                if (d.length >= 3) {
                    add("torque_sensor_mv", t, u16le(d, 0), f.repeat);
                    add("cadence_sensor_rpm", t, d[2], f.repeat);
                }
                if (d.length >= 4) {
                    if (sensorSeqPrev !== null) {
                        const step = (d[3] - sensorSeqPrev) & 0xff;
                        if (step !== 1) {
                            sensorSeqGaps++;
                            events.push({
                                type: "sensor_seq_gap", severity: "warn", tStart: t, tEnd: t,
                                title: "Torque-sensor frame counter jump",
                                detail: `byte3 ${sensorSeqPrev} → ${d[3]} (step ${step}${step > 1 && step < 128 ? `, ~${step - 1} frame(s) missing` : ""}) in ${f.idHex}`,
                            });
                        }
                    }
                    sensorSeqPrev = d[3];
                }
            } else if (f.source === 2 && f.cmd === 0x32 && f.sub === 0x00) {
                // Controller realtime 0 (BafangCanControllerParser.package0)
                if (d.length >= 8) {
                    add("soc_pct", t, d[0], f.repeat);
                    add("single_trip_km", t, u16le(d, 1) / 100, f.repeat);
                    add("cadence_controller_rpm", t, d[3], f.repeat);
                    add("torque_controller_mv", t, u16le(d, 4), f.repeat);
                    const rem = u16le(d, 6);
                    if (rem < 0xffff)
                        add("remaining_distance_km", t, rem / 100, f.repeat);
                }
            } else if (f.source === 2 && f.cmd === 0x32 && f.sub === 0x01) {
                // Controller realtime 1 (BafangCanControllerParser.package1)
                if (d.length >= 8) {
                    add("speed_kmh", t, u16le(d, 0) / 100, f.repeat);
                    const cur = u16le(d, 2) / 100;
                    const vol = u16le(d, 4) / 100;
                    add("current_controller_a", t, cur, f.repeat);
                    add("voltage_controller_v", t, vol, f.repeat);
                    add("power_controller_w", t, cur * vol, f.repeat);
                    if (d[6] === 0xff) noteInvalidTemp("temp_controller_c", t);
                    else add("temp_controller_c", t, d[6] - 40, f.repeat);
                    if (d[7] === 0xff) noteInvalidTemp("temp_motor_c", t);
                    else add("temp_motor_c", t, d[7] - 40, f.repeat);
                }
            } else if (f.source === 2 && f.cmd === 0x32 && f.sub === 0x0e && d.length >= 4) {
                add("odo_km", t, u32le(d, 0) / 100, f.repeat);
            } else if (f.source === 2 && f.cmd === 0x32 && f.sub === 0x13 && d.length >= 4) {
                add("record_odo_km", t, u32le(d, 0) / 100, f.repeat);
            } else if (f.source === 2 && f.cmd === 0x30 && f.sub === 0x00 && d.length >= 1) {
                // 82F83000 byte0 increments by 1 every ~10 s in both logs/sniff
                // (36→37→38) and the Android can-trace (2→50 over 501 s, while
                // the real temps from 32/01 stay at 19–24 °C) — a ~10 s tick/
                // uptime counter, not a temperature. Kept RAW for completeness;
                // the key name is historical.
                add("temp_ctrl3000_raw", t, d[0], f.repeat);
            } else if (f.source === 2 && f.cmd === 0x12 && f.sub === 0x00 && d.length >= 1) {
                // Controller state broadcast (82FF1200, op MF_WARNING in the example)
                add("controller_state", t, d[0], f.repeat);
            } else if (f.source === 4 && f.cmd === 0x34 && f.sub === 0x01 && d.length >= 5) {
                // Battery state (BafangCanBatteryParser.state)
                add("current_battery_a", t, s16le(d, 0) / 100, f.repeat);
                add("voltage_battery_v", t, u16le(d, 2) / 100, f.repeat);
                add("temp_battery_c", t, d[4] - 40, f.repeat);
            } else if (f.source === 3 && f.cmd === 0x63 && f.sub === 0x00 && d.length >= 3) {
                // Display realtime (BafangCanDisplayParser.package0)
                add("assist_levels", t, d[0] & 0x0f, f.repeat);
                add("assist_code_raw", t, d[1], f.repeat);
                add("light_on", t, (d[2] & 1) === 1 ? 1 : 0, f.repeat);
                if (d.length >= 4)
                    add("trip_active", t, d[3] === 1 ? 1 : 0, f.repeat);
            } else if ((f.source === 2 || f.source === 3) && f.cmd === 0x60 && f.sub === 0x07) {
                const { codes, raw } = decodeErrorData(d);
                errorReports.push({
                    t, codes, raw,
                    source: f.source,
                    idHex: f.idHex,
                    repeat: f.repeat,
                    assembled: !!f.assembled,
                });
            }
        }

        // Torque difference (controller − sensor), nearest controller sample
        // within 250 ms of each sensor sample.
        const sensorPts = series.torque_sensor_mv.points;
        const ctrlPts = series.torque_controller_mv.points;
        if (sensorPts.length && ctrlPts.length) {
            let j = 0;
            for (const p of sensorPts) {
                while (j + 1 < ctrlPts.length && Math.abs(ctrlPts[j + 1].t - p.t) <= Math.abs(ctrlPts[j].t - p.t))
                    j++;
                if (Math.abs(ctrlPts[j].t - p.t) <= 0.25)
                    add("torque_diff_mv", p.t, ctrlPts[j].v - p.v);
            }
        }

        // Error-code intervals: a code is active from its first report until
        // the last report still containing it.
        const openErrors = new Map();
        const closeError = (code, endT) => {
            const e = openErrors.get(code);
            if (!e)
                return;
            events.push({
                type: "error_code", severity: "error", code,
                tStart: e.tStart, tEnd: endT,
                title: `Error ${code}${ERROR_DESCRIPTIONS[String(code)] ? " — " + ERROR_DESCRIPTIONS[String(code)] : ""}`,
                detail: `reported by ${[...e.sources].join(", ")} in ${e.frames} frame(s) (${[...e.idHexes].join(", ")})${e.assembled ? ", reassembled multi-frame" : ""}`,
            });
            openErrors.delete(code);
        };
        for (const r of errorReports) {
            for (const code of [...openErrors.keys()]) {
                if (!r.codes.includes(code))
                    closeError(code, openErrors.get(code).lastT);
            }
            for (const code of r.codes) {
                let e = openErrors.get(code);
                if (!e) {
                    e = { tStart: r.t, sources: new Set(), idHexes: new Set(), frames: 0, assembled: false };
                    openErrors.set(code, e);
                }
                e.sources.add(DEVICE_NAMES[r.source] || `device ${r.source}`);
                e.idHexes.add(r.idHex);
                e.lastT = r.t;
                e.frames++;
                if (r.assembled)
                    e.assembled = true;
            }
        }
        for (const code of [...openErrors.keys()])
            closeError(code, openErrors.get(code) ? errorReports[errorReports.length - 1].t : stats.durationS);

        // Non-zero controller-state intervals. The 12/00 state byte doubles as
        // the broadcast error code: healthy captures are always 0, and in
        // logs/unhealthy_error08_recovers.txt the display showed error 08
        // exactly while the byte was 8 (motor current 0 A throughout, even
        // though the rider kept pedalling/coasting). No 60/07 frames occur in
        // any of the healthy/unhealthy Android captures. Values with a known
        // error description therefore become error_code events; other
        // non-zero values stay generic controller_state warnings.
        {
            let open = null;
            const closeState = () => {
                if (!open)
                    return;
                const desc = ERROR_DESCRIPTIONS[String(open.value)];
                if (desc) {
                    events.push({
                        type: "error_code", severity: "error", code: open.value, viaState: true,
                        tStart: open.tStart, tEnd: open.lastT,
                        title: `Error ${open.value} — ${desc}`,
                        detail: `broadcast as controller state byte in 82FF1200 (12/00) frames (${open.count} logged frame(s)); no 60/07 report needed`,
                    });
                } else {
                    events.push({
                        type: "controller_state", severity: "warn",
                        tStart: open.tStart, tEnd: open.lastT,
                        title: `Controller state ${open.value}`,
                        detail: `non-zero state_number in ${open.count} 12/00 frame(s); not a known error code in the descriptions table`,
                    });
                }
                open = null;
            };
            for (const p of series.controller_state.points) {
                if (p.v === 0) {
                    closeState();
                } else if (open && open.value === p.v) {
                    open.lastT = p.t;
                    open.count++;
                } else {
                    closeState();
                    open = { value: p.v, tStart: p.t, lastT: p.t, count: 1 };
                }
            }
            closeState();
        }

        // Invalid (0xFF) temperatures, summarised per temperature series.
        for (const [key, info] of Object.entries(invalidTempCounts)) {
            events.push({
                type: "invalid_temperature", severity: "warn",
                tStart: info.firstT, tEnd: info.lastT,
                title: `${series[key].label}: sensor reports invalid (0xFF)`,
                detail: `${info.count} frame(s) with 0xFF in ${info.firstT === info.lastT ? "this log" : "this log"}`,
            });
        }

        // Long gaps in the high-rate torque streams (log/Repeated suppression
        // does not affect these: their counter byte changes every frame).
        for (const key of ["torque_sensor_mv", "torque_controller_mv"]) {
            const pts = series[key].points;
            if (pts.length < 10)
                continue;
            const dts = pts.slice(1).map((p, i) => p.t - pts[i].t).filter((x) => x > 0);
            const med = median(dts);
            const threshold = Math.max(2, 10 * med);
            for (let i = 1; i < pts.length; i++) {
                const gap = pts[i].t - pts[i - 1].t;
                if (gap > threshold)
                    events.push({
                        type: "gap", severity: "warn", tStart: pts[i - 1].t, tEnd: pts[i].t,
                        title: `Gap in ${series[key].label}`,
                        detail: `${gap.toFixed(2)} s without frames (median period ${med.toFixed(3)} s)`,
                    });
            }
        }

        events.sort((a, b) => a.tStart - b.tStart);

        for (const s of Object.values(series)) {
            s.points.sort((a, b) => a.t - b.t);
            const pts = s.points;
            let mn = Infinity, mx = -Infinity, sum = 0;
            for (const p of pts) {
                if (p.v < mn) mn = p.v;
                if (p.v > mx) mx = p.v;
                sum += p.v;
            }
            s.stats = pts.length ? {
                count: pts.length,
                expanded: s.expanded,
                min: mn,
                max: mx,
                mean: sum / pts.length,
                first: pts[0].v,
                last: pts[pts.length - 1].v,
                firstT: pts[0].t,
                lastT: pts[pts.length - 1].t,
                medianDt: median(pts.slice(1).map((p, i) => p.t - pts[i].t).filter((x) => x > 0)),
            } : null;
        }

        const frameCountFor = (src, cmd, sub) =>
            decodeFrames.filter((f) => f.source === src && f.cmd === cmd && f.sub === sub && f.op !== OP.READ).length;

        return {
            frames,
            stats: { ...stats, assembledMultiFrames: assembled.length, incompleteMultiFrames: incomplete },
            series,
            events,
            errorReports,
            byId,
            bySrcCmd,
            sensorSeqGaps,
            flags: {
                hasTorqueSensor: series.torque_sensor_mv.points.length > 0,
                hasTorqueController: series.torque_controller_mv.points.length > 0,
                hasControllerRealtime0: frameCountFor(2, 0x32, 0x00) > 0,
                hasControllerRealtime1: frameCountFor(2, 0x32, 0x01) > 0,
                hasBatteryState: frameCountFor(4, 0x34, 0x01) > 0,
                hasTemperatures: ["temp_controller_c", "temp_motor_c", "temp_battery_c"]
                    .some((k) => series[k].points.length > 0),
                hasCtrl3000: series.temp_ctrl3000_raw.points.length > 0,
                hasErrorReports: errorReports.length > 0,
                hasStateErrors: events.some((e) => e.viaState),
                hasErrorCodes: errorReports.some((r) => r.codes.length > 0) || events.some((e) => e.type === "error_code"),
                hasDisplayRealtime: series.assist_code_raw.points.length > 0,
            },
        };
    }

    const api = {
        parseSniffLog,
        assembleMultiFrames,
        decodeErrorData,
        decodeBafangId,
        decodeAssistLevel,
        analyze,
        DEVICE_NAMES,
        ERROR_DESCRIPTIONS,
        ASSIST_LEVEL_MAP,
        OP,
    };
    if (typeof module !== "undefined" && module.exports)
        module.exports = api;
    global.SniffParser = api;
})(typeof window !== "undefined" ? window : globalThis);
