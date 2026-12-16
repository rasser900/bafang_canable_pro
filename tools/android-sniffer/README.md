# Android-first CAN sniffer

A minimal, standalone page whose only job on a phone is: connect the CANable
over WebUSB, capture **every** raw CAN frame listen-only at 250 kbit/s for a
whole ride, prove on screen that frames are arriving, and save one log file
you can download afterwards.

This is deliberately *not* the full web UI with filters turned off. The full
UI streams every sniffer entry to the page and appends DOM per line, and its
WebUSB worker additionally traces every frame (`traceCanTraffic`) and mirrors
console output. Here:

- a **dedicated worker** (`worker.js`) talks to the adapter directly through
  `gsusb.js` (raw `frame` events, as in `tools/webusb-bench`) — no
  `server.js`/`CanBusService`, no Bafang parsing, no multi-frame reassembly,
  no request manager, no ACK replies, and **no send path at all**;
- a pure **capture core** (`capture-core.js`) formats frames into the existing
  `logs/sniff` line format and buffers them in chunks;
- the **page** only receives a small stats snapshot every 500 ms and updates
  text nodes. Nothing per-frame touches the console or the DOM, there is no
  log pane, and repeated identical frames are written out in full (no
  "Repeated N times" compression, no ID filtering).

## Run it

Serve the **repository root** (the worker fetches modules from `../../`):

```sh
python3 -m http.server 8090 --bind 127.0.0.1
```

Then open `http://127.0.0.1:8090/tools/android-sniffer/` in Chrome or Edge.

### On Android

Requirements:

- Chrome or Edge (Chromium with WebUSB; Firefox/Safari do not support it).
- A **secure context**: WebUSB only works over `https://` or
  `http://localhost`. That means one of:
  - the page deployed on an https origin (e.g. the GitHub Pages site, once
    this is merged/deployed), or
  - `adb reverse tcp:8090 tcp:8090` with the server running on your PC, then
    `http://localhost:8090/tools/android-sniffer/` on the phone, or
  - a server running on the phone itself.
  A plain `http://192.168.x.x:8090` LAN address is **not** a secure context
  and WebUSB will be unavailable there.
- A USB-OTG cable/adapter for the CANable.
- Nothing else may hold the adapter: close the desktop app, any other tab
  with the full UI, and `sniffer-cli.js` if running.

Then: **Select adapter** → pick the CANable → **▶ Start capture**. The big
status must turn green **RECEIVING** within a few seconds of the bike being
powered (watch the frame counter climb). **■ Stop**, then the big green
**⬇ Download log** — do that before starting a new capture (you will be
warned if an unsaved capture exists). The file is named
`android-sniff-YYYY-MM-DD-HHMMSS-n<frame-count>.log` and loads directly in
[tools/sniff-visualizer](../sniff-visualizer/) and anywhere else
`logs/sniff` files load.

### Screen on — hard requirement

The page requests a Screen Wake Lock while capturing and warns if it is
lost (with a **Keep screen on** button to re-request). Still:

- keep the page in the foreground with the screen on for the whole ride;
- if you **manually lock the phone or switch apps**, capture may pause or
  stop. Nothing here can guarantee otherwise, and the page will not claim
  it does — on return you will see NO FRAMES / STALE if frames stopped;
- if the worker stops reporting while capturing, the status shows
  **STALE — WORKER NOT REPORTING** instead of pretending to receive.

### Status meanings

| Status | Meaning |
|---|---|
| READY | Idle, or a capture has been stopped (download it). |
| RECEIVING (green) | Capturing and a frame arrived < 3 s ago. |
| NO FRAMES (amber) | Capturing but no frame for > 3 s. Check adapter/OTG/bike power. |
| ERROR (red) | Connect/start failed, listen-only unsupported, or the adapter disconnected. Buffered frames are retained and can still be downloaded. |
| STALE (red) | No stats from the worker for > 2 s while capturing. |

Stats shown: elapsed, frame count, fps now/avg, last-frame age, unique ID
count, CAN+USB error count with last error text, malformed frames, buffered
KiB, last frame ID+data, top IDs, echo (TX confirmation) count, and
torque-sensor counter gaps for ID `81F83100` byte 3 — a dropped-frame
diagnostic only; it never filters anything.

## Listen-only safety

Capture always requests listen-only mode at 250 kbit/s and **aborts with a
prominent error if the adapter does not confirm the listen-only feature
bit** — in normal mode the adapter would ACK frames on the bus. There is no
override, and no code path in the worker can transmit a CAN frame. CAN error
reports and echo frames are counted, never written as log lines.

## Log format

One line per frame (header/footer metadata lines start with `#` and contain
no identifier tokens, so counting identifier lines counts frames exactly):

```
[HH:MM:SS]\t[INFO]\t<monotonic_us>\tID:<8 uppercase hex>\tDLC:<n>\tData:<hex bytes>
e.g. [08:12:31]	[INFO]	4294967312	ID:81F83100	DLC:4	Data:EE 02 09 A9
```

- Identifier is the full `can_id` including the `0x80000000` extended flag,
  exactly as `utils.formatRawCanFrameData` renders it.
- `monotonic_us` is the adapter's 32-bit `timestamp_us` unwrapped across
  the 2³² boundary (values past 2³² appear normally), or host monotonic
  time if the adapter has no hardware timestamp. It never goes backwards.
- DLC 0 gives an empty `Data:`; a DLC beyond the available bytes is clamped
  (like `formatRawCanFrameData`) and counted as malformed; unreadable
  frames produce no line and are counted malformed, so
  file lines == frame counter, always.
- The `[HH:MM:SS]` bracket is cached per second, not formatted per frame.

## Simulation mode

**Simulation (no USB)** generates synthetic frames inside the worker at
~200 fps through the same capture core and download path. It is labelled
`SIM` in the status, a purple banner, and in the file header
(`# source: simulation`), and it cannot transmit (no USB object is ever
created). Use it to check the UI, the download, and the visualizer without
hardware.

## Verified limits — and what is not verified

Verified in development (desktop Node + headless Chromium, **no Android
phone and no CANable**; hardware behaviour on a ride is therefore
**unverified**):

- Node simulated-load test: 120,000 frames (200 fps × 600 s simulated)
  through the capture core in ~80 ms (≈0.6 µs/frame), ~23 MiB heap delta
  including the built 7.7 MiB log text, **zero** console calls, exact line
  counts, and exact read-back through `tools/sniff-visualizer/sniff-parser.js`
  (see `simulate-load.test.js`). CPU in the core is not the bottleneck; the
  USB/adapter path on the phone will be.
- Browser check at 360×740 (headless Chromium device emulation):
  `scrollWidth == innerWidth` (no horizontal scroll), status/Start/Stop/
  Download reachable on screen, simulation reported exactly 200 fps, and a
  downloaded simulation log parsed back to exactly the UI frame counter
  (534 == 534).
- Unit tests cover identifier/DLC/data formatting (incl. DLC 0 and the EFF
  bit), 2³² timestamp unwrapping, repeated identical frames, fps/stale
  classification, chunk/final line counts, and torque-gap counting.

Not verified: a real 10-minute (let alone 30-minute) ride capture on
Android hardware. At an illustrative 200 fps a 10-minute log is ~8 MiB /
30 minutes ~24 MiB (measured ~67 bytes/line); actual bus rates vary.
Treat the first real ride as the acceptance test: check RECEIVING stays
green, compare the file's frame count with the UI counter, and look at
torque-gap counts.

## Data-loss limitations

**The capture lives in memory only.** There is deliberately no IndexedDB
persistence: a chunked async store is easy to get subtly wrong in the hot
path, and a silent failure there would be worse than an honest limit. So:

- download the log immediately after stopping;
- closing/reloading the page or killing the browser loses an unsaved
  capture (the page warns on unload and before a new capture starts);
- a mid-capture disconnect keeps buffered chunks and still offers Download,
  but a killed page loses them.

For rides of hours, memory is the limit: the worker holds the chunk strings
and, during download, one assembled copy — plan on tens of MiB per 30 min at
high frame rates, not gigabytes.

## Tests

```sh
node --test tools/android-sniffer/capture-core.test.js
node --test tools/android-sniffer/simulate-load.test.js
node --test tools/sniff-visualizer/sniff-parser.test.js
node --check tools/android-sniffer/worker.js
node --check tools/android-sniffer/capture-core.js
```

## Files

| File | Role |
|---|---|
| `index.html` | The page: big status/health UI, controls, wake lock, watchdog. Stats-only DOM updates. |
| `worker.js` | Dedicated worker: WebUSB device via `ui/webusb/node-shim.js`, direct `gsusb.js` raw reception, console suppressor/counter, 500 ms stats, simulation generator. |
| `capture-core.js` | Pure logic shared by worker and tests: framing/format, timestamp unwrap, stats/fps/stale, chunking, log text/filename. |
| `capture-core.test.js`, `simulate-load.test.js` | Unit tests and the 120k-frame simulated-load test. |

No shared modules were modified. The existing full UI, the Node sniffer and
the visualizer are untouched; the only reuse is `node-shim.js` module
loading and `gsusb.js`/`canframe.js` unchanged (their receive paths were
audited: no per-frame logging — `canframe.js` error logging is gated by
`CAN_VERBOSE_ERRORS`, unset here — and the worker additionally suppresses
and counts any console output).
