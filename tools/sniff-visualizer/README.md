# Bafang sniff visualizer

Plots a sniffer log over time. Two input dialects are auto-detected:
the sniffer format (`logs/sniff`, written by `sniffer.js` / `sniffer-cli.js`)
and the Android **can-trace** format (`logs/can-trace-*.log`, written by the
browser worker's `traceCanTraffic()` — elapsed-seconds `RX/TX` lines; TX is
excluded from decoding). Especially:

- torque-sensor value as reported by the sensor itself (`31/00`, LE16 mV)
  **and** as reported by the controller (realtime0 `32/00`, bytes 4–5), plus
  their difference;
- error codes as shaded intervals, an error-strip chart and an events table —
  from both `60/07` ASCII-pair reports (e.g. `25` torque signal fault) and the
  controller-state byte of `82FF1200` frames (`12/00`), which broadcasts the
  numeric error code directly (e.g. `08` hall sensor error; healthy captures
  stay at 0, and in the unhealthy error-08 capture motor current is exactly
  0.00 A throughout each error stretch while the rider keeps pedalling);
- temperatures: controller & motor (realtime1 `32/01`, byte−40, `0xFF` =
  invalid) and battery (`34/01`, byte−40);
- cadence (both sources), speed, controller/battery voltage & current,
  display assist/light/trip state, controller state, odometers.

## Run it

Serve the repository root, then open the page:

```
python3 -m http.server 8090 --bind 127.0.0.1
# http://127.0.0.1:8090/tools/sniff-visualizer/
```

"Load example" fetches `../../logs/sniff` automatically; opening the file
directly also works — drag & drop a log instead. Interactions: drag to zoom
to a selection, scroll to zoom around the cursor, double-click / "Zoom: full"
to reset, click legend chips to toggle series, ←/→ move the cursor.
"Export decoded CSV" writes every decoded point as `t_s,series,value`.

## Capturing a useful sniff

The sniffer **filters `82F83200`–`82F8320B` by default** (`sniffer.js`),
which is exactly the controller realtime0/1 broadcast — controller-reported
torque, cadence, speed and controller/motor temperatures are absent from such
a log (the visualizer warns about this). To include them:

```
node sniffer-cli.js --include-controller-realtime
```

or, in the web UI sniffer tab, move `82F83200` and `82F83201` to the OFF list
before starting. Expect a much larger log.

Error codes appear two ways. `60/07` ASCII-pair reports only appear when
something reads them (the app's Controller/Display tabs poll `6007` on
demand), so their absence proves nothing. But the controller also broadcasts
the numeric code in the state byte of `82FF1200` (`12/00`) frames — healthy
captures are always 0 there, so a non-zero known code (e.g. 8) is decoded as
that error. `# key: value` header/footer metadata from android-sniffer
captures (frame counts, CAN error frames, adapter info) is shown in a
Capture info table instead of being discarded.

## Caveats

- `(Repeated N times)` lines: the sniffer suppresses identical consecutive
  frames and logs the run's **last** timestamp with its length. Repeated-run
  points are plotted at that end timestamp; frames are sorted by timestamp
  (shutdown repeat summaries appear out of order at EOF).
- Controller `30/00` (`82F83000`) byte0 is charted **raw** in the Display
  panel: it increments by 1 every ~10 s in both example logs (36→38 in
  `logs/sniff`; 2→50 over 501 s in an Android can-trace, while the real
  `32/01` temperatures stay at 19–24 °C) — a ~10 s tick/uptime counter, not
  a temperature, and not offset by −40.
- Display assist is charted as the raw byte1 code. The existing assist map
  calls code 6 "walk", which doesn't fit the example log (code 6 while
  pedalling at ~90 rpm); decoded labels are only a hint in the cursor readout.
- Times are seconds relative to the first frame (the adapter clock's absolute
  epoch differs from the bracketed local times in the log). The dashed torque
  line defaults to 750 mV, the zero-load offset used by `logger.js`; adjust it
  in the page if your sensor differs.

## Decoder & tests

`sniff-parser.js` (shared by the page and Node) follows the decoders in
`bafang-parser.js`/`canbus.js`, including multi-frame reassembly for long
error reports. Tests:

```
node --test tools/sniff-visualizer/sniff-parser.test.js
```
