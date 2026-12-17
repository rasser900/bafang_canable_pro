// Standalone CAN sniffer: prints every frame and, like the old can-listener.js, writes
// them to a log file in logs/. The adapter is opened listen-only, so the sniffer never
// sends anything and cannot disturb BESST or any other tool on the bus.
// Usage: node sniffer-cli.js [--no-log] [--include-controller-realtime]
// --include-controller-realtime: stop filtering 82F83200/82F83201 (controller
// realtime 0/1 broadcasts: controller-reported torque/cadence, speed, temps).
// Those IDs are in Sniffer.filteredIds by default because they flood the log;
// without this flag (or moving them to the OFF list in the web UI sniffer
// tab) a sniff contains no controller-reported torque or temperatures.
const canbus = require('./canbus'); // Assuming canbus.js handles CAN bus communication
const Sniffer = require('./sniffer');
const logToFile = !process.argv.includes('--no-log');
const includeControllerRealtime = process.argv.includes('--include-controller-realtime');
let sniffer;
async function main(){

    const connected = await canbus.init(null, { listenOnly: true });

    if (connected) {
        console.log("CAN Bus Initialized. Listening for frames...");
        // Keep the script running while connected
    } else {
        console.error("Failed to initialize CAN Bus. Exiting.");
        process.exit(1); // Exit if connection failed
    }
    try {
        sniffer = new Sniffer(canbus);
        if (includeControllerRealtime) {
            sniffer.filteredIds.delete('82F83200');
            sniffer.filteredIds.delete('82F83201');
            console.log("Controller realtime frames (82F83200/01) included (expect a much larger log).");
        }
        // The Sniffer class only writes a file once setupLogger() is called; the UI
        // does that from its checkbox, but this CLI never did, so it logged nothing.
        if (logToFile)
            await sniffer.setupLogger();
        else
            console.log("File logging disabled (--no-log).");
    } catch (error) {
        console.log(error)
        cleanup()
    }
}



// --- Graceful Shutdown ---
async function cleanup() {
    console.log("\nShutting down CAN listener...");
    console.log("-------------------------------------------------------------");
    // Wait for the log to be flushed: exiting straight away could lose the last
    // lines, including the repeat summaries cleanup() writes.
    if (sniffer)
        await sniffer.cleanup();
    if (canbus.isConnected()) {
        await canbus.close();
    }
    console.log("Cleanup complete.");
    process.exit(0);
}

process.on('SIGINT', cleanup); // Handle Ctrl+C
process.on('SIGTERM', cleanup); // Handle kill commands
main();
