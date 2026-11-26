// tools/fsdump.mjs, the PC side: its stream checks and file writing on their
// own, and then the real command run end to end — as a child process against
// a fake loader in this process, which evaluates the REAL payload and streams
// its log back over a real TCP connection, the payload sending its dump to
// the command's sink over another. Nothing here talks to a console.
//
// Among the cases are the two things the first console run (2026-11-24
// 17:23) showed the tool could not do: report a payload that stops before
// announcing anything (it said "the first frame is not the manifest" and
// threw the reason away), and keep working when the loader's own log does
// not arrive (it did not, for the whole of that run). And the one thing the
// 16 MiB run (2026-11-26 21:16) showed next: a loader that does not hang up
// once the dump's stream is over must not keep the dump waiting in memory.
import assert from "node:assert/strict";
import fs from "node:fs";
import fsp from "node:fs/promises";
import net from "node:net";
import path from "node:path";
import zlib from "node:zlib";
import crypto from "node:crypto";
import {spawn} from "node:child_process";
import {createStreamCheck, assembleDump, writeDump, crc32, parseArgs, preludeSource, ENTRY}
    from "../fsdump.mjs";
import {ROOT} from "../bundle.mjs";
import {SINK, frameHeaderWords, SINK_HEADER_BYTES} from "../../src/kaihen/fsdump2-blocks.mjs";
import {runConsole, STUB_CHAIN3, buildWithChainStub, FS_BASE, SMALL_SPANS} from "./fake-console.mjs";
import {createSuite} from "./suite.mjs";

// A frame as the payload sends it: the 20-byte header, then the payload.
function frame(tag, seq, payload) {
    if (!Buffer.isBuffer(payload)) payload = Buffer.from(payload);
    const words = frameHeaderWords(tag, seq, BigInt(payload.length), crc32(payload));
    const header = Buffer.alloc(24);
    words.forEach((word, index) => header.writeBigUInt64LE(word, index * 8));
    return Buffer.concat([header.subarray(0, 20), payload]);
}
// A stream from [tag, payload] pairs, numbered in order.
const stream = (...parts) => parts.map(([tag, payload], seq) => frame(tag, seq, payload));
const feed = (check, bytes, slice = bytes.length) => {
    for (let at = 0; at < bytes.length; at += slice) check.push(bytes.subarray(at, at + slice));
};

// A complete little dump as the second build sends it (its manifest is of
// version 2, with no block read through an endpoint): a log frame, the
// manifest, text in two frames, another log frame, a data window in one, eof.
// The data window sits 0x1000 above text's end: the flat image has a gap.
const MANIFEST = {tool: "civswitchfs-fsdump", version: 2, roles: "position", warnings: ["keep this"],
    skipped: [], blocks: [
        {name: "text", start: "0x1000", size: "0x1000", dumpSize: "0x1000", gapBelow: "0x0", reads: 1, frames: 2},
        {name: "data", start: "0x3000", size: null, dumpSize: "0x300", gapBelow: "0x1000", reads: 1, frames: 1}]};
const GOOD_EOF = {ok: true, frames: 3, bytes: "0x1300", seconds: 1.5, probes: 20};
const GOOD = [
    [SINK.TAG_LOG, "FSD: sink 10.1.2.3:39390 connected; this log also goes there"],
    [SINK.TAG_MANIFEST, JSON.stringify(MANIFEST)],
    [SINK.TAG_DATA, Buffer.alloc(0x800, 1)],
    [SINK.TAG_DATA, Buffer.alloc(0x800, 2)],
    [SINK.TAG_LOG, "FSD: text sent, 2 frames, 0x1000 bytes"],
    [SINK.TAG_DATA, Buffer.alloc(0x300, 3)],
    [SINK.TAG_EOF, JSON.stringify(GOOD_EOF)]];
const ABORT = (error) => [SINK.TAG_ABORT, JSON.stringify({ok: false, frames: 0, bytes: "0x0", error})];
const LINES = ["FSD: sink connected", "FSD: FS pid 8 (from pm): RO read table at 0x253782c000"];
// What the first console run's sink received: the payload's lines, then its stop.
const STOPPED = "FSD: FAILED: no process id below 64 goes with the FS process handle (the handle is closed, or the anchor is not FS code memory)";

// -- End to end ----------------------------------------------------------------

// Accepts one loader connection, reads the eval, and hands it to `serve`.
// allowHalfOpen: the command half-closes after sending, as send_js.py does,
// and the loader must keep its own write side open to stream the log back.
async function withFakeLoader(serve) {
    const seen = {script: null, connections: 0, prelude: null};
    const server = net.createServer({allowHalfOpen: true}, (socket) => {
        seen.connections++;
        let script = "";
        socket.setEncoding("utf8");
        socket.on("data", (chunk) => { script += chunk; });
        socket.on("error", () => { /* the command hung up first: fine */ });
        socket.on("end", () => {
            seen.script = script;
            const log = (line) => socket.write(line + "\n");
            const prelude = JSON.parse(/^globalThis\.__FSDUMP = (\{[^\n]*\});\n/.exec(script)[1]);
            seen.prelude = prelude;
            serve({
                script, log, prelude,
                done: () => socket.end(), die: () => socket.destroy()
            }).catch((error) => {
                log("PAYLOAD ERROR (fake loader): " + (error && error.stack ? error.stack : error));
                socket.end();
            });
        });
    });
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    return {port: server.address().port, seen,
        close: () => new Promise((resolve) => server.close(() => resolve()))};
}

function runCommand(args) {
    return new Promise((resolve) => {
        const child = spawn(process.execPath, [path.join(ROOT, "tools/fsdump.mjs"), ...args],
            {cwd: ROOT, stdio: ["ignore", "pipe", "pipe"],
                env: {...process.env, CIVSWITCHFS_FSDUMP_TIMEOUT_MS: "20000"}});
        let stdout = "", stderr = "";
        child.stdout.on("data", (chunk) => { stdout += chunk; });
        child.stderr.on("data", (chunk) => { stderr += chunk; });
        child.on("close", (code, signal) => resolve({code, signal, stdout, stderr}));
    });
}

// Everything a run leaves behind, under the repo's ignored .build/.
const WORK = path.join(ROOT, ".build", "fsdump-selftest");
const sha = (bytes) => crypto.createHash("sha256").update(bytes).digest("hex");
const read = async (file) => fsp.readFile(path.join(WORK, file));
const text = async (file) => (await read(file)).toString("utf8");
const json = async (file) => JSON.parse(await text(file));
const exists = async (file) => fs.existsSync(path.join(WORK, file));

export async function run() {
    const suite = createSuite("tools/fsdump.mjs");
    await fsp.rm(WORK, {recursive: true, force: true});
    await fsp.mkdir(WORK, {recursive: true});
    // --chain runs the stand-in chain of the third build, on its endpoint.
    await buildWithChainStub({entry: ENTRY, stub: "stub-chain3.mjs", key: STUB_CHAIN3});

    // -- The stream checks -----------------------------------------------------
    const good = Buffer.concat(stream(...GOOD));
    await suite.test("a good stream parses the same in one piece, in bytes, in 7-byte pieces", async () => {
        const whole = createStreamCheck();
        feed(whole, good);
        const bytewise = createStreamCheck();
        feed(bytewise, good, 1);
        const odd = createStreamCheck();
        feed(odd, good, 7);
        for (const check of [whole, bytewise, odd]) {
            assert.equal(check.error, null);
            assert.deepEqual(check.frames.map((f) => [f.tag, f.seq]), [[5, 0], [2, 1], [1, 2], [1, 3], [5, 4], [1, 5], [3, 6]]);
            assert.deepEqual(check.frames.filter((f) => f.tag === SINK.TAG_DATA).map((f) => f.payload.length), [0x800, 0x800, 0x300]);
            const dump = assembleDump(check.frames);
            assert.equal(dump.complete, true, dump.problems.join("; "));
            assert.deepEqual(dump.problems, []);
            assert.deepEqual(dump.blocks.map((b) => [b.name, b.chunk.length, b.chunk[0]]),
                [["text", 0x1000, 1], ["data", 0x300, 3]]);
            assert.equal(dump.eof.probes, 20);
            assert.deepEqual(dump.manifest.warnings, ["keep this"]);
            // The logged lines, wherever their frames sat.
            assert.deepEqual(dump.log, [GOOD[0][1], GOOD[4][1]]);
        }
    });
    await suite.test("each log frame is handed on as it passes, in order", async () => {
        const lines = [];
        const check = createStreamCheck((line) => lines.push(line));
        feed(check, good, 5);
        assert.deepEqual(lines, [GOOD[0][1], GOOD[4][1]]);
        assert.deepEqual(createStreamCheck((line) => lines.push("again " + line)).frames, []);
    });
    await suite.test("a corrupted byte, a bad magic and a skipped frame are each named", async () => {
        const frames = stream(...GOOD);
        const flipped = Buffer.from(frames[2]);
        flipped[25] ^= 0xff;
        const corrupt = createStreamCheck();
        feed(corrupt, Buffer.concat([frames[0], frames[1], flipped]));
        assert.match(corrupt.error.message, /^dump stream, frame 2: CRC 0x[0-9a-f]+ does not match the payload$/);
        assert.equal(corrupt.frames.length, 2, "the frames before it are kept");

        const magic = createStreamCheck();
        feed(magic, Buffer.concat(frames.slice(0, 2)));
        // A whole header, with another protocol's magic: seen before its
        // sequence is.
        const bogus = Buffer.alloc(SINK_HEADER_BYTES);
        bogus.writeUInt32LE(0x4e533250, 0);
        magic.push(bogus);
        assert.match(magic.error.message, /^dump stream, frame 2: bad magic 0x4e533250$/);

        const skipped = createStreamCheck();
        feed(skipped, Buffer.concat([frames[0], frames[1], frames[2], frames[4]]));
        assert.match(skipped.error.message, /^dump stream, frame 3: sequence 4 where 3 was expected$/);

        // After the first bad frame nothing more is looked at.
        corrupt.push(frames[3]);
        assert.equal(corrupt.frames.length, 2);
    });
    await suite.test("a stream that stops early is incomplete, and says what is missing", async () => {
        const frames = stream(...GOOD);
        const check = createStreamCheck();
        feed(check, Buffer.concat(frames.slice(0, 4)));
        assert.equal(check.error, null);
        const dump = assembleDump(check.frames);
        assert.equal(dump.complete, false);
        // What is missing first, how the stream ended last. Text is whole:
        // both its frames came. The data window's did not.
        assert.deepEqual(dump.problems, ["data: 0 of 1 frames arrived",
            "the stream ended without an eof frame"]);
        assert.deepEqual(dump.blocks.map((b) => [b.name, b.chunk.length]), [["text", 0x1000], ["data", 0]]);
        // Cut in the middle of a frame: the frame does not exist yet.
        const cut = createStreamCheck();
        feed(cut, Buffer.concat(frames.slice(0, 3)).subarray(0, 20 + 20 + 0x200));
        assert.equal(cut.frames.length, 2);
        assert.equal(cut.error, null);
    });
    await suite.test("an abort frame after the manifest ends the stream with the payload's reason", async () => {
        const check = createStreamCheck();
        feed(check, Buffer.concat(stream(GOOD[0], GOOD[1], GOOD[2], ABORT("sm refused ro:dmnt with 0x615"))));
        const dump = assembleDump(check.frames);
        assert.equal(dump.complete, false);
        assert.equal(dump.abort.error, "sm refused ro:dmnt with 0x615");
        assert.equal(dump.abort.ok, false);
        assert.deepEqual(dump.problems, ["text: 1 of 2 frames arrived", "data: 0 of 1 frames arrived",
            "the payload stopped the dump: sm refused ro:dmnt with 0x615"]);
        assert.deepEqual(dump.log, [GOOD[0][1]]);
    });
    await suite.test("how the stream ended is said, whatever else is wrong with it", async () => {
        // An eof frame that does not say ok is a failed run, and says so.
        const refused = createStreamCheck();
        feed(refused, Buffer.concat(stream(GOOD[1], [SINK.TAG_EOF, JSON.stringify({ok: false, frames: 0})])));
        const dump = assembleDump(refused.frames);
        assert.deepEqual([dump.complete, dump.eof.ok, dump.eof.frames], [false, false, 0]);
        assert.match(dump.problems.at(-1), /^the eof frame does not say ok: /);
        // A stop without a reason.
        const mute = createStreamCheck();
        feed(mute, Buffer.concat(stream(GOOD[1], [SINK.TAG_ABORT, JSON.stringify({ok: false})])));
        assert.match(assembleDump(mute.frames).problems.at(-1),
            /^the payload stopped the dump without saying why: /);
        // A stop whose frame is not JSON.
        const broken = createStreamCheck();
        feed(broken, Buffer.concat(stream([SINK.TAG_ABORT, "{not json"])));
        const stopped = assembleDump(broken.frames);
        assert.match(stopped.problems[0], /^frame 0 is not JSON: /);
        assert.deepEqual(stopped.problems.slice(1),
            ["the payload stopped the dump before announcing anything without saying why: {not json"]);
        // Nothing but the stop: that one line is the run's whole story.
        const lone = createStreamCheck();
        feed(lone, Buffer.concat(stream([SINK.TAG_ABORT, JSON.stringify({ok: false, error: "FSD: nothing to dump"})])));
        assert.deepEqual(assembleDump(lone.frames).problems,
            ["the payload stopped the dump before announcing anything: FSD: nothing to dump"]);
    });
    await suite.test("the first console run's stream: log lines and a stop, no manifest. The reason is kept", async () => {
        const check = createStreamCheck();
        feed(check, Buffer.concat(stream([SINK.TAG_LOG, LINES[0]], [SINK.TAG_LOG, LINES[1]],
            [SINK.TAG_LOG, STOPPED], ABORT(STOPPED))));
        assert.equal(check.error, null);
        const dump = assembleDump(check.frames);
        assert.equal(dump.complete, false);
        assert.equal(dump.manifest, null);
        assert.deepEqual(dump.log, [...LINES, STOPPED]);
        assert.equal(dump.abort.error, STOPPED);
        assert.deepEqual(dump.problems, ["the payload stopped the dump before announcing anything: " + STOPPED]);
        // ... and it goes into layout.json.
        const written = await writeDump(path.join(WORK, "out-stopped"), dump, {});
        const layout = await json("out-stopped/layout.json");
        assert.deepEqual([layout.complete, layout.abort.error, layout.log],
            [false, STOPPED, {loaderBytes: 0, sinkLines: 3, consoleLogFrom: "sink", loaderHungUp: true}]);
        assert.equal(await text("out-stopped/console.log"), [...LINES, STOPPED].join("\n") + "\n");
    });
    await suite.test("only log lines, or nothing at all, is said in so many words", async () => {
        const check = createStreamCheck();
        feed(check, Buffer.concat(stream([SINK.TAG_LOG, "one"], [SINK.TAG_LOG, "two"])));
        const dump = assembleDump(check.frames);
        assert.equal(dump.complete, false);
        assert.deepEqual(dump.problems, ["only log lines arrived: no dump was announced"]);
        assert.deepEqual(dump.log, ["one", "two"]);
        assert.deepEqual(assembleDump([]).problems, ["no frames arrived"]);
    });
    await suite.test("nothing after the eof frame is looked at", async () => {
        const check = createStreamCheck();
        feed(check, Buffer.concat([...stream(...GOOD), Buffer.alloc(500, 0xa5), ...stream(GOOD[0])]));
        assert.equal(check.error, null);
        assert.equal(check.frames.length, 7);
        assert.equal(assembleDump(check.frames).complete, true);
    });
    await suite.test("a missing manifest and a broken manifest are reported", async () => {
        const notFirst = createStreamCheck();
        feed(notFirst, Buffer.concat(stream([SINK.TAG_DATA, GOOD[2][1]], GOOD[1])));
        assert.deepEqual(assembleDump(notFirst.frames).problems, ["the first frame is not the manifest"]);
        const broken = createStreamCheck();
        feed(broken, Buffer.concat(stream([SINK.TAG_MANIFEST, "{not json"], [SINK.TAG_EOF, "{}"])));
        const dump = assembleDump(broken.frames);
        assert.equal(dump.complete, false);
        assert.match(dump.problems[0], /^frame 0 is not JSON/);
        const noBlocks = createStreamCheck();
        feed(noBlocks, Buffer.concat(stream([SINK.TAG_MANIFEST, '{"tool":"x"}'], [SINK.TAG_EOF, '{"ok":true}'])));
        assert.deepEqual(assembleDump(noBlocks.frames).problems, ["the manifest has no block list"]);
        // A data frame of a tag the tool does not know.
        const stray = createStreamCheck();
        feed(stray, Buffer.concat(stream(GOOD[0], GOOD[1], [9, "x"], GOOD[6])));
        assert.equal(assembleDump(stray.frames).complete, false);
        assert.match(assembleDump(stray.frames).problems[0], /^1 frames of unexpected tag 9/);
    });
    await suite.test("the tool's CRC32 is zlib's", async () => {
        let seed = 7;
        const rnd = () => (seed = (seed * 1103515245 + 12345) & 0x7fffffff) % 256;
        for (const length of [0, 1, 2, 3, 7, 64, 1000, 65536]) {
            const bytes = Buffer.alloc(length);
            for (let i = 0; i < length; i++) bytes[i] = rnd();
            assert.equal(crc32(bytes), zlib.crc32(bytes) >>> 0, "length " + length);
        }
    });

    // -- Writing it out --------------------------------------------------------
    await suite.test("writeDump: block files, the flat image with its gap zeroed, layout.json", async () => {
        const check = createStreamCheck();
        feed(check, good);
        const dump = assembleDump(check.frames);
        const directory = path.join(WORK, "out-complete");
        const written = await writeDump(directory, dump, {loaderLog: "the loader's log\n",
            payload: {entry: ENTRY, bytes: 177058, sha256: "abc"}});
        assert.equal(written.subdir, directory);
        const textBin = await fsp.readFile(path.join(directory, "text.bin"));
        assert.deepEqual([textBin.length, textBin[0], textBin[0x800]], [0x1000, 1, 2]);
        const data = await fsp.readFile(path.join(directory, "data.bin"));
        assert.deepEqual([data.length, data[0]], [0x300, 3]);
        const flat = await fsp.readFile(path.join(directory, "fs-flat.bin"));
        // 0x1000 to 0x3300 of the console: text, a zeroed gap, the data window.
        assert.equal(flat.length, 0x2300);
        assert.equal(flat[0], 1);
        assert(flat.subarray(0x1000, 0x2000).every((byte) => byte === 0), "the gap is zero");
        assert.equal(flat[0x2000], 3);
        assert.equal(flat[0x22ff], 3);
        const layout = await json("out-complete/layout.json");
        assert.equal(layout.complete, true);
        assert.deepEqual([layout.flat.base, layout.flat.size, layout.flat.file], ["0x1000", "0x2300", "fs-flat.bin"]);
        assert.equal(layout.flat.sha256, sha(flat));
        // What of the flat image stands for nothing: the gap, and no more.
        assert.deepEqual(layout.flat.zeroed, [{start: "0x2000", end: "0x3000"}]);
        assert.deepEqual(layout.blocks.map((b) => [b.name, b.file, b.size, b.dumpSize, b.gapBelow, b.bytes]),
            [["text", "text.bin", "0x1000", "0x1000", "0x0", 0x1000], ["data", "data.bin", null, "0x300", "0x1000", 0x300]]);
        // A block that does not say where it came from was read through RO
        // (the second build's manifests have no `source`), and its reads are
        // the manifest's.
        assert.deepEqual(layout.blocks.map((b) => [b.source, b.reads]), [["ro", 1], ["ro", 1]]);
        assert.equal(layout.manifestVersion, 2);
        assert.equal(layout.blocks[0].sha256, sha(textBin));
        assert.deepEqual([layout.version, layout.warnings, layout.roles, layout.abort, layout.payload, layout.eof],
            [3, ["keep this"], "position", null, {entry: ENTRY, bytes: 177058, sha256: "abc"}, GOOD_EOF]);
        // Both logs: the loader's as console.log, the sink's as sink.log.
        assert.equal(await text("out-complete/console.log"), "the loader's log\n");
        assert.equal(await text("out-complete/sink.log"), dump.log.join("\n") + "\n");
        assert.deepEqual(layout.log, {loaderBytes: 17, sinkLines: 2, consoleLogFrom: "loader", loaderHungUp: true});
        const manifest = JSON.parse(await text("out-complete/manifest.json"));
        assert.equal(manifest.version, 2);
        // the same frames short of the end go under partial/, with what arrived
        const short = createStreamCheck();
        feed(short, Buffer.concat(stream(...GOOD.slice(0, 4))));
        const partial = await writeDump(path.join(WORK, "out-partial"), assembleDump(short.frames));
        assert.equal(partial.subdir, path.join(WORK, "out-partial", "partial"));
        assert.equal((await fsp.readFile(path.join(partial.subdir, "text.bin"))).length, 0x1000);
        assert.equal(fs.existsSync(path.join(partial.subdir, "data.bin")), true);
        const partialLayout = await json("out-partial/layout.json");
        assert.equal(partialLayout.complete, false);
        assert.deepEqual(partialLayout.problems, ["data: 0 of 1 frames arrived",
            "the stream ended without an eof frame"]);
        assert.equal(partialLayout.eof, null);
        assert.equal(partialLayout.blocks[0].file, path.join("partial", "text.bin"));
    });
    await suite.test("writeDump: when the loader's log did not arrive, console.log is written from the sink's", async () => {
        const check = createStreamCheck();
        feed(check, good);
        const dump = assembleDump(check.frames);
        await writeDump(path.join(WORK, "out-sink-only"), dump);
        assert.equal(await text("out-sink-only/console.log"), dump.log.join("\n") + "\n");
        assert.equal(await text("out-sink-only/sink.log"), dump.log.join("\n") + "\n");
        assert.equal((await json("out-sink-only/layout.json")).log.consoleLogFrom, "sink");
        // Nothing from either: an empty console.log and no sink.log.
        const none = createStreamCheck();
        feed(none, Buffer.concat(stream(GOOD[1], GOOD[2], GOOD[3], GOOD[5], GOOD[6])));
        await writeDump(path.join(WORK, "out-no-log"), assembleDump(none.frames));
        assert.equal(await text("out-no-log/console.log"), "");
        assert.equal(await exists("out-no-log/sink.log"), false);
        assert.equal((await json("out-no-log/layout.json")).log.consoleLogFrom, "neither");
        // Whether the loader hung up is run()'s to say; unsaid, it did.
        assert.equal((await json("out-sink-only/layout.json")).log.loaderHungUp, true);
        await writeDump(path.join(WORK, "out-loader-open"), dump, {loaderHungUp: false});
        assert.equal((await json("out-loader-open/layout.json")).log.loaderHungUp, false);
    });

    // -- Arguments -------------------------------------------------------------
    await suite.test("arguments: defaults, what they become, and what is refused", async () => {
        assert.equal(ENTRY, "src/fsdump3.js", "the tool builds the third build");
        const plain = parseArgs(["10.1.2.3"]);
        assert.deepEqual([plain.console, plain.port, plain.sinkPort, plain.chain, plain.yes, plain.skip],
            ["10.1.2.3", 9026, 39390, false, false, null]);
        const full = parseArgs(["10.1.2.3", "--port", "9027", "--sink-port", "0", "--pc-ip", "10.9.8.7",
            "--frame-bytes", "0x1000", "--data-window", "65536", "--chain", "--skip", "dx, probes", "--yes"]);
        assert.deepEqual([full.port, full.sinkPort, full.pcIp, full.frameBytes, full.dataWindow,
            full.chain, full.skip, full.yes], [9027, 0, "10.9.8.7", 4096, 65536, true, ["dx", "probes"], true]);
        assert.deepEqual(JSON.parse(preludeSource({pcIp: "10.9.8.7", pcPort: 40000, chain: true}).slice("globalThis.__FSDUMP = ".length, -2)),
            {pcIp: "10.9.8.7", pcPort: 40000, chain: true});
        const refused = (argv, message) =>
            assert.throws(() => parseArgs(argv), (error) => error.message.includes(message), argv.join(" "));
        refused([], "Missing console IP");
        refused(["10.1.2.3", "--wat"], "Unknown argument");
        refused(["10.1.2.3", "--port"], "Missing value");
        refused(["10.1.2.3", "--port", "x"], "not a port");
        refused(["10.1.2.3", "--frame-bytes", "100"], "whole pages");
        refused(["10.1.2.3", "--frame-bytes", "0x20000"], "at most 65536");
        refused(["10.1.2.3", "--data-window", "0x2000000"], "at most 16 MiB");
        refused(["10.1.2.3", "--data-window", "0"], "positive");
        refused(["10.1.2.3", "--pc-ip", "host"], "not an IPv4");
        refused(["10.1.2.3", "--skip", "dx"], "--skip goes with --chain");
    });

    // -- The command, end to end -----------------------------------------------
    // The fake loader evaluates the real payload; its fake sockets go to the
    // command's sink. `forward` (default true) is whether the loader streams
    // the payload's log back, as the real one normally does. `hangUp` (default
    // true) is whether the loader ends the connection once the payload has
    // run; with false the test ends it itself, through the session.
    async function endToEnd(name, argv, serve, body, {forward = true, hangUp = true} = {}) {
        let world = null;
        let lastSession = null;
        const loader = await withFakeLoader(async (session) => {
            lastSession = session;
            if (typeof serve === "function") return serve(session, (value) => { world = value; });
            // The default: run the payload the command sent for, streaming
            // its log back the way the loader does.
            const options = {realSink: true, fsdump: session.prelude, ...serve,
                onLog: forward ? (message) => session.log(message) : () => {}};
            // What the command sent: the third build, with the stand-in chain
            // of the third build standing for src/kaihen.js (--chain), on a
            // console that has the chain's endpoint.
            options.entry = ENTRY;
            if (session.prelude.chain) {
                options.entry = STUB_CHAIN3;
                options.endpoint = true;
            }
            world = await runConsole(options);
            if (hangUp) session.done();
        });
        try {
            const result = await runCommand(["127.0.0.1", "--port", String(loader.port), "--sink-port", "0",
                "--pc-ip", "127.0.0.1", "--out", path.join(WORK, name), ...argv]);
            await body(result, loader.seen, () => world, () => lastSession);
        } finally {
            await loader.close();
        }
    }

    await suite.test("end to end: the real payload's dump arrives as files", async () => {
        await endToEnd("e2e-ok", [], null, async (result, seen, worldOf) => {
            const world = worldOf();
            assert.equal(result.code, 0, result.stdout + result.stderr);
            const [textBin, rodata, data] = await Promise.all(["text", "rodata", "data"].map((n) => read(`e2e-ok/${n}.bin`)));
            assert(textBin.equals(world.fsImage(FS_BASE, 0x20000n)), "text.bin");
            assert(rodata.equals(world.fsImage(FS_BASE + 0x20000n, 0x8000n)), "rodata.bin");
            assert(data.equals(world.fsImage(FS_BASE + 0x2b000n, 0x10000n)), "data.bin");
            // the flat image: text, rodata, the gap zeroed, the data window
            const flat = await read("e2e-ok/fs-flat.bin");
            assert.equal(flat.length, 0x3b000);
            assert(flat.subarray(0, 0x28000).equals(Buffer.concat([textBin, rodata])));
            assert(flat.subarray(0x28000, 0x2b000).equals(Buffer.alloc(0x3000)), "the refused block is zero");
            assert(flat.subarray(0x2b000).equals(data));
            const layout = await json("e2e-ok/layout.json");
            assert.deepEqual([layout.complete, layout.roles, layout.flat.base, layout.flat.size, layout.console],
                [true, "position", "0x" + FS_BASE.toString(16), "0x3b000", "127.0.0.1"]);
            assert.deepEqual(layout.blocks.map((b) => [b.name, b.size, b.dumpSize, b.gapBelow, b.file, b.bytes]),
                [["text", "0x20000", "0x20000", "0x0", "text.bin", 0x20000],
                    ["rodata", "0x8000", "0x8000", "0x0", "rodata.bin", 0x8000],
                    ["data", null, "0x10000", "0x3000", "data.bin", 0x10000]]);
            assert.deepEqual([layout.blocks[0].sha256, layout.blocks[1].sha256, layout.blocks[2].sha256],
                [sha(textBin), sha(rodata), sha(data)]);
            assert.equal(await exists("e2e-ok/partial"), false);
            // the payload that ran: recorded, and it is what was sent
            assert.equal(layout.payload.entry, "src/fsdump3.js");
            // the one range of the flat image that stands for nothing
            assert.deepEqual(layout.flat.zeroed, [{start: "0x" + (FS_BASE + 0x28000n).toString(16),
                end: "0x" + (FS_BASE + 0x2b000n).toString(16)}]);
            const sent = seen.script.slice(preludeSource(seen.prelude).length);
            assert.equal(layout.payload.bytes, Buffer.byteLength(sent, "utf8"));
            assert.equal(layout.payload.sha256, sha(sent));
            // Both logs arrived. The loader's has every line, the payload's
            // last one included: it is logged after the eof frame, which ends
            // what the sink carries.
            const onSink = world.lines.slice(0, -1);
            assert.match(world.lines.at(-1), /^FSD: DUMP COMPLETE /);
            assert.deepEqual(layout.log, {loaderBytes: Buffer.byteLength(await text("e2e-ok/console.log"), "utf8"),
                sinkLines: onSink.length, consoleLogFrom: "loader", loaderHungUp: true});
            assert.equal(await text("e2e-ok/console.log"), world.lines.join("\n") + "\n");
            assert.equal(await text("e2e-ok/sink.log"), onSink.join("\n") + "\n");
            assert.deepEqual(layout.eof, {ok: true, frames: 7, bytes: "0x38000", seconds: layout.eof.seconds,
                probes: layout.eof.probes});
            assert.equal(layout.warnings.length, 1);
            assert.match(layout.warnings[0], /^the vtables are not in the dump/);
            assert.deepEqual(layout.skipped, [{start: "0x" + (FS_BASE + 0x28000n).toString(16),
                end: "0x" + (FS_BASE + 0x2b000n).toString(16), bytes: "0x3000", pages: 3, pagesRefused: 3}]);
            // what the command told the operator
            assert.match(result.stdout, /-- payload: src\/fsdump3\.js, \d+ bytes, sha256 [0-9a-f]{12} --/);
            assert.match(result.stdout, /-- dump complete: 3 blocks, 224 KiB in [\d.]+ s \(7 frames, \d+ RO requests\) --/);
            assert.match(result.stdout, /FSD: DUMP COMPLETE 7 frames, 0x38000 bytes/);
            assert(result.stdout.includes("   fs-flat.bin  0x" + FS_BASE.toString(16) + "   +0x3b000"), result.stdout);
            // The command's own closing line carries the eof frame's numbers.
            assert(result.stdout.includes(`-- dump complete: 3 blocks, 224 KiB in ${Number(layout.eof.seconds).toFixed(1)} s ` +
                `(7 frames, ${layout.eof.probes} RO requests) --`), result.stdout);
            // The block RO refuses is on the report, with the vtables.
            assert.match(result.stdout, /\(not in dump\)\s+0x[0-9a-f]+\s+\+0x3000\s+RO refused every page; the vtables are here/);
            assert.match(result.stdout, /WARNING: the vtables are not in the dump/);
            assert.doesNotMatch(result.stdout, /problem:|THE DUMP DID NOT COMPLETE/);
            // Three blocks of a walk that was not at its limit: no word of one.
            assert.doesNotMatch(result.stdout, /the payload's walk stops/);
            // With the loader's log arriving, the sink's is not printed twice.
            assert.equal(result.stdout.split("FSD: DUMP COMPLETE").length, 2);
            assert.equal(result.stderr, "");
        });
    });
    await suite.test("end to end: the loader's log does not arrive. The payload's lines still do, on the sink", async () => {
        await endToEnd("e2e-deaf", [], null, async (result, seen, worldOf) => {
            const world = worldOf();
            assert.equal(result.code, 0, result.stdout + result.stderr);
            // printed as they came, and saved: console.log from sink.log.
            // The last line is logged after the eof frame, so the sink does
            // not carry it; the command's closing line has its numbers.
            const onSink = world.lines.slice(0, -1);
            const complete = /^FSD: DUMP COMPLETE (\d+) frames, 0x[0-9a-f]+ bytes, (\d+) RO requests/.exec(world.lines.at(-1));
            assert(complete, world.lines.at(-1));
            for (const line of onSink)
                assert(result.stdout.includes(line + "\n"), "printed: " + line);
            assert.doesNotMatch(result.stdout, /FSD: DUMP COMPLETE/);
            assert.match(result.stdout, new RegExp(`-- dump complete: 3 blocks, 224 KiB in [\\d.]+ s \\(${complete[1]} frames, ${complete[2]} RO requests\\) --`));
            assert.match(result.stdout, /note: the loader's log did not arrive \(0 bytes on the eval connection\); \d+ lines came through the dump sink instead \(printed above, saved as sink\.log\)/);
            const layout = await json("e2e-deaf/layout.json");
            assert.deepEqual(layout.log, {loaderBytes: 0, sinkLines: onSink.length, consoleLogFrom: "sink",
                loaderHungUp: true});
            assert.equal(await text("e2e-deaf/console.log"), onSink.join("\n") + "\n");
            assert.equal(await text("e2e-deaf/sink.log"), await text("e2e-deaf/console.log"));
            assert.match(result.stdout, /-- dump complete: 3 blocks, 224 KiB/);
            assert.equal((await read("e2e-deaf/text.bin")).length, 0x20000);
        }, {forward: false});
    });
    await suite.test("end to end: the loader does not hang up after the dump. The tool stops waiting for it", async () => {
        // 2026-11-26 21:16: the payload logged its last line and the sink's
        // connection ended, and the loader did not hang up. The tool waited
        // for the loader before it wrote anything, so the dump sat in its
        // memory for the whole loader timeout. The loader's timeout here is
        // 20 s (runCommand); without the fix each of these takes that long
        // and reports the loader as silent.
        const note = "note: the loader had not hung up when the dump's stream ended, and the tool stopped " +
            "waiting for it: its payload had not returned on the console";
        // ... with the loader streaming the log back as the payload runs ...
        const started = Date.now();
        await endToEnd("e2e-loader-open", [], null, async (result, seen, worldOf, sessionOf) => {
            sessionOf().done();
            const world = worldOf();
            assert.equal(result.code, 0, result.stdout + result.stderr);
            assert(Date.now() - started < 15000, "the command waited for the loader: " + (Date.now() - started) + " ms");
            assert.equal(result.stderr, "", result.stderr);
            const textBin = await read("e2e-loader-open/text.bin");
            assert(textBin.equals(world.fsImage(FS_BASE, 0x20000n)), "text.bin");
            assert.equal((await read("e2e-loader-open/fs-flat.bin")).length, 0x3b000);
            const layout = await json("e2e-loader-open/layout.json");
            assert.deepEqual([layout.complete, layout.problems, layout.log.loaderHungUp], [true, [], false]);
            // every line of the payload's is on the loader's log, the last one too
            assert.equal(await text("e2e-loader-open/console.log"), world.lines.join("\n") + "\n");
            assert.equal(layout.log.loaderBytes, Buffer.byteLength(await text("e2e-loader-open/console.log"), "utf8"));
            assert.equal(result.stdout.split(note).length, 2, "the note is printed once");
            assert(result.stdout.includes("\n   " + note + "\n"), result.stdout.slice(-600));
            assert.doesNotMatch(result.stdout, /the loader stopped answering|problem:/);
        }, {hangUp: false});
        // ... and with nothing on the eval connection at all, as on the
        // console: the payload's lines on the sink only, printed as they came.
        const startedDeaf = Date.now();
        await endToEnd("e2e-loader-open-deaf", [], null, async (result, seen, worldOf, sessionOf) => {
            sessionOf().done();
            const world = worldOf();
            assert.equal(result.code, 0, result.stdout + result.stderr);
            assert(Date.now() - startedDeaf < 15000, "the command waited for the loader: " +
                (Date.now() - startedDeaf) + " ms");
            assert.equal(result.stderr, "");
            const onSink = world.lines.slice(0, -1);
            for (const line of onSink)
                assert(result.stdout.includes(line + "\n"), "printed: " + line);
            assert.doesNotMatch(result.stdout, /FSD: DUMP COMPLETE/);
            assert.match(result.stdout, /note: the loader's log did not arrive \(0 bytes on the eval connection\)/);
            assert(result.stdout.includes("\n   " + note + "\n"), result.stdout.slice(-600));
            const layout = await json("e2e-loader-open-deaf/layout.json");
            assert.deepEqual([layout.complete, layout.problems, layout.log],
                [true, [], {loaderBytes: 0, sinkLines: onSink.length, consoleLogFrom: "sink", loaderHungUp: false}]);
            assert.equal((await read("e2e-loader-open-deaf/text.bin")).length, 0x20000);
        }, {forward: false, hangUp: false});
    });
    await suite.test("end to end: the payload stops before announcing anything: a failed run that says why", async () => {
        await endToEnd("e2e-abort-only", [], {smKnowsRo: false}, async (result) => {
            assert.equal(result.code, 1);
            assert.match(result.stdout, /-- THE DUMP DID NOT COMPLETE --/);
            assert.match(result.stdout, /problem: the payload stopped the dump before announcing anything: FSD: sm refused ro:dmnt with 0x615 \(is kaiHEN's RO running\?\)/);
            const layout = await json("e2e-abort-only/layout.json");
            assert.deepEqual([layout.complete, layout.abort.ok, layout.abort.frames,
                layout.abort.error, layout.problems],
            [false, false, 0, "FSD: sm refused ro:dmnt with 0x615 (is kaiHEN's RO running?)",
                ["the payload stopped the dump before announcing anything: FSD: sm refused ro:dmnt with 0x615 (is kaiHEN's RO running?)"]]);
            assert.equal(await exists("e2e-abort-only/partial"), true);
            assert.equal(await exists("e2e-abort-only/text.bin"), false);
            // the FAILED line is on the loader's log, the reason on both
            assert.match(await text("e2e-abort-only/console.log"), /FSD: FAILED: sm refused ro:dmnt with 0x615/);
        });
        // ... and with the loader's log dead as well, as on the first console
        // run (2026-11-24 17:23). The payload says why BEFORE its stop frame,
        // which ends the sink's stream: the FAILED line is on the sink too,
        // printed as it arrived and saved. (The first two builds logged it
        // after that frame, and the reason reached nobody.)
        await endToEnd("e2e-abort-deaf", [], {smKnowsRo: false}, async (result) => {
            assert.equal(result.code, 1);
            assert.match(result.stdout, /FSD: FAILED: sm refused ro:dmnt with 0x615 \(is kaiHEN's RO running\?\)/);
            assert.match(result.stdout, /problem: the payload stopped the dump before announcing anything: FSD: sm refused ro:dmnt with 0x615 \(is kaiHEN's RO running\?\)/);
            assert.match(result.stdout, /note: the loader's log did not arrive/);
            const layout = await json("e2e-abort-deaf/layout.json");
            // the greeting, the FAILED line, and the first lines of the stack
            assert.deepEqual([layout.log, layout.abort.error],
                [{loaderBytes: 0, sinkLines: 3, consoleLogFrom: "sink", loaderHungUp: true},
                "FSD: sm refused ro:dmnt with 0x615 (is kaiHEN's RO running?)"]);
            assert.match(await text("e2e-abort-deaf/console.log"), /FSD: FAILED: sm refused ro:dmnt with 0x615/);
            assert.match(await text("e2e-abort-deaf/sink.log"), /FSD: FAILED: sm refused ro:dmnt with 0x615/);
        }, {forward: false});
    });
    await suite.test("end to end: --frame-bytes and --data-window reach the payload", async () => {
        await endToEnd("e2e-args", ["--frame-bytes", "0x1000", "--data-window", "0x8000"], null,
            async (result, seen) => {
                assert.equal(result.code, 0, result.stdout + result.stderr);
                assert.deepEqual([seen.prelude.frameBytes, seen.prelude.dataWindow], [4096, 32768]);
                assert.match(result.stdout, /FSD: DUMP COMPLETE 48 frames, 0x30000 bytes/);
                assert.match(result.stdout, /-- dump complete: 3 blocks, 192 KiB in [\d.]+ s \(48 frames, \d+ RO requests\) --/);
                assert.equal((await read("e2e-args/data.bin")).length, 0x8000);
            });
    });
    await suite.test("end to end: a walk that stops at the payload's limit of blocks says so", async () => {
        // 2026-11-26 21:16: with --data-window 0x1000000 the walk found six
        // blocks above .rodata, ranges RO refused between them, and stopped at
        // its limit of eight blocks in all. The dump ended at image+0x11f7000,
        // and neither the payload's log nor the command's report said that
        // nothing above had been asked about. Here .data/.bss is seven pieces
        // with a refused page between each two: the sixth is the walk's
        // eighth block, and the seventh is never asked about.
        const B = FS_BASE;
        const spans = SMALL_SPANS.slice(0, 3);            // .text, .rodata, the block RO refuses
        let at = 0x2b000n;
        for (let piece = 0; piece < 7; piece++) {
            spans.push([B + at, 0x4000n, 4, 3, 0]);                       // read
            at += 0x4000n;
            if (piece < 6) {
                spans.push([B + at, 0x1000n, 4, 1, 0x10]);                 // refused
                at += 0x1000n;
            }
        }
        await endToEnd("e2e-walk-limit", [], {spans}, async (result, seen, worldOf) => {
            const world = worldOf();
            assert.equal(result.code, 0, result.stdout + result.stderr);
            assert.equal(result.stderr, "");
            const layout = await json("e2e-walk-limit/layout.json");
            assert.deepEqual(layout.blocks.map((block) => block.name),
                ["text", "rodata", "data", "data2", "data3", "data4", "data5", "data6"]);
            // the sixth piece is [0x44000, 0x48000): the walk's eighth block
            assert.deepEqual([layout.blocks[7].start, layout.blocks[7].size],
                ["0x" + (B + 0x44000n).toString(16), "0x4000"]);
            // the block RO refuses, and the five pages between the pieces
            assert.deepEqual([layout.skipped.length, layout.flat.size], [6, "0x48000"]);
            assert.equal(await exists("e2e-walk-limit/data7.bin"), false);
            assert(result.stdout.includes("\n   note: the payload's walk stops at 8 blocks and this dump has 8: " +
                "what lies above image+0x48000 was not asked about\n"), result.stdout.slice(-700));
            // Nothing above the sixth piece was asked about: neither the page
            // RO would refuse at its end, nor the seventh piece's first page.
            assert.deepEqual([world.stats.asked.has(B + 0x48000n), world.stats.asked.has(B + 0x49000n)], [false, false]);
            // ... while above the fifth piece, the walk's seventh block, both were.
            assert.deepEqual([world.stats.asked.has(B + 0x43000n), world.stats.asked.has(B + 0x44000n)], [true, true]);
            assert.equal((await read("e2e-walk-limit/data6.bin")).length, 0x4000);
        });
    });
    await suite.test("end to end: --chain --yes sends --chain, starts the chain, and dumps after it", async () => {
        // No FS process handle on this boot: the payload has to start the
        // chain, which here is the stand-in for a successful one. The fake
        // FS is the small test layout, not the measured image: the block RO
        // refuses is left out, the log says which value differed, and the
        // dump is what the second build would have sent.
        await endToEnd("e2e-chain", ["--chain", "--yes"],
            {tracked: [{handle: 0x5252, label: "export-FS sm session"}, {handle: 0x5353, label: "pm:shell"}]},
            async (result, seen) => {
                assert.equal(result.code, 0, result.stdout + result.stderr);
                assert.equal(seen.prelude.chain, true);
                assert.match(result.stdout, /--chain: kaiHEN is started first/);
                const started = result.stdout.indexOf("FSD: no FS process handle yet; starting kaiHEN and keeping it");
                const paused = result.stdout.indexOf("KH: === HEN IS RUNNING ===");
                assert(started >= 0 && paused > started, result.stdout);
                assert.match(result.stdout, /-- dump complete: 3 blocks, 224 KiB/);
                // in the chain's pause, before the chain's line
                const refused = result.stdout.indexOf("FSD: the block RO refuses is not read through the chain's endpoint: " +
                    ".text is 0x20000 bytes long, not the measured 0x24e000");
                assert(refused > started && refused < paused, result.stdout);
                assert.match(result.stdout, /\(not in dump\)\s+0x[0-9a-f]+\s+\+0x3000\s+RO refused every page; the vtables are here/);
                const sink = await text("e2e-chain/sink.log");
                assert(sink.includes("KH: === HEN IS RUNNING ===\n"), "the chain's line went on the sink");
                assert.equal((await json("e2e-chain/layout.json")).flat.zeroed.length, 1);
            });
    });
    await suite.test("end to end: --chain on the measured image: the block RO refuses is in the dump, and fs-flat.bin is whole", async () => {
        // The stand-in chain arms the chain's endpoint; in its pause the
        // payload reads the block through it; the command writes four files
        // and a flat image with nothing left out.
        await endToEnd("e2e-whole", ["--chain", "--yes", "--data-window", "0x10000"],
            {kit: true, image: "measured",
                tracked: [{handle: 0x7777, label: "sdcard"}, {handle: 0x5252, label: "export-FS sm session"},
                    {handle: 0x5353, label: "pm:shell"}, {handle: 0x5454, label: "pm:dmnt"}]},
            async (result, seen, worldOf) => {
                const world = worldOf();
                assert.equal(result.code, 0, result.stdout + result.stderr);
                assert.equal(world.endpoint.faults.length, 0);
                const B = FS_BASE, T = 0x24e000n, R = 0x5a000n, G = 0x11000n, W = 0x10000n;
                const [textBin, rodata, pointers, data] = await Promise.all(["text", "rodata", "pointers", "data"]
                    .map((name) => read("e2e-whole/" + name + ".bin")));
                assert(textBin.equals(world.fsImage(B, T)), "text.bin");
                assert(rodata.equals(world.fsImage(B + T, R)), "rodata.bin");
                assert(pointers.equals(world.fsImage(B + T + R, G)), "pointers.bin: the block RO refuses");
                assert(data.equals(world.fsImage(B + T + R + G, W)), "data.bin");
                const flat = await read("e2e-whole/fs-flat.bin");
                assert.equal(flat.length, Number(T + R + G + W));
                assert(flat.equals(Buffer.concat([textBin, rodata, pointers, data])), "no hole: the four files, end to end");
                const layout = await json("e2e-whole/layout.json");
                assert.equal(layout.complete, true);
                assert.equal(layout.manifestVersion, 3);
                assert.deepEqual([layout.vtableInDump, layout.textConfirmed, layout.skipped, layout.warnings, layout.problems],
                    [true, true, [], [], []]);
                assert.deepEqual(layout.flat.zeroed, []);
                assert.deepEqual(layout.blocks.map((b) => [b.name, b.source, b.reads, b.gapBelow, b.bytes]),
                    [["text", "ro", 1, "0x0", Number(T)], ["rodata", "ro", 1, "0x0", Number(R)],
                        ["pointers", "endpoint", 0, "0x0", Number(G)], ["data", "ro", 1, "0x11000", Number(W)]]);
                assert.deepEqual([layout.eof.frames, layout.eof.bytes], [91, "0x2c9000"]);
                // what the command told the operator
                assert.match(result.stdout, new RegExp("-- dump complete: 4 blocks, " +
                    Math.round(Number(T + R + G + W) / 1024) + " KiB in [\\d.]+ s \\(91 frames, \\d+ RO requests\\) --"));
                assert.match(result.stdout, /pointers\s+0x[0-9a-f]+\s+\+0x11000\s+pointers\.bin\s+\(read through the chain's endpoint\)/);
                assert.match(result.stdout, /fs-flat\.bin\s+0x[0-9a-f]+\s+\+0x2c9000\s+\(whole: no range of it left out\)/);
                // the files of a whole dump sit in the directory itself
                assert.match(result.stdout, /\s+text\s+0x[0-9a-f]+\s+\+0x24e000\s+text\.bin\n/);
                assert.doesNotMatch(result.stdout, /not in dump|WARNING|problem:|THE DUMP DID NOT COMPLETE/);
                assert.match(result.stdout, /FSD: read 0x11000 bytes through the chain's endpoint in 5 pieces/);
            });
    });
    await suite.test("end to end: --chain without --yes declines before anything is sent", async () => {
        const loader = await withFakeLoader(() => { throw new Error("must not be reached"); });
        try {
            const result = await runCommand(["127.0.0.1", "--port", String(loader.port), "--sink-port", "0",
                "--pc-ip", "127.0.0.1", "--out", path.join(WORK, "e2e-declined"), "--chain"]);
            assert.equal(result.code, 1);
            assert.match(result.stdout, /carry a small but very real risk of BRICKING/);
            assert.match(result.stdout, /Non-interactive input — declining by default/);
            assert.equal(loader.seen.connections, 0, "nothing was sent");
            assert.equal(await exists("e2e-declined"), false);
        } finally {
            await loader.close();
        }
    });
    await suite.test("end to end: an abort after the manifest is a failed run that says why", async () => {
        const frames = stream([SINK.TAG_MANIFEST, JSON.stringify(MANIFEST)], [SINK.TAG_DATA, Buffer.alloc(0x800, 1)],
            [SINK.TAG_ABORT, JSON.stringify({ok: false, frames: 1, bytes: "0x800", error: "FSD: sm refused ro:dmnt with 0x615"})]);
        await endToEnd("e2e-abort", [], async (session) => {
            const peer = net.connect(session.prelude.pcPort, session.prelude.pcIp);
            await new Promise((resolve) => peer.once("connect", resolve));
            peer.write(Buffer.concat(frames));
            peer.end();
            session.done();
        }, async (result) => {
            assert.equal(result.code, 1);
            assert.match(result.stdout, /-- THE DUMP DID NOT COMPLETE --/);
            assert.match(result.stdout, /problem: text: 1 of 2 frames arrived/);
            assert.match(result.stdout, /problem: data: 0 of 1 frames arrived/);
            assert.match(result.stdout, /problem: the payload stopped the dump: FSD: sm refused ro:dmnt with 0x615/);
            assert.equal(await exists("e2e-abort/partial"), true);
            const layout = await json("e2e-abort/layout.json");
            assert.equal(layout.complete, false);
            assert.equal(layout.abort.error, "FSD: sm refused ro:dmnt with 0x615");
            assert.equal(layout.eof, null);
        });
        // The payload's FAILED line only on the loader's log, no stop frame
        // on the sink: the stream is what the command can account for.
        await endToEnd("e2e-died", [], async (session) => {
            const peer = net.connect(session.prelude.pcPort, session.prelude.pcIp);
            await new Promise((resolve) => peer.once("connect", resolve));
            peer.write(Buffer.concat(frames.slice(0, 2)));
            peer.end();
            session.log("FSD: FAILED: sm refused ro:dmnt with 0x615 (is kaiHEN's RO running?)");
            session.done();
        }, async (result) => {
            assert.equal(result.code, 1);
            assert.match(result.stdout, /FSD: FAILED: sm refused ro:dmnt with 0x615/);
            assert.match(result.stdout, /problem: the stream ended without an eof frame/);
            assert.doesNotMatch(result.stdout, /problem: the payload stopped/);
            assert.equal((await text("e2e-died/console.log")).includes("FSD: FAILED: sm refused"), true);
        });
    });
    await suite.test("end to end: the stream dying mid-dump leaves a marked partial dump", async () => {
        // after the log frames and two whole data frames, into the third
        await endToEnd("e2e-cut", [], {sinkCutAfter: 80000}, async (result) => {
            assert.equal(result.code, 1);
            assert.match(result.stdout, /-- THE DUMP DID NOT COMPLETE --/);
            assert.match(result.stdout, /text\.bin\s+\(ONLY \d+ KiB OF IT ARRIVED\)/);
            assert.match(result.stdout, /problem: the stream ended without an eof frame/);
            assert.match(result.stdout, /FSD: FAILED: sink send failed: -1/);
            const textBin = await read("e2e-cut/partial/text.bin");
            assert(textBin.length > 0 && textBin.length < 0x20000 && textBin.length % 0x8000 === 0,
                "whole frames only: " + textBin.length);
            assert.equal(await exists("e2e-cut/text.bin"), false, "nothing incomplete sits among complete files");
            const layout = await json("e2e-cut/layout.json");
            assert.equal(layout.complete, false);
            assert.equal(layout.blocks[0].bytes, textBin.length);
        });
    });
    await suite.test("end to end: a payload that cannot dump explains itself, and the run fails", async () => {
        // Its lines come on the loader's log only: there is nothing to send
        // on the sink, and so no dump.
        await endToEnd("e2e-silent", [], async (session) => {
            for (const line of ["FSD: no FS process handle on this boot, nothing to dump.",
                "FSD: kaihen.js closes that handle when the chain ends, so a dump needs a chain"])
                session.log(line);
            session.done();
        }, async (result) => {
            assert.equal(result.code, 1);
            assert.match(result.stdout, /problem: no frames arrived/);
            assert.match(result.stdout, /problem: the console never connected to the sink/);
            assert.match(result.stdout, /no FS process handle on this boot/);
            assert.equal((await text("e2e-silent/console.log")).trim().split("\n").length, 2);
            assert.equal((await json("e2e-silent/layout.json")).log.consoleLogFrom, "loader");
        });
    });
    await suite.test("end to end: a loader that dies without a word is a failed run", async () => {
        await endToEnd("e2e-die", [], (session) => session.die(), async (result) => {
            assert.equal(result.code, 1);
            assert.match(result.stdout, /THE DUMP DID NOT COMPLETE/);
            assert.match(result.stdout, /problem: no frames arrived/);
        });
    });

    await fsp.rm(WORK, {recursive: true, force: true});
    return suite.summary();
}
