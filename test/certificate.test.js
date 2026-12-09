import assert from "node:assert/strict";
import { execFile, spawn } from "node:child_process";
import { createPrivateKey, X509Certificate } from "node:crypto";
import { once } from "node:events";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import tls from "node:tls";
import { promisify } from "node:util";

const run = promisify(execFile);
const source = new URL("../src/index.js", import.meta.url).href;

async function verifyHandshake(t, credentials) {
    const server = tls.createServer(credentials, socket => socket.end("certificate verified"));
    server.listen(0, "127.0.0.1");
    t.after(() => server.close());
    await once(server, "listening");
    const client = tls.connect({
        host: "127.0.0.1", port: server.address().port, servername: "localhost", ca: credentials.cert
    });
    t.after(() => client.destroy());
    await once(client, "secureConnect");
    assert.equal(client.authorized, true);
    assert.equal((await once(client, "data"))[0].toString(), "certificate verified");
}

test("cross-process persistence supplies the same trusted TLS credentials without openssl on PATH", { timeout: 15_000 }, async t => {
    const home = await mkdtemp(path.join(tmpdir(), "cocreate-tls-test-"));
    t.after(() => rm(home, { recursive: true, force: true }));
    const child = () => run(process.execPath, ["--input-type=module", "-e", `
        import { ensureLocalSelfSignedCert } from ${JSON.stringify(source)};
        const credentials = await Promise.all([
            ensureLocalSelfSignedCert("LOCALHOST."),
            ensureLocalSelfSignedCert("localhost:443")
        ]);
        console.log(JSON.stringify(credentials));
    `], { env: { ...process.env, HOME: home, PATH: "" } }).then(({ stdout }) => JSON.parse(stdout));
    const [[first, second], [third, fourth]] = await Promise.all([child(), child()]);
    for (const pair of [second, third, fourth]) assert.deepEqual(pair, first);

    const directory = path.join(home, ".cocreate", "certificates", ".self-signed", "localhost");
    assert.equal(await readFile(path.join(directory, "fullchain.pem"), "utf8"), first.cert);
    assert.equal(await readFile(path.join(directory, "private-key.pem"), "utf8"), first.key);
    const certificate = new X509Certificate(first.cert);
    assert.ok(certificate.verify(certificate.publicKey));
    assert.ok(certificate.checkPrivateKey(createPrivateKey(first.key)));
    assert.ok(certificate.checkHost("localhost", { subject: "never" }));

    await verifyHandshake(t, first);

    assert.deepEqual((await child())[0], first);
    await writeFile(path.join(directory, "private-key.pem"), "damaged key");
    const [[replacement], [concurrent]] = await Promise.all([child(), child()]);
    assert.deepEqual(replacement, concurrent);
    assert.notEqual(replacement.cert, first.cert);
    assert.ok(new X509Certificate(replacement.cert).checkPrivateKey(createPrivateKey(replacement.key)));
});

test("SIGKILL during publication releases the lock and concurrent waiters recover the same pair", { timeout: 15_000 }, async t => {
    const home = await mkdtemp(path.join(tmpdir(), "cocreate-tls-recovery-"));
    t.after(() => rm(home, { recursive: true, force: true }));
    const directory = path.join(home, ".cocreate", "certificates", ".self-signed", "localhost");
    const pending = path.join(directory, ".certificate-pending");
    // An upgrade also bypasses an abandoned lock directory from the old implementation.
    await mkdir(path.join(directory, ".lock"), { recursive: true });
    const env = { ...process.env, HOME: home, PATH: "" };
    const launch = (code, options) => spawn(process.execPath, ["--input-type=module", "-e", code], { env, ...options });
    const load = `import { ensureLocalSelfSignedCert } from ${JSON.stringify(source)};`;
    const holder = launch(`
        import fs from "node:fs/promises";
        import path from "node:path";
        ${load}
        const rename = fs.rename;
        fs.rename = async (from, to) => {
            await rename(from, to);
            if (path.basename(path.dirname(from)) === ".certificate-pending" &&
                path.basename(to) === "private-key.pem") {
                process.send("key published");
                await new Promise(() => setInterval(() => {}, 1000));
            }
        };
        await ensureLocalSelfSignedCert("localhost");
    `, { stdio: ["ignore", "ignore", "inherit", "ipc"] });
    t.after(() => holder.kill("SIGKILL"));
    const holderExit = once(holder, "exit");
    assert.equal((await Promise.race([once(holder, "message"), holderExit]))[0], "key published");
    const cert = await readFile(path.join(pending, "fullchain.pem"), "utf8");
    const key = await readFile(path.join(directory, "private-key.pem"), "utf8");

    const contender = async () => {
        const child = launch(`
            import { DatabaseSync } from "node:sqlite";
            ${load}
            const exec = DatabaseSync.prototype.exec;
            let reported = false;
            DatabaseSync.prototype.exec = function (sql) {
                try {
                    return exec.call(this, sql);
                } catch (error) {
                    if (!reported && error.errcode === 5) {
                        reported = true;
                        process.send("waiting");
                    }
                    throw error;
                }
            };
            process.send(await ensureLocalSelfSignedCert("localhost"));
        `, { stdio: ["ignore", "ignore", "inherit", "ipc"] });
        t.after(() => child.kill("SIGKILL"));
        const exit = once(child, "exit");
        assert.equal((await Promise.race([once(child, "message"), exit]))[0], "waiting");
        return { result: Promise.race([once(child, "message"), exit]) };
    };

    const contenders = await Promise.all([contender(), contender()]);
    await assert.rejects(readFile(path.join(directory, "fullchain.pem")), { code: "ENOENT" });
    holder.kill("SIGKILL");
    assert.deepEqual(await holderExit, [null, "SIGKILL"]);

    const results = await Promise.all(contenders.map(({ result }) => result));
    for (const [credentials] of results) assert.deepEqual(credentials, { cert, key, domain: "localhost" });
    await assert.rejects(readFile(path.join(pending, "fullchain.pem")), { code: "ENOENT" });
    assert.ok(new X509Certificate(cert).checkPrivateKey(createPrivateKey(key)));
    await verifyHandshake(t, { cert, key });
});
