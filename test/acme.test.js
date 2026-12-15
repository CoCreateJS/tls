import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import dns from "node:dns/promises";
import { rm } from "node:fs/promises";
import { homedir } from "node:os";
import path from "node:path";
import test from "node:test";
import { kms } from "@cocreate/kms/server";
import { checkCertificate, createSelfSignedCert, init } from "../src/index.js";

const accountKey = kms.generateKeyPair("rsa", { modulusLength: 2048 }).privateKey;
const accountUrl = "https://acme.test/acct/1";
const certificatePair = await createSelfSignedCert("localhost");
const certificate = certificatePair.cert;
const originalFetch = globalThis.fetch;
const originalResolveTxt = dns.resolveTxt;
const originalCreateCSR = kms.createCSR;
let sequence = 0;

function persistentValue(domain, wildcard, format = "accountdigest", accountHashPrefix = "") {
    if (format === "legacy-accounturi") return `letsencrypt.org; accounturi=${accountUrl}${wildcard ? "; policy=wildcard" : ""}`;
    const parsedKey = kms.parsePrivateKey(accountKey);
    const thumbprint = kms.getJwkThumbprint(kms.exportJwk(parsedKey));
    const name = Buffer.from(domain, "ascii");
    const preimage = Buffer.concat([
        Buffer.from([name.length]), name, Buffer.from(thumbprint, "ascii"), Buffer.from(accountUrl, "ascii")
    ]);
    const digest = createHash("sha256").update(preimage).digest("base64url");
    const value = format === "accounturi"
        ? `letsencrypt.org; accounturi=${accountHashPrefix}sha-256/${digest}`
        : `letsencrypt.org; accountdigest=sha-256/${digest}`;
    return `${value}${wildcard ? "; policy=wildcard" : ""}`;
}

function jsonResponse(body, status = 200, headers = {}) {
    return new Response(JSON.stringify(body), {
        status,
        headers: { "content-type": "application/json", "replay-nonce": `nonce-${++sequence}`, ...headers }
    });
}

async function runIssuance({ domain, challengeTypes = ["dns-persist-01", "dns-01"], seed = [], publish = true, concurrent = false, renewal = false, legacyPersistent = false, directoryMeta = { issuerDomainNames: ["letsencrypt.org"] } }) {
    const base = `https://acme-${++sequence}.test`;
    const auths = [
        { url: `${base}/auth/apex`, value: domain, wildcard: false },
        { url: `${base}/auth/wildcard`, value: domain, wildcard: true }
    ];
    const calls = { orders: 0, verified: [], dns: [], creates: [], deletes: [], updates: [] };
    const records = new Map();
    const objectById = new Map();
    const authPolls = new Map();
    let finalized = false;
    let issuedPrivateKey;
    for (const item of seed) records.set(item.owner, [...(records.get(item.owner) ?? []), item.value]);

    const acmeReply = async (url, requestOptions) => {
        if (url === `${base}/new-account`) {
            return jsonResponse({ status: "valid" }, 201, { location: accountUrl });
        }
        if (url === `${base}/new-order`) {
            calls.orders++;
            const payload = JSON.parse(requestOptions.body).payload;
            calls.orderIdentifiers = JSON.parse(Buffer.from(payload, "base64url").toString()).identifiers;
            return jsonResponse({ status: "pending", authorizations: auths.map(auth => auth.url), finalize: `${base}/finalize` }, 201, { location: `${base}/order` });
        }
        const auth = auths.find(item => item.url === url);
        if (auth) {
            const polls = (authPolls.get(url) ?? 0) + 1;
            authPolls.set(url, polls);
            const status = polls > 1 ? "valid" : "pending";
            return jsonResponse({
                status,
                identifier: { type: "dns", value: auth.value },
                wildcard: auth.wildcard,
                challenges: challengeTypes.map(type => ({
                    type,
                    token: `token-${auth.wildcard ? "wildcard" : "apex"}-${type}`,
                    url: `${base}/challenge/${auth.wildcard ? "wildcard" : "apex"}-${type}`,
                    status: "pending",
                    ...(type === "dns-persist-01"
                        ? legacyPersistent
                            ? { "issuer-domain-names": ["letsencrypt.org"] }
                            : { issuerDomainNames: ["letsencrypt.org"] }
                        : {})
                }))
            });
        }
        if (url.startsWith(`${base}/challenge/`)) {
            calls.verified.push(url);
            return jsonResponse({ status: "processing" });
        }
        if (url === `${base}/order`) {
            return jsonResponse({
                status: finalized ? "valid" : calls.verified.length ? "ready" : "pending",
                finalize: `${base}/finalize`,
                ...(finalized ? { certificate: `${base}/certificate` } : {})
            });
        }
        if (url === `${base}/finalize`) {
            finalized = true;
            return jsonResponse({ status: "processing" });
        }
        if (url === `${base}/certificate`) {
            const issued = await kms.createSelfSignedCertificate(issuedPrivateKey, [domain, `*.${domain}`]);
            return new Response(issued, { headers: { "replay-nonce": `nonce-${++sequence}` } });
        }
        throw new Error(`Unexpected ACME request ${url}`);
    };

    globalThis.fetch = async (input, options = {}) => {
        const url = String(input);
        if (options.method === "HEAD") return new Response(null, { headers: { "replay-nonce": `nonce-${++sequence}` } });
        if (url === base) return jsonResponse({ newNonce: `${base}/nonce`, newAccount: `${base}/new-account`, newOrder: `${base}/new-order`, meta: directoryMeta });
        if (options.method === "POST") return acmeReply(url, options);
        throw new Error(`Unexpected fetch ${options.method ?? "GET"} ${url}`);
    };

    dns.resolveTxt = async owner => {
        calls.dns.push(owner);
        const values = publish ? records.get(owner) ?? records.get(owner.split(".")[0]) ?? [] : [];
        return values.map(value => [value]);
    };

    const organizationHost = renewal
        ? { name: domain, cert: certificate, key: certificatePair.key, expires: new Date(Date.now() + 5 * 24 * 60 * 60 * 1000) }
        : { name: domain };

    const server = {
        config: { get: async () => ({}) },
        ingress: { createServer() {} },
        db: {
            getOrganization: async () => ({ uuid: "org-acme-test", host: [organizationHost] }),
            execute: async request => {
                if (request.execute === "db.object.create") {
                    const uuid = `record-${calls.creates.length + 1}`;
                    const created = { ...request.object, uuid };
                    calls.creates.push({ ...request, object: created });
                    objectById.set(uuid, { owner: request.array, value: request.object.data });
                    records.set(request.array, [...(records.get(request.array) ?? []), request.object.data]);
                    return { success: true, object: [created] };
                }
                if (request.execute === "db.object.delete") {
                    calls.deletes.push(request);
                    const item = objectById.get(request.object.uuid);
                    if (item) {
                        records.set(item.owner, (records.get(item.owner) ?? []).filter(value => value !== item.value));
                        objectById.delete(request.object.uuid);
                    }
                    return { success: true };
                }
                calls.updates.push(request);
                return { success: true };
            }
        }
    };

    kms.createCSR = (privateKey, domains) => {
        issuedPrivateKey = privateKey;
        return originalCreateCSR(privateKey, domains);
    };
    const result = concurrent
        ? await initAndCheck(server, domain, base, true)
        : await initAndCheck(server, domain, base);
    if (renewal) {
        const deadline = Date.now() + 10_000;
        while (!calls.updates.length && Date.now() < deadline) await new Promise(resolve => setTimeout(resolve, 5));
    }
    const certDir = path.join(homedir(), ".cocreate", "certificates", domain);
    await rm(certDir, { recursive: true, force: true });
    kms.createCSR = originalCreateCSR;
    return { result, calls, records };
}

async function initAndCheck(server, domain, base, concurrent = false) {
    // init() reuses the caller's server and ACME directory when supplied again.
    await init(server, { directoryUrl: base, accountKey });
    const checks = concurrent
        ? await Promise.all([checkCertificate(domain, "org-acme-test"), checkCertificate(domain, "org-acme-test")])
        : await checkCertificate(domain, "org-acme-test");
    return checks;
}

test.after(() => {
    globalThis.fetch = originalFetch;
    dns.resolveTxt = originalResolveTxt;
});

test("persistent DNS reuses valid apex and wildcard TXT values and takes precedence", async () => {
    const domain = `reuse-${++sequence}.example.test`;
    const owner = `_validation-persist.${domain}`;
    const { result, calls } = await runIssuance({
        domain,
        seed: [
            { owner, value: persistentValue(domain, false) },
            { owner, value: persistentValue(domain, true) }
        ]
    });
    assert.equal(result.valid, true);
    assert.deepEqual(calls.creates, []);
    assert.equal(calls.verified.length, 2);
    assert.ok(calls.verified.every(url => url.endsWith("dns-persist-01")));
    assert.deepEqual(calls.dns, [owner, owner]);
    assert.deepEqual(calls.orderIdentifiers, [{ type: "dns", value: domain }, { type: "dns", value: `*.${domain}` }]);
});

test("missing persistent TXT values are provisioned and retained after resolution", async () => {
    const domain = `persist-${++sequence}.example.test`;
    const { result, calls, records } = await runIssuance({ domain });
    assert.equal(result.valid, true);
    assert.equal(calls.creates.length, 2);
    assert.ok(calls.creates.every(({ storage, database, organizationId, object }) =>
        storage === "dns" && database === domain && organizationId === "org-acme-test" && object.type === "TXT"));
    assert.equal(calls.deletes.length, 0);
    assert.deepEqual(calls.dns, [
        `_validation-persist.${domain}`, `_validation-persist.${domain}`,
        `_validation-persist.${domain}`, `_validation-persist.${domain}`
    ]);
    assert.deepEqual(records.get("_validation-persist"), [persistentValue(domain, false), persistentValue(domain, true)]);
});

test("legacy provider challenge shape provisions its single specified raw account-URI record", async () => {
    const domain = `legacy-${++sequence}.example.test`;
    const { result, calls, records } = await runIssuance({ domain, legacyPersistent: true });
    assert.equal(result.valid, true);
    assert.equal(calls.creates.length, 2);
    assert.deepEqual(records.get("_validation-persist"), [
        persistentValue(domain, false, "legacy-accounturi"), persistentValue(domain, true, "legacy-accounturi")
    ]);
    assert.ok(calls.creates.every(({ object }) => object.data.includes("accounturi=")));
});

test("the advertised account-hash prefix selects the earlier hashed account-URI format", async () => {
    const domain = `hashuri-${++sequence}.example.test`;
    const accountHashPrefix = "https://acme.test/account-hash/";
    const { result, calls, records } = await runIssuance({ domain, directoryMeta: { issuerDomainNames: ["letsencrypt.org"], accountHashPrefix } });
    assert.equal(result.valid, true);
    assert.deepEqual(records.get("_validation-persist"), [
        persistentValue(domain, false, "accounturi", accountHashPrefix),
        persistentValue(domain, true, "accounturi", accountHashPrefix)
    ]);
    assert.ok(calls.creates.every(({ object }) => object.data.includes("accounturi=https://acme.test/account-hash/sha-256/")));
});

test("an unrecognized persistent format falls back to DNS-01 when offered", async () => {
    const domain = `unknownfmt-${++sequence}.example.test`;
    const { result, calls } = await runIssuance({ domain, directoryMeta: {} });
    assert.equal(result.valid, true);
    assert.ok(calls.verified.every(url => url.endsWith("dns-01")));
    assert.ok(calls.creates.every(({ array }) => array === "_acme-challenge"));
});

test("an unresolved TXT value returns without notifying ACME", async () => {
    const domain = `unresolved-${++sequence}.example.test`;
    const { result, calls } = await runIssuance({ domain, publish: false });
    assert.equal(result.valid, false);
    assert.equal(calls.creates.length, 1);
    assert.equal(calls.dns.length, 2);
    assert.equal(calls.verified.length, 0);
});

test("DNS-01 fallback creates and removes only its temporary records", async () => {
    const domain = `dns01-${++sequence}.example.test`;
    const persistOwner = `_validation-persist.${domain}`;
    const { result, calls, records } = await runIssuance({
        domain,
        challengeTypes: ["dns-01"],
        seed: [{ owner: persistOwner, value: persistentValue(domain, true) }]
    });
    assert.equal(result.valid, true);
    assert.equal(calls.creates.length, 2);
    assert.equal(calls.deletes.length, 2);
    assert.deepEqual(records.get(persistOwner), [persistentValue(domain, true)]);
    assert.deepEqual(records.get("_acme-challenge"), []);
    assert.equal(calls.verified.length, 2);
    assert.ok(calls.verified.every(url => url.endsWith("dns-01")));
});

test("a later lifecycle attempt retries after the existing failed-host cooldown", async () => {
    const domain = `retry-${++sequence}.example.test`;
    const owner = `_validation-persist.${domain}`;
    const originalNow = Date.now;
    const first = await runIssuance({ domain, publish: false });
    assert.equal(first.result.valid, false);
    Date.now = () => originalNow() + 6 * 60 * 1000;
    try {
        const second = await runIssuance({ domain, seed: [{ owner, value: persistentValue(domain, false) }, { owner, value: persistentValue(domain, true) }] });
        assert.equal(second.result.valid, true);
        assert.equal(second.calls.orders, 1);
    } finally {
        Date.now = originalNow;
    }
});

test("concurrent certificate checks share one ACME issuance", async () => {
    const domain = `concurrent-${++sequence}.example.test`;
    const { result, calls } = await runIssuance({ domain, concurrent: true });
    assert.equal(result.length, 2);
    assert.ok(result.every(item => item.valid));
    assert.equal(calls.orders, 1);
});

test("an organization certificate inside the renewal window renews through the existing lifecycle", async () => {
    const domain = `renew-${++sequence}.example.test`;
    const { result, calls } = await runIssuance({ domain, renewal: true });
    assert.equal(result.valid, true);
    assert.equal(calls.orders, 1);
    assert.ok(calls.updates.some(request => request.execute === "db.object.update"));
});
