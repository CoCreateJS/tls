/********************************************************************************
 * Copyright (C) 2026 CoCreate and Contributors.
 *
 * Licensed under GNU AGPLv3.
 ********************************************************************************/

import fs from "node:fs/promises";
import { existsSync } from "node:fs";
import { X509Certificate, createHash, createPrivateKey } from "node:crypto";
import { isIP } from "node:net";
import { homedir } from "node:os";
import tls from "node:tls";
import { DatabaseSync } from "node:sqlite";
import path from "node:path";
import dns from "node:dns/promises";
import { setTimeout as delay } from "node:timers/promises";
import { dotNotationToObject } from "@cocreate/utils";
import { kms } from "@cocreate/kms/server";

/**
 * ACME Directory URLs for Let's Encrypt environments.
 */
const CERTIFICATES_DIRECTORY = Object.freeze({
    LETSENCRYPT_PRODUCTION: "https://acme-v02.api.letsencrypt.org/directory",
    LETSENCRYPT_STAGING: "https://acme-staging-v02.api.letsencrypt.org/directory"
});

/**
 * Default configuration state object for the certificate package.
 * @public
 * @environment server
 */
export const certificatesConfig = {
    cache: true,
    cacheTTL: 10 * 60 * 1000, // 10 minutes
    environment: "production"
};

let server = null;
let client = null;
const KEY_PATH = path.join(homedir(), ".cocreate", "certificates") + path.sep;
const localCertificates = new Map();

function logPrefix() {
    const workerId = server?.workerId || process.env.WORKER_ID;
    return `[@cocreate/tls] ${workerId ? `[WORKER ${workerId}]` : '[PRIMARY]'}`;
}

// In-flight request deduplication map (domain -> Promise)
const inflightRequests = new Map();
// Cache for active certificates metadata in memory
const certificatesCache = new Map();
// Cooldown tracker for failed host certificate attempts (domain -> timestamp)
const failedHosts = new Map();
const FAILED_COOLDOWN_MS = 5 * 60 * 1000; // 5 minutes

// TLS SecureContext cache for fast SNI handshakes
const secureContextCache = new Map();
const blockedOrganizations = new Map();
let balanceListenerBound = false;

function bindBalanceListener() {
    if (balanceListenerBound) return;
    balanceListenerBound = true;

    process.on("organization.balance", (data = {}) => {
        if (!data.organizationId) return;
        const numericBalance = Number(data.balance);
        const organizationBalance = typeof data.organizationBalance === "boolean"
            ? data.organizationBalance
            : Number.isFinite(numericBalance)
                ? numericBalance > 0
                : undefined;
        if (organizationBalance === false) {
            blockedOrganizations.set(String(data.organizationId), {
                balance: data.balance,
                currency: data.currency
            });
        } else if (organizationBalance === true) {
            blockedOrganizations.delete(String(data.organizationId));
        }
    });
}

// Random jitter (0 to 6 days) to stagger background renewals across instances
const RENEWAL_JITTER_DAYS = Math.floor(Math.random() * 7);

setInterval(() => {
    if (!certificatesConfig.cache) {
        if (secureContextCache.size > 0) {
            secureContextCache.clear();
        }
        return;
    }
    const now = Date.now();
    const ttl = certificatesConfig.cacheTTL || (10 * 60 * 1000);
    for (const [domain, data] of secureContextCache.entries()) {
        if (now - data.timestamp > ttl) {
            secureContextCache.delete(domain);
        }
    }
}, 60 * 1000).unref();

/**
 * Standardizes host headers by stripping ports, handling IPv6 brackets, and lowercasing.
 * @param {string} rawHost - Raw host string from HTTP/TLS headers.
 * @returns {string} Normalized domain name.
 * @private
 * @environment server
 */
function normalizeDomain(rawHost) {
    if (!rawHost || typeof rawHost !== "string") return "";
    let domain = rawHost.trim().toLowerCase();

    // Strip IPv6 port if formatted as [::1]:8080
    if (domain.startsWith("[")) {
        const closingBracket = domain.indexOf("]");
        if (closingBracket !== -1) {
            return domain.substring(1, closingBracket);
        }
    }

    // Strip standard IPv4 or hostname port
    const colonIndex = domain.indexOf(":");
    if (colonIndex !== -1) {
        domain = domain.substring(0, colonIndex);
    }

    return domain;
}

/**
 * Checks whether a given host or IP address represents a local loopback interface.
 * @param {string} rawHost - Target host or IP string.
 * @returns {boolean} True if host is localhost/loopback.
 * @public
 * @environment server
 */
export function isLocalHost(rawHost) {
    if (!rawHost || typeof rawHost !== "string") return false;
    const domain = normalizeDomain(rawHost);
    return domain === "localhost" ||
        domain === "127.0.0.1" ||
        domain === "::1" ||
        domain.endsWith(".local") ||
        domain.endsWith(".localhost");
}

/**
 * Computes directory URL based on options or configuration state.
 * @param {Object} options - Configuration options.
 * @returns {string} ACME Directory URL.
 * @private
 * @environment server
 */
function getDirectoryUrl(options = {}) {
    if (options.directoryUrl) return options.directoryUrl;

    const env = (
        options.environment ||
        options.env ||
        (options.production === true ? "production" : options.staging === true ? "staging" : certificatesConfig.environment)
    ).toLowerCase();

    return env === "production"
        ? CERTIFICATES_DIRECTORY.LETSENCRYPT_PRODUCTION
        : CERTIFICATES_DIRECTORY.LETSENCRYPT_STAGING;
}

/**
 * Loads dynamic system and database configurations for certificates.
 * @returns {Promise<Object>} Updated certificates configuration.
 * @private
 * @environment server
 */
async function loadCertificatesConfig() {
    try {
        const sysConfig = await server.config.get('certificates');

        let dbConfig = null;
        if (server && server.host) {
            dbConfig = await server.config.query('certificates');
        }

        const normalizedSys = sysConfig && sysConfig.certificates ? sysConfig : { certificates: sysConfig };
        if (normalizedSys.certificates) {
            dotNotationToObject(certificatesConfig, normalizedSys);
        }

        if (dbConfig) {
            const normalizedDb = dbConfig && dbConfig.certificates ? dbConfig : { certificates: dbConfig };
            if (normalizedDb.certificates) {
                dotNotationToObject(certificatesConfig, normalizedDb);
            }
        }
    } catch (error) {
        console.error(`${logPrefix()} Failed to load certificates configuration:`, error.message);
    }

    return certificatesConfig;
}

/**
 * Native ACME v2 Protocol Client supporting RFC 8555 workflows.
 */
class NativeCertificatesClient {
    constructor(options = {}) {
        this.directoryUrl = getDirectoryUrl(options);

        let accountKey = options.accountKey;
        if (typeof accountKey === "string") {
            accountKey = kms.parsePrivateKey(accountKey);
        } else if (!accountKey) {
            const keyPair = kms.generateKeyPair("rsa", { modulusLength: 2048 });
            accountKey = kms.parsePrivateKey(keyPair.privateKey);
        }

        this.accountKey = accountKey;
        this.accountUrl = null;
        this.nonce = null;
        this.directory = null;
        this.initPromise = null;
        this.accountInitPromise = null;

        this.jwk = kms.exportJwk(this.accountKey);
        this.jwkThumbprint = kms.getJwkThumbprint(this.jwk);
    }

    /**
     * Initializes the client by fetching directory endpoints and initial anti-replay nonce.
 * @public
 * @environment server
 */
    async init() {
        if (this.directory) return;
        if (!this.initPromise) {
            this.initPromise = (async () => {
                const res = await fetch(this.directoryUrl);
                if (!res.ok) {
                    throw new Error(`Failed to fetch ACME TLS Directory (${res.status}): ${await res.text()}`);
                }
                this.directory = await res.json();
                await this.fetchNonce();
            })();
        }
        try {
            await this.initPromise;
        } catch (error) {
            this.initPromise = null;
            this.directory = null;
            this.nonce = null;
            throw error;
        }
    }

    /**
     * Fetches a fresh anti-replay nonce from the ACME server.
 * @private
 * @environment server
 */
    async fetchNonce() {
        if (!this.directory || !this.directory.newNonce) {
            throw new Error("ACME directory not initialized");
        }
        const res = await fetch(this.directory.newNonce, { method: "HEAD" });
        const nonceHeader = res.headers.get("replay-nonce");
        if (!nonceHeader) {
            throw new Error("ACME server did not return replay-nonce header");
        }
        this.nonce = nonceHeader;
    }

    /**
     * Sends a JWS-signed POST request to the ACME server with automatic nonce retries.
     * @param {string} url - Destination endpoint URL.
     * @param {Object|string} payload - Request payload object or empty string.
     * @param {number} attempt - Current retry count.
     * @returns {Promise<Response>} Fetch Response object.
 * @private
 * @environment server
 */
    async postJws(url, payload, attempt = 0) {
        const MAX_NONCE_RETRIES = 3;

        if (!this.nonce) {
            await this.fetchNonce();
        }

        // Auto-register account on first authenticated call
        if (!this.accountUrl && this.directory && url !== this.directory.newAccount) {
            if (!this.accountInitPromise) {
                this.accountInitPromise = this.createAccount({ termsOfServiceAgreed: true });
            }
            await this.accountInitPromise;
        }

        const header = {
            nonce: this.nonce,
            url,
            ...(this.accountUrl ? { kid: this.accountUrl } : { jwk: this.jwk })
        };

        const body = kms.createJWS(header, payload, this.accountKey);

        const res = await fetch(url, {
            method: "POST",
            headers: { "Content-Type": "application/jose+json" },
            body
        });

        const nextNonce = res.headers.get("replay-nonce");
        if (nextNonce) {
            this.nonce = nextNonce;
        }

        if (!res.ok) {
            let errorData = {};
            try {
                errorData = await res.clone().json();
            } catch {
                // Ignore parsing errors for non-JSON ACME error responses
            }

            const isBadNonce = errorData.type === "urn:ietf:params:acme:error:badNonce" ||
                errorData.type === "urn:ietf:params:certificates:error:badNonce";

            if (isBadNonce && attempt < MAX_NONCE_RETRIES) {
                await this.fetchNonce();
                return this.postJws(url, payload, attempt + 1);
            }
        }

        return res;
    }

    /**
     * Creates or registers an ACME account.
 * @private
 * @environment server
 */
    async createAccount(options = {}) {
        const payload = {
            termsOfServiceAgreed: options.termsOfServiceAgreed ?? true,
            contact: options.email ? (Array.isArray(options.email) ? options.email : [`mailto:${options.email}`]) : undefined
        };

        const res = await this.postJws(this.directory.newAccount, payload);
        if (!res.ok && res.status !== 200 && res.status !== 201) {
            throw new Error(`ACME Account Creation Failed (${res.status}): ${await res.text()}`);
        }

        this.accountUrl = res.headers.get("location");
        return await res.json();
    }

    /**
     * Initiates a new certificate order for given hostnames.
 * @private
 * @environment server
 */
    async createOrder(domains) {
        const identifiers = domains.map(domain => ({ type: "dns", value: domain }));
        const res = await this.postJws(this.directory.newOrder, { identifiers });

        if (!res.ok) {
            throw new Error(`ACME Order Creation Failed (${res.status}): ${await res.text()}`);
        }

        const orderLocation = res.headers.get("location");
        const orderData = await res.json();
        return { ...orderData, url: orderLocation };
    }

    /**
     * Retrieves authorization objects associated with an order.
 * @private
 * @environment server
 */
    async getAuthorizations(order) {
        const authorizations = [];
        for (const authUrl of order.authorizations) {
            const res = await this.postJws(authUrl, "");
            const authData = await res.json();
            authorizations.push({ ...authData, url: authUrl });
        }
        return authorizations;
    }

    /**
 * Calculates the ACME account key authorization string.
 * @private
 * @environment server
 */
    getKeyAuthorization(token) {
        return `${token}.${this.jwkThumbprint}`;
    }

    getPersistentRecord(domain, issuer, wildcard, format) {
        const policy = wildcard ? "; policy=wildcard" : "";
        const domainBytes = Buffer.from(domain, "ascii");
        const keyBytes = Buffer.from(this.jwkThumbprint, "ascii");
        const accountBytes = Buffer.from(this.accountUrl, "ascii");
        const preimage = Buffer.concat([Buffer.from([domainBytes.length]), domainBytes, keyBytes, accountBytes]);
        const digest = createHash("sha256").update(preimage).digest("base64url");
        if (format === "accounturi") return `${issuer}; accounturi=${this.directory.meta.accountHashPrefix}sha-256/${digest}${policy}`;
        if (format === "legacy-accounturi") return `${issuer}; accounturi=${this.accountUrl}${policy}`;
        return `${issuer}; accountdigest=sha-256/${digest}${policy}`;
    }

    /**
     * Notifies ACME server to perform challenge validation.
 * @private
 * @environment server
 */
    async verifyChallenge(challengeUrl) {
        const res = await this.postJws(challengeUrl, {});
        if (!res.ok) {
            throw new Error(`Failed to notify ACME challenge verification (${res.status}): ${await res.text()}`);
        }
        return await res.json();
    }

    /**
     * Polls authorization status until valid or failed.
 * @private
 * @environment server
 */
    async pollAuthorization(authUrl, maxAttempts = 15, delayMs = 2000) {
        for (let i = 0; i < maxAttempts; i++) {
            const res = await this.postJws(authUrl, "");
            const authData = await res.json();

            if (authData.status === "valid") {
                return authData;
            }

            if (authData.status === "invalid") {
                const challengeWithError = authData.challenges?.find(c => c.error);
                const errorDetail = challengeWithError
                    ? JSON.stringify(challengeWithError.error)
                    : JSON.stringify(authData);
                throw new Error(`ACME Authorization failed with status 'invalid': ${errorDetail}`);
            }

            await new Promise(resolve => setTimeout(resolve, delayMs));
        }

        throw new Error(`Timed out waiting for ACME Authorization status to reach 'valid'`);
    }

    /**
     * Polls order status until ready or valid.
 * @private
 * @environment server
 */
    async pollOrder(orderUrl, targetStatus = "ready", maxAttempts = 10, delayMs = 2000) {
        for (let i = 0; i < maxAttempts; i++) {
            const res = await this.postJws(orderUrl, "");
            const orderData = await res.json();

            if (orderData.status === targetStatus || orderData.status === "valid") {
                return orderData;
            }

            if (orderData.status === "invalid") {
                throw new Error(`ACME Order processing failed with status 'invalid': ${JSON.stringify(orderData)}`);
            }

            await new Promise(resolve => setTimeout(resolve, delayMs));
        }

        throw new Error(`Timed out waiting for ACME Order status to reach '${targetStatus}'`);
    }

    /**
     * Submits PKCS#10 CSR to finalize certificate order.
 * @private
 * @environment server
 */
    async finalizeOrder(order, domainPrivateKey, domains) {
        const csrBase64Url = kms.createCSR(domainPrivateKey, domains);
        const res = await this.postJws(order.finalize, { csr: csrBase64Url });

        if (!res.ok) {
            throw new Error(`ACME Finalize Order Failed (${res.status}): ${await res.text()}`);
        }

        return await res.json();
    }

    /**
     * Downloads signed PEM certificate chain from ACME endpoint.
 * @private
 * @environment server
 */
    async downloadCertificate(certificateUrl) {
        const res = await this.postJws(certificateUrl, "");
        if (!res.ok) {
            throw new Error(`Failed to download certificate (${res.status}): ${await res.text()}`);
        }
        return await res.text();
    }
}

function selfSignedDomain(rawHost) {
    const host = typeof rawHost === "string" ? rawHost.trim() : rawHost;
    const authority = typeof host === "string" && host.match(/^(\[[^\]]+\]|[^:[\]]+):[0-9]+$/);
    return kms.normalizeCertificateIdentity(authority ? authority[1] : host);
}

/**
 * Create a self-signed X.509 certificate for a DNS hostname or IP address.
 * @param {string} rawHost - Certificate identity.
 * @returns {Promise<{cert: string, key: string, domain: string}>}
 * @public
 * @environment server
 */
export async function createSelfSignedCert(rawHost = "localhost") {
    const domain = selfSignedDomain(rawHost);
    const { privateKey: key } = kms.generateKeyPair("rsa", { modulusLength: 2048 });
    return { cert: kms.createSelfSignedCertificate(key, [domain]), key, domain };
}

async function withCertificateLock(directory, operation) {
    await fs.mkdir(directory, { recursive: true, mode: 0o700 });
    // Shared mounts must enforce SQLite file locks across all hosts.
    const lock = new DatabaseSync(path.join(directory, ".certificate-lock.sqlite"));
    const deadline = Date.now() + 30_000;
    try {
        for (;;) {
            try {
                lock.exec("BEGIN IMMEDIATE");
                break;
            } catch (error) {
                if ((error.errcode & 0xff) !== 5 || Date.now() >= deadline) throw error; // SQLITE_BUSY
                await delay(25);
            }
        }
        await publishCertificatePair(directory);
        return await operation();
    } finally {
        lock.close();
    }
}

async function readCertificatePair(directory, encoding) {
    const [cert, key] = await Promise.all([
        fs.readFile(path.join(directory, "fullchain.pem"), encoding),
        fs.readFile(path.join(directory, "private-key.pem"), encoding)
    ]);
    const certificate = new X509Certificate(cert);
    if (!certificate.checkPrivateKey(createPrivateKey(key))) {
        throw new Error("Certificate and private key do not match");
    }
    return { cert, key, certificate };
}

const certificateFiles = ["private-key.pem", "fullchain.pem"];

async function publishCertificatePair(directory) {
    const pending = path.join(directory, ".certificate-pending");
    for (const filename of certificateFiles) {
        try {
            await fs.rename(path.join(pending, filename), path.join(directory, filename));
        } catch (error) {
            if (error.code !== "ENOENT") throw error;
        }
    }
    try {
        await fs.rmdir(pending);
    } catch (error) {
        if (error.code !== "ENOENT") throw error;
    }
}

async function writeCertificatePair(directory, { cert, key }) {
    const staging = path.join(directory, ".certificate-staging");
    const pending = path.join(directory, ".certificate-pending");
    await fs.rm(staging, { recursive: true, force: true });
    await fs.mkdir(staging, { mode: 0o700 });
    await fs.writeFile(path.join(staging, certificateFiles[0]), key, { mode: 0o600 });
    await fs.writeFile(path.join(staging, certificateFiles[1]), cert, { mode: 0o600 });

    // Record both files before either live file changes. If a process dies
    // between renames, the next lock holder finishes publishing the pair.
    await fs.rename(staging, pending);
    await publishCertificatePair(directory);
}

async function loadOrCreateSelfSignedCert(domain) {
    const directory = path.join(KEY_PATH, ".self-signed", domain);
    return withCertificateLock(directory, async () => {
        try {
            const { cert, key, certificate } = await readCertificatePair(directory, "utf8");
            const matchesHost = isIP(domain)
                ? certificate.checkIP(domain)
                : certificate.checkHost(domain, { subject: "never" });
            const now = Date.now();
            if (matchesHost && Date.parse(certificate.validFrom) <= now && now < Date.parse(certificate.validTo)) {
                return { cert, key, domain };
            }
        } catch (error) {
            if (error.syscall && error.code !== "ENOENT") throw error;
        }

        const credentials = await createSelfSignedCert(domain);
        await writeCertificatePair(directory, credentials);
        return credentials;
    });
}

/**
 * Reuse or create a locally stored self-signed certificate.
 * @public
 * @environment server
 */
export function ensureLocalSelfSignedCert(rawHost = "localhost") {
    const domain = selfSignedDomain(rawHost);
    if (!localCertificates.has(domain)) {
        localCertificates.set(domain, loadOrCreateSelfSignedCert(domain)
            .finally(() => localCertificates.delete(domain)));
    }
    return localCertificates.get(domain);
}

/**
 * Generates HTTPS options object for Node.js https/http2 server instances.
 * @param {Object} [serverInstance] - Server context instance.
 * @returns {Object} HTTPS options with a dynamic SNICallback handler.
 * @public
 * @environment server
 */
export function getHttpsOptions(serverInstance = null) {
    if (serverInstance) server = serverInstance;
    return {
        /**
         *
 * @public
 * @environment server
 */
        SNICallback: (domainName, cb) => SNICallback(domainName, cb)
    };
}

/**
 *
 * @public
 * @environment server
 */
export const createHttpsOptions = getHttpsOptions;

/**
 * Performs pre-flight DNS A/AAAA check for domain resolution.
 * @private
 * @environment server
 */
/**
 * Parses expiration date from PEM certificate.
 * @private
 * @environment server
 */
function readCertificateExpiry(certPem) {
    try {
        if (!certPem) return null;
        const pemString = typeof certPem !== "string" ? certPem.toString() : certPem;
        const expiry = kms.readCertificateExpiry(pemString);
        if (expiry) {
            const date = new Date(expiry);
            if (!isNaN(date.getTime())) return date;
        }
        return null;
    } catch {
        return null;
    }
}

/**
 * Checks if expiration timestamp is still in the future.
 * @private
 * @environment server
 */
function isValid(expires) {
    if (!expires) return false;
    const expiryDate = typeof expires === "string" || typeof expires === "number" ? new Date(expires) : expires;
    if (!expiryDate || isNaN(new Date(expiryDate).getTime())) return false;
    return new Date() < new Date(expiryDate);
}

/**
 * Determines if a certificate is due for renewal based on threshold and random jitter.
 * @private
 * @environment server
 */
function shouldRenew(expires) {
    if (!expires) return true;
    const expiryDate = typeof expires === "string" || typeof expires === "number" ? new Date(expires) : expires;
    if (!expiryDate || isNaN(new Date(expiryDate).getTime())) return true;

    const thresholdDate = new Date();
    thresholdDate.setDate(thresholdDate.getDate() + 30 - RENEWAL_JITTER_DAYS);
    return thresholdDate >= new Date(expiryDate);
}

/**
 * Validates whether certificate is active and not within expiration buffer window.
 * @private
 * @environment server
 */
function isCertificateValid(certPem, renewDaysBeforeExpiry = 30) {
    try {
        const expiryDate = readCertificateExpiry(certPem);
        if (!expiryDate) return false;
        const msPerDay = 1000 * 60 * 60 * 24;
        const daysRemaining = (expiryDate.getTime() - Date.now()) / msPerDay;

        return daysRemaining > renewDaysBeforeExpiry;
    } catch {
        return false;
    }
}

/**
 * Asynchronously loads private key and certificate chain from local disk storage.
 * @param {string} rawDomain - Target domain name.
 * @returns {Promise<{key: Buffer, cert: Buffer}>} Certificate credentials object.
 * @private
 * @environment server
 */
async function load(rawDomain) {
    const domain = normalizeDomain(rawDomain);
    const targetPath = `${KEY_PATH}${domain}/`;
    try {
        const { key, cert } = await withCertificateLock(targetPath, () => readCertificatePair(targetPath));
        return { key, cert };
    } catch (error) {
        console.error(`${logPrefix()} Error loading SSL certificates for domain "${domain}":`, error.message);
        throw error;
    }
}

/**
 * Asynchronously writes certificate credentials to local disk storage and notifies server.
 * @private
 * @environment server
 */
async function set(rawHost, expires, organizationId, hostKeyPath, cert, key) {
    const domain = normalizeDomain(rawHost);
    const targetPath = hostKeyPath || `${KEY_PATH}${domain}/`;

    if (cert && key) {
        try {
            if (!new X509Certificate(cert).checkPrivateKey(createPrivateKey(key))) {
                throw new Error("Certificate and private key do not match");
            }
            await withCertificateLock(targetPath, () => writeCertificatePair(targetPath, { cert, key }));
        } catch (err) {
            console.error(`${logPrefix()} Failed writing certificates to disk for "${domain}":`, err.message);
            throw err;
        }
    }

    if (server && server.ingress && typeof server.ingress.createServer === "function") {
        try {
            server.ingress.createServer(domain);
        } catch (err) {
            console.error(`${logPrefix()} Failed calling ingress.createServer for "${domain}":`, err.message);
        }
    }

    certificatesCache.set(domain, { expires, organizationId });
    failedHosts.delete(domain);
}

/**
 * Issues ACME certificate workflow for target host.
 * @private
 * @environment server
 */
async function request(rawHost, hostPosition, hostObject, organizationId) {
    const domain = normalizeDomain(rawHost);
    const hostKeyPath = `${KEY_PATH}${domain}/`;

    try {
        await fs.mkdir(hostKeyPath, { recursive: true, mode: 0o700 });

        const domains = [domain, `*.${domain}`];
        const domainKeyPair = kms.generateKeyPair("rsa", { modulusLength: 2048 });
        const domainPrivateKeyPem = domainKeyPair.privateKey;

        if (!client) {
            throw new Error("NativeCertificatesClient has not been initialized. Call init() first.");
        }

        await client.init();
        const order = await client.createOrder(domains);
        const authorizations = await client.getAuthorizations(order);

        for (const auth of authorizations) {
            if (auth.status === "valid") continue;

            const persistentChallenge = auth.challenges.find(c => c.type === "dns-persist-01");
            const dnsChallenge = auth.challenges.find(c => c.type === "dns-01");
            const challenge = persistentChallenge && (
                Array.isArray(persistentChallenge["issuer-domain-names"]) ||
                Array.isArray(client.directory?.meta?.issuerDomainNames) &&
                    typeof client.directory?.meta?.accountHashPrefix === "string" ||
                Array.isArray(client.directory?.meta?.issuerDomainNames) &&
                    Array.isArray(persistentChallenge.issuerDomainNames)
            ) ? persistentChallenge : dnsChallenge;
            if (!challenge) throw new Error(`ACME provider offers neither dns-persist-01 nor dns-01 for ${auth.identifier.value}`);

            const usingPersistentChallenge = challenge === persistentChallenge;
            const wildcardAuthorization = auth.wildcard === true;
            const recordDomain = normalizeDomain(auth.identifier.value);
            const owner = usingPersistentChallenge ? `_validation-persist.${recordDomain}` : `_acme-challenge.${recordDomain}`;
            let expectedValue;
            if (usingPersistentChallenge) {
                const legacyAccountUri = Array.isArray(persistentChallenge["issuer-domain-names"]);
                const issuers = legacyAccountUri ? persistentChallenge["issuer-domain-names"] : persistentChallenge.issuerDomainNames;
                if (!Array.isArray(issuers) || !issuers.length || issuers.length > 10)
                    throw new Error(`Malformed dns-persist-01 issuerDomainNames for ${recordDomain}`);
                if (!client.accountUrl) throw new Error("ACME account URL is unavailable for dns-persist-01");
                const format = legacyAccountUri
                    ? "legacy-accounturi"
                    : typeof client.directory?.meta?.accountHashPrefix === "string"
                        ? "accounturi"
                        : "accountdigest";
                expectedValue = client.getPersistentRecord(recordDomain, issuers[0], wildcardAuthorization, format);
            } else {
                const keyAuthorization = client.getKeyAuthorization(challenge.token);
                expectedValue = createHash("sha256").update(keyAuthorization).digest("base64url");
            }

            const resolveTxt = async () => {
                try {
                    return (await dns.resolveTxt(owner)).map(parts => parts.join(""));
                } catch {
                    return [];
                }
            };

            const persistent = usingPersistentChallenge;
            const created = [];
            try {
                let records = await resolveTxt();
                if (!records.includes(expectedValue)) {
                    const result = await server.db.execute({
                        execute: "db.object.create",
                        storage: "dns",
                        database: recordDomain,
                        array: owner.split(".")[0],
                        object: { type: "TXT", ttl: 300, data: expectedValue },
                        organizationId
                    });
                    const record = result?.object?.[0];
                    if (record?.uuid) created.push(record.uuid);
                    records = await resolveTxt();
                }
                if (!records.includes(expectedValue)) {
                    console.error(`${logPrefix()} TXT challenge record is not publicly resolvable at ${owner}`);
                    return false;
                }
                await client.verifyChallenge(challenge.url);
                await client.pollAuthorization(auth.url);
            } finally {
                if (!persistent && created.length) {
                    for (const uuid of created) {
                        await server.db.execute({
                            execute: "db.object.delete",
                            storage: "dns",
                            database: recordDomain,
                            array: owner.split(".")[0],
                            object: { uuid },
                            organizationId
                        }).catch(err => console.error(`${logPrefix()} DNS challenge cleanup error:`, err.message));
                    }
                }
            }
        }

        const readyOrder = await client.pollOrder(order.url, "ready");
        await client.finalizeOrder(readyOrder, domainPrivateKeyPem, domains);

        const validOrder = await client.pollOrder(order.url, "valid");
        const cert = await client.downloadCertificate(validOrder.certificate);
        const expires = readCertificateExpiry(cert);

        await set(domain, expires, organizationId, hostKeyPath, cert, domainPrivateKeyPem);

        if (server && server.db && organizationId && hostPosition !== undefined) {
            server.db.execute({
                execute: "db.object.update",
                host: domain,
                array: "organizations",
                object: {
                    uuid: organizationId,
                    [`host[${hostPosition}]`]: { ...hostObject, name: domain, cert, key: domainPrivateKeyPem, expires }
                },
                organizationId
            }).catch(err => console.error(`${logPrefix()} Database update failed for host "${domain}":`, err.message));
        }

        return true;
    } catch (error) {
        console.error(`${logPrefix()} Certificate creation failed for host "${domain}": ${error.message}`);
        return false;
    }
}

/**
 * Fetches certificate record from organization store or requests dynamic provision.
 * @private
 * @environment server
 */
async function get(rawHost, organizationId) {
    const domain = normalizeDomain(rawHost);
    const hostKeyPath = `${KEY_PATH}${domain}/`;
    let hostPosition, hostObject;

    if (typeof server?.db?.getOrganization !== 'function') {
        console.error(`${logPrefix()} Aborting certificate lookup for host "${domain}": Server DB organization lookup unavailable.`);
        return false;
    }

    let organization;
    try {
        organization = await server.db.getOrganization({ host: domain, organizationId });
    } catch (error) {
        console.error(`${logPrefix()} DB error fetching organization for host "${domain}":`, error.message);
        return false;
    }

    if (organization?.object) {
        organization = Array.isArray(organization.object) ? organization.object[0] : organization.object;
    } else if (Array.isArray(organization)) {
        organization = organization[0];
    }

    if (!organization || organization.error) {
        if (organization?.error) {
            console.error(`${logPrefix()} Organization query error for host "${domain}":`, organization.error);
        }
        return false;
    }

    if (!organizationId && organization.uuid) {
        organizationId = organization.uuid;
    }

    let domainMatched = false;
    if (Array.isArray(organization.host)) {
        for (let i = 0; i < organization.host.length; i++) {
            const hostItem = organization.host[i];
            const hostName = typeof hostItem === "string" ? hostItem : hostItem?.name;

            if (hostName && normalizeDomain(hostName) === domain) {
                domainMatched = true;
                hostPosition = i;
                hostObject = typeof hostItem === "object" ? hostItem : { name: hostItem };

                const certPem = hostObject.cert;
                const keyPem = hostObject.key;

                if (certPem && keyPem) {
                    const expires = hostObject.expires || readCertificateExpiry(certPem);

                    if (isValid(expires)) {
                        await set(domain, expires, organizationId, hostKeyPath, certPem, keyPem);

                        if (shouldRenew(expires)) {
                            request(domain, hostPosition, hostObject, organizationId).catch(err => {
                                console.error(`${logPrefix()} Background renewal failed for "${domain}":`, err.message);
                            });
                        }
                        return true;
                    }
                }
                break;
            }
        }
    }

    if (!domainMatched) {
        return false;
    }

    return await request(domain, hostPosition, hostObject, organizationId);
}

/**
 * Primary check function for validating, reading, or ordering dynamic certificates.
 * @private
 * @environment server
 */
async function check(rawHost, organizationId) {
    if (!rawHost) return false;
    const domain = normalizeDomain(rawHost);

    if (domain === "localhost" || domain === "127.0.0.1" || isLocalHost(domain)) {
        return true;
    }

    if (certificatesCache.has(domain)) {
        const cachedCert = certificatesCache.get(domain);
        if (isValid(cachedCert.expires)) {
            return true;
        }
        certificatesCache.delete(domain);
    }

    if (failedHosts.has(domain)) {
        const lastAttempt = failedHosts.get(domain);
        if (Date.now() - lastAttempt < FAILED_COOLDOWN_MS) {
            return false;
        }
        failedHosts.delete(domain);
    }

    const hostKeyPath = `${KEY_PATH}${domain}/`;
    const fullchainPath = `${hostKeyPath}fullchain.pem`;
    const privateKeyPath = `${hostKeyPath}private-key.pem`;

    if (existsSync(fullchainPath) && existsSync(privateKeyPath)) {
        try {
            const { cert } = await withCertificateLock(hostKeyPath, () => readCertificatePair(hostKeyPath, "utf8"));
            const expires = readCertificateExpiry(cert);

            if (isValid(expires)) {
                await set(domain, expires, organizationId, hostKeyPath);

                if (shouldRenew(expires)) {
                    get(domain, organizationId).catch(err => {
                        console.error(`${logPrefix()} Background renewal check failed for "${domain}":`, err.message);
                    });
                }
                return true;
            }
        } catch (e) {
            console.error(`${logPrefix()} Error reading local certificate for ${domain}:`, e.message);
        }
    }

    // Deduplicate simultaneous requests for the same domain
    if (!inflightRequests.has(domain)) {
        const resolvePromise = (async () => {
            try {
                const result = await get(domain, organizationId);
                if (result) {
                    failedHosts.delete(domain);
                } else {
                    failedHosts.set(domain, Date.now());
                }
                return result;
            } catch (err) {
                console.error(`${logPrefix()} Exception during certificate resolution for "${domain}":`, err.message);
                failedHosts.set(domain, Date.now());
                throw err;
            } finally {
                inflightRequests.delete(domain);
            }
        })();

        inflightRequests.set(domain, resolvePromise);
    }

    return await inflightRequests.get(domain);
}

/**
 * Resolves the request host to its organization and applies the prepaid
 * balance gate. Process events make balance changes immediate, while CRUD
 * supplies the initial state after a cold start.
 * @private
 * @environment server
 */
async function checkOrganizationAccess(rawHost) {
    const domain = normalizeDomain(rawHost);
    if (!domain || isLocalHost(domain)) return { allowed: true };
    if (!server?.db?.getOrganization) return { allowed: true };

    let organization = await server.db.getOrganization({ host: domain });
    if (organization?.object) {
        organization = Array.isArray(organization.object)
            ? organization.object[0]
            : organization.object;
    } else if (Array.isArray(organization)) {
        organization = organization[0];
    }

    if (!organization?.uuid) return { allowed: true };

    const organizationId = String(organization.uuid);
    const platformOrganizationId = server.organizationId;
    if (platformOrganizationId && server.db?.execute) {
        const response = await server.db.execute({
            execute: "db.object.read",
            array: "organizations",
            object: { uuid: organizationId },
            organizationId: platformOrganizationId
        });
        const balanceOrganization = Array.isArray(response?.object)
            ? response.object[0]
            : response?.object;
        if (balanceOrganization) {
            organization = { ...organization, ...balanceOrganization };
        }
    }

    const balance = Number(organization.balance);
    const allowed = !Number.isFinite(balance) || balance > 0;
    if (!allowed) {
        blockedOrganizations.set(organizationId, {
            balance,
            currency: organization.currency
        });
    } else {
        blockedOrganizations.delete(organizationId);
    }

    return {
        allowed,
        organizationId,
        balance: Number.isFinite(balance) ? balance : undefined,
        currency: organization.currency
    };
}

/**
 * Asynchronous SNI Callback handler for Node.js TLS Server.
 * @param {string} domainName - Server name indication requested by client.
 * @param {Function} cb - Standard TLS SNICallback callback function.
 * @public
 * @environment server
 */
export async function SNICallback(domainName, cb) {
    try {
        const cleanDomain = normalizeDomain(domainName);

        if (certificatesConfig.cache && secureContextCache.has(cleanDomain)) {
            const cacheEntry = secureContextCache.get(cleanDomain);
            cacheEntry.timestamp = Date.now();
            if (typeof cb === "function") return cb(null, cacheEntry.context);
            return cacheEntry.context;
        }

        const isValidDomain = await check(cleanDomain);

        if (isValidDomain) {
            const credentials = await load(cleanDomain);
            const sslContext = tls.createSecureContext(credentials);

            if (certificatesConfig.cache) {
                secureContextCache.set(cleanDomain, {
                    context: sslContext,
                    timestamp: Date.now()
                });
            }

            if (typeof cb === "function") return cb(null, sslContext);
            return sslContext;
        } else {
            const err = new Error(`[@cocreate/tls] Unauthorized secure request for domain: ${cleanDomain}`);
            if (typeof cb === "function") return cb(err);
            throw err;
        }
    } catch (error) {
        console.error(`${logPrefix()} Error in SNI callback for domain "${domainName}":`, error.message);
        if (typeof cb === "function") return cb(error);
        throw error;
    }
}

/**
 * Public utility to inspect certificate validity or domain status.
 * @public
 * @environment server
 */
export async function checkCertificate(input, organizationId = null, renewDaysBeforeExpiry = 30) {
    if (!input || typeof input !== "string") {
        return { valid: false, domain: null, cert: null, key: null, expires: null };
    }

    if (input.includes("-----BEGIN CERTIFICATE-----")) {
        const expires = readCertificateExpiry(input);
        const valid = isCertificateValid(input, renewDaysBeforeExpiry);
        return { valid, domain: null, cert: input, key: null, expires };
    }

    const domain = normalizeDomain(input);
    const hostKeyPath = `${KEY_PATH}${domain}/`;
    const fullchainPath = `${hostKeyPath}fullchain.pem`;
    const privateKeyPath = `${hostKeyPath}private-key.pem`;

    if (existsSync(fullchainPath) && existsSync(privateKeyPath)) {
        try {
            const { cert, key } = await withCertificateLock(hostKeyPath, () => readCertificatePair(hostKeyPath, "utf8"));
            const expires = readCertificateExpiry(cert);
            const valid = isCertificateValid(cert, renewDaysBeforeExpiry);

            if (valid) {
                return { valid: true, domain, cert, key, expires };
            }
        } catch (e) {
            console.error(`${logPrefix()} Error reading certificate for ${domain}:`, e.message);
        }
    }

    const hasValidCert = await check(domain, organizationId);
    if (hasValidCert && existsSync(fullchainPath) && existsSync(privateKeyPath)) {
        try {
            const { cert, key } = await withCertificateLock(hostKeyPath, () => readCertificatePair(hostKeyPath, "utf8"));
            const expires = readCertificateExpiry(cert);
            const valid = isCertificateValid(cert, renewDaysBeforeExpiry);

            return { valid, domain, cert, key, expires };
        } catch (e) {
            console.error(`${logPrefix()} Error reading certificate for ${domain}:`, e.message);
        }
    }

    return { valid: false, domain, cert: null, key: null, expires: null };
}

/**
 * Initializes the certificate manager with system settings and client instance.
 * @param {Object} serverInstance - Global application server instance.
 * @param {Object} options - Custom ACME client configuration options.
 * @public
 * @environment server
 */
export async function init(serverInstance = null, options = {}) {
    if (serverInstance) server = serverInstance;
    bindBalanceListener();

    await loadCertificatesConfig();

    if (!client || options.accountKey || options.directoryUrl || options.environment) {
        client = new NativeCertificatesClient(options);
    }

    return {
        config: certificatesConfig,
        checkCertificate,
        SNICallback,
        isLocalHost,
        createSelfSignedCert,
        ensureLocalSelfSignedCert,
        checkOrganizationAccess,
        getHttpsOptions,
        createHttpsOptions
    };
}

export default {
    init,
    createSelfSignedCert,
    ensureLocalSelfSignedCert
};

/**
 * Multi-tenant TLS certificate provisioning with DNS-PERSIST-01 and DNS-01 ACME validation.
 *
 * @module tls
 * @environment server
 */
