# @cocreate/tls

CoCreate TLS manages local and organization certificates, automatically issues and renews ACME certificates, stores certificate material through the existing KMS and certificate storage flows, and refreshes ingress after updates.

## ACME validation

Automatic issuance requests a certificate for the configured host and its wildcard. For each pending authorization TLS selects `dns-persist-01` when the provider offers it, and otherwise uses `dns-01`. HTTP-01 is not supported.

For DNS-PERSIST-01, TLS publishes one issuer/account authorization TXT value at `_validation-persist.<domain>` in the CoCreate DNS database and preserves it for later issuance. Current camel-case challenges with `issuerDomainNames` directory metadata use the current draft's account digest. A directory `accountHashPrefix` selects the prior hashed account-URI format; an earlier `issuer-domain-names` challenge object selects its raw account-URI format. These formats are incompatible, so TLS uses one indicated format and does not publish redundant values. If the provider does not expose enough metadata to identify a format, TLS falls back to DNS-01 when offered. Wildcard authorizations include `policy=wildcard`.

For DNS-01, TLS publishes the challenge value at `_acme-challenge.<domain>`, confirms it resolves publicly with Node's DNS resolver, submits the ACME challenge, and removes only the temporary record it created. Both flows query TXT records before notifying ACME; if the expected value is not publicly resolvable, validation is not requested. TLS does not run propagation retry loops.

DNS record writes use `server.db.execute()` with the organization associated with the certificate request, the `dns` storage, and ordinary DNS TXT record objects. The record uses the configured domain as its DNS database and the challenge label as its owner array.

## Certificate lifecycle

TLS first checks local certificate storage and the organization's existing certificate record. It validates certificate/key pairs and expiration, renews through the same request path, and retains the existing request deduplication, failed-host cooldown, KMS integration, certificate persistence, cache, and ingress updates. Customers may continue managing certificates through organization certificate storage.

## Configuration

`certificatesConfig.environment` selects Let's Encrypt production or staging. `init(server, { directoryUrl })` can target another ACME directory; `init(server, { environment: "staging" })` uses Let's Encrypt staging. The ACME server determines support from the challenge types present in each authorization. DNS-PERSIST-01 records bind to the ACME account key. Supply the same `accountKey` to `init()` across restarts to reuse the same authorization; the existing default-generated account key is process-local.
