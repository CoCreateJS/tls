# @cocreate/tls

CoCreate TLS manages local and organization certificates, automatically issues and renews ACME certificates, stores certificate material through the existing KMS and certificate storage flows, and refreshes ingress after updates.

## ACME validation

Automatic issuance requests a certificate for the configured host and its wildcard. For each pending authorization TLS selects `dns-persist-01` when the provider offers it, and otherwise uses `dns-01`. HTTP-01 is not supported.

For DNS-PERSIST-01, TLS publishes issuer/account authorization TXT values at `_validation-persist.<domain>` in the CoCreate DNS database. It preserves persistent records for later issuance. The account-digest format follows the current IETF draft; a separate account-URI record is also provisioned for providers implementing the earlier draft. Wildcard authorizations include `policy=wildcard`.

For DNS-01, TLS publishes the challenge value at `_acme-challenge.<domain>`, confirms it resolves publicly with Node's DNS resolver, submits the ACME challenge, and removes only the temporary record it created. Both flows query TXT records before notifying ACME; if the expected value is not publicly resolvable, validation is not requested. TLS does not run propagation retry loops.

DNS record writes use `server.db.execute()` with the organization associated with the certificate request, the `dns` storage, and ordinary DNS TXT record objects. The record uses the configured domain as its DNS database and the challenge label as its owner array.

## Certificate lifecycle

TLS first checks local certificate storage and the organization's existing certificate record. It validates certificate/key pairs and expiration, renews through the same request path, and retains the existing request deduplication, failed-host cooldown, KMS integration, certificate persistence, cache, and ingress updates. Customers may continue managing certificates through organization certificate storage.

## Configuration

`certificatesConfig.environment` selects Let's Encrypt production or staging. `init(server, { directoryUrl })` can target another ACME directory; `init(server, { environment: "staging" })` uses Let's Encrypt staging. The ACME server determines support from the challenge types present in each authorization.
