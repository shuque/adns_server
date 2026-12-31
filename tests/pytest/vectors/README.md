# Test vectors

`composite-mldsa-vectors.json` holds the composite ML-DSA DNSSEC test vectors
(algorithms 238 and 239) published with the draft.

* Source: https://github.com/shuque/draft-huque-dnsop-composite-mldsa
* Commit: `830f844`
* Path: `scripts/vectors/vectors.json`

Do not edit; update only by re-copying from the draft repo.

The file contains the draft's published example private keys (seeds, classical
private keys and `.private` file text). That is intentional: they are public
example keys, used to reproduce the published DNSKEYs and signatures.
