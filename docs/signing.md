# Report signing

Reports are unsigned by default. `cageproof test` and `cageproof inspect` can
optionally attach an Ed25519 signature when given `--signing-key`, and
`cageproof verify` checks it with the matching public key.

## Create a key pair

```sh
./bin/cageproof keygen \
  --private-key keys/cageproof-private.pem \
  --public-key keys/cageproof-public.pem
```

`keygen` writes an unencrypted PKCS#8 Ed25519 private key PEM (created with
mode `0600` where the filesystem supports it) and a PKIX public key PEM. It
refuses to overwrite existing files and removes a newly created private key if
the public key cannot be written. The printed `key_id` is the lowercase
SHA-256 fingerprint of the public key.

Keep the private key out of source control and CI logs. Use a fresh key for
each trust boundary and restrict who can read it.

## Sign a report

```sh
./bin/cageproof inspect \
  --authorized \
  --signing-key keys/cageproof-private.pem \
  --output reports/containment-report.json \
  my-agent-1
```

The report schema already reserves the optional `signature` block; signing does
not change the report schema version. The signature covers the canonical JSON
encoding of the report with `signature.signature_b64` cleared, including the
signature metadata (`scheme`, `key_id` and `signed_at`). The signature is
deterministic for the same report and signing time.

## Verify a report

```sh
./bin/cageproof verify \
  --report reports/containment-report.json \
  --public-key keys/cageproof-public.pem
```

Verification strictly decodes and schema-validates the report, requires an
`ed25519` signature, checks that `key_id` (when present) matches the public key
fingerprint, and verifies the signature. Exit codes:

- `0`: signature is valid.
- `1`: the report has no signature, a wrong scheme or key, invalid encoding, or
  a tampered report.
- `2`: invalid flags, unreadable input, invalid report JSON/schema, or invalid
  public key file.

Markdown summaries display the signature scheme, key ID and signing time
metadata when a signature block is present, or `Signature: none` otherwise.
This display does not verify the signature; run `cageproof verify` to check it.

`cageproof diff` reports are not signed or verified automatically.

## GitHub Action

The GitHub Action accepts an optional `signing-key` input with a path to a
PKCS#8 private key PEM on the runner and signs the report it keeps as an
artifact. Its `signed` output is `true` when the report was signed and `false`
otherwise. The sample workflow below creates a throwaway key pair on the
runner and verifies the kept report afterwards; in a real workflow, provide
the private key from a restricted secret file instead.

```yaml
- uses: kdsmith18542/cageproof@COMMIT_SHA
  with:
    authorized: true
    containers: my-agent-1
    signing-key: path/to/cageproof-private.pem
```

Do not expose a signing key to workflows that run untrusted pull-request code.

## Limitations

- Signatures prove possession of the private key and that signed report content
  was not changed. They do not prove the signer's real-world identity, the
  truth of the report, or when the report was signed; trust depends on how you
  distribute and protect the public key.
- Private keys are unencrypted PEM files. There is no key passphrase,
  revocation, hardware-key, transparency-log or timestamp support.
- Removing the `signature` block produces an unsigned report that schema
  validation accepts; consumers that require signed evidence must run
  `cageproof verify` themselves.
- Canonicalization uses CageProof's report struct JSON encoding. Verification
  should use a CageProof version that knows the report schema used to sign it.
