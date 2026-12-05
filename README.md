# zig-slh-dsa

A Zig module implementing SLH-DSA (also known as SPHINCS+), a digital signature scheme designed to stay secure even against quantum computers and AI models.

Unlike traditional schemes such as Ed25519, SLH-DSA produces pretty large signatures and takes longer to sign, but it keeps public and secret keys very small.

Because it only relies on standard hash functions, it is a conservative choice for long-term signatures like software releases, firmware updates, and certificates.

## Usage example

```zig
const std = @import("std");
const slh_dsa = @import("slh_dsa");

pub fn main(init: std.process.Init) !void {
    const Scheme = slh_dsa.SlhDsaSha2_128s;
    const message = "Hello, world!";

    const key_pair = Scheme.KeyPair.generate(init.io);
    const signature = key_pair.sign(message, null);
    try signature.verify(message, key_pair.public_key);
}
```

Keys and signatures can be serialized and loaded back with `toBytes()` and `fromBytes()`.

If you want signatures to be scoped to a specific purpose, use `signWithContext()` and `verifyWithContext()`.

For messages that are too large to fit in memory, hash them first, then use `signPrehashed()` and `verifyPrehashed()` on the digest:

```zig
const Sha256 = std.crypto.hash.sha2.Sha256;

const signature = try key_pair.signPrehashed(Sha256, digest, null, "");
try signature.verifyPrehashed(Sha256, digest, key_pair.public_key, "");
```

## Choosing a variant

If you are not sure which variant to pick, start with `SlhDsaSha2_128s` for smaller signatures or `SlhDsaSha2_128f` for faster signing.

The `128`, `192`, and `256` numbers set the security level, and both `Sha2` and `Shake` families are part of the standard (FIPS 205).

The library also includes `TurboShake` variants, which are faster than `Shake` but haven't been standardized yet.

For even smaller signatures, `Rls` variants (such as `SlhDsaSha2_Rls128`) cut signature sizes roughly in half, at the cost of much slower signing and a limit of 2^24 signatures per key.
