const std = @import("std");
const Io = std.Io;
const crypto = std.crypto;
const mem = std.mem;
const sha2 = crypto.hash.sha2;
const sha3 = crypto.hash.sha3;
const testing = std.testing;
const timing_safe = crypto.timing_safe;

const Address = @import("address.zig").Address;
const HashContext = @import("hash.zig").HashContext;
const Params = @import("params.zig").Params;
const fors = @import("fors.zig");
const xmss = @import("xmss.zig");

const ContextTooLongError = crypto.errors.ContextTooLongError;
const SignatureVerificationError = crypto.errors.SignatureVerificationError;

pub fn SlhDsa(comptime p: Params) type {
    return struct {
        const Self = @This();
        const Hash = HashContext(p);
        const Fors = fors.Fors(p);
        const Xmss = xmss.Xmss(p);

        pub const noise_length: usize = p.n;
        pub const seed_length: usize = 3 * p.n;

        pub const PublicKey = struct {
            pub const encoded_length: usize = 2 * p.n;

            bytes: [encoded_length]u8,

            pub fn toBytes(self: PublicKey) [encoded_length]u8 {
                return self.bytes;
            }

            pub fn fromBytes(bytes: [encoded_length]u8) PublicKey {
                return .{ .bytes = bytes };
            }
        };

        pub const SecretKey = struct {
            pub const encoded_length: usize = 4 * p.n;

            bytes: [encoded_length]u8,

            pub fn toBytes(self: SecretKey) [encoded_length]u8 {
                return self.bytes;
            }

            pub fn fromBytes(bytes: [encoded_length]u8) SecretKey {
                return .{ .bytes = bytes };
            }

            pub fn publicKey(self: SecretKey) PublicKey {
                return .{ .bytes = self.bytes[2 * p.n ..].* };
            }
        };

        pub const Signature = struct {
            pub const encoded_length: usize = @sizeOf(Parts);

            const Parts = extern struct { r: [p.n]u8, fors: Fors.Signature, xmss: Xmss.Signature };

            bytes: [encoded_length]u8,

            pub fn toBytes(self: Signature) [encoded_length]u8 {
                return self.bytes;
            }

            pub fn fromBytes(bytes: [encoded_length]u8) Signature {
                return .{ .bytes = bytes };
            }

            pub fn verify(self: Signature, msg: []const u8, public_key: PublicKey) SignatureVerificationError!void {
                return self.verifyWithContext(msg, public_key, "");
            }

            /// The context must be the one that was used to sign the message.
            pub fn verifyWithContext(self: Signature, msg: []const u8, public_key: PublicKey, context: []const u8) SignatureVerificationError!void {
                return self.verifyInternal("", msg, public_key, context);
            }

            /// Use the same hash function and context as when signing.
            pub fn verifyPrehashed(self: Signature, comptime H: type, digest: [H.digest_length]u8, public_key: PublicKey, context: []const u8) SignatureVerificationError!void {
                return self.verifyInternal(&prehashOid(H), &digest, public_key, context);
            }

            fn verifyInternal(self: Signature, oid: []const u8, msg: []const u8, public_key: PublicKey, context: []const u8) SignatureVerificationError!void {
                if (context.len > 255) return error.SignatureVerificationFailed;

                const ctx: Hash = .init(public_key.bytes[0..p.n]);
                const pk_root = public_key.bytes[p.n..];
                const parts = mem.bytesAsValue(Parts, &self.bytes);

                const digest: Digest = .init(&ctx, &parts.r, pk_root, &.{ &.{ @intFromBool(oid.len > 0), @intCast(context.len) }, context, oid, msg });
                const fors_pk = Fors.pkFromSig(&ctx, &parts.fors, &digest.md, digest.address());
                if (!Xmss.verify(&ctx, &fors_pk, &parts.xmss, digest.tree, digest.leaf, pk_root)) {
                    return error.SignatureVerificationFailed;
                }
            }
        };

        pub const KeyPair = struct {
            pub const seed_length = Self.seed_length;

            public_key: PublicKey,
            secret_key: SecretKey,

            pub fn generate(io: Io) KeyPair {
                var seed: [Self.seed_length]u8 = undefined;
                io.random(&seed);
                return generateDeterministic(seed);
            }

            /// The seed must be random and kept secret, as it's all that's needed to recreate the key pair.
            pub fn generateDeterministic(seed: [Self.seed_length]u8) KeyPair {
                const pk_root = Xmss.root(&.init(seed[2 * p.n ..]), seed[0..p.n]);
                return .fromSecretKey(.{ .bytes = seed ++ pk_root });
            }

            pub fn fromSecretKey(secret_key: SecretKey) KeyPair {
                return .{ .public_key = secret_key.publicKey(), .secret_key = secret_key };
            }

            /// Pass random bytes as noise to better resist side-channel attacks, or null to always get the same signature for a given message.
            ///
            /// A hardware glitch while signing can weaken the key.
            /// Set `side_channels_mitigations` to `.full` in `std_options` to catch glitches before a bad signature goes out, but signing will take about twice as long.
            pub fn sign(kp: KeyPair, msg: []const u8, noise: ?[noise_length]u8) Signature {
                return kp.signWithContext(msg, noise, "") catch unreachable;
            }

            /// Same as `sign`, but the signature is only valid for the given context.
            /// This prevents a signature made for one purpose from being accepted for another.
            ///
            /// The context can be up to 255 bytes long.
            pub fn signWithContext(kp: KeyPair, msg: []const u8, noise: ?[noise_length]u8, context: []const u8) ContextTooLongError!Signature {
                return kp.signInternal("", msg, noise, context);
            }

            /// Signs a message you already hashed, for example because it's too large to fit in memory.
            /// The standard calls this HashSLH-DSA.
            ///
            /// The digest should be at least twice as long as the security level.
            pub fn signPrehashed(kp: KeyPair, comptime H: type, digest: [H.digest_length]u8, noise: ?[noise_length]u8, context: []const u8) ContextTooLongError!Signature {
                return kp.signInternal(&prehashOid(H), &digest, noise, context);
            }

            fn signInternal(kp: KeyPair, oid: []const u8, msg: []const u8, noise: ?[noise_length]u8, context: []const u8) ContextTooLongError!Signature {
                if (context.len > 255) return error.ContextTooLong;

                var sig = kp.signOnce(oid, msg, noise, context);
                if (std.options.side_channels_mitigations != .full) return sig;
                while (true) {
                    const previous = sig;
                    var pass_kp = kp;
                    mem.doNotOptimizeAway(&pass_kp);
                    sig = pass_kp.signOnce(oid, msg, noise, context);
                    if (timing_safe.eql([Signature.encoded_length]u8, previous.bytes, sig.bytes)) break;
                }
                sig.verifyInternal(oid, msg, kp.secret_key.publicKey(), context) catch
                    @panic("SLH-DSA: the new signature doesn't verify, either the secret key is corrupted or the hardware is faulty");
                return sig;
            }

            fn signOnce(kp: KeyPair, oid: []const u8, msg: []const u8, noise: ?[noise_length]u8, context: []const u8) Signature {
                const sk_seed = kp.secret_key.bytes[0..p.n];
                const sk_prf = kp.secret_key.bytes[p.n..][0..p.n];
                const pk_seed = kp.secret_key.bytes[2 * p.n ..][0..p.n];
                const pk_root = kp.secret_key.bytes[3 * p.n ..];
                const ctx: Hash = .init(pk_seed);
                const m: []const []const u8 = &.{ &.{ @intFromBool(oid.len > 0), @intCast(context.len) }, context, oid, msg };

                var sig: Signature = undefined;
                const parts = mem.bytesAsValue(Signature.Parts, &sig.bytes);
                parts.r = Hash.prfMsg(sk_prf, &(noise orelse pk_seed.*), m);

                const digest: Digest = .init(&ctx, &parts.r, pk_root, m);
                Fors.sign(&ctx, &digest.md, sk_seed, digest.address(), &parts.fors);
                const fors_pk = Fors.pkFromSig(&ctx, &parts.fors, &digest.md, digest.address());
                Xmss.sign(&ctx, &fors_pk, sk_seed, digest.tree, digest.leaf, &parts.xmss);
                return sig;
            }
        };

        /// The message digest to sign, and which of the many FORS keys to sign it with.
        const Digest = struct {
            md: [Fors.digest_length]u8,
            tree: Xmss.TreeIndex,
            leaf: Xmss.LeafIndex,

            fn init(ctx: *const Hash, r: *const [p.n]u8, pk_root: *const [p.n]u8, m: []const []const u8) Digest {
                const tree_start = Fors.digest_length;
                const leaf_start = tree_start + @divCeil(@bitSizeOf(Xmss.TreeIndex), 8);
                const end = leaf_start + @divCeil(@bitSizeOf(Xmss.LeafIndex), 8);

                var bytes: [end]u8 = undefined;
                ctx.hMsg(r, pk_root, m, &bytes);
                return .{
                    .md = bytes[0..tree_start].*,
                    .tree = @truncate(mem.readVarInt(u64, bytes[tree_start..leaf_start], .big)),
                    .leaf = @truncate(mem.readVarInt(u64, bytes[leaf_start..], .big)),
                };
            }

            fn address(self: Digest) Address {
                return Address.tree(0, self.tree).keyPair(.fors_tree, self.leaf);
            }
        };
    };
}

/// Keeps a digest from being mistaken for one made with another hash function.
fn prehashOid(comptime H: type) [11]u8 {
    const id = switch (H) {
        sha2.Sha256 => 1,
        sha2.Sha384 => 2,
        sha2.Sha512 => 3,
        sha2.Sha224 => 4,
        sha2.Sha512_224 => 5,
        sha2.Sha512_256 => 6,
        sha3.Sha3_224 => 7,
        sha3.Sha3_256 => 8,
        sha3.Sha3_384 => 9,
        sha3.Sha3_512 => 10,
        sha3.Shake128 => 11,
        sha3.Shake256 => 12,
        else => @compileError(@typeName(H) ++ " can't be used to prehash messages, use SHA-2, SHA-3 or SHAKE instead"),
    };
    return .{ 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, id };
}

test "sign and verify" {
    inline for (.{ Params.sha2_128s, Params.turboshake_128f }) |p| {
        const S = SlhDsa(p);
        const kp = S.KeyPair.generateDeterministic(@splat(0x42));
        const sig = kp.sign("message", @splat(0x55));
        try sig.verify("message", kp.public_key);
        try testing.expectError(error.SignatureVerificationFailed, sig.verify("another message", kp.public_key));
    }
}

test "random key, long message and context" {
    const S = SlhDsa(.sha2_128f);
    const kp = S.KeyPair.generate(testing.io);
    const msg: [70000]u8 = @splat(0xab);
    const long_context: [256]u8 = @splat(0x01);

    const sig = try kp.signWithContext(&msg, null, "context");
    try sig.verifyWithContext(&msg, kp.public_key, "context");
    try testing.expectError(error.SignatureVerificationFailed, sig.verify(&msg, kp.public_key));
    try testing.expectError(error.SignatureVerificationFailed, sig.verifyWithContext(&msg, kp.public_key, &long_context));
    try testing.expectError(error.ContextTooLong, kp.signWithContext(&msg, null, &long_context));
}

test "encoded sizes" {
    const cases = .{
        .{ "128s", 32, 64, 7856 },
        .{ "128f", 32, 64, 17088 },
        .{ "192s", 48, 96, 16224 },
        .{ "192f", 48, 96, 35664 },
        .{ "256s", 64, 128, 29792 },
        .{ "256f", 64, 128, 49856 },
        .{ "rls_128", 32, 64, 3856 },
        .{ "rls_192", 48, 96, 7752 },
        .{ "rls_256", 64, 128, 14944 },
    };
    inline for (cases) |case| {
        inline for (.{ "sha2_", "shake_", "turboshake_" }) |family| {
            if (@hasDecl(Params, family ++ case[0])) {
                const S = SlhDsa(@field(Params, family ++ case[0]));
                try testing.expectEqual(case[1], S.PublicKey.encoded_length);
                try testing.expectEqual(case[2], S.SecretKey.encoded_length);
                try testing.expectEqual(case[3], S.Signature.encoded_length);
            }
        }
    }
}
