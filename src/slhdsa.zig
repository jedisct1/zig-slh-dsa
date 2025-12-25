const Params = @import("params.zig").Params;
const xmss = @import("xmss.zig");

pub fn SlhDsa(comptime p: Params) type {
    return struct {
        const Self = @This();
        const Xmss = xmss.Xmss(p);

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

        pub const KeyPair = struct {
            pub const seed_length = Self.seed_length;

            public_key: PublicKey,
            secret_key: SecretKey,

            /// The seed must be random and kept secret, as it's all that's needed to recreate the key pair.
            pub fn generateDeterministic(seed: [Self.seed_length]u8) KeyPair {
                const pk_root = Xmss.root(&.init(seed[2 * p.n ..]), seed[0..p.n]);
                const secret_key: SecretKey = .{ .bytes = seed ++ pk_root };
                return .{ .public_key = secret_key.publicKey(), .secret_key = secret_key };
            }
        };
    };
}
