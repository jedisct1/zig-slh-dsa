const std = @import("std");
const mem = std.mem;
const testing = std.testing;

const Address = @import("address.zig").Address;
const HashContext = @import("hash.zig").HashContext;
const Params = @import("params.zig").Params;
const merkle = @import("merkle.zig");

/// FORS few-time signatures, used to sign the message itself.
pub fn Fors(comptime p: Params) type {
    return struct {
        const Hash = HashContext(p);
        const Merkle = merkle.Merkle(p);

        pub const digest_length = @divCeil(p.k * p.a, 8);
        pub const Signature = [p.k]extern struct { secret: [p.n]u8, path: [p.a][p.n]u8 };

        pub fn sign(ctx: *const Hash, md: *const [digest_length]u8, sk_seed: *const [p.n]u8, adrs: Address, sig: *Signature) void {
            for (sig, 0..) |*tree_sig, tree| {
                const index = leafIndex(md, tree);
                tree_sig.secret = secret(ctx, sk_seed, index, adrs);
                Merkle.authPath(leaf, ctx, sk_seed, index, adrs, &tree_sig.path);
            }
        }

        pub fn pkFromSig(ctx: *const Hash, sig: *const Signature, md: *const [digest_length]u8, adrs: Address) [p.n]u8 {
            var leaf_adrs = adrs;
            var roots: [p.k][p.n]u8 = undefined;
            for (&roots, sig, 0..) |*root, *tree_sig, tree| {
                const index = leafIndex(md, tree);
                leaf_adrs.setTreeIndex(index);
                root.* = Merkle.rootFromPath(ctx, ctx.f(leaf_adrs, &tree_sig.secret), index, &tree_sig.path, adrs);
            }
            return ctx.tL(adrs.withType(.fors_roots), @ptrCast(&roots));
        }

        fn secret(ctx: *const Hash, sk_seed: *const [p.n]u8, index: u32, adrs: Address) [p.n]u8 {
            var sk_adrs = adrs.withType(.fors_prf);
            sk_adrs.setTreeIndex(index);
            return ctx.f(sk_adrs, sk_seed);
        }

        fn leaf(ctx: *const Hash, sk_seed: *const [p.n]u8, index: u32, adrs: Address) [p.n]u8 {
            var leaf_adrs = adrs;
            leaf_adrs.setTreeIndex(index);
            return ctx.f(leaf_adrs, &secret(ctx, sk_seed, index, adrs));
        }

        /// The leaf that the message selects in a tree, counting from the first leaf of the first tree.
        fn leafIndex(md: *const [digest_length]u8, tree: usize) u32 {
            const index = mem.readPackedInt(@Int(.unsigned, p.a), md, 8 * md.len - (tree + 1) * p.a, .big);
            return @intCast((tree << p.a) + index);
        }
    };
}

test "fors public key doesn't depend on the message" {
    const F = Fors(.sha2_128s);
    const ctx: HashContext(.sha2_128s) = .init(&@splat(0x13));
    const adrs = Address.tree(0, 0).keyPair(.fors_tree, 0);

    var pks: [2][16]u8 = undefined;
    for (&pks, [_]u8{ 0x55, 0xaa }) |*pk, byte| {
        const md: [F.digest_length]u8 = @splat(byte);
        var sig: F.Signature = undefined;
        F.sign(&ctx, &md, &@splat(0x42), adrs, &sig);
        pk.* = F.pkFromSig(&ctx, &sig, &md, adrs);
    }
    try testing.expectEqual(pks[0], pks[1]);
}
