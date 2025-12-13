const std = @import("std");
const timing_safe = std.crypto.timing_safe;

const Address = @import("address.zig").Address;
const HashContext = @import("hash.zig").HashContext;
const Params = @import("params.zig").Params;
const merkle = @import("merkle.zig");
const wots = @import("wots.zig");

/// Merkle trees of one-time keys, stacked in layers so that a single root can vouch for all of them.
pub fn Xmss(comptime p: Params) type {
    const height = @divExact(p.h, p.d);

    return struct {
        const Hash = HashContext(p);
        const Merkle = merkle.Merkle(p);
        const Wots = wots.Wots(p);

        pub const TreeIndex = @Int(.unsigned, p.h - height);
        pub const LeafIndex = @Int(.unsigned, height);

        const LayerSignature = extern struct { wots: Wots.Signature, path: [height][p.n]u8 };
        pub const Signature = [p.d]LayerSignature;

        pub fn root(ctx: *const Hash, sk_seed: *const [p.n]u8) [p.n]u8 {
            return Merkle.node(leaf, ctx, sk_seed, 0, height, .tree(p.d - 1, 0));
        }

        pub fn sign(ctx: *const Hash, msg: *const [p.n]u8, sk_seed: *const [p.n]u8, tree_index: TreeIndex, leaf_index: LeafIndex, sig: *Signature) void {
            var tree: u64 = tree_index;
            var index = leaf_index;
            var current = msg.*;
            for (sig, 0..) |*layer_sig, layer| {
                const adrs: Address = .tree(@intCast(layer), tree);
                layer_sig.wots = Wots.sign(ctx, &current, sk_seed, adrs.keyPair(.wots_hash, index));
                Merkle.authPath(leaf, ctx, sk_seed, index, adrs, &layer_sig.path);

                if (layer == p.d - 1) break;
                current = layerRoot(ctx, layer_sig, &current, index, adrs);
                index = @truncate(tree);
                tree >>= height;
            }
        }

        pub fn verify(ctx: *const Hash, msg: *const [p.n]u8, sig: *const Signature, tree_index: TreeIndex, leaf_index: LeafIndex, pk_root: *const [p.n]u8) bool {
            var tree: u64 = tree_index;
            var index = leaf_index;
            var current = msg.*;
            for (sig, 0..) |*layer_sig, layer| {
                current = layerRoot(ctx, layer_sig, &current, index, .tree(@intCast(layer), tree));
                index = @truncate(tree);
                tree >>= height;
            }
            return timing_safe.eql([p.n]u8, current, pk_root.*);
        }

        fn layerRoot(ctx: *const Hash, sig: *const LayerSignature, msg: *const [p.n]u8, index: LeafIndex, adrs: Address) [p.n]u8 {
            const wots_pk = Wots.pkFromSig(ctx, &sig.wots, msg, adrs.keyPair(.wots_hash, index));
            return Merkle.rootFromPath(ctx, wots_pk, index, &sig.path, adrs);
        }

        fn leaf(ctx: *const Hash, sk_seed: *const [p.n]u8, index: u32, adrs: Address) [p.n]u8 {
            return Wots.pkGen(ctx, sk_seed, adrs.keyPair(.wots_hash, index));
        }
    };
}
