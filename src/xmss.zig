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

        pub fn root(ctx: *const Hash, sk_seed: *const [p.n]u8) [p.n]u8 {
            return Merkle.node(leaf, ctx, sk_seed, 0, height, .tree(p.d - 1, 0));
        }

        fn leaf(ctx: *const Hash, sk_seed: *const [p.n]u8, index: u32, adrs: Address) [p.n]u8 {
            return Wots.pkGen(ctx, sk_seed, adrs.keyPair(.wots_hash, index));
        }
    };
}
