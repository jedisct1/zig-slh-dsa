const Address = @import("address.zig").Address;
const HashContext = @import("hash.zig").HashContext;
const Params = @import("params.zig").Params;

/// The trees that both FORS and XMSS are made of.
pub fn Merkle(comptime p: Params) type {
    return struct {
        const Hash = HashContext(p);
        const Leaf = fn (ctx: *const Hash, sk_seed: *const [p.n]u8, index: u32, adrs: Address) [p.n]u8;

        pub fn node(comptime leaf: Leaf, ctx: *const Hash, sk_seed: *const [p.n]u8, index: u32, height: u32, adrs: Address) [p.n]u8 {
            if (height == 0) return leaf(ctx, sk_seed, index, adrs);

            const left = node(leaf, ctx, sk_seed, 2 * index, height - 1, adrs);
            const right = node(leaf, ctx, sk_seed, 2 * index + 1, height - 1, adrs);

            var node_adrs = adrs;
            node_adrs.setTreeHeight(height);
            node_adrs.setTreeIndex(index);
            return ctx.tL(node_adrs, &(left ++ right));
        }
    };
}
