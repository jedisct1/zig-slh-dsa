const std = @import("std");
const timing_safe = std.crypto.timing_safe;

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

        /// Everything needed to recompute the root from a single leaf.
        pub fn authPath(comptime leaf: Leaf, ctx: *const Hash, sk_seed: *const [p.n]u8, index: u32, adrs: Address, path: [][p.n]u8) void {
            for (path, 0..) |*sibling, height| {
                sibling.* = node(leaf, ctx, sk_seed, (index >> @intCast(height)) ^ 1, @intCast(height), adrs);
            }
        }

        pub fn rootFromPath(ctx: *const Hash, leaf: [p.n]u8, index: u32, path: []const [p.n]u8, adrs: Address) [p.n]u8 {
            var node_adrs = adrs;
            var current = leaf;
            for (path, 0..) |sibling, height| {
                node_adrs.setTreeHeight(@intCast(height + 1));
                node_adrs.setTreeIndex(index >> @intCast(height + 1));

                var left = current;
                var right = sibling;
                const is_right = (index >> @intCast(height)) & 1 != 0;
                if (@hasDecl(timing_safe, "conditionalSwap")) {
                    timing_safe.conditionalSwap([p.n]u8, .fromBool(is_right), &left, &right);
                } else {
                    const mask = @as(u8, 0) -% @intFromBool(is_right);
                    for (&left, &right) |*l, *r| {
                        const diff = (l.* ^ r.*) & mask;
                        l.* ^= diff;
                        r.* ^= diff;
                    }
                }
                current = ctx.tL(node_adrs, &(left ++ right));
            }
            return current;
        }
    };
}
