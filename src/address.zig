const std = @import("std");
const mem = std.mem;

/// Identifies where a hash is used, so that a value computed for one place can't be reused in another.
pub const Address = struct {
    pub const Type = enum(u32) {
        wots_hash = 0,
        wots_pk = 1,
        hashtree = 2,
        fors_tree = 3,
        fors_roots = 4,
        wots_prf = 5,
        fors_prf = 6,
    };

    bytes: [32]u8,

    pub fn tree(layer: u32, index: u64) Address {
        var adrs: Address = .{ .bytes = @splat(0) };
        mem.writeInt(u32, adrs.bytes[0..4], layer, .big);
        mem.writeInt(u96, adrs.bytes[4..16], index, .big);
        return adrs.withType(.hashtree);
    }

    /// Address of a key pair that belongs to this tree.
    pub fn keyPair(self: Address, addr_type: Type, index: u32) Address {
        var adrs = self.withType(addr_type);
        mem.writeInt(u32, adrs.bytes[20..24], index, .big);
        return adrs;
    }

    /// Same tree and key pair, but for a different purpose.
    pub fn withType(self: Address, addr_type: Type) Address {
        var adrs = self;
        mem.writeInt(u32, adrs.bytes[16..20], @backingInt(addr_type), .big);
        @memset(adrs.bytes[24..32], 0);
        return adrs;
    }

    pub fn setChainAddress(self: *Address, chain: u32) void {
        mem.writeInt(u32, self.bytes[24..28], chain, .big);
    }

    pub fn setHashAddress(self: *Address, hash: u32) void {
        mem.writeInt(u32, self.bytes[28..32], hash, .big);
    }

    pub fn setTreeHeight(self: *Address, height: u32) void {
        mem.writeInt(u32, self.bytes[24..28], height, .big);
    }

    pub fn setTreeIndex(self: *Address, index: u32) void {
        mem.writeInt(u32, self.bytes[28..32], index, .big);
    }

    /// Shorter encoding used with SHA-2.
    pub fn compressed(self: *const Address) [22]u8 {
        return self.bytes[3..4].* ++ self.bytes[8..16].* ++ self.bytes[19..32].*;
    }
};
