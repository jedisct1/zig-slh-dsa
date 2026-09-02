pub const HashType = enum {
    sha2,
    shake,
    turboshake,
};

pub const Params = struct {
    hash_type: HashType,
    /// Size of seeds and hashes, in bytes.
    n: u32,
    /// Combined height of all the layers of XMSS trees.
    h: u32,
    /// Number of layers of XMSS trees.
    d: u32,
    /// Height of each FORS tree.
    a: u32,
    /// Number of FORS trees.
    k: u32,
    /// Number of bits signed by each WOTS+ chain.
    lg_w: u32,

    pub const sha2_128s: Params = .init(.sha2, 16, 63, 7, 12, 14, 4);
    pub const sha2_128f: Params = .init(.sha2, 16, 66, 22, 6, 33, 4);
    pub const sha2_192s: Params = .init(.sha2, 24, 63, 7, 14, 17, 4);
    pub const sha2_192f: Params = .init(.sha2, 24, 66, 22, 8, 33, 4);
    pub const sha2_256s: Params = .init(.sha2, 32, 64, 8, 14, 22, 4);
    pub const sha2_256f: Params = .init(.sha2, 32, 68, 17, 9, 35, 4);

    pub const shake_128s: Params = .init(.shake, 16, 63, 7, 12, 14, 4);
    pub const shake_128f: Params = .init(.shake, 16, 66, 22, 6, 33, 4);
    pub const shake_192s: Params = .init(.shake, 24, 63, 7, 14, 17, 4);
    pub const shake_192f: Params = .init(.shake, 24, 66, 22, 8, 33, 4);
    pub const shake_256s: Params = .init(.shake, 32, 64, 8, 14, 22, 4);
    pub const shake_256f: Params = .init(.shake, 32, 68, 17, 9, 35, 4);

    pub const turboshake_128s: Params = .init(.turboshake, 16, 63, 7, 12, 14, 4);
    pub const turboshake_128f: Params = .init(.turboshake, 16, 66, 22, 6, 33, 4);
    pub const turboshake_192s: Params = .init(.turboshake, 24, 63, 7, 14, 17, 4);
    pub const turboshake_192f: Params = .init(.turboshake, 24, 66, 22, 8, 33, 4);
    pub const turboshake_256s: Params = .init(.turboshake, 32, 64, 8, 14, 22, 4);
    pub const turboshake_256f: Params = .init(.turboshake, 32, 68, 17, 9, 35, 4);

    pub const sha2_rls_128: Params = .init(.sha2, 16, 22, 1, 24, 6, 2);
    pub const sha2_rls_192: Params = .init(.sha2, 24, 21, 1, 25, 9, 3);
    pub const sha2_rls_256: Params = .init(.sha2, 32, 21, 1, 25, 12, 2);

    pub const shake_rls_128: Params = .init(.shake, 16, 22, 1, 24, 6, 2);
    pub const shake_rls_192: Params = .init(.shake, 24, 21, 1, 25, 9, 3);
    pub const shake_rls_256: Params = .init(.shake, 32, 21, 1, 25, 12, 2);

    pub fn init(hash_type: HashType, n: u32, h: u32, d: u32, a: u32, k: u32, lg_w: u32) Params {
        return .{ .hash_type = hash_type, .n = n, .h = h, .d = d, .a = a, .k = k, .lg_w = lg_w };
    }
};
