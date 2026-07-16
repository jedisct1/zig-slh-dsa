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

    pub const sha2_128s: Params = .init(.sha2, 16, 63, 7, 12, 14);
    pub const sha2_128f: Params = .init(.sha2, 16, 66, 22, 6, 33);
    pub const sha2_192s: Params = .init(.sha2, 24, 63, 7, 14, 17);
    pub const sha2_192f: Params = .init(.sha2, 24, 66, 22, 8, 33);
    pub const sha2_256s: Params = .init(.sha2, 32, 64, 8, 14, 22);
    pub const sha2_256f: Params = .init(.sha2, 32, 68, 17, 9, 35);

    pub const shake_128s: Params = .init(.shake, 16, 63, 7, 12, 14);
    pub const shake_128f: Params = .init(.shake, 16, 66, 22, 6, 33);
    pub const shake_192s: Params = .init(.shake, 24, 63, 7, 14, 17);
    pub const shake_192f: Params = .init(.shake, 24, 66, 22, 8, 33);
    pub const shake_256s: Params = .init(.shake, 32, 64, 8, 14, 22);
    pub const shake_256f: Params = .init(.shake, 32, 68, 17, 9, 35);

    pub const turboshake_128s: Params = .init(.turboshake, 16, 63, 7, 12, 14);
    pub const turboshake_128f: Params = .init(.turboshake, 16, 66, 22, 6, 33);
    pub const turboshake_192s: Params = .init(.turboshake, 24, 63, 7, 14, 17);
    pub const turboshake_192f: Params = .init(.turboshake, 24, 66, 22, 8, 33);
    pub const turboshake_256s: Params = .init(.turboshake, 32, 64, 8, 14, 22);
    pub const turboshake_256f: Params = .init(.turboshake, 32, 68, 17, 9, 35);

    pub fn init(hash_type: HashType, n: u32, h: u32, d: u32, a: u32, k: u32) Params {
        return .{ .hash_type = hash_type, .n = n, .h = h, .d = d, .a = a, .k = k };
    }
};
