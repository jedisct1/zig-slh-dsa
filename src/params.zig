pub const Params = struct {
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

    pub const sha2_128s: Params = .init(16, 63, 7, 12, 14);
    pub const sha2_128f: Params = .init(16, 66, 22, 6, 33);
    pub const sha2_192s: Params = .init(24, 63, 7, 14, 17);
    pub const sha2_192f: Params = .init(24, 66, 22, 8, 33);
    pub const sha2_256s: Params = .init(32, 64, 8, 14, 22);
    pub const sha2_256f: Params = .init(32, 68, 17, 9, 35);

    pub fn init(n: u32, h: u32, d: u32, a: u32, k: u32) Params {
        return .{ .n = n, .h = h, .d = d, .a = a, .k = k };
    }
};
