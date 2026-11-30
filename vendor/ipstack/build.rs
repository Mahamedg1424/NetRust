fn main() {
    // Upstream ipstack 1.0.1 tries to copy a wintun.dll from a crate named
    // `wintun`, which is not in tun2proxy's dependency graph. That only
    // affects ipstack's examples, so netrust skips it. The application
    // requires wintun.dll next to the executable instead.
}
