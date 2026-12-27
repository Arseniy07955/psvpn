fn main() {
    let digest_path = "../dist/PSVPN/vendor/psvpn-engine/engine.sha256";
    for file in [digest_path, "../psvpn.ico", "../psvpn.manifest"] {
        println!("cargo:rerun-if-changed={file}");
    }
    let hash = std::fs::read_to_string(digest_path).expect("Run build-engine.cmd first");
    let hash = hash.trim();
    assert!(hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()));
    println!("cargo:rustc-env=ENGINE_SHA256={hash}");
    winresource::WindowsResource::new()
        .set("ProductName", "PSVPN")
        .set("FileDescription", "PSVPN")
        .set("OriginalFilename", "PSVPN.exe")
        .set_icon("../psvpn.ico")
        .set_manifest_file("../psvpn.manifest")
        .compile()
        .expect("Windows SDK resource compiler");
}
