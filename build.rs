use flate2::{write::GzEncoder, Compression};
use std::{env, fs, io, path::PathBuf};

fn main() -> io::Result<()> {
    println!("cargo:rerun-if-env-changed=WINREMOTE_CUA_PAYLOAD_DIR");
    println!("cargo:rustc-check-cfg=cfg(winremote_cua_embedded)");
    let Some(source) = env::var_os("WINREMOTE_CUA_PAYLOAD_DIR") else {
        return Ok(());
    };
    let target = env::var("TARGET").unwrap();
    if !matches!(
        target.as_str(),
        "x86_64-pc-windows-gnu"
            | "x86_64-pc-windows-gnullvm"
            | "x86_64-pc-windows-msvc"
            | "aarch64-pc-windows-gnullvm"
            | "aarch64-pc-windows-msvc"
    ) {
        return Err(io::Error::other(
            "embedded Cua requires a modern Windows x64 or ARM64 target",
        ));
    }
    let source = PathBuf::from(source);
    let output = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    for name in [
        "cua-driver.exe",
        "cua-driver-uia.exe",
        "cua-cursor-theme.exe",
    ] {
        let path = source.join(name);
        println!("cargo:rerun-if-changed={}", path.display());
        let mut input = fs::File::open(path)?;
        let mut gzip = GzEncoder::new(
            fs::File::create(output.join(format!("{name}.gz")))?,
            Compression::best(),
        );
        io::copy(&mut input, &mut gzip)?;
        gzip.finish()?;
    }
    for name in ["LICENSE", "THIRD_PARTY_NOTICES.md"] {
        let path = source.join(name);
        println!("cargo:rerun-if-changed={}", path.display());
        fs::copy(path, output.join(format!("cua-{name}")))?;
    }
    println!("cargo:rustc-cfg=winremote_cua_embedded");
    Ok(())
}
