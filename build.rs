use flate2::{write::GzEncoder, Compression};
use std::{env, fs, io, path::Path};

fn gzip(source: &Path, output: &Path, name: &str) -> io::Result<()> {
    let path = source.join(name);
    println!("cargo:rerun-if-changed={}", path.display());
    let mut input = fs::File::open(path)?;
    let mut gzip = GzEncoder::new(
        fs::File::create(output.join(format!("{name}.gz")))?,
        Compression::best(),
    );
    io::copy(&mut input, &mut gzip)?;
    gzip.finish()?;
    Ok(())
}

fn track_copy(path: &Path, output: &Path) -> io::Result<()> {
    println!("cargo:rerun-if-changed={}", path.display());
    fs::copy(path, output)?;
    Ok(())
}

fn main() -> io::Result<()> {
    use std::path::PathBuf;
    for variable in [
        "WINREMOTE_CUA_PAYLOAD_DIR",
        "WINREMOTE_FRPC_PAYLOAD_DIR",
        "WINREMOTE_RELAY_CERT",
        "WINREMOTE_RELAY_TOKEN_FILE",
    ] {
        println!("cargo:rerun-if-env-changed={variable}");
    }
    println!("cargo:rustc-check-cfg=cfg(winremote_cua_embedded)");
    println!("cargo:rustc-check-cfg=cfg(winremote_relay_embedded)");
    let target = env::var("TARGET").unwrap();
    let output = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let windows_x64 = matches!(
        target.as_str(),
        "x86_64-pc-windows-gnu" | "x86_64-pc-windows-gnullvm" | "x86_64-pc-windows-msvc"
    );

    if let Some(source) = env::var_os("WINREMOTE_CUA_PAYLOAD_DIR") {
        if !windows_x64
            && !matches!(
                target.as_str(),
                "aarch64-pc-windows-gnullvm" | "aarch64-pc-windows-msvc"
            )
        {
            return Err(io::Error::other(
                "embedded Cua requires a modern Windows x64 or ARM64 target",
            ));
        }
        let source = PathBuf::from(source);
        for name in [
            "cua-driver.exe",
            "cua-driver-uia.exe",
            "cua-cursor-theme.exe",
        ] {
            gzip(&source, &output, name)?;
        }
        for name in ["LICENSE", "THIRD_PARTY_NOTICES.md"] {
            track_copy(&source.join(name), &output.join(format!("cua-{name}")))?;
        }
        println!("cargo:rustc-cfg=winremote_cua_embedded");
    }

    if let Some(source) = env::var_os("WINREMOTE_FRPC_PAYLOAD_DIR") {
        if !windows_x64 {
            return Err(io::Error::other(
                "the bundled relay client requires a modern Windows x64 target",
            ));
        }
        let source = PathBuf::from(source);
        gzip(&source, &output, "frpc.exe")?;
        track_copy(&source.join("LICENSE"), &output.join("frp-LICENSE"))?;
        let certificate = output.join("relay-cert.pem");
        let certificate_source = env::var_os("WINREMOTE_RELAY_CERT");
        if let Some(cert) = &certificate_source {
            track_copy(Path::new(cert), &certificate)?;
        } else {
            fs::write(&certificate, [])?;
        }
        let token_path = output.join("relay-token.txt");
        if let Some(source) = env::var_os("WINREMOTE_RELAY_TOKEN_FILE") {
            if certificate_source.is_none() || fs::metadata(&certificate)?.len() == 0 {
                return Err(io::Error::other(
                    "Embedding a relay token requires WINREMOTE_RELAY_CERT",
                ));
            }
            let source = Path::new(&source);
            println!("cargo:rerun-if-changed={}", source.display());
            let token = fs::read_to_string(source)?;
            let token = token.trim();
            if !(16..=128).contains(&token.len())
                || !token.bytes().all(|byte| byte.is_ascii_graphic())
            {
                return Err(io::Error::other("Invalid relay token file"));
            }
            fs::write(&token_path, token)?;
        } else {
            fs::write(&token_path, [])?;
        }
        println!("cargo:rustc-cfg=winremote_relay_embedded");
    }
    Ok(())
}
