use crate::worker::{stage_binary, Directory};
use anyhow::Result;
use std::{fs::File, path::Path};

pub(super) const NAMES: [&str; 3] = [
    "cua-driver.exe",
    "cua-driver-uia.exe",
    "cua-cursor-theme.exe",
];
const PAYLOADS: [&[u8]; 3] = [
    include_bytes!(concat!(env!("OUT_DIR"), "/cua-driver.exe.gz")),
    include_bytes!(concat!(env!("OUT_DIR"), "/cua-driver-uia.exe.gz")),
    include_bytes!(concat!(env!("OUT_DIR"), "/cua-cursor-theme.exe.gz")),
];

// Cua Driver 0.72.0 official release binaries, in the order of NAMES.
#[cfg(target_arch = "x86_64")]
const MANIFEST: [(u64, &str); 3] = [
    (
        33831760,
        "64c1a9da8b543997257f1633097c12b867adc81ad303e9eb34bff38657e5eb35",
    ),
    (
        22558544,
        "9cdae8b383bbf0cc7e4d3eea0adc5ec54e238028e15528be7db2e46293af598f",
    ),
    (
        1824080,
        "0d7c4a42e21725c14e96a327d54e672d13ff307a0a77ca36a670bd18b8df7bd6",
    ),
];
#[cfg(target_arch = "aarch64")]
const MANIFEST: [(u64, &str); 3] = [
    (
        28903760,
        "fe6d56a78e0db626426a3cbc542af9f85b0ff57785521bb71aeb36a10d191e09",
    ),
    (
        19578704,
        "0dcb6b1485d42e2114b2aba9df0bb7ec859003d9426c19136febf928174636cd",
    ),
    (
        1563984,
        "dc6cf2aefc31a0a74b00aee021005e946739c79f14269c743468a9f5b20fa866",
    ),
];

pub(super) struct Bundle {
    _files: Vec<File>,
    directory: Directory,
}

impl Bundle {
    pub fn stage() -> Result<Self> {
        let directory = Directory::create("winremote-cua-driver", &NAMES)?;
        let mut files = Vec::with_capacity(NAMES.len());
        for ((name, payload), (size, expected)) in NAMES.into_iter().zip(PAYLOADS).zip(MANIFEST) {
            files.push(stage_binary(
                &directory.path().join(name),
                payload,
                size,
                expected,
            )?);
        }
        Ok(Self {
            _files: files,
            directory,
        })
    }

    pub fn directory(&self) -> &Path {
        self.directory.path()
    }
}
