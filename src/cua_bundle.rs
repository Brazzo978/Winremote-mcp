use anyhow::{ensure, Context, Result};
use flate2::read::GzDecoder;
use ring::digest::{self, SHA256};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read},
    os::windows::{ffi::OsStrExt, fs::OpenOptionsExt},
    path::{Path, PathBuf},
    time::Duration,
};
use windows_sys::Win32::{
    Foundation::LocalFree,
    Security::{
        Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW, SECURITY_ATTRIBUTES,
    },
    Storage::FileSystem::{CreateDirectoryW, FILE_SHARE_READ},
};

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
        let directory = Directory::create()?;
        let mut files = Vec::with_capacity(NAMES.len());
        for ((name, payload), (size, expected)) in NAMES.into_iter().zip(PAYLOADS).zip(MANIFEST) {
            let path = directory.0.join(name);
            write_binary(&path, payload, size).with_context(|| format!("cannot extract {name}"))?;
            let mut file = OpenOptions::new()
                .read(true)
                .share_mode(FILE_SHARE_READ)
                .open(path)?;
            let mut hash = digest::Context::new(&SHA256);
            let mut buffer = [0; 64 * 1024];
            loop {
                let read = file.read(&mut buffer)?;
                if read == 0 {
                    break;
                }
                hash.update(&buffer[..read]);
            }
            let actual = hash
                .finish()
                .as_ref()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>();
            ensure!(actual == expected, "integrity check failed for {name}");
            files.push(file);
        }
        Ok(Self {
            _files: files,
            directory,
        })
    }

    pub fn directory(&self) -> &Path {
        &self.directory.0
    }
}

fn write_binary(path: &Path, payload: &[u8], size: u64) -> Result<()> {
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    let count = io::copy(&mut GzDecoder::new(payload).take(size + 1), &mut file)?;
    ensure!(count == size, "unexpected uncompressed Cua binary size");
    Ok(())
}

struct Directory(PathBuf);

impl Directory {
    fn create() -> Result<Self> {
        let path = std::env::temp_dir().join(format!(
            "winremote-cua-driver-{:032x}",
            rand::random::<u128>()
        ));
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        // Keep the worker's executable directory private to its owner and SYSTEM.
        let sddl: Vec<u16> = "D:P(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)"
            .encode_utf16()
            .chain(Some(0))
            .collect();
        let mut descriptor = std::ptr::null_mut();
        let converted = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                1,
                &mut descriptor,
                std::ptr::null_mut(),
            )
        };
        if converted == 0 {
            return Err(io::Error::last_os_error())
                .context("cannot create Cua directory security descriptor");
        }
        let attrs = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor,
            bInheritHandle: 0,
        };
        let result = if unsafe { CreateDirectoryW(wide.as_ptr(), &attrs) } == 0 {
            Err(io::Error::last_os_error()).context("cannot create temporary Cua directory")
        } else {
            Ok(Self(path))
        };
        unsafe { LocalFree(descriptor) };
        result
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        // Windows may still be releasing an executable image when its job is closed.
        // Remove only the three known files from this privately created directory.
        for _ in 0..5 {
            for name in NAMES {
                let _ = fs::remove_file(self.0.join(name));
            }
            if fs::remove_dir(&self.0).is_ok() {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}
