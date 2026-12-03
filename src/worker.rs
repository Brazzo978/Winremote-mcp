use anyhow::{ensure, Context, Result};
use flate2::read::GzDecoder;
use ring::digest::{self, SHA256};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read},
    os::windows::{
        ffi::OsStrExt,
        fs::OpenOptionsExt,
        io::{AsRawHandle, OwnedHandle},
    },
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

use tokio::process::Child;

pub(crate) fn stage_binary(path: &Path, payload: &[u8], size: u64, expected: &str) -> Result<File> {
    write_binary(path, payload, size).context("cannot extract worker")?;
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
    ensure!(actual == expected, "worker integrity check failed");
    Ok(file)
}

fn write_binary(path: &Path, payload: &[u8], size: u64) -> Result<()> {
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    let count = io::copy(&mut GzDecoder::new(payload).take(size + 1), &mut file)?;
    ensure!(count == size, "unexpected uncompressed worker binary size");
    Ok(())
}

pub(crate) struct Directory {
    path: PathBuf,
    files: &'static [&'static str],
}

impl Directory {
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn create(prefix: &str, files: &'static [&'static str]) -> Result<Self> {
        let path = std::env::temp_dir().join(format!("{prefix}-{:032x}", rand::random::<u128>()));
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
                .context("cannot create worker directory security descriptor");
        }
        let attrs = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor,
            bInheritHandle: 0,
        };
        let result = if unsafe { CreateDirectoryW(wide.as_ptr(), &attrs) } == 0 {
            Err(io::Error::last_os_error()).context("cannot create temporary worker directory")
        } else {
            Ok(Self { path, files })
        };
        unsafe { LocalFree(descriptor) };
        result
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        // Windows may still be releasing an executable image when its job is closed.
        // Remove only the known files from this privately created directory.
        for _ in 0..5 {
            for name in self.files {
                let _ = fs::remove_file(self.path.join(name));
            }
            if fs::remove_dir(&self.path).is_ok() {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

pub(crate) fn child_job(child: &Child) -> Result<OwnedHandle> {
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
        SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };

    let handle = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
    if handle.is_null() {
        return Err(std::io::Error::last_os_error()).context("cannot create worker process job");
    }
    let job = unsafe { OwnedHandle::from_raw_handle(handle) };
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    let process = child
        .raw_handle()
        .context("worker process handle is unavailable")?;
    let configured = unsafe {
        SetInformationJobObject(
            job.as_raw_handle(),
            JobObjectExtendedLimitInformation,
            (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            std::mem::size_of_val(&limits) as u32,
        )
    };
    let assigned =
        configured != 0 && unsafe { AssignProcessToJobObject(job.as_raw_handle(), process) } != 0;
    if !assigned {
        return Err(std::io::Error::last_os_error()).context("cannot supervise the worker process");
    }
    Ok(job)
}
