use anyhow::Result;
use std::net::SocketAddr;

pub(crate) const AVAILABLE: bool = cfg!(all(windows, winremote_relay_embedded));

#[cfg(windows)]
pub(crate) const DEFAULT_PORT: u16 = 48_443;

#[cfg(windows)]
pub(crate) fn bundled_token() -> &'static str {
    #[cfg(winremote_relay_embedded)]
    {
        include_str!(concat!(env!("OUT_DIR"), "/relay-token.txt"))
    }
    #[cfg(not(winremote_relay_embedded))]
    {
        ""
    }
}

#[cfg(windows)]
pub(crate) fn show_token_field() -> bool {
    AVAILABLE && bundled_token().is_empty()
}

#[cfg(not(all(windows, winremote_relay_embedded)))]
pub(crate) struct Tunnel;

#[cfg(not(all(windows, winremote_relay_embedded)))]
impl Tunnel {
    pub async fn start(_: SocketAddr, _: SocketAddr, _: String, _: String) -> Result<Self> {
        anyhow::bail!("This executable does not include the relay client")
    }

    pub async fn stop(self) {}
}

#[cfg(all(windows, winremote_relay_embedded))]
pub(crate) use embedded::Tunnel;

#[cfg(all(windows, winremote_relay_embedded))]
mod embedded {
    use super::*;
    use crate::worker::{child_job, stage_binary, Directory};
    use anyhow::{ensure, Context};
    use std::{
        fs::{File, OpenOptions},
        io::Write,
        os::windows::io::{AsRawHandle, OwnedHandle},
        path::Path,
        process::Stdio,
        time::Duration,
    };
    use tokio::{
        io::{AsyncBufReadExt, BufReader},
        process::{Child, Command},
    };
    use windows_sys::Win32::System::{JobObjects::TerminateJobObject, Threading::CREATE_NO_WINDOW};

    const PAYLOAD: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/frpc.exe.gz"));
    const PINNED_CERT: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/relay-cert.pem"));
    const FRPC_SHA256: &str = "b8580b916ecb2e27ecc348bc67bc8b93b0e65266f85fd5d703e2f2f69862b089";

    pub(crate) struct Tunnel {
        child: Child,
        job: OwnedHandle,
        _binary: File,
        _directory: Directory,
    }

    impl Tunnel {
        pub async fn start(
            local: SocketAddr,
            remote: SocketAddr,
            name: String,
            token: String,
        ) -> Result<Self> {
            crate::pairing::validate_route(remote)?;
            ensure!(
                remote != local,
                "The relay address must differ from the local listener"
            );
            ensure!(
                crate::pairing::valid_relay_name(&name),
                "Invalid relay route name"
            );
            ensure!(
                (16..=128).contains(&token.len())
                    && token.bytes().all(|byte| byte.is_ascii_graphic()),
                "Enter the private relay token"
            );
            let (directory, binary) =
                tokio::task::spawn_blocking(move || prepare(local, remote, &name, &token))
                    .await??;
            let mut child = Command::new(directory.path().join("frpc.exe"))
                .args(["-c", "frpc.toml"])
                .current_dir(directory.path())
                .creation_flags(CREATE_NO_WINDOW)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .kill_on_drop(true)
                .spawn()
                .context("Cannot start the bundled relay client")?;
            let job = child_job(&child)?;
            let stdout = child
                .stdout
                .take()
                .context("Relay status output unavailable")?;
            let worker = Self {
                child,
                job,
                _binary: binary,
                _directory: directory,
            };
            let mut lines = BufReader::new(stdout).lines();
            tokio::time::timeout(Duration::from_secs(10), async {
                while let Some(line) = lines.next_line().await? {
                    if line.contains("start proxy success") {
                        return Ok(());
                    }
                }
                anyhow::bail!("The relay refused registration or the connection closed")
            })
            .await
            .context("Timed out connecting to the relay")??;
            tokio::spawn(async move { while matches!(lines.next_line().await, Ok(Some(_))) {} });
            Ok(worker)
        }

        pub async fn stop(mut self) {
            unsafe { TerminateJobObject(self.job.as_raw_handle(), 0) };
            let _ = tokio::time::timeout(Duration::from_secs(2), self.child.wait()).await;
        }
    }

    fn prepare(
        local: SocketAddr,
        remote: SocketAddr,
        name: &str,
        token: &str,
    ) -> Result<(Directory, File)> {
        let directory = Directory::create(
            "winremote-relay-worker",
            &["frpc.exe", "frpc.toml", "relay-token.txt", "relay-cert.pem"],
        )?;
        let root = directory.path();
        let binary = stage_binary(&root.join("frpc.exe"), PAYLOAD, 17_431_040, FRPC_SHA256)?;
        write_file(&root.join("relay-token.txt"), token.as_bytes())?;
        let trust = if PINNED_CERT.is_empty() {
            "transport.tls.useSystemCa = true"
        } else {
            write_file(&root.join("relay-cert.pem"), PINNED_CERT)?;
            "transport.tls.trustedCaFile = \"relay-cert.pem\""
        };
        let settings = format!(
            r#"serverAddr = "{remote_ip}"
serverPort = {remote_port}
loginFailExit = true
auth.method = "token"
auth.additionalScopes = ["HeartBeats", "NewWorkConns"]
auth.tokenSource.type = "file"
auth.tokenSource.file.path = "relay-token.txt"
transport.tls.enable = true
transport.tls.disableCustomTLSFirstByte = false
transport.tls.serverName = "{remote_ip}"
{trust}

[[proxies]]
name = "{name}"
type = "https"
localIP = "{local_ip}"
localPort = {local_port}
customDomains = ["{name}"]
"#,
            remote_ip = remote.ip(),
            remote_port = remote.port(),
            local_ip = local.ip(),
            local_port = local.port(),
        );
        write_file(&root.join("frpc.toml"), settings.as_bytes())?;
        Ok((directory, binary))
    }

    fn write_file(path: &Path, bytes: &[u8]) -> Result<()> {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)?
            .write_all(bytes)?;
        Ok(())
    }
}
