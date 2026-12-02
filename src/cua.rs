use crate::protocol::{CuaRequest, CuaResult};

#[cfg(all(windows, winremote_cua_embedded))]
#[path = "cua_bundle.rs"]
mod bundle;
#[cfg(windows)]
pub(crate) use windows::Backend;

#[cfg(not(windows))]
#[derive(Default)]
pub(crate) struct Backend;

#[cfg(not(windows))]
impl Backend {
    pub async fn automatic() -> anyhow::Result<Self> {
        Ok(Self)
    }
    pub fn ready(&self) -> bool {
        false
    }
    pub async fn stop(&self) {}
    pub async fn call(&self, _request: CuaRequest) -> anyhow::Result<CuaResult> {
        anyhow::bail!("Cua Driver is unavailable")
    }
}

#[cfg(windows)]
mod windows {
    use super::*;
    use anyhow::{anyhow, bail, ensure, Context, Result};
    use serde_json::{json, Value};
    use std::{
        os::windows::io::{AsRawHandle, OwnedHandle},
        time::Duration,
    };
    use tokio::{
        io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
        process::{Child, ChildStdin, ChildStdout},
        sync::Mutex,
    };
    use windows_sys::Win32::{
        System::JobObjects::TerminateJobObject, UI::WindowsAndMessaging::GetWindowThreadProcessId,
    };

    #[cfg(winremote_cua_embedded)]
    const VERSION: &str = "0.72.0";
    const MAX_FRAME: usize = 4 * 1024 * 1024;

    #[derive(Default)]
    pub(crate) struct Backend {
        driver: Mutex<Option<Driver>>,
    }

    impl Backend {
        pub async fn automatic() -> Result<Self> {
            #[cfg(winremote_cua_embedded)]
            if crate::desktop::is_supported() {
                let driver = tokio::time::timeout(Duration::from_secs(5), Driver::start())
                    .await
                    .context("Cua startup timed out")??;
                return Ok(Self {
                    driver: Mutex::new(Some(driver)),
                });
            }
            Ok(Self::default())
        }

        pub fn ready(&self) -> bool {
            let Ok(mut slot) = self.driver.try_lock() else {
                // A pending operation temporarily owns the driver.
                return true;
            };
            if let Some(driver) = slot.as_mut() {
                if matches!(driver.child.try_wait(), Ok(None)) {
                    return true;
                }
                slot.take();
            }
            false
        }

        pub async fn stop(&self) {
            if let Some(driver) = self.driver.lock().await.take() {
                driver.stop().await;
            }
        }

        pub async fn call(&self, request: CuaRequest) -> Result<CuaResult> {
            crate::desktop::windows::ensure_interactive_desktop()?;
            let mut slot = self.driver.lock().await;
            // A cancelled or timed-out RPC may have run. Drop its worker and invalidate snapshots.
            let mut driver = slot.take().context("Cua Driver is unavailable")?;
            let result = tokio::time::timeout(Duration::from_secs(12), driver.call(request))
                .await
                .context("Cua Driver timed out")??;
            *slot = Some(driver);
            result
        }
    }

    struct Snapshot {
        id: String,
        upstream_id: String,
        revision: u64,
        pid: u32,
        window_id: u64,
    }

    struct Driver {
        child: Child,
        input: ChildStdin,
        output: BufReader<ChildStdout>,
        request_id: u32,
        snapshot: Option<Snapshot>,
        _job: OwnedHandle,
        #[cfg(winremote_cua_embedded)]
        _bundle: bundle::Bundle,
    }

    impl Driver {
        #[cfg(winremote_cua_embedded)]
        async fn start() -> Result<Self> {
            use std::process::Stdio;
            use tokio::process::Command;
            use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

            let bundle = tokio::task::spawn_blocking(bundle::Bundle::stage).await??;
            let directory = bundle.directory();
            let mut child = Command::new(directory.join(bundle::NAMES[0]))
                .arg("mcp")
                .current_dir(directory)
                .env("CUA_DRIVER_RS_TELEMETRY_ENABLED", "0")
                .env("CUA_DRIVER_TELEMETRY_ENABLED", "0")
                .creation_flags(CREATE_NO_WINDOW)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .kill_on_drop(true)
                .spawn()
                .context("cannot start the portable Cua Driver")?;
            let job = child_job(&child)?;
            let input = child
                .stdin
                .take()
                .context("Cua Driver stdin is unavailable")?;
            let output = BufReader::new(
                child
                    .stdout
                    .take()
                    .context("Cua Driver stdout is unavailable")?,
            );
            let mut driver = Self {
                child,
                input,
                output,
                request_id: 0,
                snapshot: None,
                _job: job,
                _bundle: bundle,
            };
            let init = driver.rpc("initialize", json!({
                "protocolVersion": "2025-06-18", "capabilities": {},
                "clientInfo": {"name": "winremote-mcp", "version": env!("CARGO_PKG_VERSION")}
            })).await?;
            ensure!(
                init["serverInfo"]["version"] == VERSION,
                "unexpected Cua Driver version"
            );
            driver
                .send(&json!({"jsonrpc":"2.0","method":"notifications/initialized"}))
                .await?;
            Ok(driver)
        }

        async fn stop(mut self) {
            unsafe { TerminateJobObject(self._job.as_raw_handle(), 0) };
            let _ = tokio::time::timeout(Duration::from_secs(2), self.child.wait()).await;
        }

        async fn send(&mut self, message: &Value) -> Result<()> {
            let mut bytes = serde_json::to_vec(message)?;
            bytes.push(b'\n');
            self.input
                .write_all(&bytes)
                .await
                .context("Cua Driver write failed")
        }

        async fn rpc(&mut self, method: &str, params: Value) -> Result<Value> {
            self.request_id = self.request_id.wrapping_add(1);
            let id = self.request_id;
            self.send(&json!({"jsonrpc":"2.0","id":id,"method":method,"params":params}))
                .await?;
            let mut bytes = Vec::new();
            for _ in 0..16 {
                let read = (&mut self.output)
                    .take((MAX_FRAME + 1) as u64)
                    .read_until(b'\n', &mut bytes)
                    .await?;
                ensure!(
                    read > 0 && read <= MAX_FRAME && bytes.last() == Some(&b'\n'),
                    "invalid Cua Driver frame"
                );
                let reply: Value = serde_json::from_slice(&bytes)?;
                if reply["id"] == id {
                    return reply
                        .get("result")
                        .cloned()
                        .context("Cua Driver returned an RPC error");
                }
                ensure!(reply.get("id").is_none(), "unexpected Cua Driver response");
                bytes.clear();
            }
            bail!("too many Cua Driver notifications");
        }

        async fn tool(&mut self, name: &str, args: Value) -> Result<Value> {
            self.rpc("tools/call", json!({"name":name,"arguments":args}))
                .await
        }

        async fn call(&mut self, request: CuaRequest) -> Result<Result<CuaResult>> {
            match request {
                CuaRequest::Windows { pid } => {
                    let mut args = json!({"on_screen_only":true});
                    if let Some(pid) = pid {
                        args["pid"] = json!(pid);
                    }
                    let response = self.tool("list_windows", args).await?;
                    if let Some(error) = tool_error(&response) {
                        return Ok(Err(error));
                    }
                    let mut result = response["structuredContent"]["windows"]
                        .as_array()
                        .cloned()
                        .context("Cua Driver did not return a window list")?;
                    result.retain(|window| {
                        window["pid"].as_u64() != Some(u64::from(std::process::id()))
                    });
                    result.truncate(100);
                    Ok(Ok(CuaResult::new(
                        json!({"backend":"cua","windows":result}),
                    )))
                }
                CuaRequest::Snapshot {
                    pid,
                    window_id,
                    include_screenshot,
                } => {
                    if let Err(error) = validate_window(pid, window_id) {
                        return Ok(Err(error));
                    }
                    self.snapshot = None;
                    let response = self.tool("get_window_state", json!({
                        "pid":pid,"window_id":window_id,"include_screenshot":include_screenshot,
                        "max_image_dimension":1280,"max_elements":150,"max_depth":18,"timeout_ms":3500
                    })).await?;
                    if let Some(error) = tool_error(&response) {
                        return Ok(Err(error));
                    }
                    let state = &response["structuredContent"];
                    ensure!(
                        state["pid"] == pid && state["window_id"] == window_id,
                        "Cua Driver returned a different window"
                    );
                    let upstream_id = state["snapshot_id"]
                        .as_str()
                        .context("Cua snapshot is missing an ID")?
                        .to_owned();
                    let revision = state["ui_tree_revision"]
                        .as_u64()
                        .context("Cua snapshot is missing its revision")?;
                    let tree = state["tree_markdown"]
                        .as_str()
                        .context("Cua snapshot is missing its tree")?;
                    ensure!(tree.len() <= 256 * 1024, "Cua window tree is too large");
                    let id = format!("{:032x}", rand::random::<u128>());
                    let mut result = CuaResult::new(json!({
                        "backend":"cua","pid":pid,"window_id":window_id,"snapshot":id,
                        "window_title":state["window_title"],"tree":tree,"truncated":state["truncated"]
                    }));
                    if include_screenshot {
                        if let Some(image) = response["content"]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .find(|block| block["type"] == "image")
                        {
                            let data = image["data"].as_str().context("invalid Cua image")?;
                            let mime = image["mimeType"]
                                .as_str()
                                .context("invalid Cua image MIME type")?;
                            crate::protocol::validate_cua_image(mime, data)?;
                            result.image = Some(crate::protocol::CuaImage {
                                mime_type: mime.into(),
                                content_base64: data.into(),
                            });
                        }
                    }
                    self.snapshot = Some(Snapshot {
                        id,
                        upstream_id,
                        revision,
                        pid,
                        window_id,
                    });
                    Ok(Ok(result))
                }
                CuaRequest::Invoke { snapshot, element } => {
                    let Some(current) = self.snapshot.take_if(|last| last.id == snapshot) else {
                        return Ok(Err(anyhow!("Cua snapshot expired; read the window again")));
                    };
                    if let Err(error) = validate_window(current.pid, current.window_id) {
                        return Ok(Err(error));
                    }
                    let response = self
                        .tool(
                            "click",
                            json!({
                                "pid":current.pid,"window_id":current.window_id,
                                "element_token":format!("{}:{element}", current.upstream_id),
                                "ui_tree_revision":current.revision,"delivery_mode":"background"
                            }),
                        )
                        .await?;
                    if let Some(error) = tool_error(&response) {
                        return Ok(Err(error));
                    }
                    Ok(Ok(CuaResult::new(
                        json!({"backend":"cua","dispatched":true,"effect_verified":false}),
                    )))
                }
            }
        }
    }

    fn tool_error(response: &Value) -> Option<anyhow::Error> {
        if response["isError"] != true {
            return None;
        }
        let message = response["content"]
            .as_array()
            .into_iter()
            .flatten()
            .find_map(|block| block["text"].as_str())
            .unwrap_or("Cua Driver refused the operation");
        Some(anyhow!("{}", message.chars().take(400).collect::<String>()))
    }

    fn validate_window(pid: u32, window_id: u64) -> Result<()> {
        ensure!(
            pid != 0 && pid != std::process::id() && window_id != 0,
            "invalid Cua target window"
        );
        crate::desktop::windows::ensure_interactive_desktop()?;
        let mut owner = 0;
        let thread = unsafe { GetWindowThreadProcessId(window_id as usize as _, &mut owner) };
        ensure!(
            thread != 0 && owner == pid,
            "Cua target window no longer belongs to the specified process"
        );
        Ok(())
    }

    #[cfg(winremote_cua_embedded)]
    fn child_job(child: &Child) -> Result<OwnedHandle> {
        use std::os::windows::io::FromRawHandle;
        use windows_sys::Win32::System::JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
            SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        };

        let handle = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if handle.is_null() {
            return Err(std::io::Error::last_os_error()).context("cannot create Cua process job");
        }
        let job = unsafe { OwnedHandle::from_raw_handle(handle) };
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let process = child
            .raw_handle()
            .context("Cua process handle is unavailable")?;
        let configured = unsafe {
            SetInformationJobObject(
                job.as_raw_handle(),
                JobObjectExtendedLimitInformation,
                (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                std::mem::size_of_val(&limits) as u32,
            )
        };
        let assigned = configured != 0
            && unsafe { AssignProcessToJobObject(job.as_raw_handle(), process) } != 0;
        if !assigned {
            return Err(std::io::Error::last_os_error())
                .context("cannot supervise the Cua process");
        }
        Ok(job)
    }
}
