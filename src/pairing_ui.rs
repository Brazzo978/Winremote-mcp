//! Native invitation and local-access UI. Every HWND is owned by the UI thread.

use anyhow::{bail, Result};
use std::net::SocketAddr;
use tokio::sync::mpsc;

#[derive(Default)]
pub struct ActivityLog(std::sync::Mutex<std::collections::VecDeque<String>>);

impl ActivityLog {
    pub fn record(&self, message: String) {
        use std::io::Write;
        // A graphical launch can detach its console while the host is running.
        let _ = writeln!(std::io::stderr().lock(), "{message}");
        let mut lines = self.0.lock().unwrap_or_else(|error| error.into_inner());
        if lines.len() == 80 {
            lines.pop_front();
        }
        lines.push_back(message);
    }

    #[cfg(windows)]
    fn snapshot(&self) -> String {
        let lines = self.0.lock().unwrap_or_else(|error| error.into_inner());
        lines
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join("\r\n")
    }
}

pub struct UiConfig {
    pub invitation: String,
    pub primary_address: std::net::SocketAddr,
    pub pairing_code: String,
    pub expires_unix: u64,
    pub activity: std::sync::Arc<ActivityLog>,
}

pub enum UiEvent {
    Stop,
    SetAccessEnabled(bool),
    Decide { request_id: String, approve: bool },
    StartRelay { address: SocketAddr, token: String },
}

#[derive(Clone)]
pub struct AccessPrompt {
    pub id: String,
    pub peer: String,
    pub label: String,
    pub code: String,
    pub expires_unix: u64,
    pub elevated: bool,
}

#[cfg(not(windows))]
pub struct UiHandle;

#[cfg(not(windows))]
pub fn start(_config: UiConfig) -> Result<(UiHandle, mpsc::UnboundedReceiver<UiEvent>)> {
    bail!("The pairing window requires an interactive Windows desktop")
}

#[cfg(not(windows))]
impl UiHandle {
    pub fn show_requests(&self, _prompts: Vec<AccessPrompt>) {}
    pub fn show_relay(&self, _address: SocketAddr, _name: String) {}
    pub fn close(&self) {}
}

#[cfg(windows)]
mod win {
    use super::*;
    use crate::qr::{matrix, render_png, QrMatrix};
    use std::{
        collections::VecDeque,
        ffi::c_void,
        os::windows::ffi::OsStringExt,
        path::PathBuf,
        ptr::{null, null_mut},
        sync::{
            atomic::{AtomicBool, Ordering},
            mpsc as std_mpsc, Arc, Mutex,
        },
        thread::{self, JoinHandle},
        time::{SystemTime, UNIX_EPOCH},
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::IsWindow;
    use windows_sys::Win32::{
        Foundation::{GlobalFree, HWND, LPARAM, LRESULT, RECT, WPARAM},
        Graphics::Gdi::{
            BeginPaint, CreateFontW, CreateSolidBrush, DeleteObject, EndPaint, FillRect,
            GetStockObject, InvalidateRect, SetBkColor, SetTextColor, UpdateWindow,
            DEFAULT_GUI_FONT, HBRUSH, HDC, HFONT, PAINTSTRUCT,
        },
        System::{
            DataExchange::{CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData},
            LibraryLoader::GetModuleHandleW,
            Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE},
        },
        UI::{
            Controls::{
                Dialogs::{
                    CommDlgExtendedError, GetSaveFileNameW, OFN_NOCHANGEDIR, OFN_OVERWRITEPROMPT,
                    OFN_PATHMUSTEXIST, OPENFILENAMEW,
                },
                BST_CHECKED, BST_UNCHECKED, EM_SCROLLCARET, EM_SETSEL,
            },
            Input::KeyboardAndMouse::EnableWindow,
            WindowsAndMessaging::{
                CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetClientRect,
                GetMessageW, GetSystemMetrics, GetWindowLongPtrW, GetWindowTextLengthW,
                GetWindowTextW, LoadCursorW, MessageBoxW, PostMessageW, PostQuitMessage,
                RegisterClassW, SendMessageW, SetTimer, SetWindowLongPtrW, SetWindowTextW,
                ShowWindow, TranslateMessage, UnregisterClassW, BM_GETCHECK, BM_SETCHECK,
                BS_AUTOCHECKBOX, BS_PUSHBUTTON, CREATESTRUCTW, ES_AUTOHSCROLL, ES_AUTOVSCROLL,
                ES_MULTILINE, ES_READONLY, GWLP_USERDATA, IDC_ARROW, MB_ICONERROR, MB_OK, MSG,
                SM_CXSCREEN, SM_CYSCREEN, SW_HIDE, SW_SHOW, WM_APP, WM_CLOSE, WM_COMMAND,
                WM_CREATE, WM_CTLCOLOREDIT, WM_CTLCOLORSTATIC, WM_DESTROY, WM_NCCREATE,
                WM_NCDESTROY, WM_PAINT, WM_SETFONT, WM_TIMER, WNDCLASSW, WS_CAPTION, WS_CHILD,
                WS_MINIMIZEBOX, WS_OVERLAPPED, WS_SYSMENU, WS_TABSTOP, WS_VISIBLE, WS_VSCROLL,
            },
        },
    };

    pub const ID_COPY: usize = 101;
    pub const ID_SAVE: usize = 102;
    pub const ID_STOP: usize = 103;
    pub const ID_RECEIVE: usize = 104;
    pub const ID_CONFIRM: usize = 105;
    pub const ID_APPROVE: usize = 106;
    pub const ID_DENY: usize = 107;
    const ID_ROUTE_EDIT: usize = 109;
    const ID_ROUTE_APPLY: usize = 110;
    const ID_INVITATION: usize = 111;
    const ID_RELAY_TOKEN: usize = 112;
    const WAKE: u32 = WM_APP + 1;
    const TIMER: usize = 1;
    const BACKGROUND: u32 = 0x00F7F2EE;
    const CARD: u32 = 0x00FFFFFF;
    const INK: u32 = 0x00312B21;
    const ACCENT: u32 = 0x00875219;
    const CF_UNICODETEXT: u32 = 13;

    enum Command {
        Requests(Vec<AccessPrompt>),
        RelayReady(SocketAddr, String),
        Close,
    }

    struct Shared {
        inner: Mutex<Mailbox>,
        transferred: AtomicBool,
    }

    struct Mailbox {
        hwnd: Option<isize>,
        queue: VecDeque<Command>,
        closing: bool,
    }

    impl Shared {
        fn send(&self, command: Command) {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if guard.closing {
                return;
            }
            match command {
                Command::Requests(prompts) => {
                    guard
                        .queue
                        .retain(|item| !matches!(item, Command::Requests(_)));
                    guard.queue.push_back(Command::Requests(prompts));
                }
                Command::RelayReady(address, name) => {
                    guard.queue.push_back(Command::RelayReady(address, name))
                }
                Command::Close => {
                    guard.closing = true;
                    guard.queue.clear();
                    guard.queue.push_back(Command::Close);
                }
            }
            if let Some(hwnd) = guard.hwnd {
                // HWND is cleared by its owner before destruction under this same lock.
                unsafe { PostMessageW(hwnd as HWND, WAKE, 0, 0) };
            }
        }
    }

    pub struct UiHandle {
        shared: Arc<Shared>,
        thread: Option<JoinHandle<()>>,
    }

    impl UiHandle {
        pub fn show_requests(&self, mut prompts: Vec<AccessPrompt>) {
            prompts.truncate(4);
            self.shared.send(Command::Requests(prompts));
        }

        pub fn show_relay(&self, address: SocketAddr, name: String) {
            self.shared.send(Command::RelayReady(address, name));
        }

        pub fn close(&self) {
            self.shared.send(Command::Close);
        }
    }

    impl Drop for UiHandle {
        fn drop(&mut self) {
            self.close();
            if let Some(handle) = self.thread.take() {
                // Never block a Tokio worker or the host shutdown on GetMessageW.
                let _ = thread::Builder::new()
                    .name("winremote-ui-join".into())
                    .spawn(move || {
                        let _ = handle.join();
                    });
            }
        }
    }

    struct State {
        config: UiConfig,
        qr: QrMatrix,
        events: mpsc::UnboundedSender<UiEvent>,
        shared: Arc<Shared>,
        invitation_edit: HWND,
        route_edit: HWND,
        relay_token: HWND,
        active_relay: Option<(SocketAddr, String)>,
        title: HWND,
        activity_edit: HWND,
        activity_text: String,
        background: HBRUSH,
        card: HBRUSH,
        heading_font: HFONT,
        body_font: HFONT,
        countdown: HWND,
        receive: HWND,
        request_text: HWND,
        code_text: HWND,
        privilege_text: HWND,
        confirm: HWND,
        approve: HWND,
        deny: HWND,
        prompts: Vec<AccessPrompt>,
        active_id: Option<String>,
        closing: bool,
    }

    impl Drop for State {
        fn drop(&mut self) {
            unsafe {
                for object in [
                    self.background,
                    self.card,
                    self.heading_font,
                    self.body_font,
                ] {
                    if !object.is_null() {
                        DeleteObject(object);
                    }
                }
            }
        }
    }

    unsafe fn make_font(size: i32, weight: i32) -> HFONT {
        CreateFontW(
            -size,
            0,
            0,
            0,
            weight,
            0,
            0,
            0,
            1,
            0,
            0,
            5,
            0,
            wide("Segoe UI").as_ptr(),
        )
    }

    pub fn start(config: UiConfig) -> Result<(UiHandle, mpsc::UnboundedReceiver<UiEvent>)> {
        let qr = matrix(&config.invitation)?;
        if qr.width == 0 || qr.width.checked_mul(qr.width) != Some(qr.modules.len()) {
            bail!("Invalid invitation QR matrix");
        }
        let shared = Arc::new(Shared {
            inner: Mutex::new(Mailbox {
                hwnd: None,
                queue: VecDeque::new(),
                closing: false,
            }),
            transferred: AtomicBool::new(false),
        });
        let (events, receiver) = mpsc::unbounded_channel();
        let (ready_tx, ready_rx) = std_mpsc::sync_channel(1);
        let thread_shared = shared.clone();
        let thread = thread::Builder::new()
            .name("winremote-pairing-ui".into())
            .spawn(move || {
                run(config, qr, events, thread_shared, ready_tx);
            })?;
        match ready_rx.recv() {
            Ok(Ok(())) => Ok((
                UiHandle {
                    shared,
                    thread: Some(thread),
                },
                receiver,
            )),
            Ok(Err(error)) => {
                let _ = thread.join();
                bail!("Cannot open pairing window: {error}")
            }
            Err(_) => {
                let _ = thread.join();
                bail!("Pairing window thread exited before startup")
            }
        }
    }

    fn wide(value: &str) -> Vec<u16> {
        value.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn now() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    }

    fn display_text(value: &str, max: usize) -> String {
        value
            .chars()
            .filter(|c| !c.is_control())
            .take(max)
            .collect()
    }

    // Mirrors the Win32 control factory while keeping all layout values at each call site.
    #[allow(clippy::too_many_arguments)]
    unsafe fn control(
        parent: HWND,
        class: &str,
        text: &str,
        style: u32,
        ex: u32,
        x: i32,
        y: i32,
        w: i32,
        h: i32,
        id: usize,
    ) -> HWND {
        let class = wide(class);
        let text = wide(text);
        CreateWindowExW(
            ex,
            class.as_ptr(),
            text.as_ptr(),
            style | WS_CHILD | WS_VISIBLE,
            x,
            y,
            w,
            h,
            parent,
            id as *mut c_void,
            null_mut(),
            null(),
        )
    }

    unsafe fn set_text(hwnd: HWND, text: &str) {
        let text = wide(text);
        SetWindowTextW(hwnd, text.as_ptr());
    }

    fn run(
        config: UiConfig,
        qr: QrMatrix,
        events: mpsc::UnboundedSender<UiEvent>,
        shared: Arc<Shared>,
        ready: std_mpsc::SyncSender<std::result::Result<(), String>>,
    ) {
        unsafe {
            let instance = GetModuleHandleW(null());
            let class_name = wide(&format!(
                "WinremotePairingUI-{}-{:?}",
                std::process::id(),
                thread::current().id()
            ));
            let class = WNDCLASSW {
                lpfnWndProc: Some(wnd_proc),
                hInstance: instance,
                hCursor: LoadCursorW(null_mut(), IDC_ARROW),
                hbrBackground: null_mut(),
                lpszClassName: class_name.as_ptr(),
                ..std::mem::zeroed()
            };
            if RegisterClassW(&class) == 0 {
                let _ = ready.send(Err(std::io::Error::last_os_error().to_string()));
                return;
            }
            let ready_events = events.clone();
            let state = Box::new(State {
                config,
                qr,
                events,
                shared: shared.clone(),
                invitation_edit: null_mut(),
                route_edit: null_mut(),
                relay_token: null_mut(),
                active_relay: None,
                title: null_mut(),
                activity_edit: null_mut(),
                activity_text: String::new(),
                background: CreateSolidBrush(BACKGROUND),
                card: CreateSolidBrush(CARD),
                heading_font: make_font(25, 600),
                body_font: make_font(15, 400),
                countdown: null_mut(),
                receive: null_mut(),
                request_text: null_mut(),
                code_text: null_mut(),
                privilege_text: null_mut(),
                confirm: null_mut(),
                approve: null_mut(),
                deny: null_mut(),
                prompts: Vec::new(),
                active_id: None,
                closing: false,
            });
            let state_ptr = Box::into_raw(state);
            let screen_w = GetSystemMetrics(SM_CXSCREEN);
            let screen_h = GetSystemMetrics(SM_CYSCREEN);
            let width = 850.min((screen_w - 16).max(560));
            let relay_space = if crate::relay::show_token_field() {
                44
            } else {
                0
            };
            let height = (640 + relay_space).min((screen_h - 50).max(540 + relay_space));
            let title = wide("Winremote MCP");
            let hwnd = CreateWindowExW(
                0,
                class_name.as_ptr(),
                title.as_ptr(),
                WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX,
                ((screen_w - width) / 2).max(0),
                ((screen_h - height) / 2).max(0),
                width,
                height,
                null_mut(),
                null_mut(),
                instance,
                state_ptr.cast(),
            );
            if hwnd.is_null() {
                // WM_NCCREATE did not transfer ownership if creation failed early.
                // Once WM_NCCREATE succeeds, WM_NCDESTROY owns the Box.
                if !shared.transferred.load(Ordering::Acquire) {
                    drop(Box::from_raw(state_ptr));
                }
                let _ = ready.send(Err(std::io::Error::last_os_error().to_string()));
                UnregisterClassW(class_name.as_ptr(), instance);
                return;
            }
            {
                let mut mailbox = shared.inner.lock().unwrap_or_else(|e| e.into_inner());
                mailbox.hwnd = Some(hwnd as isize);
            }
            ShowWindow(hwnd, SW_SHOW);
            UpdateWindow(hwnd);
            if shared
                .inner
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .hwnd
                .is_none()
            {
                let _ = ready.send(Err("window closed during startup".into()));
                UnregisterClassW(class_name.as_ptr(), instance);
                return;
            }
            ready_events.send(UiEvent::SetAccessEnabled(true)).ok();
            let _ = ready.send(Ok(()));
            let mut msg: MSG = std::mem::zeroed();
            while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            UnregisterClassW(class_name.as_ptr(), instance);
        }
    }

    unsafe extern "system" fn wnd_proc(hwnd: HWND, msg: u32, w: WPARAM, l: LPARAM) -> LRESULT {
        if msg == WM_NCCREATE {
            let create = &*(l as *const CREATESTRUCTW);
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, create.lpCreateParams as isize);
            let state = &*(create.lpCreateParams as *mut State);
            state.shared.transferred.store(true, Ordering::Release);
            return 1;
        }
        let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut State;
        if ptr.is_null() {
            return DefWindowProcW(hwnd, msg, w, l);
        }
        match msg {
            WM_CREATE => {
                create_controls(hwnd, &mut *ptr);
                SetTimer(hwnd, TIMER, 1000, None);
                0
            }
            WM_COMMAND => {
                let id = w & 0xffff;
                if id == ID_COPY || id == ID_SAVE {
                    // A native modal dialog can dispatch timers/close recursively. Do not
                    // keep any State borrow alive while its message loop is running.
                    let invitation = (&*ptr).config.invitation.clone();
                    let result = if id == ID_COPY {
                        copy_invitation(hwnd, &invitation)
                    } else {
                        save_png(hwnd, &invitation)
                    };
                    if let Err(error) = result {
                        if IsWindow(hwnd) != 0 {
                            show_error(hwnd, &error.to_string());
                        }
                    }
                } else if id == ID_ROUTE_APPLY {
                    let result = apply_route(&mut *ptr);
                    match result {
                        Ok(Some((edit, invite))) => {
                            set_text(edit, &invite);
                            InvalidateRect(hwnd, null(), 0);
                        }
                        Ok(None) => {}
                        Err(error) if IsWindow(hwnd) != 0 => show_error(hwnd, &error.to_string()),
                        Err(_) => {}
                    }
                } else {
                    let close = command(hwnd, &mut *ptr, id);
                    if close {
                        DestroyWindow(hwnd);
                    }
                }
                0
            }
            WM_TIMER => {
                let expired = {
                    let state = &mut *ptr;
                    if now() >= state.config.expires_unix {
                        state.events.send(UiEvent::Stop).ok();
                        state.events.send(UiEvent::SetAccessEnabled(false)).ok();
                        state.closing = true;
                        true
                    } else {
                        refresh(hwnd, state);
                        false
                    }
                };
                if expired {
                    DestroyWindow(hwnd);
                }
                0
            }
            WAKE => {
                let mut updated_invite = None;
                let close = {
                    let state = &mut *ptr;
                    let commands = {
                        let mut mailbox =
                            state.shared.inner.lock().unwrap_or_else(|e| e.into_inner());
                        mailbox.queue.drain(..).collect::<Vec<_>>()
                    };
                    for command in commands {
                        match command {
                            Command::Requests(prompts) if !state.closing => {
                                state.prompts = prompts;
                                refresh(hwnd, state);
                            }
                            Command::RelayReady(address, name) if !state.closing => {
                                if let Ok(invite) = crate::pairing::format_relay_invite(
                                    state.config.primary_address,
                                    address,
                                    &name,
                                    &state.config.pairing_code,
                                ) {
                                    state.active_relay = Some((address, name));
                                    if let Ok(edit) = set_invitation(state, invite) {
                                        updated_invite = Some(edit);
                                    }
                                }
                            }
                            Command::Close => {
                                state.closing = true;
                                break;
                            }
                            _ => {}
                        }
                    }
                    state.closing
                };
                if close {
                    DestroyWindow(hwnd);
                } else if let Some((edit, invite)) = updated_invite {
                    set_text(edit, &invite);
                    InvalidateRect(hwnd, null(), 0);
                }
                0
            }
            WM_CTLCOLORSTATIC | WM_CTLCOLOREDIT => {
                let state = &*ptr;
                let control = l as HWND;
                let on_background = control == state.title || control == state.countdown;
                SetTextColor(w as HDC, if control == state.title { ACCENT } else { INK });
                SetBkColor(w as HDC, if on_background { BACKGROUND } else { CARD });
                if on_background {
                    state.background as LRESULT
                } else {
                    state.card as LRESULT
                }
            }
            WM_PAINT => {
                paint_qr(hwnd, &*ptr);
                0
            }
            WM_CLOSE => {
                {
                    let state = &mut *ptr;
                    let programmatic_close = state
                        .shared
                        .inner
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .closing;
                    if !state.closing && !programmatic_close {
                        state.events.send(UiEvent::Stop).ok();
                        state.events.send(UiEvent::SetAccessEnabled(false)).ok();
                        state.closing = true;
                    }
                }
                DestroyWindow(hwnd);
                0
            }
            WM_DESTROY => {
                PostQuitMessage(0);
                0
            }
            WM_NCDESTROY => {
                {
                    let state = &mut *ptr;
                    let mut mailbox = state.shared.inner.lock().unwrap_or_else(|e| e.into_inner());
                    mailbox.hwnd = None;
                    mailbox.closing = true;
                    mailbox.queue.clear();
                }
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                drop(Box::from_raw(ptr));
                DefWindowProcW(hwnd, msg, w, l)
            }
            _ => DefWindowProcW(hwnd, msg, w, l),
        }
    }

    struct Layout {
        width: i32,
        height: i32,
        split: i32,
    }

    impl Layout {
        fn new(client: RECT) -> Self {
            Self {
                width: client.right,
                height: client.bottom,
                split: client.right * 42 / 100,
            }
        }
    }

    unsafe fn create_controls(hwnd: HWND, state: &mut State) {
        let mut client = RECT::default();
        GetClientRect(hwnd, &mut client);
        let layout = Layout::new(client);
        let body = if state.body_font.is_null() {
            GetStockObject(DEFAULT_GUI_FONT)
        } else {
            state.body_font
        };
        let add = |class, text, style, x, y, w, h, id| {
            let child = control(hwnd, class, text, style, 0, x, y, w, h, id);
            SendMessageW(child, WM_SETFONT, body as usize, 1);
            child
        };
        let label = |text, x, y, w, h| add("STATIC", text, 0, x, y, w, h, 0);
        let button = |text, x, y, w, id| {
            add(
                "BUTTON",
                text,
                BS_PUSHBUTTON as u32 | WS_TABSTOP,
                x,
                y,
                w,
                28,
                id,
            )
        };
        let relay_space = if crate::relay::show_token_field() {
            44
        } else {
            0
        };
        let x = layout.split + 28;
        let right = layout.width - x - 30;
        let left = layout.split - 33;
        state.title = label("Winremote MCP", 20, 12, 215, 34);
        if !state.heading_font.is_null() {
            SendMessageW(state.title, WM_SETFONT, state.heading_font as usize, 1);
        }
        state.countdown = label("", 21, 49, layout.width - 44, 23);
        button("Arresta bridge", layout.width - 148, 17, 128, ID_STOP);

        label("Invito di connessione", 28, 91, left, 24);
        state.invitation_edit = add(
            "EDIT",
            &state.config.invitation,
            ES_AUTOHSCROLL as u32 | ES_READONLY as u32 | WS_TABSTOP,
            28,
            278,
            left,
            23,
            ID_INVITATION,
        );
        let half = (left - 8) / 2;
        button("Copia invito", 28, 308, half, ID_COPY);
        button("Salva PNG...", 36 + half, 308, half, ID_SAVE);

        label("Richieste di accesso", x, 91, right, 24);
        state.receive = add(
            "BUTTON",
            "Ricevi richieste",
            BS_AUTOCHECKBOX as u32 | WS_TABSTOP,
            x,
            117,
            right,
            25,
            ID_RECEIVE,
        );
        SendMessageW(state.receive, BM_SETCHECK, BST_CHECKED as usize, 0);
        state.request_text = label("", x, 145, right, 44);
        state.code_text = label("", x, 191, right, 23);
        state.privilege_text = label("", x, 216, right, 47);
        state.confirm = add(
            "BUTTON",
            "Confermo che i codici coincidono",
            BS_AUTOCHECKBOX as u32 | WS_TABSTOP,
            x,
            270,
            right,
            24,
            ID_CONFIRM,
        );
        state.approve = button("Approva", x, 308, 89, ID_APPROVE);
        state.deny = button("Rifiuta", x + 98, 308, 89, ID_DENY);

        label("Indirizzo esterno (IP o IP:porta)", x, 342, right, 22);
        state.route_edit = add(
            "EDIT",
            "",
            ES_AUTOHSCROLL as u32 | WS_TABSTOP,
            x,
            367,
            right - 91,
            24,
            ID_ROUTE_EDIT,
        );
        button("Applica", x + right - 82, 365, 82, ID_ROUTE_APPLY);

        if crate::relay::show_token_field() {
            label("Token privato del relay", x, 395, right, 21);
            state.relay_token = add(
                "EDIT",
                "",
                ES_AUTOHSCROLL as u32
                    | windows_sys::Win32::UI::WindowsAndMessaging::ES_PASSWORD as u32
                    | WS_TABSTOP,
                x,
                416,
                right,
                23,
                ID_RELAY_TOKEN,
            );
        }

        label("Attività", 28, 419 + relay_space, layout.width - 56, 22);
        state.activity_edit = add(
            "EDIT",
            "",
            ES_MULTILINE as u32
                | ES_AUTOVSCROLL as u32
                | ES_READONLY as u32
                | WS_VSCROLL
                | WS_TABSTOP,
            28,
            443 + relay_space,
            layout.width - 56,
            (layout.height - 472 - relay_space).max(24),
            108,
        );
        refresh(hwnd, state);
    }

    unsafe fn refresh(_hwnd: HWND, state: &mut State) {
        let activity = state.config.activity.snapshot();
        if activity != state.activity_text {
            set_text(state.activity_edit, &activity);
            SendMessageW(
                state.activity_edit,
                EM_SETSEL,
                activity.encode_utf16().count(),
                activity.encode_utf16().count() as isize,
            );
            SendMessageW(state.activity_edit, EM_SCROLLCARET, 0, 0);
            state.activity_text = activity;
        }
        let remaining = state.config.expires_unix.saturating_sub(now());
        set_text(
            state.countdown,
            &format!(
                "Sessione attiva  |  Scade tra {}:{:02}",
                remaining / 60,
                remaining % 60
            ),
        );
        let old_id = state.active_id.as_deref();
        let next = state.prompts.iter().find(|p| p.expires_unix > now());
        if next.map(|p| p.id.as_str()) != old_id {
            state.active_id = next.map(|p| p.id.clone());
            SendMessageW(state.confirm, BM_SETCHECK, BST_UNCHECKED as usize, 0);
        }
        if let Some(prompt) = next {
            let peer = display_text(&prompt.peer, 80);
            let label = display_text(&prompt.label, 64);
            let count = state
                .prompts
                .iter()
                .filter(|p| p.expires_unix > now())
                .count();
            set_text(state.request_text, &format!(
                "Richiesta da IP osservato: {peer}\r\nNome dichiarato (non verificato): {label}  -  {count} in coda"));
            set_text(
                state.code_text,
                &format!(
                    "Codice da confrontare: {}  ({} s)",
                    display_text(&prompt.code, 32),
                    prompt.expires_unix.saturating_sub(now())
                ),
            );
            set_text(
                state.privilege_text,
                if prompt.elevated {
                    "Accesso con privilegi amministrativi del bridge: comandi e file; screenshot e input se disponibili."
                } else {
                    "Accesso con i privilegi del bridge: comandi e file; screenshot e input se disponibili."
                },
            );
        } else {
            set_text(state.request_text, "Nessuna richiesta in attesa");
            set_text(state.code_text, "");
            set_text(state.privilege_text, "");
        }
        let shown = next.is_some();
        for control in [state.confirm, state.approve, state.deny] {
            ShowWindow(control, if shown { SW_SHOW } else { SW_HIDE });
        }
        let checked = SendMessageW(state.confirm, BM_GETCHECK, 0, 0) as u32 == BST_CHECKED;
        EnableWindow(state.approve, i32::from(shown && checked));
    }

    unsafe fn get_field(edit: HWND, capacity: usize) -> Result<String> {
        if edit.is_null() {
            return Ok(String::new());
        }
        let length = GetWindowTextLengthW(edit);
        anyhow::ensure!(
            (length as usize) < capacity,
            "Il valore inserito è troppo lungo."
        );
        let mut buffer = vec![0u16; capacity];
        let length = GetWindowTextW(edit, buffer.as_mut_ptr(), capacity as i32);
        Ok(String::from_utf16_lossy(&buffer[..length as usize])
            .trim()
            .to_owned())
    }

    fn set_invitation(state: &mut State, invite: String) -> Result<(HWND, String)> {
        let qr = matrix(&invite)?;
        state.qr = qr;
        state.config.invitation = invite.clone();
        Ok((state.invitation_edit, invite))
    }

    unsafe fn apply_route(state: &mut State) -> Result<Option<(HWND, String)>> {
        let text = get_field(state.route_edit, 65)?;
        let token = get_field(state.relay_token, 129)?;
        let primary = state.config.primary_address;
        let code = &state.config.pairing_code;
        let invite = if text.is_empty() && token.is_empty() {
            crate::pairing::format_short_invite(primary, code)?
        } else {
            let alternative = text
                .parse::<SocketAddr>()
                .or_else(|_| {
                    text.parse()
                        .map(|ip| SocketAddr::new(ip, crate::relay::DEFAULT_PORT))
                })
                .map_err(|_| anyhow::anyhow!("Inserisci un IP o un indirizzo IP:porta."))?;
            let active_name = state
                .active_relay
                .as_ref()
                .filter(|(address, _)| *address == alternative)
                .map(|(_, name)| name.as_str());
            let token = if token.is_empty() && active_name.is_none() {
                crate::relay::bundled_token().to_owned()
            } else {
                token
            };
            if !token.is_empty() {
                crate::pairing::validate_route(alternative)?;
                anyhow::ensure!(
                    alternative != primary,
                    "L'indirizzo esterno deve essere diverso da quello LAN."
                );
                state.events.send(UiEvent::StartRelay {
                    address: alternative,
                    token,
                })?;
                if !state.relay_token.is_null() {
                    set_text(state.relay_token, "");
                }
                return Ok(None);
            }
            match active_name {
                Some(name) => {
                    crate::pairing::format_relay_invite(primary, alternative, name, code)?
                }
                _ => crate::pairing::format_dual_invite(primary, alternative, code)?,
            }
        };
        set_invitation(state, invite).map(Some)
    }

    unsafe fn command(hwnd: HWND, state: &mut State, id: usize) -> bool {
        match id {
            ID_STOP => {
                state.events.send(UiEvent::Stop).ok();
                state.events.send(UiEvent::SetAccessEnabled(false)).ok();
                state.closing = true;
                return true;
            }
            ID_RECEIVE => {
                let checked = SendMessageW(state.receive, BM_GETCHECK, 0, 0) as u32 == BST_CHECKED;
                state.events.send(UiEvent::SetAccessEnabled(checked)).ok();
                if !checked {
                    state.prompts.clear();
                    refresh(hwnd, state);
                }
            }
            ID_CONFIRM => refresh(hwnd, state),
            ID_APPROVE | ID_DENY => {
                let checked = SendMessageW(state.confirm, BM_GETCHECK, 0, 0) as u32 == BST_CHECKED;
                if id == ID_APPROVE && !checked {
                    return false;
                }
                if let Some(request_id) = state.active_id.take() {
                    if !state
                        .prompts
                        .iter()
                        .any(|p| p.id == request_id && p.expires_unix > now())
                    {
                        refresh(hwnd, state);
                        return false;
                    }
                    state
                        .events
                        .send(UiEvent::Decide {
                            request_id: request_id.clone(),
                            approve: id == ID_APPROVE,
                        })
                        .ok();
                    state.prompts.retain(|p| p.id != request_id);
                    refresh(hwnd, state);
                }
            }
            _ => {}
        }
        false
    }

    unsafe fn paint_qr(hwnd: HWND, state: &State) {
        let mut paint: PAINTSTRUCT = std::mem::zeroed();
        let dc = BeginPaint(hwnd, &mut paint);
        if dc.is_null() {
            return;
        }
        let mut client: RECT = std::mem::zeroed();
        GetClientRect(hwnd, &mut client);
        let layout = Layout::new(client);
        FillRect(dc, &client, state.background);
        for card in [
            RECT {
                left: 16,
                top: 79,
                right: layout.split + 3,
                bottom: 349,
            },
            RECT {
                left: layout.split + 15,
                top: 79,
                right: layout.width - 16,
                bottom: 399
                    + if crate::relay::show_token_field() {
                        44
                    } else {
                        0
                    },
            },
            RECT {
                left: 16,
                top: 409
                    + if crate::relay::show_token_field() {
                        44
                    } else {
                        0
                    },
                right: layout.width - 16,
                bottom: layout.height - 16,
            },
        ] {
            FillRect(dc, &card, state.card);
        }
        let size = state.qr.width + 8;
        let scale = (166 / size).max(3) as i32;
        let edge = size as i32 * scale;
        let x = (layout.split + 19 - edge) / 2;
        let y = 115 + (160 - edge) / 2;
        let white = CreateSolidBrush(0x00ffffff);
        let black = CreateSolidBrush(0);
        let area = RECT {
            left: x,
            top: y,
            right: x + edge,
            bottom: y + edge,
        };
        FillRect(dc, &area, white);
        for row in 0..state.qr.width {
            for col in 0..state.qr.width {
                if state.qr.modules[row * state.qr.width + col] {
                    let left = x + (col as i32 + 4) * scale;
                    let top = y + (row as i32 + 4) * scale;
                    let cell = RECT {
                        left,
                        top,
                        right: left + scale,
                        bottom: top + scale,
                    };
                    FillRect(dc, &cell, black);
                }
            }
        }
        DeleteObject(white);
        DeleteObject(black);
        EndPaint(hwnd, &paint);
    }

    unsafe fn copy_invitation(hwnd: HWND, invitation: &str) -> Result<()> {
        let text = wide(invitation);
        let bytes = text
            .len()
            .checked_mul(2)
            .ok_or_else(|| anyhow::anyhow!("Invito troppo lungo"))?;
        if OpenClipboard(hwnd) == 0 {
            bail!("clipboard occupata");
        }
        let result = (|| -> Result<()> {
            let memory = GlobalAlloc(GMEM_MOVEABLE, bytes);
            if memory.is_null() {
                bail!("memoria clipboard non disponibile");
            }
            let target = GlobalLock(memory);
            if target.is_null() {
                GlobalFree(memory);
                bail!("memoria clipboard non accessibile");
            }
            std::ptr::copy_nonoverlapping(text.as_ptr() as *const u8, target as *mut u8, bytes);
            GlobalUnlock(memory);
            if EmptyClipboard() == 0 {
                GlobalFree(memory);
                bail!("impossibile svuotare la clipboard");
            }
            if SetClipboardData(CF_UNICODETEXT, memory).is_null() {
                GlobalFree(memory);
                bail!("impossibile impostare la clipboard");
            }
            Ok(())
        })();
        CloseClipboard();
        result
    }

    unsafe fn save_png(hwnd: HWND, invitation: &str) -> Result<()> {
        let mut filename = [0u16; 32768];
        let proposal = wide("winremote-invite.png");
        filename[..proposal.len()].copy_from_slice(&proposal);
        let filter = wide("PNG (*.png)\0*.png\0All files (*.*)\0*.*\0");
        let title = wide("Salva il QR dell'invito");
        let extension = wide("png");
        let mut dialog: OPENFILENAMEW = std::mem::zeroed();
        dialog.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
        dialog.hwndOwner = hwnd;
        dialog.lpstrFilter = filter.as_ptr();
        dialog.nFilterIndex = 1;
        dialog.lpstrFile = filename.as_mut_ptr();
        dialog.nMaxFile = filename.len() as u32;
        dialog.lpstrTitle = title.as_ptr();
        dialog.lpstrDefExt = extension.as_ptr();
        dialog.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
        if GetSaveFileNameW(&mut dialog) == 0 {
            let code = CommDlgExtendedError();
            if code == 0 {
                return Ok(());
            }
            bail!("dialogo di salvataggio non disponibile (codice {code})");
        }
        if IsWindow(hwnd) == 0 {
            return Ok(());
        }
        let len = filename
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(filename.len());
        let path = PathBuf::from(std::ffi::OsString::from_wide(&filename[..len]));
        let bytes = render_png(invitation)?;
        // The dialog already asked about overwriting; the common helper applies private ACLs.
        crate::connection::save_private_file(&path, &bytes, true)
    }

    unsafe fn show_error(hwnd: HWND, message: &str) {
        let message = wide(message);
        let title = wide("Winremote MCP");
        MessageBoxW(hwnd, message.as_ptr(), title.as_ptr(), MB_ICONERROR | MB_OK);
    }
}

#[cfg(windows)]
pub use win::{start, UiHandle};
