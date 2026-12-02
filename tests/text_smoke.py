"""Loopback check of UI Automation against a temporary WinForms window."""
import argparse
import base64
import os
import ctypes
from ctypes import wintypes
from pathlib import Path
import subprocess
import tempfile
import time

from approval_smoke import Mcp, wait_for
from smoke import start_host, stop


FIXTURE = r"""
Add-Type -AssemblyName System.Windows.Forms
$form = New-Object Windows.Forms.Form
$form.Text = 'Winremote UI Automation test'
$form.StartPosition = "Manual"
$form.Location = New-Object Drawing.Point 120,120
$form.Width = 560
$form.Height = 270
$form.TopMost = $true
$label = New-Object Windows.Forms.Label
$label.Text = 'UIA_VISIBLE_LABEL'
$label.SetBounds(18, 12, 400, 24)
$text = New-Object Windows.Forms.TextBox
$text.Text = 'start UIA_SELECTED_TEXT end'
$text.SetBounds(18, 52, 460, 42)
$secret = New-Object Windows.Forms.TextBox
$secret.Text = 'UIA_PASSWORD_MUST_BE_HIDDEN'
$secret.UseSystemPasswordChar = $true
$secret.SetBounds(18, 116, 460, 28)
$form.Controls.AddRange(@($label, $text, $secret))
[Windows.Forms.Application]::Run($form)
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    args = parser.parse_args()
    user = ctypes.WinDLL("user32")
    user.GetForegroundWindow.restype = wintypes.HWND
    user.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]

    user.SetForegroundWindow.argtypes = [wintypes.HWND]
    user.GetWindowRect.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.RECT)]
    user.WindowFromPoint.argtypes = [wintypes.POINT]
    user.WindowFromPoint.restype = wintypes.HWND
    user.GetCursorPos.argtypes = [ctypes.POINTER(wintypes.POINT)]
    user.SetCursorPos.argtypes = [ctypes.c_int, ctypes.c_int]
    user.IsWindowVisible.argtypes = [wintypes.HWND]
    from approval_smoke import ENUMPROC
    user.EnumWindows.argtypes = [ENUMPROC, wintypes.LPARAM]

    def fixture_window(pid):
        result = []

        @ENUMPROC
        def visit(hwnd, _):
            owner = wintypes.DWORD()
            user.GetWindowThreadProcessId(hwnd, ctypes.byref(owner))
            if owner.value == pid and user.IsWindowVisible(hwnd):
                result.append(hwnd)
            return 1

        user.EnumWindows(visit, 0)
        return next(iter(result), None)

    def foreground_pid():
        pid = wintypes.DWORD()
        user.GetWindowThreadProcessId(user.GetForegroundWindow(), ctypes.byref(pid))
        return pid.value

    host = client = fixture = None
    with tempfile.TemporaryDirectory(prefix="winremote-uia-") as directory:
        work = Path(directory)
        with (work / "diag.txt").open("w", encoding="utf-8") as diagnostic:
            try:
                exe = args.exe.resolve(strict=True)
                host, invitation, _ = start_host(exe, 60, work, diagnostic)
                client = Mcp(exe, work / "connection.json", diagnostic)
                client.tool("bridge_connect", {"invitation": invitation})
                encoded = base64.b64encode(FIXTURE.encode("utf-16le")).decode("ascii")
                powershell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
                fixture = subprocess.Popen(
                    [str(powershell), "-NoProfile", "-STA", "-EncodedCommand", encoded],
                    creationflags=subprocess.CREATE_NO_WINDOW,
                    stdin=subprocess.DEVNULL, stdout=diagnostic, stderr=diagnostic,
                )
                hwnd = wait_for(lambda: fixture_window(fixture.pid), 12, "fixture window did not appear")
                user.SetThreadDpiAwarenessContext(ctypes.c_void_p(-4))
                user.SetForegroundWindow(hwnd)
                bounds = wintypes.RECT()
                assert user.GetWindowRect(hwnd, ctypes.byref(bounds))
                point = wintypes.POINT(bounds.left + 45, bounds.top + 95)
                target = user.WindowFromPoint(point)
                owner = wintypes.DWORD()
                user.GetWindowThreadProcessId(target, ctypes.byref(owner))
                assert owner.value == fixture.pid, "foreground test target is occluded"
                from approval_smoke import USER, SMTO_ABORTIFHUNG
                name = ctypes.create_unicode_buffer(256)
                USER.GetClassNameW(target, name, len(name))
                assert ".edit." in name.value.lower(), name.value
                def read(mode):
                    original = wintypes.POINT()
                    user.GetCursorPos(ctypes.byref(original))
                    try:
                        result = {}
                        for _ in range(3):
                            owner = wintypes.DWORD()
                            user.GetWindowThreadProcessId(user.WindowFromPoint(point), ctypes.byref(owner))
                            assert owner.value == fixture.pid, "foreground test target is occluded"
                            client.tool("desktop_click", {"x": point.x, "y": point.y})
                            wait_for(lambda: foreground_pid() == fixture.pid, 4, "fixture did not get focus")
                            # SendInput queues the mouse events; drain them before selecting.
                            time.sleep(0.25)
                            answer = ctypes.c_size_t()
                            assert USER.SendMessageTimeoutW(target, 0x00B1, 6, 23,
                                SMTO_ABORTIFHUNG, 1000, ctypes.byref(answer))
                            assert USER.SendMessageTimeoutW(target, 0x00B0, 0, 0,
                                SMTO_ABORTIFHUNG, 1000, ctypes.byref(answer))
                            assert answer.value == (23 << 16 | 6), "fixture selection did not take"
                            if foreground_pid() != fixture.pid:
                                continue
                            result = client.rpc("tools/call", {"name": "desktop_read_text",
                                "arguments": {"mode": mode}})
                            if not result.get("isError"):
                                payload = result["structuredContent"]
                                if payload["window_title"] == "Winremote UI Automation test":
                                    return payload
                            elif "HTTP 409" not in result["content"][0]["text"]:
                                raise AssertionError(result["content"][0]["text"])
                        raise AssertionError("The test window lost focus during the UI Automation read")
                    finally:
                        user.SetCursorPos(original.x, original.y)

                clipboard_sequence = user.GetClipboardSequenceNumber()
                selection = read("selection")
                assert selection["text"] == "UIA_SELECTED_TEXT", selection
                visible = read("visible")
                assert visible["window_title"] == "Winremote UI Automation test"
                assert "UIA_VISIBLE_LABEL" in visible["text"]
                assert "UIA_SELECTED_TEXT" in visible["text"]
                assert "UIA_PASSWORD_MUST_BE_HIDDEN" not in visible["text"]
                assert user.GetClipboardSequenceNumber() == clipboard_sequence
                print("PASS visible UI Automation text, selected text, password exclusion and untouched clipboard")
            except AssertionError:
                if fixture and fixture.poll() is not None:
                    print((work / "diag.txt").read_text(encoding="utf-8", errors="replace"))
                raise
            finally:
                if fixture:
                    stop(fixture)
                if client:
                    client.close()
                if host:
                    stop(host)


if __name__ == "__main__":
    main()
