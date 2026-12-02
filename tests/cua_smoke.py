"""Test the optional portable Cua package through the real loopback MCP bridge."""

import argparse
import ctypes
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

from approval_smoke import Mcp, USER, choose_port, wait_for
from smoke import next_line, reader, stop


FIXTURE = r"""
param([string]$Root)
Add-Type -AssemblyName System.Windows.Forms,System.Drawing
Add-Type -TypeDefinition @"
using System.Windows.Forms;
public class ProbeForm : Form {
    protected override bool ShowWithoutActivation { get { return true; } }
}
"@ -ReferencedAssemblies System.Windows.Forms

function New-ProbeForm($title) {
    $form = New-Object ProbeForm
    $form.Text = $title
    $form.StartPosition = 'Manual'
    $form.SetBounds(55, 55, 380, 260)
    return $form
}
$form = New-ProbeForm 'Winremote Cua Fixture'
$label = New-Object Windows.Forms.Label
$label.Text = 'Fixture pending'
$label.SetBounds(20, 72, 220, 30)
$button = New-Object Windows.Forms.Button
$button.Text = 'Run fixture action'
$button.AccessibleName = $button.Text
$button.SetBounds(20, 20, 150, 35)
$button.Add_Click({
    $label.Text = 'Fixture confirmed'
    [IO.File]::WriteAllText((Join-Path $Root 'fixture-effect.txt'), $label.Text)
})
$password = New-Object Windows.Forms.TextBox
$password.Text = 'CUA_TEST_SECRET_MUST_NOT_LEAK'
$password.UseSystemPasswordChar = $true
$password.SetBounds(20, 107, 220, 25)
$form.Controls.AddRange(@($label, $button, $password))
$form.Show()
$cover = New-ProbeForm 'Winremote Cua Cover'
$cover.TopMost = $true
$cover.Show()
[IO.File]::WriteAllText((Join-Path $Root 'fixture-ready.txt'), $form.Handle.ToInt64())
[Windows.Forms.Application]::Run($form)
"""


def call(mcp, name, arguments=None, *, fails=False):
    response = mcp.rpc("tools/call", {"name": name, "arguments": arguments or {}})
    assert bool(response.get("isError")) == fails, response.get("content", [{}])[0].get("text")
    return response


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    args = parser.parse_args()
    exe = args.exe.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="winremote-cua-") as directory:
        root = Path(directory)
        with (root / "diag.txt").open("w", encoding="utf-8") as diagnostic:
            # Copy just the executable into an otherwise empty folder.
            portable = root / "standalone.exe"
            shutil.copyfile(exe, portable)
            run_smoke(portable, root, diagnostic)
            check_startup_fallback(portable, root, diagnostic)
            check_shutdown_cleanup(portable, root, diagnostic)
    print("Cua smoke passed: automatic standalone startup, background invoke, stale snapshot, runtime and startup fallback, shutdown cleanup")


def run_smoke(exe, root, diagnostic):
    host = mcp = fixture = None
    driver_temp = root / "driver-temp"
    driver_temp.mkdir()
    try:
        host, invitation = launch_host(exe, root, driver_temp, diagnostic)
        mcp = Mcp(exe, root / "connection.json", diagnostic)
        mcp.tool("bridge_connect", {"invitation": invitation})
        assert mcp.tool("windows_info", {})["desktop_backends"] == ["cua", "winremote"]
        stages = list(driver_temp.glob("winremote-cua-driver-*"))
        assert len(stages) == 1, stages

        script = root / "fixture.ps1"
        script.write_text(FIXTURE, encoding="ascii")
        powershell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
        fixture = subprocess.Popen(
            [str(powershell), "-NoProfile", "-STA", "-File", str(script), str(root)],
            creationflags=subprocess.CREATE_NO_WINDOW,
            stdin=subprocess.DEVNULL, stdout=diagnostic, stderr=diagnostic,
        )
        ready = root / "fixture-ready.txt"
        wait_for(lambda: ready.exists() and ready.stat().st_size, 10, "fixture did not appear")
        window_id = int(ready.read_text())
        foreground = USER.GetForegroundWindow()
        assert foreground != window_id

        windows = mcp.tool("desktop_windows", {"pid": fixture.pid})["windows"]
        assert any(window["window_id"] == window_id for window in windows), windows
        windows = mcp.tool("desktop_windows", {})["windows"]
        assert all(window["pid"] != host.pid for window in windows), windows
        args = {"pid": fixture.pid, "window_id": window_id}
        result = call(mcp, "desktop_window_snapshot", {**args, "include_screenshot": True})
        state = result["structuredContent"]
        assert state["window_title"] == "Winremote Cua Fixture", state
        assert "CUA_TEST_SECRET_MUST_NOT_LEAK" not in state["tree"]
        assert any(block["type"] == "image" for block in result["content"]), state
        match = re.search(r'\[(\d+)\] Button "Run fixture action"', state["tree"])
        assert match, state
        action = {"snapshot": state["snapshot"], "element": int(match.group(1))}
        invoked = mcp.tool("desktop_window_invoke", action)
        assert invoked["dispatched"] and not invoked["effect_verified"], invoked
        effect = root / "fixture-effect.txt"
        wait_for(lambda: effect.exists() and effect.stat().st_size, 4, "fixture action had no effect")
        assert effect.read_text() == "Fixture confirmed"
        assert USER.GetForegroundWindow() == foreground, "Cua changed the foreground"
        call(mcp, "desktop_window_invoke", action, fails=True)
        state = mcp.tool("desktop_window_snapshot", args)
        assert "Fixture confirmed" in state["tree"], state

        stop_fixture_driver(powershell, host.pid, stages[0] / "cua-driver.exe")
        wait_for(lambda: mcp.tool("windows_info", {})["desktop_backends"] == ["winremote"],
                 5, "an exited Cua driver was still advertised")
        assert not stages[0].exists(), "embedded driver directory was not removed"
        assert_winremote_fallback(mcp)
    finally:
        if mcp is not None:
            mcp.close()
        if fixture is not None:
            stop(fixture)
        if host is not None:
            stop(host)


def launch_host(exe, root, driver_temp, diagnostic, ttl=60):
    environment = dict(os.environ, TEMP=str(driver_temp), TMP=str(driver_temp))
    host = subprocess.Popen(
        [str(exe), "host", "--bind", "127.0.0.1", "--port", str(choose_port()),
         "--require-admin", "false", "--ttl-secs", str(ttl)],
        cwd=root, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=diagnostic,
        text=True, encoding="utf-8", env=environment,
    )
    try:
        return host, next_line(reader(host.stdout), 15).strip()
    except BaseException:
        stop(host)
        raise


def stop_fixture_driver(powershell, host_pid, expected):
    script = (
        f"$children = @(Get-CimInstance Win32_Process -Filter \"ParentProcessId = {host_pid} AND Name = 'cua-driver.exe'\");"
        "if ($children.Count -ne 1 -or $children[0].ExecutablePath -ne $env:CuaTestExe) { exit 1 };"
        "Stop-Process -Id $children[0].ProcessId -ErrorAction Stop"
    )
    subprocess.run([str(powershell), "-NoProfile", "-NonInteractive", "-Command", script],
                   env=dict(os.environ, CuaTestExe=str(expected)), check=True, timeout=12)


def check_startup_fallback(exe, root, diagnostic):
    blocked_temp = root / "blocked-temp"
    blocked_temp.write_text("Test fixture: deliberately a file")
    host, invitation = launch_host(exe, root, blocked_temp, diagnostic)
    try:
        mcp = Mcp(exe, root / "failure-connection.json", diagnostic)
        try:
            mcp.tool("bridge_connect", {"invitation": invitation})
            assert mcp.tool("windows_info", {})["desktop_backends"] == ["winremote"]
            assert_winremote_fallback(mcp)
        finally:
            mcp.close()
    finally:
        stop(host)


def check_shutdown_cleanup(exe, root, diagnostic):
    driver_temp = root / "expiry-temp"
    driver_temp.mkdir()
    host, _ = launch_host(exe, root, driver_temp, diagnostic, ttl=2)
    try:
        assert len(list(driver_temp.glob("winremote-cua-driver-*"))) == 1
        assert host.wait(timeout=12) == 0
        assert not list(driver_temp.glob("winremote-cua-driver-*")), "expired host left its Cua files"
    finally:
        stop(host)


def assert_winremote_fallback(mcp):
    assert "unavailable" in call(mcp, "desktop_windows", fails=True)["content"][0]["text"]
    result = call(mcp, "desktop_screenshot", {"max_width": 320})
    assert result["structuredContent"]["width"] == 320
    assert any(block["type"] == "image" for block in result["content"])


if __name__ == "__main__":
    main()
