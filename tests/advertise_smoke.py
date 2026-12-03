
"""Exercise an advertised endpoint using an owned loopback TCP port forward."""

import argparse
import ctypes
from contextlib import suppress
from pathlib import Path
import select
import socket
from socketserver import BaseRequestHandler, ThreadingTCPServer
import subprocess
from threading import Thread

from approval_smoke import (
    ID_STOP, SMTO_ABORTIFHUNG, Mcp, USER, capture_window_png, choose_port, click, find_window, wait_for,
)
from smoke import next_line, reader, stop, temporary_directory


class PortForward(BaseRequestHandler):
    def handle(self):
        try:
            upstream = socket.create_connection(self.server.target, timeout=5)
        except ConnectionRefusedError:
            return
        with upstream:
            peers = {self.request: upstream, upstream: self.request}
            while peers:
                readable, _, _ = select.select(list(peers), [], [], 5)
                if not readable:
                    return
                for source in readable:
                    destination = peers[source]
                    chunk = source.recv(65536)
                    if chunk:
                        destination.sendall(chunk)
                    else:
                        with suppress(OSError):
                            destination.shutdown(socket.SHUT_WR)
                        del peers[source]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", required=True, type=Path)
    args = parser.parse_args()
    exe = args.exe.resolve(strict=True)
    local_port = choose_port()
    with temporary_directory("winremote-advertise-") as directory:
        work = Path(directory)
        with ThreadingTCPServer(("127.0.0.2", 0), PortForward) as forwarder:
            forwarder.daemon_threads = True
            forwarder.target = ("127.0.0.1", local_port)
            public_ip, public_port = forwarder.server_address
            thread = Thread(target=forwarder.serve_forever, daemon=True)
            thread.start()
            try:
                exercise(exe, work, local_port, public_ip, public_port, False)
                exercise(exe, work, local_port, public_ip, public_port, True)
            finally:
                forwarder.shutdown()
                thread.join()
    print("PASS GUI updates text and QR, LAN preference, external fallback, transfer, and shutdown")


def edit_text(window):
    # GetWindowText reads the initial caption of an edit control owned by
    # another process. WM_GETTEXT retrieves its live contents.
    buffer = ctypes.create_unicode_buffer(512)
    result = ctypes.c_size_t()
    assert USER.SendMessageTimeoutW(window, 0x000D, len(buffer), ctypes.addressof(buffer),
                                   SMTO_ABORTIFHUNG, 1000, ctypes.byref(result))
    return buffer.value


def set_edit_text(window, text):
    buffer = ctypes.create_unicode_buffer(text)
    result = ctypes.c_size_t()
    assert USER.SendMessageTimeoutW(window, 0x000C, 0, ctypes.addressof(buffer),
                                   SMTO_ABORTIFHUNG, 1000, ctypes.byref(result))
    assert result.value


def exercise(exe, work, local_port, public_ip, public_port, force_external):
    external_address = f"{public_ip}:{public_port}"
    options = [
        str(exe), "host", "--qr", "--bind", "127.0.0.1", "--port", str(local_port),
        "--require-admin", "false", "--ttl-secs", "60",
    ]
    if force_external:
        # Keep the canonical endpoint unreachable while the forwarding address
        # can still deliver TLS to the real listener.
        with socket.socket() as unused:
            unused.bind(("127.0.0.3", 0))
            primary_address = f"127.0.0.3:{unused.getsockname()[1]}"
        options.extend(["--advertise", primary_address])
    else:
        primary_address = f"127.0.0.1:{local_port}"
    expected_endpoint = f"https://{external_address if force_external else primary_address}"
    host = client = None
    with (work / "diagnostic.txt").open("w", encoding="utf-8") as diagnostic:
        try:
            host = subprocess.Popen(
                options, cwd=work, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=diagnostic, text=True, encoding="utf-8",
            )
            # Host emits one valid ordinary invitation before the user edits its GUI.
            invitation = next_line(reader(host.stdout), 15).strip()
            address_in_invite, code = invitation.rsplit(":", 1)
            assert address_in_invite == primary_address and len(code) == 16

            hwnd = wait_for(lambda: find_window(host.pid), 10, "pairing window did not appear")
            route_edit = USER.GetDlgItem(hwnd, 109)
            apply = USER.GetDlgItem(hwnd, 110)
            invitation_edit = USER.GetDlgItem(hwnd, 111)
            assert route_edit and apply and invitation_edit
            assert edit_text(invitation_edit) == invitation
            set_edit_text(route_edit, external_address)
            click(apply)
            assert edit_text(route_edit) == external_address, "route edit did not accept the address"
            wait_for(lambda: edit_text(invitation_edit).startswith("wr2|"),
                     3, "apply did not update the invitation")
            dual = edit_text(invitation_edit)
            assert dual.rsplit("|", 1)[0] == f"wr2|{primary_address}|{external_address}", (len(dual), dual.count("|"), primary_address, external_address)
            assert dual.rsplit("|", 1)[1] == code, "pairing code changed"

            credential = work / "connection.json"
            client = Mcp(exe, credential, diagnostic)
            assert client.tool("bridge_connect", {"invitation": dual})["endpoint"] == expected_endpoint
            assert client.tool("windows_info", {})["os"] == "Windows"

            png = work / "window.png"
            capture_window_png(hwnd, png)
            credential.unlink()
            connected = client.tool("bridge_connect_qr", {"image_path": str(png)})
            assert connected["endpoint"] == expected_endpoint
            assert client.tool("windows_info", {})["os"] == "Windows"

            if force_external:
                saved = credential.read_bytes()
                wrong_code = dual[:-1] + ("A" if dual[-1] != "A" else "B")
                rejected = client.rpc("tools/call", {"name": "bridge_connect",
                    "arguments": {"invitation": wrong_code}})
                assert rejected.get("isError") and credential.read_bytes() == saved

                source = work / "local-fixture.txt"
                remote = work / "remote-fixture.txt"
                source.write_text("test bytes", encoding="ascii")
                client.tool("file_upload", {"local_path": str(source), "remote_path": str(remote)})
                assert remote.read_bytes() == source.read_bytes()

            set_edit_text(route_edit, "")
            click(apply)
            wait_for(lambda: edit_text(invitation_edit) == invitation, 3, "clear did not restore the LAN invitation")
            assert client.tool("windows_info", {})["os"] == "Windows"

            click(USER.GetDlgItem(hwnd, ID_STOP))
            assert host.wait(timeout=12) == 0
            result = client.rpc("tools/call", {"name": "windows_info", "arguments": {}})
            assert result.get("isError"), "forwarder still reached a stopped host"
        finally:
            if client is not None:
                client.close()
            stop(host)


if __name__ == "__main__":
    main()
