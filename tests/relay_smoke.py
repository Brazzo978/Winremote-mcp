"""Exercise two bundled FRP tunnels through one explicitly configured relay."""

import argparse
from pathlib import Path
import subprocess

from advertise_smoke import edit_text, set_edit_text
from approval_smoke import ID_STOP, Mcp, USER, capture_window_png, choose_port, click, find_window, wait_for
from smoke import next_line, reader, stop, temporary_directory


def launch(exe, work, diagnostic, address, token, unused_ip, *, embedded_token, omit_port=False):
    port = choose_port()
    primary = f"{unused_ip}:{port}"
    host = subprocess.Popen(
        [str(exe), "host", "--qr", "--port", str(port), "--advertise", primary,
         "--require-admin", "false", "--ttl-secs", "100"],
        cwd=work, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=diagnostic, text=True, encoding="utf-8",
    )
    try:
        direct = next_line(reader(host.stdout), 15).strip()
        assert direct.rsplit(":", 1)[0] == primary
        hwnd = wait_for(lambda: find_window(host.pid), 10, "host window unavailable")
        address_edit = USER.GetDlgItem(hwnd, 109)
        apply = USER.GetDlgItem(hwnd, 110)
        invite_edit = USER.GetDlgItem(hwnd, 111)
        token_edit = USER.GetDlgItem(hwnd, 112)
        assert address_edit and apply and invite_edit, "bundled relay controls unavailable"
        assert not edit_text(address_edit), "relay address was prefilled"
        assert bool(token_edit) != embedded_token, "unexpected relay token field"
        entered = address.removesuffix(":48443").strip("[]") if omit_port else address
        set_edit_text(address_edit, entered)
        if token_edit:
            set_edit_text(token_edit, token)
        # Dispatch the Apply command in this fixture window, regardless of which
        # of the two owned test windows currently has foreground focus.
        assert USER.PostMessageW(hwnd, 0x0111, 110, apply)
        wait_for(lambda: edit_text(invite_edit).startswith("wr3|"), 20, "relay invitation did not appear")
        invite = edit_text(invite_edit)
        fields = invite.split("|")
        assert fields[1] == primary and fields[2] == address
        assert fields[-1] == direct.rsplit(":", 1)[1]
        assert token not in invite
        return host, hwnd, invite
    except BaseException:
        stop(host)
        raise


def call(mcp, name, arguments=None):
    return mcp.rpc("tools/call", {"name": name, "arguments": arguments or {}})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", required=True, type=Path)
    parser.add_argument("--relay", required=True)
    parser.add_argument("--token-file", required=True, type=Path)
    parser.add_argument("--embedded-token", action="store_true")
    args = parser.parse_args()
    exe = args.exe.resolve(strict=True)
    token = args.token_file.read_text(encoding="ascii").strip()
    assert len(token) >= 16
    hosts = []
    clients = []
    with temporary_directory("winremote-multirelay-") as directory:
        work = Path(directory)
        with (work / "diagnostic.txt").open("w", encoding="utf-8") as diagnostic:
            try:
                first, first_window, first_invite = launch(exe, work, diagnostic, args.relay, token, "127.0.0.3",
                    embedded_token=args.embedded_token, omit_port=True)
                hosts.append(first)
                second, second_window, second_invite = launch(exe, work, diagnostic, args.relay, token, "127.0.0.4",
                    embedded_token=args.embedded_token)
                hosts.append(second)
                first_name = first_invite.split("|")[3]
                second_name = second_invite.split("|")[3]
                assert first_name != second_name
                print("PASS two embedded Windows clients registered distinct routes on one public port.")

                direct_client = Mcp(exe, work / "first.json", diagnostic)
                clients.append(direct_client)
                assert direct_client.tool("bridge_connect", {"invitation": first_invite})["endpoint"] == f"https://{args.relay}"
                qr_client = Mcp(exe, work / "second.json", diagnostic)
                clients.append(qr_client)
                image = work / "second-window.png"
                capture_window_png(second_window, image)
                assert qr_client.tool("bridge_connect_qr", {"image_path": str(image)})["endpoint"] == f"https://{args.relay}"
                assert direct_client.tool("windows_info", {})["os"] == "Windows"
                assert qr_client.tool("windows_info", {})["os"] == "Windows"

                saved = (work / "first.json").read_bytes()
                confused_invite = first_invite.replace(first_name, second_name, 1)
                rejected = call(direct_client, "bridge_connect", {"invitation": confused_invite})
                assert rejected.get("isError") and (work / "first.json").read_bytes() == saved
                print("PASS text and QR selected separate routes and rejected an altered route.")

                click(USER.GetDlgItem(first_window, ID_STOP))
                assert first.wait(timeout=12) == 0
                assert call(direct_client, "windows_info").get("isError")
                assert qr_client.tool("windows_info", {})["os"] == "Windows"
                print("PASS stopping the first Windows host left the second tunnel usable.")
            finally:
                for client in clients:
                    client.close()
                for host in reversed(hosts):
                    stop(host)


if __name__ == "__main__":
    main()
