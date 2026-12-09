# SPDX-License-Identifier: AGPL-3.0-only
"""End-to-end proof: sandbox curl reaches a host RFC1918 listener only via egress proxy."""

import http.server
import shutil
import socket
import subprocess
import threading
import uuid

import pytest

from core.inference import os_sandbox, tools

pytestmark = pytest.mark.skipif(
    not (shutil.which("curl") and shutil.which("bwrap") and os_sandbox.capability_snapshot().available),
    reason="requires curl and working bubblewrap user/network namespaces",
)

PRIVATE_IP = "10.77.0.1"
SESSION = "__rfc1918_egress_live_" + uuid.uuid4().hex


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"RFC1918_EGRESS_REACHED"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def test_sandboxed_curl_reaches_rfc1918_only_through_egress_proxy():
    # Give the runner a controlled private address; the listener is local to this job.
    subprocess.run(
        ["sudo", "ip", "address", "add", PRIVATE_IP + "/32", "dev", "lo"],
        check=True,
    )
    server = http.server.ThreadingHTTPServer((PRIVATE_IP, 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    url = f"http://{PRIVATE_IP}:{server.server_port}/proof"
    try:
        proxied = tools._bash_exec(f"curl -fsS --noproxy '' {url}", None, 30, SESSION)
        assert proxied == "RFC1918_EGRESS_REACHED", proxied

        direct = tools._bash_exec(
            f"curl -fsS --max-time 5 --noproxy '*' {url}; echo direct_rc=$?",
            None,
            30,
            SESSION,
        )
        assert "RFC1918_EGRESS_REACHED" not in direct, direct
        assert "direct_rc=7" in direct or "direct_rc=28" in direct, direct
        print("PROXIED_RESULT=HTTP 200 RFC1918_EGRESS_REACHED")
        print("DIRECT_RESULT=BLOCKED " + direct.strip())
    finally:
        server.shutdown()
        server.server_close()
        subprocess.run(
            ["sudo", "ip", "address", "del", PRIVATE_IP + "/32", "dev", "lo"],
            check=False,
        )
