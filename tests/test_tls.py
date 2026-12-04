"""HTTPS with a certificate from an own authority, as a client such as OpsTend uses it.

The service is started as its own process with `advisories serve`; the certificates
are made with the `openssl` command line, which CI runners and the image test have.
"""

from __future__ import annotations

import os
import socket
import ssl
import subprocess
import sys
import time
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import httpx
import pytest

KEY = "a-key-of-at-least-24-characters-for-tls"


def _openssl(*args: str, cwd: Path) -> None:
    subprocess.run(["openssl", *args], cwd=cwd, check=True, capture_output=True)


def _authority_and_certificate(directory: Path) -> None:
    """ca.pem signs server.pem (for 127.0.0.1 and localhost); keys stay next to them."""
    _openssl(
        "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
        "-nodes", "-keyout", "ca.key", "-out", "ca.pem", "-days", "2",
        "-subj", "/CN=advisories test authority",
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign",
        cwd=directory,
    )  # fmt: skip
    _openssl(
        "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
        "-keyout", "server.key", "-out", "server.csr", "-subj", "/CN=advisories",
        cwd=directory,
    )  # fmt: skip
    (directory / "server.ext").write_text(
        "subjectAltName=IP:127.0.0.1,DNS:localhost\n"
        "extendedKeyUsage=serverAuth\n"
        "basicConstraints=CA:FALSE\n",
        "utf-8",
    )
    _openssl(
        "x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
        "-CAcreateserial", "-out", "server.pem", "-days", "2", "-extfile", "server.ext",
        cwd=directory,
    )  # fmt: skip
    (directory / "server.key").chmod(0o600)


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port: int = probe.getsockname()[1]
        return port


@dataclass
class Running:
    base: str
    authority: Path


@pytest.fixture(scope="module")
def running(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Running]:
    directory = tmp_path_factory.mktemp("tls")
    _authority_and_certificate(directory)
    port = _free_port()
    env = {
        **os.environ,
        "ADVISORIES_DATA_DIR": str(directory / "data"),
        "ADVISORIES_PORT": str(port),
        "ADVISORIES_ECOSYSTEMS": "npm",
        "ADVISORIES_REFRESH_INTERVAL": "0",
        "ADVISORIES_INITIAL_KEY": KEY,
        "ADVISORIES_TLS_CERT_FILE": str(directory / "server.pem"),
        "ADVISORIES_TLS_KEY_FILE": str(directory / "server.key"),
    }
    process = subprocess.Popen(
        [sys.executable, "-m", "advisories", "serve"],
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    try:
        deadline = time.monotonic() + 30
        while True:
            if process.poll() is not None:
                assert process.stderr is not None
                pytest.fail(f"the service ended: {process.stderr.read().decode()[-2000:]}")
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=1):
                    break
            except OSError:
                if time.monotonic() > deadline:
                    pytest.fail("the service did not open its port within 30 seconds")
                time.sleep(0.1)
        yield Running(f"https://127.0.0.1:{port}", directory / "ca.pem")
    finally:
        process.terminate()
        try:
            process.wait(timeout=15)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
        if process.stderr is not None:
            process.stderr.close()


def _trusting(authority: Path) -> httpx.Client:
    """A client that trusts exactly this authority, not the public ones."""
    context = ssl.create_default_context(cafile=str(authority))
    return httpx.Client(verify=context, timeout=10)


def test_a_client_that_trusts_the_authority_is_served(running: Running) -> None:
    with _trusting(running.authority) as client:
        assert client.get(f"{running.base}/healthz").json() == {"status": "ok"}
        assert client.get(f"{running.base}/readyz").status_code == 503  # nothing loaded
        assert client.get(f"{running.base}/v1/status").status_code == 401
        status = client.get(f"{running.base}/v1/status", headers={"Authorization": f"Bearer {KEY}"})
    assert status.status_code == 200
    assert status.json()["ready"] is False
    assert [entry["name"] for entry in status.json()["ecosystems"]] == ["npm"]


def test_the_name_in_the_certificate_is_checked(running: Running) -> None:
    port = running.base.rsplit(":", 1)[1]
    with _trusting(running.authority) as client:
        assert client.get(f"https://localhost:{port}/healthz").status_code == 200


def test_a_client_that_does_not_know_the_authority_is_refused(running: Running) -> None:
    with (
        httpx.Client(timeout=10) as client,
        pytest.raises(httpx.ConnectError, match="CERTIFICATE_VERIFY_FAILED"),
    ):
        client.get(f"{running.base}/healthz")


def test_plain_http_gets_no_answer(running: Running) -> None:
    with httpx.Client(timeout=10) as client:
        try:
            response = client.get(running.base.replace("https://", "http://") + "/healthz")
        except httpx.HTTPError:
            return
    # uvicorn may answer a plain request on a TLS port with 400; never with data
    assert response.status_code >= 400
