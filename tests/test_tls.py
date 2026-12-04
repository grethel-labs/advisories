"""HTTPS, as a client such as OpsTend uses it, in both forms: with a certificate of an
own authority given in files (made here with the `openssl` command line), and with the
authority and certificate the service makes itself (`ADVISORIES_TLS_AUTO`), whose
authority a client gets from `advisories connection`. The service is started as its
own process with `advisories serve`.
"""

from __future__ import annotations

import json
import os
import socket
import ssl
import subprocess
import sys
import time
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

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
    mode: str
    env: dict[str, str]


def _environment(directory: Path, mode: str, port: int) -> dict[str, str]:
    env = {
        **os.environ,
        "ADVISORIES_DATA_DIR": str(directory / "data"),
        "ADVISORIES_PORT": str(port),
        "ADVISORIES_ECOSYSTEMS": "npm",
        "ADVISORIES_REFRESH_INTERVAL": "0",
        "ADVISORIES_INITIAL_KEY": KEY,
    }
    if mode == "files":
        _authority_and_certificate(directory)
        env["ADVISORIES_TLS_CERT_FILE"] = str(directory / "server.pem")
        env["ADVISORIES_TLS_KEY_FILE"] = str(directory / "server.key")
    else:
        env["ADVISORIES_TLS_AUTO"] = "true"
        env["ADVISORIES_TLS_NAMES"] = "198.51.100.7,advisories.example"
    return env


def connection(env: dict[str, str]) -> dict[str, Any]:
    """What the action `connection` of the OpsTend adapter prints."""
    done = subprocess.run(
        [sys.executable, "-m", "advisories", "connection"],
        env=env, check=True, capture_output=True, text=True,
    )  # fmt: skip
    found: dict[str, Any] = json.loads(done.stdout)
    return found


@pytest.fixture(scope="module", params=["files", "auto"])
def running(
    request: pytest.FixtureRequest, tmp_path_factory: pytest.TempPathFactory
) -> Iterator[Running]:
    mode = request.param
    directory = tmp_path_factory.mktemp(f"tls-{mode}")
    port = _free_port()
    env = _environment(directory, mode, port)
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
        if mode == "files":
            authority = directory / "ca.pem"
        else:
            authority = directory / "from-connection.pem"
            authority.write_text(connection(env)["ca_pem"], "ascii")
        yield Running(f"https://127.0.0.1:{port}", authority, mode, env)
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
    context.minimum_version = ssl.TLSVersion.TLSv1_2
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


def test_a_current_tls_version_is_spoken(running: Running) -> None:
    port = int(running.base.rsplit(":", 1)[1])
    context = ssl.create_default_context(cafile=str(running.authority))
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    with (
        socket.create_connection(("127.0.0.1", port), timeout=10) as raw,
        context.wrap_socket(raw, server_hostname="127.0.0.1") as wrapped,
    ):
        assert wrapped.version() in ("TLSv1.2", "TLSv1.3")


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


def test_the_connection_data_name_the_address_and_the_authority(running: Running) -> None:
    found = connection(running.env)
    port = running.base.rsplit(":", 1)[1]
    if running.mode == "files":
        # the authority of given files is the operator's: the service does not hold it
        assert (found["url"], found["ca_pem"], found["tls"]) == (
            f"https://127.0.0.1:{port}", None, "files",
        )  # fmt: skip
        return
    assert found["url"] == f"https://198.51.100.7:{port}"
    assert found["tls"] == "auto"
    assert found["names"] == ["198.51.100.7", "advisories.example", "localhost", "127.0.0.1", "::1"]
    assert found["certificate_days_left"] > 700
    assert found["authority_days_left"] > 3000
    # the same authority as the server's: asking again makes nothing new
    assert found["ca_pem"] == running.authority.read_text("ascii")
    key = Path(running.env["ADVISORIES_DATA_DIR"]) / "tls" / "ca.key"
    assert key.stat().st_mode & 0o777 == 0o600
    with _trusting(running.authority) as client:
        status = client.get(f"{running.base}/v1/status", headers={"Authorization": f"Bearer {KEY}"})
    assert status.json()["tls"]["mode"] == "auto"
    assert status.json()["tls"]["names"] == found["names"]


# --- the service's own authority, without a running server --------------------------------


def _certificate(path: Path) -> Any:
    from cryptography import x509

    return x509.load_pem_x509_certificate(path.read_bytes())


def test_authority_and_certificate_are_made_once_and_kept(tmp_path: Path) -> None:
    from cryptography import x509

    from advisories import tls

    files = tls.Files(tmp_path / "tls")
    names = tls.names_for(("192.0.2.10", "Advisories.Example"))
    assert names == ["192.0.2.10", "advisories.example", "localhost", "127.0.0.1", "::1"]
    assert tls.ensure(files, names) == ["authority", "certificate"]
    assert tls.ensure(files, names) == []
    certificate, authority = _certificate(files.cert), _certificate(files.ca)
    certificate.verify_directly_issued_by(authority)
    sans = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert [str(value) for value in sans.get_values_for_type(x509.IPAddress)] == [
        "192.0.2.10", "127.0.0.1", "::1",
    ]  # fmt: skip
    assert sans.get_values_for_type(x509.DNSName) == ["advisories.example", "localhost"]
    constraints = authority.extensions.get_extension_for_class(x509.BasicConstraints).value
    assert (constraints.ca, constraints.path_length) == (True, 0)
    for written in (files.ca_key, files.key, files.ca, files.cert, files.names):
        assert written.stat().st_mode & 0o777 == 0o600


def test_a_new_name_gives_a_new_certificate_from_the_same_authority(tmp_path: Path) -> None:
    from advisories import tls

    files = tls.Files(tmp_path / "tls")
    tls.ensure(files, tls.names_for(["192.0.2.10"]))
    authority = files.ca.read_bytes()
    first = files.cert.read_bytes()
    assert tls.ensure(files, tls.names_for(["192.0.2.11"])) == ["certificate"]
    assert files.ca.read_bytes() == authority
    assert files.cert.read_bytes() != first


def test_a_certificate_close_to_its_end_is_renewed(tmp_path: Path) -> None:
    from datetime import UTC, datetime, timedelta

    from advisories import tls

    files = tls.Files(tmp_path / "tls")
    names = tls.names_for([])
    tls.ensure(files, names)
    later = datetime.now(UTC) + timedelta(days=tls.SERVER_DAYS - tls.RENEW_BEFORE_DAYS + 1)
    assert tls.ensure(files, names, now=later) == ["certificate"]
    assert tls.describe(files)["certificate_days_left"] > tls.SERVER_DAYS - 2
    # an authority within a year of its end is named in the status
    end = datetime.now(UTC) + timedelta(days=tls.CA_DAYS - 100)
    assert "warning" in tls.describe(files, now=end)


def test_a_certificate_of_another_authority_is_replaced(tmp_path: Path) -> None:
    from advisories import tls

    files = tls.Files(tmp_path / "tls")
    names = tls.names_for([])
    tls.ensure(files, names)
    files.ca.unlink()  # the operator removes the authority to replace it
    assert tls.ensure(files, names) == ["authority", "certificate"]
    _certificate(files.cert).verify_directly_issued_by(_certificate(files.ca))


def test_the_running_server_takes_a_renewed_certificate(tmp_path: Path) -> None:
    from types import SimpleNamespace

    from advisories import tls
    from advisories.config import load_config
    from advisories.service import Renewer

    config = load_config(env={}, data_dir=tmp_path, tls_auto="true")
    files = tls.Files(config.tls_dir)
    tls.ensure(files, tls.names_for([]))
    tls.issue(files, tls.names_for([]), days=10)
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(str(files.cert), str(files.key))
    server: Any = SimpleNamespace(config=SimpleNamespace(ssl=context))
    assert Renewer(config, server).check() is True
    assert tls.describe(files)["certificate_days_left"] > 700
    assert Renewer(config, server).check() is False


@pytest.mark.parametrize(
    ("settings", "message"),
    [
        ({"tls_auto": "true", "tls_cert_file": "a.pem", "tls_key_file": "a.key"}, "exclude"),
        ({"tls_names": "192.0.2.10,not a name"}, "tls_names"),
        ({"tls_names": "-bad.example"}, "tls_names"),
    ],
)
def test_tls_settings_that_cannot_work_are_refused(settings: dict[str, Any], message: str) -> None:
    from advisories.config import ConfigError, load_config

    with pytest.raises(ConfigError, match=message):
        load_config(env={}, **settings)
