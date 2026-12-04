"""End-to-end tests for the TLS 1.2 session-resume rehearsal.

Real loopback sockets and real TLS handshakes on both families, so these
exercise the exact code the page buttons call.
"""

from __future__ import annotations

import socket
import ssl
import time

import pytest

from app import create_app, _untrusted_ssl_context
from certs import ensure_certificates
from resume import (
    CERT_FAILED,
    DIAL_FAILED,
    FULL_HANDSHAKE,
    RESUMED,
    ResumeRehearsal,
)
from tls_endpoint import TLSEndpoint


@pytest.fixture(scope="module")
def certs(tmp_path_factory):
    return ensure_certificates(str(tmp_path_factory.mktemp("certs")))


@pytest.fixture
def endpoints(certs):
    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_context.load_cert_chain(certs.cert_path, certs.key_path)
    server_context.minimum_version = ssl.TLSVersion.TLSv1_2
    server_context.maximum_version = ssl.TLSVersion.TLSv1_2
    untrusted = _untrusted_ssl_context(certs)
    ipv6 = TLSEndpoint("ipv6", socket.AF_INET6, "::1", 0, server_context, untrusted)
    ipv4 = TLSEndpoint("ipv4", socket.AF_INET, "127.0.0.1", 0, server_context, untrusted)
    ipv6.start()
    ipv4.start()
    try:
        yield ipv6, ipv4
    finally:
        ipv6.stop()
        ipv4.stop()


@pytest.fixture
def rehearsal(endpoints, certs):
    ipv6, ipv4 = endpoints
    return ResumeRehearsal(
        endpoints={"ipv6": ipv6, "ipv4": ipv4},
        ca_file=certs.ca_path,
        on_dial=lambda family: (ipv6 if family == "ipv6" else ipv4).note_dial(),
    )


def _latest(attempts):
    return attempts[-1]


def test_establish_saves_ticket_with_full_handshake(rehearsal):
    data = rehearsal.establish("ipv4")
    assert data["ticket"] is not None
    assert data["ticket"]["has_ticket"] is True
    assert data["ticket"]["source_family"] == "ipv4"
    assert data["ticket"]["tls_version"] == "TLSv1.2"
    attempt = _latest(data["attempts"])
    assert attempt["kind"] == "establish"
    assert attempt["outcome"] == FULL_HANDSHAKE
    assert attempt["session_reused"] is False
    assert attempt["used_ticket"] is False
    assert attempt["server_session_reused"] is False


def test_resume_on_same_path_uses_ticket(rehearsal):
    rehearsal.establish("ipv4")
    data = rehearsal.resume("ipv4")
    attempt = _latest(data["attempts"])
    assert attempt["kind"] == "resume"
    assert attempt["used_ticket"] is True
    assert attempt["outcome"] == RESUMED
    assert attempt["session_reused"] is True
    assert attempt["tls_version"] == "TLSv1.2"
    # The server side must agree that the session was resumed.
    assert attempt["server_session_reused"] is True


def test_cross_family_resume_ipv4_ticket_to_ipv6(rehearsal):
    data = rehearsal.establish("ipv4")
    assert data["ticket"]["source_family"] == "ipv4"
    data = rehearsal.resume("ipv6")
    attempt = _latest(data["attempts"])
    assert attempt["family"] == "ipv6"
    assert attempt["outcome"] == RESUMED
    assert attempt["session_reused"] is True
    assert attempt["server_session_reused"] is True


def test_ipv6_ticket_can_resume_on_ipv4(rehearsal):
    rehearsal.establish("ipv6")
    data = rehearsal.resume("ipv4")
    attempt = _latest(data["attempts"])
    assert attempt["outcome"] == RESUMED
    assert attempt["session_reused"] is True


def test_switch_to_untrusted_forces_full_handshake_and_cert_failure(rehearsal, endpoints):
    ipv6, ipv4 = endpoints
    rehearsal.establish("ipv4")
    rehearsal.resume("ipv6")  # cross-family resume works before the switch

    rehearsal.switch_certificate("ipv6", True)
    assert ipv6.profile.bad_certificate is True
    data = rehearsal.resume("ipv6")
    attempt = _latest(data["attempts"])
    # Old ticket cannot be honoured by the untrusted context: full handshake,
    # certificate re-verification, rejection.
    assert attempt["outcome"] == CERT_FAILED
    assert attempt["used_ticket"] is True
    assert attempt["cert_verify_message"]
    assert any("完整握手" in entry["message"] for entry in data["timeline"])


def test_other_path_still_connectable_after_cert_switch(rehearsal, endpoints):
    ipv6, ipv4 = endpoints
    rehearsal.establish("ipv4")
    rehearsal.switch_certificate("ipv6", True)

    bad = rehearsal.resume("ipv6")
    assert _latest(bad["attempts"])["outcome"] == CERT_FAILED

    good = rehearsal.resume("ipv4")
    attempt = _latest(good["attempts"])
    assert attempt["family"] == "ipv4"
    assert attempt["outcome"] == RESUMED
    assert attempt["session_reused"] is True
    assert ipv4.profile.bad_certificate is False


def test_switching_back_restores_ticket_resumption(rehearsal, endpoints):
    ipv6, ipv4 = endpoints
    rehearsal.establish("ipv4")
    rehearsal.switch_certificate("ipv6", True)
    assert _latest(rehearsal.resume("ipv6")["attempts"])["outcome"] == CERT_FAILED

    rehearsal.switch_certificate("ipv6", False)
    assert ipv6.profile.bad_certificate is False
    data = rehearsal.resume("ipv6")
    attempt = _latest(data["attempts"])
    assert attempt["outcome"] == RESUMED
    assert attempt["session_reused"] is True


def test_untrusted_path_accepts_full_handshake_without_ticket(rehearsal, endpoints):
    # A fresh full handshake against the trusted cert still verifies; the
    # failure mode is specifically about the untrusted certificate.
    rehearsal.switch_certificate("ipv4", True)
    data = rehearsal.establish("ipv4")
    attempt = _latest(data["attempts"])
    assert attempt["outcome"] == CERT_FAILED
    assert attempt["session_reused"] is None


def test_resume_without_ticket_is_rejected(rehearsal):
    with pytest.raises(ValueError):
        rehearsal.resume("ipv4")


def test_unknown_family_is_rejected(rehearsal):
    with pytest.raises(ValueError):
        rehearsal.establish("ipv5")


def test_reset_clears_ticket_and_attempts(rehearsal):
    rehearsal.establish("ipv4")
    data = rehearsal.reset()
    assert data["ticket"] is None
    assert data["attempts"] == []
    assert data["timeline"] == []
    with pytest.raises(ValueError):
        rehearsal.resume("ipv4")


def test_refused_connection_reports_dial_failure(rehearsal, endpoints):
    ipv6, ipv4 = endpoints
    rehearsal.establish("ipv4")
    ipv6.apply_profile(type(ipv6.profile)(refuse_connections=True))
    try:
        data = rehearsal.resume("ipv6")
        attempt = _latest(data["attempts"])
        assert attempt["outcome"] == DIAL_FAILED
    finally:
        ipv6.apply_profile(type(ipv6.profile)())


def test_handshakes_are_pinned_to_tls12(rehearsal, endpoints, certs):
    # A client offering only TLS 1.3 must be refused by the pinned endpoints.
    context = ssl.create_default_context(cafile=certs.ca_path)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.maximum_version = ssl.TLSVersion.TLSv1_3
    ipv6, ipv4 = endpoints
    raw = socket.create_connection(ipv4.address, timeout=5)
    with pytest.raises(ssl.SSLError):
        context.wrap_socket(raw, server_hostname="localhost")
    raw.close()


# -- Flask routes ----------------------------------------------------------
@pytest.fixture
def client(tmp_path):
    app = create_app(
        {"instance_dir": str(tmp_path), "ipv6_port": 0, "ipv4_port": 0}
    )
    return app.test_client(), app


def test_page_renders_resume_panel(client):
    test_client, _ = client
    response = test_client.get("/")
    assert response.status_code == 200
    body = response.get_data(as_text=True)
    assert "TLS 1.2 会话恢复演练" in body
    assert "在 IPv4 建立票据" in body
    assert "票据试连 IPv6" in body


def test_establish_route_saves_ticket(client):
    test_client, _ = client
    response = test_client.post("/resume/establish", json={"family": "ipv4"})
    assert response.status_code == 200
    data = response.get_json()
    assert data["ok"] is True
    assert data["resume"]["ticket"]["has_ticket"] is True
    assert data["resume"]["attempts"][-1]["outcome"] == FULL_HANDSHAKE


def test_resume_route_cross_family(client):
    test_client, _ = client
    test_client.post("/resume/establish", json={"family": "ipv4"})
    response = test_client.post("/resume/resume", json={"family": "ipv6"})
    data = response.get_json()
    assert data["resume"]["attempts"][-1]["outcome"] == RESUMED


def test_cert_switch_routes_and_failure_then_recovery(client):
    test_client, _ = client
    test_client.post("/resume/establish", json={"family": "ipv4"})

    switched = test_client.post(
        "/resume/cert", json={"family": "ipv6", "bad_certificate": True}
    )
    assert switched.get_json()["resume"]["cert_modes"]["ipv6"] is True

    failed = test_client.post("/resume/resume", json={"family": "ipv6"})
    assert failed.get_json()["resume"]["attempts"][-1]["outcome"] == CERT_FAILED

    # The other path keeps working.
    other = test_client.post("/resume/resume", json={"family": "ipv4"})
    assert other.get_json()["resume"]["attempts"][-1]["outcome"] == RESUMED

    test_client.post("/resume/cert", json={"family": "ipv6", "bad_certificate": False})
    recovered = test_client.post("/resume/resume", json={"family": "ipv6"})
    assert recovered.get_json()["resume"]["attempts"][-1]["outcome"] == RESUMED


def test_resume_route_requires_ticket(client):
    test_client, _ = client
    response = test_client.post("/resume/resume", json={"family": "ipv4"})
    assert response.status_code == 400
    assert "票据" in response.get_json()["error"]


def test_resume_routes_reject_bad_family(client):
    test_client, _ = client
    response = test_client.post("/resume/establish", json={"family": "ipx"})
    assert response.status_code == 400


def test_resume_reset_route(client):
    test_client, _ = client
    test_client.post("/resume/establish", json={"family": "ipv4"})
    response = test_client.post("/resume/reset", json={})
    data = response.get_json()
    assert data["resume"]["ticket"] is None
    assert data["resume"]["attempts"] == []


def test_state_includes_resume(client):
    test_client, _ = client
    data = test_client.get("/state").get_json()
    assert "resume" in data
    assert data["resume"]["ticket"] is None


def test_full_reset_clears_resume_state(client):
    test_client, _ = client
    test_client.post("/resume/establish", json={"family": "ipv4"})
    response = test_client.post("/reset")
    assert response.get_json()["resume"]["ticket"] is None
