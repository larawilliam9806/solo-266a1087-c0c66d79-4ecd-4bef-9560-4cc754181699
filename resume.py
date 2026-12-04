"""TLS 1.2 session-resume rehearsal for the IPv6 cutover page.

The scenario the operator wants to see before the build machines move to IPv6:

1. Pick one path (IPv4 or IPv6), complete a *full* TLS 1.2 handshake with
   hostname verification against ``localhost`` and keep the session ticket.
2. Open a brand-new TCP connection on either path and offer that same ticket.
   With the trusted certificate in place the server accepts the ticket and the
   handshake is *resumed* -- including the cross-family case of a ticket
   established over IPv4 being resumed over IPv6.
3. Switch one endpoint to its untrusted certificate.  A session ticket only
   protects resumption while the server still holds the matching ticket key;
   against the untrusted server context the ticket is unknown, so OpenSSL falls
   back to a *full* handshake, sends the certificate again and the client
   rejects it.  The other endpoint is unaffected and stays reachable.
4. Switch the endpoint back: the original ticket resumes again.

Both endpoints share one server ``SSLContext`` (see ``app.py``), so they share
the TLS 1.2 ticket encryption keys; the untrusted certificate lives in a
separate context with separate keys, which is what makes step 3 deterministic.
Everything is pinned to TLS 1.2 by request of the on-call team.
"""

from __future__ import annotations

import socket
import ssl
import threading
import time
from dataclasses import dataclass, field

# Outcomes shown on the page.
RESUMED = "resumed"
FULL_HANDSHAKE = "full_handshake"
CERT_FAILED = "cert_failed"
HANDSHAKE_FAILED = "handshake_failed"
DIAL_FAILED = "dial_failed"

SERVER_NAME = "localhost"
CONNECT_TIMEOUT = 5.0
HANDSHAKE_TIMEOUT = 8.0
MAX_ATTEMPTS = 30


def client_tls12_context(ca_file: str) -> ssl.SSLContext:
    """Verification-enabled client context pinned to TLS 1.2."""
    context = ssl.create_default_context(cafile=ca_file)
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.maximum_version = ssl.TLSVersion.TLSv1_2
    return context


@dataclass
class Ticket:
    """A saved TLS session plus the facts the page displays about it."""

    session: ssl.SSLSession
    source_family: str
    target: tuple[str, int]
    established_at: float
    tls_version: str
    ticket_lifetime_hint: float

    def as_dict(self) -> dict:
        return {
            "source_family": self.source_family,
            "target": list(self.target),
            "established_at_ms": round(self.established_at, 1),
            "tls_version": self.tls_version,
            "has_ticket": bool(self.session.has_ticket),
            "ticket_lifetime_hint": self.ticket_lifetime_hint,
        }


@dataclass
class ResumeAttempt:
    """One establish/resume connection as recorded for the page."""

    seq: int
    kind: str  # "establish" | "resume"
    family: str
    target: tuple[str, int]
    started_at: float
    used_ticket: bool
    outcome: str = ""
    detail: str = ""
    session_reused: bool | None = None
    tls_version: str = ""
    handshake_ms: float | None = None
    cert_verify_message: str = ""
    server_session_reused: bool | None = None

    def as_dict(self, started: float) -> dict:
        return {
            "seq": self.seq,
            "kind": self.kind,
            "family": self.family,
            "target": list(self.target),
            "at_ms": round((self.started_at - started) * 1000, 1),
            "used_ticket": self.used_ticket,
            "outcome": self.outcome,
            "detail": self.detail,
            "session_reused": self.session_reused,
            "tls_version": self.tls_version,
            "handshake_ms": self.handshake_ms,
            "cert_verify_message": self.cert_verify_message,
            "server_session_reused": self.server_session_reused,
        }


@dataclass
class ResumeState:
    """Plain serialisable state rendered by the page."""

    ticket: dict | None = None
    attempts: list[dict] = field(default_factory=list)
    timeline: list[dict] = field(default_factory=list)
    cert_modes: dict[str, bool] = field(default_factory=lambda: {"ipv4": False, "ipv6": False})

    def as_dict(self) -> dict:
        return {
            "ticket": self.ticket,
            "attempts": list(self.attempts),
            "timeline": list(self.timeline),
            "cert_modes": dict(self.cert_modes),
        }


class ResumeRehearsal:
    """Runs the establish-ticket / resume / cert-switch drill."""

    def __init__(
        self,
        endpoints: dict,
        ca_file: str,
        on_dial=None,
        clock=time.monotonic,
    ) -> None:
        self._endpoints = endpoints
        self._ca_file = ca_file
        self._on_dial = on_dial
        self._clock = clock
        # A session ticket is only valid when offered through the same client
        # SSLContext that originally received it, so keep one pinned context.
        self._client_context = client_tls12_context(ca_file)
        self._lock = threading.RLock()
        self._started = self._clock()
        self._ticket: Ticket | None = None
        self._attempts: list[ResumeAttempt] = []
        self._timeline: list[dict] = []
        self._seq = 0

    # -- page state --------------------------------------------------------
    def snapshot(self) -> dict:
        with self._lock:
            state = ResumeState(
                ticket=self._ticket.as_dict() if self._ticket else None,
                attempts=[a.as_dict(self._started) for a in self._attempts],
                timeline=list(self._timeline),
                cert_modes={
                    name: bool(endpoint.profile.bad_certificate)
                    for name, endpoint in self._endpoints.items()
                },
            )
            return state.as_dict()

    def reset(self) -> dict:
        with self._lock:
            self._ticket = None
            self._attempts.clear()
            self._timeline.clear()
            self._seq = 0
            self._started = self._clock()
        return self.snapshot()

    # -- certificate switch ------------------------------------------------
    def switch_certificate(self, family: str, bad_certificate: bool) -> dict:
        endpoint = self._endpoint(family)
        endpoint.set_bad_certificate(bad_certificate)
        with self._lock:
            self._log(
                f"{endpoint.family_name} 路已切换到"
                f"{'不受信任证书' if bad_certificate else '受信任证书'}"
            )
        return self.snapshot()

    # -- ticket establishment ----------------------------------------------
    def establish(self, family: str) -> dict:
        """Full handshake on one path; verify the cert and save the ticket."""
        endpoint = self._endpoint(family)
        target = endpoint.address
        attempt = self._new_attempt("establish", family, target, used_ticket=False)
        self._log(
            f"在 {endpoint.family_name} 路发起完整握手（TLS 1.2，校验主机名 {SERVER_NAME}）"
        )
        self._note_dial(family)
        tls, raw, error = self._connect_and_handshake(target, session=None)
        try:
            if error is not None:
                self._finish_with_error(attempt, error)
                return self.snapshot()
            assert tls is not None
            session = tls.session
            ticket = Ticket(
                session=session,
                source_family=family,
                target=target,
                established_at=self._clock(),
                tls_version=tls.version() or "TLSv1.2",
                ticket_lifetime_hint=float(session.ticket_lifetime_hint),
            )
            reused = bool(tls.session_reused)
            self._complete(
                attempt,
                outcome=RESUMED if reused else FULL_HANDSHAKE,
                session_reused=reused,
                tls_version=tls.version() or "",
                detail="已保存会话票据" + ("（服务端接受了旧票据）" if reused else ""),
            )
            with self._lock:
                self._ticket = ticket
                self._log(
                    f"完整握手成功，证书校验通过，已保存票据"
                    f"（has_ticket={session.has_ticket}，"
                    f"提示有效期 {session.ticket_lifetime_hint:.0f}s）并关闭连接"
                )
            return self.snapshot()
        finally:
            _close_quietly(tls)
            _close_quietly(raw)

    # -- resumption ---------------------------------------------------------
    def resume(self, family: str) -> dict:
        """New connection on the chosen path offering the saved ticket."""
        endpoint = self._endpoint(family)
        target = endpoint.address
        with self._lock:
            ticket = self._ticket
        if ticket is None:
            raise ValueError("还没有保存的会话票据，请先选择一路建立票据")
        attempt = self._new_attempt("resume", family, target, used_ticket=True)
        self._log(
            f"用票据在 {endpoint.family_name} 路新建连接"
            f"（票据来自 {('IPv6' if ticket.source_family == 'ipv6' else 'IPv4')} 路）"
        )
        self._note_dial(family)
        tls, raw, error = self._connect_and_handshake(
            target, session=ticket.session
        )
        try:
            if error is not None:
                self._finish_with_error(attempt, error, ticket=ticket)
                return self.snapshot()
            assert tls is not None
            reused = bool(tls.session_reused)
            self._complete(
                attempt,
                outcome=RESUMED if reused else FULL_HANDSHAKE,
                session_reused=reused,
                tls_version=tls.version() or "",
                detail=(
                    "服务端接受票据，会话已恢复"
                    if reused
                    else "服务端未接受票据，已回退为完整握手并重新校验证书"
                ),
            )
            self._log(
                f"{endpoint.family_name} 路连接结果："
                + ("实际恢复会话" if reused else "完整握手成功（票据未被接受）")
            )
            return self.snapshot()
        finally:
            _close_quietly(tls)
            _close_quietly(raw)

    # -- internals ----------------------------------------------------------
    def _endpoint(self, family: str):
        try:
            return self._endpoints[family]
        except KeyError:
            raise ValueError(f"未知端点：{family!r}（可选 ipv4 / ipv6）") from None

    def _new_attempt(
        self, kind: str, family: str, target: tuple[str, int], used_ticket: bool
    ) -> ResumeAttempt:
        with self._lock:
            attempt = ResumeAttempt(
                seq=self._seq,
                kind=kind,
                family=family,
                target=target,
                started_at=self._clock(),
                used_ticket=used_ticket,
            )
            self._seq += 1
            self._attempts.append(attempt)
            del self._attempts[:-MAX_ATTEMPTS]
            return attempt

    def _connect_and_handshake(
        self,
        target: tuple[str, int],
        session: ssl.SSLSession | None,
    ) -> tuple[ssl.SSLSocket | None, socket.socket | None, Exception | None]:
        context = self._client_context
        try:
            raw = socket.create_connection(target, timeout=CONNECT_TIMEOUT)
        except OSError as exc:
            return None, None, exc
        raw.settimeout(HANDSHAKE_TIMEOUT)
        try:
            tls = context.wrap_socket(
                raw,
                server_hostname=SERVER_NAME,
                session=session,
                do_handshake_on_connect=False,
            )
        except (ssl.SSLError, OSError) as exc:
            _close_quietly(raw)
            return None, None, exc
        while True:
            try:
                tls.do_handshake()
                break
            except ssl.SSLWantReadError:
                continue
            except ssl.SSLWantWriteError:
                continue
            except (ssl.SSLError, OSError) as exc:
                _close_quietly(tls)
                return None, raw, exc
        tls.settimeout(HANDSHAKE_TIMEOUT)
        return tls, raw, None

    def _finish_with_error(
        self, attempt: ResumeAttempt, error: Exception, ticket: Ticket | None = None
    ) -> None:
        outcome, detail, verify_message = _classify_error(error)
        attempt.outcome = outcome
        attempt.detail = detail
        attempt.cert_verify_message = verify_message
        attempt.handshake_ms = round((self._clock() - attempt.started_at) * 1000, 1)
        label = "建立票据" if attempt.kind == "establish" else "票据试连"
        self._log(
            f"{('IPv6' if attempt.family == 'ipv6' else 'IPv4')} 路{label}：{detail}"
        )
        if outcome == CERT_FAILED and ticket is not None:
            # The whole point of the drill: an untrusted certificate can never
            # be hidden by a ticket.  The server rejected the ticket (different
            # ticket keys), ran a full handshake and presented its cert again.
            self._log("票据未被服务端接受，已发起完整握手并重新校验证书，校验失败")

    def _complete(
        self,
        attempt: ResumeAttempt,
        outcome: str,
        session_reused: bool,
        tls_version: str,
        detail: str,
    ) -> None:
        attempt.outcome = outcome
        attempt.session_reused = session_reused
        attempt.tls_version = tls_version
        attempt.detail = detail
        attempt.handshake_ms = round((self._clock() - attempt.started_at) * 1000, 1)
        # Cross-check what the server side recorded for this very connection.
        # The endpoint's worker thread may still be updating its record.
        endpoint = self._endpoint(attempt.family)
        attempt.server_session_reused = self._await_server_reuse(endpoint)

    def _await_server_reuse(self, endpoint, timeout: float = 1.0) -> bool | None:
        deadline = self._clock() + timeout
        latest: dict | None = None
        while self._clock() < deadline:
            try:
                connections = endpoint.snapshot().get("connections") or []
            except Exception:
                return None
            if connections:
                latest = connections[-1]
                if latest.get("session_reused") is not None:
                    return bool(latest["session_reused"])
            time.sleep(0.01)
        if latest is not None and latest.get("session_reused") is not None:
            return bool(latest["session_reused"])
        return None

    def _note_dial(self, family: str) -> None:
        if self._on_dial is not None:
            self._on_dial(family)

    def _log(self, message: str) -> None:
        self._timeline.append(
            {"at_ms": round((self._clock() - self._started) * 1000, 1), "message": message}
        )
        del self._timeline[:-MAX_ATTEMPTS * 4]


def _classify_error(error: Exception) -> tuple[str, str, str]:
    if isinstance(error, ssl.SSLCertVerificationError):
        return (
            CERT_FAILED,
            f"证书校验失败：{error.verify_message}",
            error.verify_message or str(error),
        )
    if isinstance(error, ssl.SSLError):
        return HANDSHAKE_FAILED, f"TLS 握手失败：{type(error).__name__}: {error}", ""
    if isinstance(error, OSError):
        return DIAL_FAILED, f"TCP 连接失败：{type(error).__name__}: {error}", ""
    return HANDSHAKE_FAILED, f"连接失败：{type(error).__name__}: {error}", ""


def _close_quietly(sock) -> None:
    if sock is None:
        return
    try:
        sock.close()
    except OSError:
        pass
