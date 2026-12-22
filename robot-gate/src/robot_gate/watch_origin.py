"""Web pages that may watch this gate and stop the robot (``serve --watch-origin``).

Off unless the person who starts the gate names the page's address. A page from that address can
read three replies and send a stop (HOLD or E-stop). Every other route refuses it, whatever token
it sends, so a request that carries the page's Origin can never approve, arm, move, change or
release anything. A stop is never refused because of this setting.

The gate still asks for a credential wherever it did before. Where it asks for none (a browser on
the gate's own computer), the page can now read the three replies without a token.

Software only (0 PL/SIL)."""

from __future__ import annotations

import asyncio
import ipaddress
import re
import socket
from collections.abc import Iterable
from typing import Any

from .device_auth import STOP_ROUTES

#: All that a watch page may call: three reads and the stops.
WATCH_ROUTES = frozenset(
    {("GET", "/v1/health"), ("GET", "/v1/ready"), ("GET", "/v1/activity")} | {("POST", p) for p in STOP_ROUTES}
)
REFUSED = "WATCH_ORIGIN_REFUSED"
_ORIGIN = re.compile(r"(https?)://(\[[0-9a-f:.]+\]|[a-z0-9._-]+)(?::([0-9]{1,5}))?/?", re.IGNORECASE | re.ASCII)
_LABEL = re.compile(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?", re.ASCII)


def _browser_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
    """An IP address as a browser writes it in an origin."""
    mapped = getattr(ip, "ipv4_mapped", None)
    if mapped is not None:  # Python writes this one with dots from 3.13 on; a browser never does
        return f"[::ffff:{int(mapped) >> 16:x}:{int(mapped) & 0xFFFF:x}]"
    return f"[{ip}]" if ip.version == 6 else str(ip)


def _parse(raw: str) -> tuple[str, str, int]:
    """``(scheme, host as a browser writes it, port)``, or ValueError in plain words."""
    bad = ValueError(
        f"--watch-origin {raw!r} cannot be used. Give one exact web address, like https://example.com"
    )
    m = _ORIGIN.fullmatch((raw or "").strip(" "))
    if m is None:
        raise bad
    scheme, host = m[1].lower(), m[2].lower()
    port = int(m[3]) if m[3] else (443 if scheme == "https" else 80)
    if not 1 <= port <= 65535:
        raise bad
    name = host.removesuffix(".")
    labels = name.split(".")
    ip = None
    if host.startswith("["):
        try:
            ip = ipaddress.IPv6Address(host[1:-1])
        except ValueError:
            raise bad from None
        host = _browser_ip(ip)
    elif len(name) > 253 or not all(_LABEL.fullmatch(part) for part in labels):
        raise bad
    elif labels[-1].isdigit() or re.fullmatch(r"0x[0-9a-f]*", labels[-1]):
        # A browser reads such a name as an IPv4 address and writes it with four plain numbers.
        try:
            ip = ipaddress.IPv4Address(host)
        except ValueError:
            raise bad from None
    real = getattr(ip, "ipv4_mapped", None) or ip
    if (real is not None and (real.is_loopback or real.is_unspecified)) or labels[-1] == "localhost":
        raise ValueError(f"--watch-origin {raw!r} is this computer. Name the page's own web address.")
    return scheme, host, port


def parse_watch_origin(raw: str) -> str:
    """The origin exactly as a browser sends it, or ValueError in plain words.

    Exact addresses only: no ``*``, no ``null`` (any sandboxed page can send that), no path, no
    address of this computer. A name with other letters is given in its ``xn--`` form."""
    scheme, host, port = _parse(raw)
    return f"{scheme}://{host}" + ("" if port == (443 if scheme == "https" else 80) else f":{port}")


def _is_own_host(host: str, names: Iterable[str]) -> bool:
    """True when ``host`` leads to this machine: a name the gate goes by, or an IP it has."""
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        own = {str(n).strip().lower().removesuffix(".") for n in names if n}
        hostname = socket.gethostname().strip().lower()
        return host.removesuffix(".") in own | {hostname, f"{hostname}.local"}
    # Only an address of this machine can be bound (port 0: any free port, closed at once).
    try:
        with socket.socket(socket.AF_INET6 if ip.version == 6 else socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind((str(ip), 0))
        return True
    except OSError:
        return False


def parse_watch_origins(
    raw: Iterable[str] | None, *, built_in: Iterable[str] = (), own_names: Iterable[str] = (), own_port: int = 0
) -> frozenset[str]:
    """Every named origin. One the gate already answers is refused, not quietly narrowed. So is the
    gate's own address on ``own_port``: naming it would take the console's buttons away."""
    known, names = frozenset(built_in), list(own_names)
    out = set()
    for item in raw or ():
        origin = parse_watch_origin(item)
        if origin in known:
            raise ValueError(f"--watch-origin {origin} is already on the gate's own list.")
        _scheme, host, port = _parse(item)
        if own_port and port == own_port and _is_own_host(host, names):
            raise ValueError(f"--watch-origin {origin} is this gate's own address. Name the page's own web address.")
        out.add(origin)
    return frozenset(out)


def _methods_for(path: str) -> list[str]:
    return sorted(m for m, p in WATCH_ROUTES if p == path)


def install(app: Any, origins: frozenset[str], *, routed_path: Any, on_refusal: Any) -> None:
    """Add the check as the outermost middleware, so it runs before every other one and its CORS
    headers are on the replies the page gets, a 401 and an error inside a route included. With no
    origins it adds nothing.

    ``request.state.watch_page`` marks the page's requests: the gate answers them with the same
    hidden parts as a paired phone's (``_device_reply_scrub_middleware``), which also turns an
    error inside a route into a JSON reply."""
    if not origins:
        return
    from fastapi import Request
    from fastapi.responses import JSONResponse, Response

    @app.middleware("http")
    async def _watch_origin_middleware(request: Request, call_next):
        sent = request.headers.getlist("origin")
        named = [o for o in sent if o in origins]
        if not named:
            return await call_next(request)
        origin, path, method = named[0], routed_path(request), request.method.upper()
        request.state.watch_page = True
        if len(sent) != 1 and method == "POST" and path in STOP_ROUTES:
            return await call_next(request)  # a stop is never refused, however odd its headers
        asked = method
        preflight = method == "OPTIONS" and bool(request.headers.get("access-control-request-method"))
        if preflight:
            asked = request.headers["access-control-request-method"].strip().upper()
        if len(sent) != 1 or (asked, path) not in WATCH_ROUTES:
            # In a thread: the audit row can wait for a file lock, and a HOLD must not wait with it.
            await asyncio.to_thread(on_refusal, request, path, asked)
            response: Response = JSONResponse(
                status_code=403,
                content={"detail": f"{REFUSED}: this page may read the status and stop the robot, nothing else."},
            )
        elif preflight:
            response = Response(status_code=204)
            response.headers["Access-Control-Allow-Methods"] = ", ".join(_methods_for(path))
            response.headers["Access-Control-Allow-Headers"] = "Authorization, Content-Type, Accept"
            if request.headers.get("access-control-request-private-network", "").lower() == "true":
                response.headers["Access-Control-Allow-Private-Network"] = "true"
        else:
            response = await call_next(request)
        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Vary"] = "Origin"
        return response
