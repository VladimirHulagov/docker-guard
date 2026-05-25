"""docker-guard — label-enforcing Docker API proxy.

Security model
--------------
- GET /_ping, /version: pass through.
- GET /containers/json (list): filtered to show only allowed containers.
- GET /containers/{id}/json (inspect): allowed only for allowed containers.
- Container creation (POST .../containers/create): the inject label is
  auto-added to the request body so newly created containers are allowed.
- Container mutation (stop/start/rm/exec/rename/... on /containers/{id}):
  allowed only if the container has an allowed label OR its name starts
  with a known prefix.
- Network creation (POST .../networks/create): the inject label is
  auto-added so docker-compose networks are manageable.
- Network deletion (DELETE .../networks/{id}): allowed only if the network
  has the inject label. Prevents accidental removal of shared infrastructure.
- Network connect/disconnect: the *container* referenced in the request
  body must pass the same label/prefix check.
- Prune operations: blocked.
- Image pull/create, volume create, build: allowed.
- Everything else not matching above: allowed.

All path matching supports Docker API version prefixes (e.g. /v1.41/...).

Hijack support
--------------
Docker exec/attach hijack protocol (HTTP 101 Switching Protocols) is
supported. When a 101 response is detected from the Docker daemon, the
proxy switches to bidirectional raw TCP forwarding, allowing interactive
exec sessions and streaming attach.

Architecture
------------
One TCP connection per HTTP request (Connection: close forced on the
upstream side), except for hijack-eligible endpoints (exec start, attach)
where the client's Connection header is preserved to enable the 101 upgrade.
"""

import asyncio
import json
import logging
import os
import re
from typing import Optional

LOG = logging.getLogger("docker-guard")

DOCKER_SOCKET = os.environ.get("DOCKER_SOCKET", "/var/run/docker.sock")
_ALLOWED_LABELS_RAW = os.environ.get("ALLOWED_LABELS", "hermes-test")
ALLOWED_LABELS = [l.strip() for l in _ALLOWED_LABELS_RAW.split(",") if l.strip()]
ALLOWED_PREFIXES = tuple(p.strip() for p in os.environ.get("ALLOWED_PREFIXES", "hermes-").split(",") if p.strip())
INJECT_LABEL = os.environ.get("INJECT_LABEL", ALLOWED_LABELS[0] if ALLOWED_LABELS else "hermes-test")
LISTEN_HOST = os.environ.get("LISTEN_HOST", "0.0.0.0")
LISTEN_PORT = int(os.environ.get("LISTEN_PORT", "2375"))
BODY_TIMEOUT = int(os.environ.get("BODY_TIMEOUT", "600"))

_V = r"(?:/v\d+\.\d+)?"
_CONTAINER_RE = re.compile(rf"^{_V}/containers/([^/?\s]+)")
_CONTAINER_CREATE_RE = re.compile(rf"^{_V}/containers/create$")
_CONTAINER_LIST_RE = re.compile(rf"^{_V}/containers/json$")
_CONTAINER_INSPECT_RE = re.compile(rf"^{_V}/containers/([^/?\s]+)/json$")
_NETWORK_CREATE_RE = re.compile(rf"^{_V}/networks/create$")
_NETWORK_RE = re.compile(rf"^{_V}/networks/([^/?\s]+)")
_EXEC_START_RE = re.compile(rf"^{_V}/exec/([^/?\s]+)/start$")
_ATTACH_RE = re.compile(rf"^{_V}/containers/([^/?\s]+)/attach$")

_HOP_HEADERS = frozenset((
    "host", "connection", "content-length", "transfer-encoding", "expect",
))


async def _docker_get(path: str) -> Optional[dict]:
    for attempt in range(2):
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_unix_connection(DOCKER_SOCKET), timeout=5,
            )
            writer.write(
                f"GET {path} HTTP/1.1\r\nHost: docker\r\nConnection: close\r\n\r\n".encode()
            )
            await writer.drain()

            buf = b""
            while True:
                chunk = await asyncio.wait_for(reader.read(65536), timeout=30)
                if not chunk:
                    break
                buf += chunk
            writer.close()

            header_end = buf.find(b"\r\n\r\n")
            if header_end < 0:
                return None
            status_line = buf[: buf.find(b"\r\n")].decode()
            if " 200 " not in status_line:
                return None
            body = buf[header_end + 4:]
            body = _strip_chunked(body)
            return json.loads(body)
        except Exception as exc:
            LOG.warning("docker GET %s failed (attempt %d): %s", path, attempt + 1, exc)
            if attempt == 0:
                await asyncio.sleep(0.5)
    return None


def _strip_chunked(body: bytes) -> bytes:
    if b"\r\n" not in body:
        return body
    first_line = body[:body.find(b"\r\n")]
    try:
        int(first_line, 16)
    except (ValueError, UnicodeDecodeError):
        return body
    out = b""
    pos = 0
    while pos < len(body):
        line_end = body.find(b"\r\n", pos)
        if line_end < 0:
            break
        size_str = body[pos:line_end]
        try:
            size = int(size_str, 16)
        except ValueError:
            break
        if size == 0:
            break
        chunk_start = line_end + 2
        chunk_end = chunk_start + size
        if chunk_end + 2 > len(body):
            out += body[chunk_start:]
            break
        out += body[chunk_start:chunk_end]
        pos = chunk_end + 2
    return out


async def _is_allowed_container(ref: str) -> bool:
    if any(ref.startswith(p) for p in ALLOWED_PREFIXES):
        return True
    info = await _docker_get(f"/containers/{ref}/json")
    if not info:
        return False
    labels = info.get("Config", {}).get("Labels", {})
    return any(labels.get(label) == "true" for label in ALLOWED_LABELS)


async def _is_allowed_network(ref: str) -> bool:
    info = await _docker_get(f"/networks/{ref}")
    if not info:
        return False
    labels = info.get("Labels", {})
    return any(labels.get(label) == "true" for label in ALLOWED_LABELS)


def _container_has_label(container: dict) -> bool:
    labels = container.get("Labels", {})
    if any(labels.get(l) == "true" for l in ALLOWED_LABELS):
        return True
    names = container.get("Names", [])
    if names:
        name = names[0].lstrip("/")
        if any(name.startswith(p) for p in ALLOWED_PREFIXES):
            return True
    return False


async def _read_chunked_body(reader: asyncio.StreamReader) -> bytes:
    body = b""
    while True:
        line = await asyncio.wait_for(reader.readline(), timeout=BODY_TIMEOUT)
        if not line:
            break
        size_str = line.strip()
        try:
            size = int(size_str, 16)
        except ValueError:
            break
        if size == 0:
            await asyncio.wait_for(reader.readline(), timeout=5)
            break
        chunk = await asyncio.wait_for(reader.readexactly(size), timeout=BODY_TIMEOUT)
        body += chunk
        await asyncio.wait_for(reader.readexactly(2), timeout=5)
    return body


async def _read_request(reader: asyncio.StreamReader, writer: asyncio.StreamWriter = None):
    request_line = await asyncio.wait_for(reader.readline(), timeout=30)
    if not request_line:
        return None
    parts = request_line.decode("utf-8", errors="replace").strip().split(" ", 2)
    if len(parts) < 2:
        return None
    method, raw_path = parts[0], parts[1]
    path = raw_path.split("?", 1)[0]

    headers: dict[str, str] = {}
    content_length = 0
    is_chunked = False
    expect_continue = False
    while True:
        line = await asyncio.wait_for(reader.readline(), timeout=30)
        if line in (b"\r\n", b"\n", b""):
            break
        decoded = line.decode("utf-8", errors="replace").strip()
        colon = decoded.find(":")
        if colon > 0:
            key = decoded[:colon].strip()
            value = decoded[colon + 1:].strip()
            headers[key] = value
            if key.lower() == "content-length":
                content_length = int(value)
            if key.lower() == "transfer-encoding" and "chunked" in value.lower():
                is_chunked = True
            if key.lower() == "expect" and "100-continue" in value.lower():
                expect_continue = True

    if expect_continue and writer:
        writer.write(b"HTTP/1.1 100 Continue\r\n\r\n")
        await writer.drain()
        for key in list(headers.keys()):
            if key.lower() == "expect":
                del headers[key]

    body = b""
    if is_chunked:
        body = await _read_chunked_body(reader)
        for key in list(headers.keys()):
            if key.lower() == "transfer-encoding":
                del headers[key]
    elif content_length > 0:
        body = await asyncio.wait_for(reader.readexactly(content_length), timeout=BODY_TIMEOUT)

    return method, raw_path, path, headers, body


def _send_response(writer: asyncio.StreamWriter, status: int, body: bytes):
    header = (
        f"HTTP/1.1 {status}\r\n"
        f"Content-Type: text/plain\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"Connection: close\r\n\r\n"
    )
    writer.write(header.encode() + body)


def _send_json_response(writer: asyncio.StreamWriter, status: int, data):
    payload = json.dumps(data).encode()
    header = (
        f"HTTP/1.1 {status}\r\n"
        f"Content-Type: application/json\r\n"
        f"Content-Length: {len(payload)}\r\n"
        f"Connection: close\r\n\r\n"
    )
    writer.write(header.encode() + payload)


class DockerGuard:
    async def serve(self):
        server = await asyncio.start_server(self._on_client, LISTEN_HOST, LISTEN_PORT)
        addrs = ", ".join(str(s.getsockname()) for s in server.sockets)
        LOG.info("docker-guard listening on %s", addrs)
        LOG.info("Config: labels=%s prefixes=%s inject=%s socket=%s",
                 ALLOWED_LABELS, ALLOWED_PREFIXES, INJECT_LABEL, DOCKER_SOCKET)
        async with server:
            await server.serve_forever()

    async def _on_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        try:
            await self._handle(reader, writer)
        except Exception as exc:
            LOG.error("client error: %s", exc)
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def _handle(self, client_r: asyncio.StreamReader, client_w: asyncio.StreamWriter):
        parsed = await _read_request(client_r, client_w)
        if not parsed:
            return
        method, raw_path, path, headers, body = parsed
        LOG.info("%s %s", method, path)

        if method == "GET" and path.rstrip("/").endswith("/_ping"):
            _send_response(client_w, 200, b"OK")
            return

        # --- Container list: filter ---
        if method == "GET" and _CONTAINER_LIST_RE.match(path):
            await self._filtered_container_list(client_w, raw_path)
            return

        # --- Container inspect: check label ---
        if method == "GET":
            m = _CONTAINER_INSPECT_RE.match(path)
            if m:
                cid = m.group(1)
                if not await _is_allowed_container(cid):
                    LOG.warning("BLOCKED container inspect: GET %s", path)
                    _send_response(client_w, 404, b"container not found")
                    return
                await self._pipe(client_r, client_w, method, raw_path, headers, body)
                return

        # --- Prune: always blocked ---
        if path.endswith("/prune"):
            LOG.warning("BLOCKED prune: %s %s", method, path)
            _send_response(client_w, 403, b"prune operations are blocked")
            return

        # --- Network create: inject label ---
        if method == "POST" and _NETWORK_CREATE_RE.match(path):
            body = self._inject_label(body)
            LOG.info("NETWORK CREATE (label injected)")
            await self._pipe(client_r, client_w, method, raw_path, headers, body)
            return

        # --- Network delete: allowed only for labeled networks ---
        if method == "DELETE" and "/networks/" in path:
            net_match = _NETWORK_RE.match(path)
            if net_match:
                nid = net_match.group(1)
                if await _is_allowed_network(nid):
                    LOG.info("NETWORK DELETE (allowed): %s", nid)
                    await self._pipe(client_r, client_w, method, raw_path, headers, body)
                    return
            LOG.warning("BLOCKED network delete: %s %s", method, path)
            _send_response(client_w, 403, b"network deletion is blocked")
            return

        # --- Container create: inject label ---
        if method == "POST" and _CONTAINER_CREATE_RE.match(path):
            body = self._inject_label(body)
            LOG.info("CREATE (label injected)")
            await self._pipe(client_r, client_w, method, raw_path, headers, body)
            return

        # --- Container mutation (start/stop/restart/rm/exec/...): label check ---
        container_match = _CONTAINER_RE.match(path)
        if container_match and method in ("POST", "DELETE", "PUT", "PATCH"):
            cid = container_match.group(1)
            if not await _is_allowed_container(cid):
                LOG.warning("BLOCKED container op: %s %s", method, path)
                _send_response(
                    client_w, 403,
                    f"container '{cid}' is not an allowed container".encode(),
                )
                return
            await self._pipe(client_r, client_w, method, raw_path, headers, body)
            return

        # --- Network connect/disconnect: check container in body ---
        if (
            method == "POST"
            and "/networks/" in path
            and path.endswith(("/connect", "/disconnect"))
        ):
            try:
                payload = json.loads(body)
                cid = payload.get("Container", "")
                if cid and not await _is_allowed_container(cid):
                    LOG.warning("BLOCKED network op on container: %s", cid)
                    _send_response(client_w, 403, b"container is not an allowed container")
                    return
            except (json.JSONDecodeError, ValueError):
                pass
            await self._pipe(client_r, client_w, method, raw_path, headers, body)
            return

        # --- Exec start: hijack-aware pipe ---
        if method == "POST" and _EXEC_START_RE.match(path):
            await self._pipe_hijack(client_r, client_w, method, raw_path, headers, body)
            return

        # --- Attach: hijack-aware pipe with label check ---
        attach_match = _ATTACH_RE.match(path)
        if method == "POST" and attach_match:
            cid = attach_match.group(1)
            if not await _is_allowed_container(cid):
                LOG.warning("BLOCKED attach: %s %s", method, path)
                _send_response(client_w, 403, b"container is not an allowed container")
                return
            await self._pipe_hijack(client_r, client_w, method, raw_path, headers, body)
            return

        # --- Everything else (image pull, build, volume create, etc.): pass ---
        await self._pipe(client_r, client_w, method, raw_path, headers, body)

    @staticmethod
    def _inject_label(body: bytes) -> bytes:
        try:
            config = json.loads(body)
        except (json.JSONDecodeError, ValueError):
            return body
        config.setdefault("Labels", {})[INJECT_LABEL] = "true"
        return json.dumps(config).encode()

    async def _filtered_container_list(self, client_w: asyncio.StreamWriter, raw_path: str):
        qs = raw_path.split("?", 1)[1] if "?" in raw_path else ""
        sep = "&" if qs else "?"
        upstream_path = f"/containers/json?{qs}{sep}all=true" if "all=" not in qs else f"/containers/json?{qs}"
        data = await _docker_get(upstream_path)
        if data is None:
            _send_response(client_w, 502, b"docker daemon unreachable")
            return
        filtered = [c for c in data if _container_has_label(c)]
        _send_json_response(client_w, 200, filtered)

    async def _pipe(
        self,
        client_r: asyncio.StreamReader,
        client_w: asyncio.StreamWriter,
        method: str,
        raw_path: str,
        headers: dict[str, str],
        body: bytes,
    ):
        try:
            docker_r, docker_w = await asyncio.wait_for(
                asyncio.open_unix_connection(DOCKER_SOCKET), timeout=10,
            )
        except Exception as exc:
            LOG.error("cannot reach Docker: %s", exc)
            _send_response(client_w, 502, b"docker daemon unreachable")
            return

        fwd_headers = {
            k: v for k, v in headers.items()
            if k.lower() not in _HOP_HEADERS
        }
        fwd_headers["Host"] = "docker"
        fwd_headers["Connection"] = "close"
        if body:
            fwd_headers["Content-Length"] = str(len(body))

        req = f"{method} {raw_path} HTTP/1.1\r\n"
        for k, v in fwd_headers.items():
            req += f"{k}: {v}\r\n"
        req += "\r\n"
        docker_w.write(req.encode() + body)
        await docker_w.drain()

        try:
            while True:
                chunk = await asyncio.wait_for(docker_r.read(65536), timeout=300)
                if not chunk:
                    break
                client_w.write(chunk)
                await client_w.drain()
        except asyncio.TimeoutError:
            LOG.warning("upstream read timed out")
        except ConnectionError:
            pass
        finally:
            try:
                docker_w.close()
            except Exception:
                pass

    async def _pipe_hijack(
        self,
        client_r: asyncio.StreamReader,
        client_w: asyncio.StreamWriter,
        method: str,
        raw_path: str,
        headers: dict[str, str],
        body: bytes,
    ):
        """Forward a request that may trigger HTTP 101 Switching Protocols.

        If the Docker daemon responds with 101, switches to bidirectional
        raw TCP forwarding for the exec/attach hijack protocol.
        Otherwise falls back to normal response forwarding.
        """
        try:
            docker_r, docker_w = await asyncio.wait_for(
                asyncio.open_unix_connection(DOCKER_SOCKET), timeout=10,
            )
        except Exception as exc:
            LOG.error("cannot reach Docker: %s", exc)
            _send_response(client_w, 502, b"docker daemon unreachable")
            return

        fwd_headers = {
            k: v for k, v in headers.items()
            if k.lower() not in ("host", "content-length", "transfer-encoding", "expect")
        }
        fwd_headers["Host"] = "docker"
        if body:
            fwd_headers["Content-Length"] = str(len(body))

        req = f"{method} {raw_path} HTTP/1.1\r\n"
        for k, v in fwd_headers.items():
            req += f"{k}: {v}\r\n"
        req += "\r\n"
        docker_w.write(req.encode() + body)
        await docker_w.drain()

        resp_buf = b""
        while b"\r\n\r\n" not in resp_buf:
            chunk = await asyncio.wait_for(docker_r.read(4096), timeout=30)
            if not chunk:
                break
            resp_buf += chunk

        if not resp_buf:
            _send_response(client_w, 502, b"empty response from docker daemon")
            try:
                docker_w.close()
            except Exception:
                pass
            return

        status_line_end = resp_buf.find(b"\r\n")
        status_line = resp_buf[:status_line_end].decode("utf-8", errors="replace") if status_line_end >= 0 else ""
        is_upgrade = " 101 " in status_line

        client_w.write(resp_buf)
        await client_w.drain()

        if is_upgrade:
            LOG.info("HIJACK: 101 upgrade detected, switching to raw pipe")
            await asyncio.gather(
                self._raw_pipe(docker_r, client_w, 3600),
                self._raw_pipe(client_r, docker_w, 3600),
            )
            try:
                docker_w.close()
            except Exception:
                pass
        else:
            try:
                while True:
                    chunk = await asyncio.wait_for(docker_r.read(65536), timeout=300)
                    if not chunk:
                        break
                    client_w.write(chunk)
                    await client_w.drain()
            except asyncio.TimeoutError:
                LOG.warning("upstream read timed out")
            except ConnectionError:
                pass
            finally:
                try:
                    docker_w.close()
                except Exception:
                    pass

    @staticmethod
    async def _raw_pipe(src: asyncio.StreamReader, dst: asyncio.StreamWriter, timeout: int):
        try:
            while True:
                chunk = await asyncio.wait_for(src.read(65536), timeout=timeout)
                if not chunk:
                    break
                dst.write(chunk)
                await dst.drain()
        except (asyncio.TimeoutError, ConnectionError, OSError):
            pass


def main():
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [docker-guard] %(levelname)s %(message)s",
    )
    asyncio.run(DockerGuard().serve())


if __name__ == "__main__":
    main()
