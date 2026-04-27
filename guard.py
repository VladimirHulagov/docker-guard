"""docker-guard — label-enforcing Docker API proxy.

Security model
--------------
- Read-only (GET/HEAD/OPTIONS): unrestricted.
- Container creation (POST /containers/create): a configured label
  is auto-injected into the request body.
- Container mutation (stop/start/rm/exec/rename/... on /containers/{id}):
  allowed only if the container has a configured label OR its name
  starts with a known prefix.
- Network connect/disconnect: the *container* referenced in the request
  body must pass the same label/prefix check.
- Network deletion: blocked entirely (prevents accidental removal of
  traefik-public or other shared networks).
- Prune operations (containers/images/volumes/networks): blocked.
- Everything else (image pull, volume create, ...): allowed.

Limitation
----------
Docker exec/attach hijack protocol (raw TCP upgrade after 101) is NOT
supported through this proxy.  The ``local`` terminal backend should be
used for commands that require interactive exec.

Architecture
------------
One TCP connection per HTTP request (Connection: close forced on the
upstream side).  This guarantees every request is individually checked
without needing to parse a keep-alive stream.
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

_CONTAINER_RE = re.compile(r"^/containers/([^/?\s]+)")


async def _docker_get(path: str) -> Optional[dict]:
    """Send a single GET request to Docker, return parsed JSON or None."""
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
            chunk = await asyncio.wait_for(reader.read(65536), timeout=10)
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
        LOG.debug("docker GET %s failed: %s", path, exc)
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


async def _is_test_container(ref: str) -> bool:
    """Return True if *ref* (name or ID) refers to a test container."""
    if any(ref.startswith(p) for p in ALLOWED_PREFIXES):
        return True
    info = await _docker_get(f"/containers/{ref}/json")
    if not info:
        return False
    labels = info.get("Config", {}).get("Labels", {})
    return any(labels.get(label) == "true" for label in ALLOWED_LABELS)


async def _read_request(reader: asyncio.StreamReader):
    """Read one HTTP request.  Returns (method, raw_path, path, headers, body)."""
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
    while True:
        line = await asyncio.wait_for(reader.readline(), timeout=30)
        if line in (b"\r\n", b"\n", b""):
            break
        decoded = line.decode("utf-8", errors="replace").strip()
        colon = decoded.find(":")
        if colon > 0:
            key = decoded[:colon].strip()
            value = decoded[colon + 1 :].strip()
            headers[key] = value
            if key.lower() == "content-length":
                content_length = int(value)

    body = b""
    if content_length > 0:
        body = await asyncio.wait_for(reader.readexactly(content_length), timeout=60)

    return method, raw_path, path, headers, body


def _send_response(writer: asyncio.StreamWriter, status: int, body: bytes):
    header = (
        f"HTTP/1.1 {status}\r\n"
        f"Content-Type: text/plain\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"Connection: close\r\n\r\n"
    )
    writer.write(header.encode() + body)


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
        parsed = await _read_request(client_r)
        if not parsed:
            return
        method, raw_path, path, headers, body = parsed
        LOG.info("%s %s", method, path)

        if method == "GET" and path == "/_ping":
            _send_response(client_w, 200, b"OK")
            return

        if method in ("GET", "HEAD", "OPTIONS"):
            await self._pipe(client_r, client_w, method, raw_path, headers, body)
            return

        if path.endswith("/prune"):
            LOG.warning("BLOCKED prune: %s %s", method, path)
            _send_response(client_w, 403, b"prune operations are blocked")
            return

        if method == "DELETE" and path.startswith("/networks/"):
            LOG.warning("BLOCKED network delete: %s %s", method, path)
            _send_response(client_w, 403, b"network deletion is blocked")
            return

        if method == "POST" and path == "/containers/create":
            body = self._inject_label(body)
            await self._pipe(client_r, client_w, method, raw_path, headers, body)
            return

        container_match = _CONTAINER_RE.match(path)
        if container_match and method in ("POST", "DELETE", "PUT", "PATCH"):
            cid = container_match.group(1)
            if not await _is_test_container(cid):
                LOG.warning("BLOCKED container op: %s %s", method, path)
                _send_response(
                    client_w, 403,
                    f"container '{cid}' is not an allowed container".encode(),
                )
                return
            await self._pipe(client_r, client_w, method, raw_path, headers, body)
            return

        if (
            method == "POST"
            and "/networks/" in path
            and path.endswith(("/connect", "/disconnect"))
        ):
            try:
                payload = json.loads(body)
                cid = payload.get("Container", "")
                if cid and not await _is_test_container(cid):
                    LOG.warning("BLOCKED network op on container: %s", cid)
                    _send_response(client_w, 403, b"container is not an allowed container")
                    return
            except (json.JSONDecodeError, ValueError):
                pass
            await self._pipe(client_r, client_w, method, raw_path, headers, body)
            return

        await self._pipe(client_r, client_w, method, raw_path, headers, body)

    @staticmethod
    def _inject_label(body: bytes) -> bytes:
        try:
            config = json.loads(body)
        except (json.JSONDecodeError, ValueError):
            return body
        config.setdefault("Labels", {})[INJECT_LABEL] = "true"
        return json.dumps(config).encode()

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
            if k.lower() not in ("host", "connection")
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


def main():
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [docker-guard] %(levelname)s %(message)s",
    )
    asyncio.run(DockerGuard().serve())


if __name__ == "__main__":
    main()
