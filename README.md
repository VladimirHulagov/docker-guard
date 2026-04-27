# docker-guard

Label-enforcing Docker API proxy. Sits between clients and the Docker daemon socket, enforcing that only containers marked with the `hermes-test=true` label can be mutated.

## Security Model

- **Read-only (GET/HEAD/OPTIONS)** — unrestricted, passes through to Docker.
- **Container creation (`POST /containers/create`)** — `hermes-test=true` label is auto-injected into the request body.
- **Container mutation** (stop/start/rm/exec/rename/...) — allowed only if the container has label `hermes-test=true` or its name starts with a known prefix (`hermes-`).
- **Network connect/disconnect** — the container referenced in the request body must pass the same label/prefix check.
- **Network deletion** — blocked entirely (prevents accidental removal of shared networks like `traefik-public`).
- **Prune operations** — blocked.
- **Everything else** (image pull, volume create, ...) — allowed.

## Limitation

Docker exec/attach hijack protocol (raw TCP upgrade after 101) is **not** supported through this proxy. Use the `local` terminal backend for commands that require interactive exec.

## Architecture

One TCP connection per HTTP request (`Connection: close` forced on the upstream side). This guarantees every request is individually checked without needing to parse a keep-alive stream.

## Quick Start

### Docker

```bash
docker build -t docker-guard .
docker run -d \
  -v /var/run/docker.sock:/var/run/docker.sock:ro \
  -p 2375:2375 \
  docker-guard
```

Point your Docker client at `http://localhost:2375`:

```bash
docker -H http://localhost:2375 ps
```

### Direct

```bash
python guard.py
```

Listens on `0.0.0.0:2375` and connects to `/var/run/docker.sock`.

## Configuration

| Variable | Default | Description |
|---|---|---|
| `LISTEN_HOST` | `0.0.0.0` | Bind address |
| `LISTEN_PORT` | `2375` | Bind port |
| `DOCKER_SOCKET` | `/var/run/docker.sock` | Path to Docker socket |
| `TEST_LABEL` | `hermes-test` | Label key used for access control |
| `ALLOWED_PREFIXES` | `("hermes-",)` | Container name prefixes that bypass label check |

These are constants in `guard.py` — edit directly or override via subclassing.

## License

MIT
