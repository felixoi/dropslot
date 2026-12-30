# Dropslot

A letterbox for files. One link and one password let you **put files in** from any browser. Only a separate token can **take them out**.

It is made for getting files from a computer you don't control (work, a friend's) to a machine that isn't reachable from the internet: run Dropslot on a public server, and let the machine at home collect the files with outgoing connections only.

- Large files are sent in small pieces, so request limits such as Cloudflare's 100 MB don't matter. Failed pieces are retried.
- The password can only upload. It can't list, download, overwrite or delete.
- Several destinations, each with its own token.
- One small Go program without dependencies; the image contains nothing else.

Files are **not end-to-end encrypted**: the server, and a proxy such as Cloudflare that ends HTTPS, can read them until they are fetched.

## Set up
Create the secrets:
```bash
docker run --rm -i ghcr.io/felixoi/dropslot hash-password   # type the password, press Enter
```
```bash
docker run --rm ghcr.io/felixoi/dropslot new-token          # once per destination
```
Put the results in `.env`:
```ini
DROPSLOT_PASSWORD_HASH=pbkdf2-sha256:600000:...
DROPSLOT_DESTINATIONS=documents=Documents,cloud=My cloud
DROPSLOT_TOKEN_SHA256_DOCUMENTS=<sha256 of the first token>
DROPSLOT_TOKEN_SHA256_CLOUD=<sha256 of the second token>
```
Then start [`examples/compose.yml`](examples/compose.yml) behind an HTTPS reverse proxy. HTTPS is required: the login cookie is only sent over HTTPS (or to `localhost`).

Use a long random password. Anyone who has it can fill the drop box up to its limits.

## Settings
Every setting can also be read from a file by adding `_FILE` to its name.

| Variable | Default | Meaning |
|---|---|---|
| `DROPSLOT_PASSWORD_HASH` | required | From `hash-password` |
| `DROPSLOT_DESTINATIONS` | `inbox=Inbox` | `id=Label`, separated by commas. IDs: `a-z`, `0-9`, `-` |
| `DROPSLOT_TOKEN_SHA256_<ID>` | required | SHA-256 of the destination's token. ID in capitals, `-` becomes `_` |
| `DROPSLOT_TITLE` | `Drop files` | Heading of the page |
| `DROPSLOT_MAX_FILE_SIZE` | `5GiB` | Per file |
| `DROPSLOT_MAX_TOTAL_SIZE` | `10GiB` | All files, including unfinished ones |
| `DROPSLOT_MIN_FREE_SPACE` | `2GiB` | Always left free on the disk |
| `DROPSLOT_MAX_UPLOADS` | `8` | Unfinished uploads at once |
| `DROPSLOT_MAX_FILES` | `5000` | Number of files |
| `DROPSLOT_RETENTION` | `168h` | Files nobody fetched are deleted after this |
| `DROPSLOT_PARTIAL_TIMEOUT` | `1h` | Abandoned uploads are deleted after this |
| `DROPSLOT_SESSION_IDLE`, `DROPSLOT_SESSION_MAX` | `30m`, `12h` | Login lifetime without activity / in total |
| `DROPSLOT_CHUNK_SIZE` | `8MiB` | Size of one piece, at most `64MiB` |
| `DROPSLOT_TRUSTED_PROXY`, `DROPSLOT_CLIENT_IP_HEADER` | – | See below |
| `DROPSLOT_LISTEN`, `DROPSLOT_DATA_DIR` | `:8080`, `/data` | |

**Behind a proxy**, set both of these, or all visitors share one limit for wrong passwords. `DROPSLOT_TRUSTED_PROXY` is the proxy's host name, IP or network (CIDR); the header is ignored from anyone else. The proxy must set or append to the header itself.

| Proxy | `DROPSLOT_CLIENT_IP_HEADER` |
|---|---|
| Cloudflare Tunnel | `CF-Connecting-IP` |
| Caddy, Traefik, nginx (with `$proxy_add_x_forwarded_for`) | `X-Forwarded-For` |

## Fetch API
Every request needs the destination's token: `Authorization: Bearer <token>`. A token only sees its own destination; anything else is `404`.

| Request | Answer |
|---|---|
| `GET /fetch/v1/files` | `200` with the completed files, oldest first |
| `GET /fetch/v1/files/{id}` | `200` with the content. `Range` works, so downloads can be resumed |
| `DELETE /fetch/v1/files/{id}` | `204`; `404` if it is already gone |

```json
{"files": [{
  "id": "b331e027c3c85250790ddc68d57aa3de",
  "name": "scan.pdf",
  "size": 136314883,
  "sha256": "a951d599...",
  "uploaded_at": "2026-01-01T12:00:00Z",
  "expires_at": "2026-01-08T12:00:00Z"
}]}
```
Unfinished uploads are never listed.

**A fetching job should**, for each file:
1. Download to a temporary file named after the `id`.
2. Compare size and SHA-256 with the list. If they differ, delete the local copy and try again later.
3. Deliver it, and check that this worked.
4. Only then send `DELETE`. If the job dies in between, the file is delivered twice, never lost.

`name` was chosen by the uploader. Dropslot removes folders, control characters and overlong parts, but it can still start with `-` or `.`, contain quotes and spaces, or repeat an earlier name. Never put it in a shell command unquoted, and never let it overwrite an existing file.

## Security
- The password is stored as PBKDF2-HMAC-SHA256 (600,000 rounds), the tokens as SHA-256 of 256 random bits.
- Wrong passwords: 5 per client (IPv6: per /64 network) and 60 in total within 15 minutes. The total limit means an attacker with many addresses can block new logins for a while. Running sessions and the fetch API continue.
- Files are stored under random names; the original name is only metadata. Downloads are always sent as attachments.
- Space is reserved when an upload starts. Pieces are streamed to disk and checked against a SHA-256 made in the browser.
- Sessions and unfinished uploads end when the server restarts. Completed files stay.

## Development
| Folder | Content |
|---|---|
| `cmd/dropslot` | The command: `serve`, `health`, `hash-password`, `new-token` |
| `internal/app` | The service: configuration, login, storage, HTTP, and its tests |
| `internal/app/web` | The web page |
| `examples` | Compose file |

```bash
go test -race ./...
```
Pushing a tag such as `v1.2.3` publishes the image.
