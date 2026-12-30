# Dropslot

A letterbox for files. One link and one password let you **put files in** from any browser. Only a separate token can **take them out**.

It is made for getting files from a computer you don't control (work, a friend's) to a machine that isn't reachable from the internet: run Dropslot on a public server, and let the machine at home collect the files with outgoing connections only.

- Large files are sent in small pieces, so request limits such as Cloudflare's 100 MB don't matter. Failed pieces are retried.
- The password can only upload. It can't list, download, overwrite or delete.
- Several destinations, each with its own token.
- One shared password, or [a password and destinations for each person](#several-people), who manage it themselves through your OpenID Connect provider.
- Optional end-to-end encryption: files are encrypted in the browser, and only the fetching machine can read them.
- One small Go program without dependencies; the image contains only the program and the list of trusted HTTPS certificate authorities.

**Without** a key for a destination, the server and a proxy that ends HTTPS (such as Cloudflare) can read its files until they are fetched. See [End-to-end encryption](#end-to-end-encryption).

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
# For a proxy on the same machine that sets X-Forwarded-For; see "Behind a proxy"
DROPSLOT_TRUSTED_PROXY=172.16.0.0/12
DROPSLOT_CLIENT_IP_HEADER=X-Forwarded-For
```
To encrypt a destination's files, create a key pair, add the **public** key to `.env`, and keep the private key for the fetching machine only:
```bash
docker run --rm ghcr.io/felixoi/dropslot new-key
```
```ini
DROPSLOT_PUBLIC_KEY_DOCUMENTS=<public key>
```
Then start [`examples/compose.yml`](examples/compose.yml) behind an HTTPS reverse proxy. HTTPS is required: the login cookie is only sent over HTTPS (or to `localhost`), and requests that the proxy marks with `X-Forwarded-Proto: http` are redirected.

Then open the page, try a wrong password, and check the log: Dropslot warns if the settings [behind a proxy](#behind-a-proxy) don't fit.

Use a long random password. Anyone who has it can fill the drop box up to its limits.

For more than one person, see [Several people](#several-people).

## Settings
Every setting can also be read from a file by adding `_FILE` to its name.

| Variable | Default | Meaning |
|---|---|---|
| `DROPSLOT_PASSWORD_HASH` | required | From `hash-password` |
| `DROPSLOT_MANAGE_TOKEN_SHA256` | – | Instead of a password and destinations: `dropslot manage` sends the users. See [Several people](#several-people) |
| `DROPSLOT_DESTINATIONS` | `inbox=Inbox` | `id=Label`, separated by commas. IDs: `a-z`, `0-9`, `-` |
| `DROPSLOT_TOKEN_SHA256_<ID>` | required | SHA-256 of the destination's token. ID in capitals, `-` becomes `_` |
| `DROPSLOT_PUBLIC_KEY_<ID>` | – | Turns on encryption for this destination. From `new-key` |
| `DROPSLOT_TITLE` | `Drop files` | Heading of the page |
| `DROPSLOT_MAX_FILE_SIZE` | `5GiB` | Per file |
| `DROPSLOT_MAX_TOTAL_SIZE` | `10GiB` | All files, including unfinished ones |
| `DROPSLOT_MIN_FREE_SPACE` | `2GiB` | Always left free on the disk |
| `DROPSLOT_MAX_UPLOADS` | `8` | Unfinished uploads at once |
| `DROPSLOT_MAX_FILES` | `5000` | Number of files |
| `DROPSLOT_RETENTION` | `168h` | Files nobody fetched are deleted after this |
| `DROPSLOT_PARTIAL_TIMEOUT` | `20m` | Abandoned uploads are deleted after this |
| `DROPSLOT_SESSION_IDLE`, `DROPSLOT_SESSION_MAX` | `30m`, `12h` | Login lifetime without activity / in total |
| `DROPSLOT_CHUNK_SIZE` | `8MiB` | Size of one piece, at most `64MiB` |
| `DROPSLOT_TRUSTED_PROXY`, `DROPSLOT_CLIENT_IP_HEADER` | – | See below |
| `DROPSLOT_LISTEN`, `DROPSLOT_DATA_DIR` | `:8080`, `/data` | |

### Behind a proxy
Set `DROPSLOT_TRUSTED_PROXY` and `DROPSLOT_CLIENT_IP_HEADER`, or all visitors share one limit for wrong passwords and anyone can lock out everyone else. Dropslot logs a warning if they are missing or don't match. A proxy on the same machine usually reaches the container from Docker's network `172.16.0.0/12`; the example only opens the port to this machine, so nobody else can use that address.

HTTPS is only enforced if the proxy sends `X-Forwarded-Proto`. With two proxies in a row, the inner one must pass the header on unchanged, or browsers are redirected forever.

`DROPSLOT_TRUSTED_PROXY` is the proxy's host name, IP or network (CIDR); the header is ignored from anyone else. The proxy must set or append to the header itself.

| Proxy | `DROPSLOT_CLIENT_IP_HEADER` |
|---|---|
| Cloudflare Tunnel | `CF-Connecting-IP` |
| Caddy, Traefik, nginx (with `$proxy_add_x_forwarded_for`) | `X-Forwarded-For` |

## Several people
With one shared password, everyone sees the same destinations. Instead, each person can have their own username, password and destinations. A second Dropslot, `dropslot manage`, runs in your home network for that:

1. People sign in there through your OpenID Connect provider (Authelia, Keycloak, ...), turn on their access and choose a password for the drop page. They can change it or turn it off again.
2. It sends all usernames, password hashes and destinations to the public server, so your network stays unreachable from the internet and the public server never talks to your provider.

If the public server can't be reached, it tries again every minute. It also sends everything again every 15 minutes, in case the public server lost its data.

**On the public server**, set the hash of a token (`new-token`), and leave out `DROPSLOT_PASSWORD_HASH`, `DROPSLOT_DESTINATIONS` and what belongs to them:
```ini
DROPSLOT_MANAGE_TOKEN_SHA256=<sha256 of the token>
```
**At home**, run the same image with the command `manage`, a volume for `/data`, and an HTTPS reverse proxy in front:

| Variable | Meaning |
|---|---|
| `DROPSLOT_URL` | Address of this page. Allow `<address>/callback` as redirect URI at the provider |
| `DROPSLOT_SERVER` | Address of the public server |
| `DROPSLOT_MANAGE_TOKEN` | The token. Whoever has it can change passwords and keys on the public server |
| `DROPSLOT_USERS` | Who may turn it on, see below |
| `DROPSLOT_OIDC_ISSUER`, `DROPSLOT_OIDC_CLIENT_ID`, `DROPSLOT_OIDC_CLIENT_SECRET` | Your provider. Scopes: `openid profile`, with PKCE (S256) and `client_secret_basic` |

`DROPSLOT_TITLE`, `DROPSLOT_LISTEN`, `DROPSLOT_DATA_DIR` and the [proxy settings](#behind-a-proxy) work here too. The users are a JSON list, best in a file (`DROPSLOT_USERS_FILE`). `username` must be exactly the provider's `preferred_username`, which can only have `a-z`, `0-9`, `.`, `_` and `-` here. IDs, tokens and key pairs must be different for all destinations:
```json
[{
  "username": "anna",
  "destinations": [
    {"id": "anna-documents", "label": "Documents", "token_sha256": "<sha256>", "public_key": "<public key>"}
  ]
}]
```
Restart it after a change. Who is no longer listed loses access as soon as the public server has the new list, which the log confirms if it was delayed. Who only turned it off still gets the files that are waiting.

## Fetching
On the machine that should get the files, run `dropslot fetch` regularly, for example every minute from a systemd timer:
```bash
docker run --rm --memory 512m --env-file fetch.env --user "$(id -u):$(id -g)" -v /path/to/inbox:/out ghcr.io/felixoi/dropslot fetch
```
```ini
DROPSLOT_URL=https://drop.example.com
DROPSLOT_TOKEN=<token of one destination>
DROPSLOT_PRIVATE_KEY=<private key, if the destination has one>
DROPSLOT_OUTPUT_DIR=/out
```
It downloads every waiting file, checks and decrypts it, and deletes it on the server once it is safely in the folder. It never overwrites a file: a second `scan.pdf` becomes `scan (2).pdf`. Unfinished downloads are in the hidden folder `.dropslot` inside it. If something can't be verified, the file stays on the server and the command ends with an error. With a private key set, unencrypted files are refused. A file whose content was encrypted wrongly is reported once and then skipped until it expires. A file that doesn't fit the private key at all is reported on every run, because the key may be the problem. Watch for failed runs: files expire on the server.

Names come from the uploader, so a file can also be a hidden one such as `.config`. Two optional settings protect the disk from a hacked server: `DROPSLOT_MAX_FILE_SIZE` (default `20GiB`) and `DROPSLOT_MIN_FREE_SPACE` (default `5GiB`, always left free). Nothing is fetched either while less than 5% of the disk's inodes are free.

If the job dies between the last two steps, a file is delivered twice, never lost.

## End-to-end encryption
The page encrypts each file, including its name, for the destination's public key with HPKE ([RFC 9180](https://www.rfc-editor.org/rfc/rfc9180.html): X25519, HKDF-SHA256, AES-256-GCM). The server and everything in front of it only handle encrypted data. Uploading needs a current browser.

It protects against anyone who reads what is stored on or passes through the server. Know its limits:
- **The page itself comes from the server.** Someone who can change what the server or proxy delivers can make the page leak files. Every web page that encrypts has this limit.
- Size, time and destination of an upload stay visible.
- It doesn't prove who uploaded a file. A hacked server can also hold files back, or deliver old ones again.
- **If you lose the private key, waiting files can't be read.** Keep a copy.

Every destination needs its own key pair, or a hacked server could swap files between them.

To replace a key, fetch all waiting files first, then change both sides. Pages that are still open with the old key are told to reload.

## Fetch API
`dropslot fetch` uses this API. You only need it to write your own client.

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
Unfinished uploads are never listed. For encrypted files, `name` is empty, `envelope` holds the encrypted name and size, and `size` and `sha256` describe the encrypted content. The format is described in [`seal.go`](internal/app/seal.go). Without encryption, `envelope` is left out.

**A fetching job should**, for each file:
1. Download to a temporary file named after the `id`.
2. Compare size and SHA-256 with the list. If they differ, delete the local copy and try again later.
3. Deliver it, and check that this worked.
4. Only then send `DELETE`. If the job dies in between, the file is delivered twice, never lost.

`name` was chosen by the uploader. Dropslot removes folders, control characters and overlong parts, but it can still start with `-` or `.`, contain quotes and spaces, or repeat an earlier name. Never put it in a shell command unquoted, and never let it overwrite an existing file.

## Security
- Passwords are stored as PBKDF2-HMAC-SHA256 (600,000 rounds), the tokens as SHA-256 of 256 random bits.
- Wrong passwords: 5 per client (IPv6: per /64 network, and 10 per /48), 30 per username and 600 in total within 15 minutes. An attacker with 120 IPv4 addresses or 60 IPv6 /48 networks can use up the total and block new logins for as long as they continue, or with 6 or 3 those of one username. Running sessions and the fetch API are not affected.
- One client can use at most half of the upload places, 8 of 32 connections for pieces, and 20 sessions, so it can't easily block the others. Anyone with the password can still fill the storage.
- Files are stored under random names; the original name is only metadata. Downloads are always sent as attachments.
- A new password, or turning access off, ends all of that person's sessions once the public server has been told. The page at home says so if that is delayed.
- A file only goes to the person who owned the destination when it was sent, even if someone else gets the same ID later.
- Space is reserved when an upload starts. Pieces are streamed to disk and checked against a SHA-256 made in the browser.
- Sessions and unfinished uploads end when the server restarts. Completed files stay.

## Development
| Folder | Content |
|---|---|
| `cmd/dropslot` | The command: `serve`, `manage`, `fetch`, `health`, `hash-password`, `new-token`, `new-key` |
| `internal/app` | The service: configuration, login, storage, HTTP, encryption, fetching, managing users, and the tests |
| `internal/app/web` | The web pages |
| `examples` | Compose file |

```bash
go test -race ./...
```
One test runs the page's encryption code in Node.js and is skipped if that isn't installed.

Pushing a tag such as `v1.2.3` publishes the image.
