# avideo-wp-sso lab — CVE-2026-145051

One-command reproduction for the AVideo LoginWordPress authentication bypass:

- `av-vuln` — AVideo 29.8.0, port 18081
- `av-fixed` — AVideo 29.9.0, port 18082
- `av-wp` — WordPress (php8.2-apache), port 18080, `WP_ENVIRONMENT_TYPE=local`
- `av-db` — MariaDB 11, databases `avideo` / `avideo_fixed` / `wordpress`

The WordPress attacker account is `admin` / `WpPass123`; its application password is
fixed to `OSC2W7VSb0QsAkprIgGyajOS` so the commands in the article match. The AVideo
admin is `admin` / `AdminLocalPass123`.

## Requirements

Docker, curl, `hostname -I`, free ports 18080–18082, ~3 GB RAM. The first run downloads
the two AVideo tag tarballs (~260 MB each) and builds the PHP image.

## Run

```bash
./lab.sh
./attack.sh
```

Expected against the vulnerable 29.8.0:

```json
{"isLogged":true,"isAdmin":true,"canUpload":true,"canComment":true,"error":"","isCaptchaNeed":false}
```

Against the fixed 29.9.0:

```bash
./attack.sh http://$HOST_IP:18082
```

```json
{"isLogged":false,"isAdmin":false,"canUpload":false,"canComment":false,"error":"User not found","isCaptchaNeed":false}
```

`./lab.sh` writes `HOST_IP` to `.env.lab`; `./attack.sh` reads it. If the machine has
several addresses, set `HOST_IP=<the address the AVideo containers can reach>` before
`./lab.sh`.

## What is inside

- `lab.sh` — builds `avideo-php:lab` from `Dockerfile.avideo-php`, starts MariaDB,
  installs WordPress and the AVideo 29.8.0/29.9.0 instances, seeds the LoginWordPress
  plugin row (`customWordPressSite` points at `http://$HOST_IP:18080/`).
- `attack.sh` — the `WPuser` / `WPpass` POST to
  `/plugin/LoginWordPress/view/login.json.php`.
- `install_avideo.php` — CLI installer driver; AVideo's `install/install.php` hardcodes
  `databaseHost=localhost`, which cannot reach the `av-db` container.
- `seed_plugin.sql` — inserts the `plugins` row; `__HOST__` is replaced by `lab.sh`.
- `Dockerfile.avideo-php` — PHP 8.2 Apache with `gd`, `curl`, `mbstring`, `zip`,
  `AllowOverride All`.

## Cleanup

```bash
docker rm -f av-vuln av-fixed av-wp av-db
docker network rm avlab
```

## Notes

- The AVideo containers reach WordPress through the host address, so the WordPress
  site URL and `customWordPressSite` use `$HOST_IP`, not `127.0.0.1`.
- The WordPress application password is set with `wp eval` because WP-CLI's
  `application-password update` does not change the secret, only the name.
- The lab is for local testing only. Do not expose the containers to an untrusted
  network; they hold known lab credentials.

Detection tool: <https://github.com/guyu223/tools/tree/main/sso-identity-lint>

## Matrix

`matrix.sh` runs V1–V13, F1–F8 and the email variant against the running lab and prints one line per case. It expects `./lab.sh` to have finished (`.env.lab`, `wp.env`, `av-wp`, `av-db`, both AVideo containers).

```bash
./matrix.sh
```

The output matches the article's "同一路径的另一种写法" table: V4/V9 `HIT admin`, V10 `HIT`, V12/V13 `MISS`, F1/F5 `MISS`, F3/F4/F6/F7/F8 bound to `18080:4/4/5/6/7`, email variant creates a new account instead of selecting the victim.
