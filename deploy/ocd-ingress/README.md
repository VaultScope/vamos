# OCD domain routing

Customer domains (auto subdomains `*.vaultscope.dev` and verified custom domains) reach their
app through the Caddy inside the Pelican panel container on the OCD node. The route list comes
from the API (`GET /api/storefront/ocd/domains/ingress-sync?format=caddy`, token protected).

The OCD node can't reach the API, so VaultScope-APP pushes the list:

- **APP:** `ocd-ingress-push` (+ `.service`, `.timer`) runs every minute, fetches the list from the
  local API and, when it changed, sends it over SSH to `ocd-sync@176.9.0.167:2222` with the key
  `/root/.ssh/ocd_ingress_ed25519`.
- **OCD:** user `ocd-sync` (locked password, key only, `restrict` + `ForceCommand`, no TTY or
  forwarding) can only run `sudo -n /usr/local/sbin/ocd-caddy-sync` with no arguments.
  `ocd-caddy-sync` accepts only blocks of the form

  ```
  <domain> {
      reverse_proxy 176.9.0.167:<port>
  }
  ```

  or, for an app that a customer put a password in front of (`basic_auth` needs Caddy 2.8 or newer),

  ```
  <domain> {
      basic_auth {
          <name> <bcrypt hash>
      }
      reverse_proxy 176.9.0.167:<port> {
          header_up -Authorization
      }
  }
  ```

  (no panel hostname, no ports below 1024 or of the panel/Wings), validates the full Caddy config,
  reloads Caddy and rolls back on any error. `ocd-caddy-sync --check < file` only validates.

**Order when this changes:** first `ocd-caddy-sync` on OCD, then `ocd-ingress-push` on APP. The
latter asks with `logins=true`. Until it does, the API leaves apps with a password out of the list,
and the dashboard offers no passwords.

Install on APP: copy `ocd-ingress-push` to `/usr/local/sbin/` (755), the units to
`/etc/systemd/system/`, then `systemctl daemon-reload && systemctl enable --now ocd-ingress-push.timer`.
Force a push with `FORCE=1 /usr/local/sbin/ocd-ingress-push`. Logs: `journalctl -t ocd-ingress-push`
on APP, `journalctl -t ocd-caddy-sync` on OCD.
