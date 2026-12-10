# OCD node firewall

`ocd-firewall.nft` is loaded at boot by `ocd-firewall.service` into its own nftables tables
(`inet ocd_guard`, `bridge ocd_l2`), so Docker's and Wings' rules are never touched.

- Host: only SSH 2222, panel 80/443, Wings 8080 and SFTP 2022 are reachable from outside.
- Customer containers (bridge `pelican0`):
  - can't reach each other directly; going through a published port (public IP:port) works;
  - can't reach private or link-local networks;
  - can't send mail directly on port 25 (submission on 465/587 works).

Install on the node:

    sudo install -m 600 ocd-firewall.nft /etc/ocd-firewall.nft
    sudo install -m 644 ocd-firewall.service /etc/systemd/system/
    sudo nft -c -f /etc/ocd-firewall.nft          # syntax check
    sudo systemctl daemon-reload && sudo systemctl enable --now ocd-firewall

If the allocation port range or the Wings network changes, update `ALLOC_PORTS` / `CUSTOMER_BR`.
