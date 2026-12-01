# NixOS deployment

This runs bugXhunter on a NixOS laptop as a systemd service, with Cloudflare Tunnel providing HTTPS ingress. BugXhunter stays on `127.0.0.1:7080`; the token still protects the API.

## 1. Put the repo on the laptop

```bash
sudo mkdir -p /opt
sudo chown $USER:users /opt
git clone git@github.com:sakuraonijinn/bugXhunter.git /opt/bugXhunter
```

Update later with `git -C /opt/bugXhunter pull --ff-only`.

## 2. Create the secret env file

```bash
sudo mkdir -p /etc/bugxhunter
sudo install -m 0600 /dev/null /etc/bugxhunter/env
printf 'BUGXHUNTER_AUTH_TOKEN=%s\n' "$(openssl rand -hex 16)" | sudo tee /etc/bugxhunter/env >/dev/null
sudo chmod 0600 /etc/bugxhunter/env
```

Back this token up in your password manager. BugDeck needs the same value.

## 3. Import the NixOS modules

In `/etc/nixos/configuration.nix` (or a flake module), add:

```nix
{ ... }:
{
  imports = [
    /opt/bugXhunter/deploy/nixos/bugxhunter.nix
    /opt/bugXhunter/deploy/nixos/cloudflared.nix
  ];

  services.bugxhunter = {
    enable = true;
    packageDir = /opt/bugXhunter;
    host = "127.0.0.1";
    port = 7080;
    environmentFile = /etc/bugxhunter/env;
    openFirewall = false;
  };

  # Enable after the tunnel exists (step 4).
  services.bugxhunterCloudflared = {
    enable = true;
    tunnelName = "bugxhunter";
    tunnelId = "00000000-0000-0000-0000-000000000000"; # replace
    credentialsFile = "/root/.cloudflared/00000000-0000-0000-0000-000000000000.json"; # replace
    hostname = "bugxhunter.example.com"; # replace
    serviceUrl = "http://127.0.0.1:7080";
  };
}
```

If you haven't created the tunnel yet, set `services.bugxhunterCloudflared.enable = false;` for the first rebuild.

## 4. Create the Cloudflare Tunnel

```bash
nix-shell -p cloudflared --run 'cloudflared tunnel login'
nix-shell -p cloudflared --run 'cloudflared tunnel create bugxhunter'
nix-shell -p cloudflared --run 'cloudflared tunnel route dns bugxhunter bugxhunter.example.com'
```

Note the tunnel UUID and credentials JSON path printed by `tunnel create`, then put them in `configuration.nix` and set `services.bugxhunterCloudflared.enable = true;`.

## 5. Rebuild and verify

```bash
sudo nixos-rebuild switch
sudo systemctl status bugxhunter
sudo systemctl status cloudflared-tunnel-bugxhunter
curl -s http://127.0.0.1:7080/health
```

From outside, test through Cloudflare:

```bash
curl -s https://bugxhunter.example.com/health
curl -s -H "X-Auth-Token: $BUGXHUNTER_AUTH_TOKEN" https://bugxhunter.example.com/status
```

## 6. Configure BugDeck

In BugDeck, set server URL to `https://bugxhunter.example.com` and the same token. BugDeck defaults schemeless hosts to HTTPS; keep the explicit HTTPS URL anyway.

## Notes

- **Do not** set `openFirewall = true` when using cloudflared on the same host.
- **Do not** put the token in the URL. BugDeck sends it as `X-Auth-Token`.
- For direct TLS instead of Cloudflare, set `BUGXHUNTER_TLS_CERT`/`BUGXHUNTER_TLS_KEY` in `/etc/bugxhunter/env`, run bugxhunter on the desired interface, and use a real CA-signed cert.
- Cloudflare Access can be added as an extra gate, but it does not replace the bugXhunter token.
- Check logs: `journalctl -u bugxhunter -f` and `journalctl -u cloudflared-tunnel-bugxhunter -f`.
