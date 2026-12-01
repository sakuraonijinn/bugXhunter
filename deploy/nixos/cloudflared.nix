{ config, lib, pkgs, ... }:

let
  cfg = config.services.bugxhunterCloudflared;
in
{
  options.services.bugxhunterCloudflared = {
    enable = lib.mkEnableOption "Cloudflare Tunnel for BugXhunter";

    tunnelName = lib.mkOption {
      type = lib.types.str;
      default = "bugxhunter";
      description = "Cloudflared tunnel name.";
    };

    tunnelId = lib.mkOption {
      type = lib.types.str;
      description = "Tunnel UUID from `cloudflared tunnel create ...`.";
    };

    credentialsFile = lib.mkOption {
      type = lib.types.path;
      description = "Tunnel credentials JSON, usually /root/.cloudflared/<uuid>.json. Keep it 0600 root:root.";
    };

    hostname = lib.mkOption {
      type = lib.types.str;
      description = "Public hostname routed to this tunnel, e.g. bugxhunter.example.com.";
    };

    serviceUrl = lib.mkOption {
      type = lib.types.str;
      default = "http://127.0.0.1:7080";
      description = "Local bugXhunter URL. Keep on loopback.";
    };
  };

  config = lib.mkIf cfg.enable {
    services.cloudflared.enable = true;
    services.cloudflared.tunnels.${cfg.tunnelName} = {
      credentialsFile = cfg.credentialsFile;
      default = "http_status:404";
      ingress.${cfg.hostname} = cfg.serviceUrl;
    };
  };
}
