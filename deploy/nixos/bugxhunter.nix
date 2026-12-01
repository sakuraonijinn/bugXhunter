{ config, lib, pkgs, ... }:

let
  cfg = config.services.bugxhunter;
  pythonEnv = pkgs.python3.withPackages (ps: [ ps.uvicorn ps.starlette ps.aiohttp ]);
  # Command-line args are visible in /proc; keep secrets in the EnvironmentFile.
  # The wrapper reads them at runtime and execs uvicorn.
  startScript = pkgs.writeShellScript "bugxhunter-start" ''
    set -euo pipefail
    args=( -m uvicorn bugxhunter.server:app --host ${lib.escapeShellArg cfg.host} --port ${toString cfg.port} )
    if [ -n "''${BUGXHUNTER_AUTH_TOKEN:-}" ]; then
      args+=( --token "$BUGXHUNTER_AUTH_TOKEN" )
    fi
    if [ -n "''${BUGXHUNTER_TLS_CERT:-}" ] && [ -n "''${BUGXHUNTER_TLS_KEY:-}" ]; then
      args+=( --tls-cert "$BUGXHUNTER_TLS_CERT" --tls-key "$BUGXHUNTER_TLS_KEY" )
    elif [ "''${BUGXHUNTER_INSECURE:-0}" = "1" ]; then
      args+=( --insecure )
    fi
    exec ${pythonEnv}/bin/python3 "''${args[@]}"
  '';
in
{
  options.services.bugxhunter = {
    enable = lib.mkEnableOption "BugXhunter API server";

    packageDir = lib.mkOption {
      type = lib.types.path;
      description = "Path to the checked-out bugXhunter repository containing the bugxhunter/ package.";
    };

    host = lib.mkOption {
      type = lib.types.str;
      default = "127.0.0.1";
      description = "Bind host. Keep 127.0.0.1 when using cloudflared/Caddy/nginx in front.";
    };

    port = lib.mkOption {
      type = lib.types.port;
      default = 7080;
      description = "Listen port.";
    };

    environmentFile = lib.mkOption {
      type = lib.types.path;
      description = ''
        EnvironmentFile with secrets, mode 0600 root:root or root:bugxhunter.
        Supported vars: BUGXHUNTER_AUTH_TOKEN, BUGXHUNTER_TLS_CERT,
        BUGXHUNTER_TLS_KEY, BUGXHUNTER_INSECURE=1 (lab only).
      '';
    };

    openFirewall = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Open the listen port in the firewall. Leave false when fronted by a tunnel/reverse proxy on the same host.";
    };
  };

  config = lib.mkIf cfg.enable {
    users.groups.bugxhunter = {};
    users.users.bugxhunter = {
      isSystemUser = true;
      group = "bugxhunter";
      home = "/var/lib/bugxhunter";
      createHome = true;
    };

    systemd.services.bugxhunter = {
      description = "BugXhunter server";
      after = [ "network-online.target" ];
      wants = [ "network-online.target" ];
      wantedBy = [ "multi-user.target" ];

      serviceConfig = {
        Type = "simple";
        User = "bugxhunter";
        Group = "bugxhunter";
        WorkingDirectory = cfg.packageDir;
        EnvironmentFile = cfg.environmentFile;
        ExecStart = startScript;
        Restart = "on-failure";
        RestartSec = 2;

        NoNewPrivileges = true;
        PrivateTmp = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        ReadWritePaths = [ "/var/lib/bugxhunter" ];
        ProtectKernelTunables = true;
        ProtectKernelModules = true;
        ProtectControlGroups = true;
        RestrictSUIDSGID = true;
        LockPersonality = true;
      };
    };

    networking.firewall.allowedTCPPorts = lib.mkIf cfg.openFirewall [ cfg.port ];
  };
}
