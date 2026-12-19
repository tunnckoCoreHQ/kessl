self:
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.programs.kessl;
  packages = self.packages.${pkgs.stdenv.hostPlatform.system};
in
{
  options.programs.kessl = {
    enable = lib.mkEnableOption "the server and the bridge of kessl";

    users = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      example = [ "alice" ];
      description = ''
        Users that run kessl. Each one joins the group `fido`, which has read and write access to `/dev/uhid`.
      '';
    };
  };

  config = lib.mkIf cfg.enable {
    # The module `programs.passless` of nixpkgs gives the same group and the same rule, so the two work together.
    users.groups.fido.members = cfg.users;

    boot.kernelModules = [ "uhid" ];

    services.udev.extraRules = ''
      KERNEL=="uhid", GROUP="fido", MODE="0660"
    '';

    systemd.user.services.kessl-server = {
      description = "The server of kessl";
      wantedBy = [ "default.target" ];
      # `kessl-server run` calls `systemd-creds` to unseal the server key.
      path = [ config.systemd.package ];
      serviceConfig = {
        ExecStart = "${lib.getExe packages.kessl-server} run";
        Restart = "on-failure";
        RestartSec = "5s";
      };
    };

    systemd.user.services.kessl-bridge = {
      description = "The bridge of kessl";
      after = [ "kessl-server.service" ];
      wantedBy = [ "default.target" ];
      serviceConfig = {
        ExecStart = lib.getExe packages.kessl-bridge;
        Restart = "on-failure";
        RestartSec = "5s";
      };
    };

    # For `kessl-server init`, which the user runs by hand, and for the client `kessl`.
    users.users = lib.genAttrs cfg.users (_: {
      packages = [
        packages.kessl
        packages.kessl-server
        packages.kessl-bridge
      ];
    });
  };
}
