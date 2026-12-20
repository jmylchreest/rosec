# Extend nixpkgs' services.rosec module, which owns session activation and PAM ordering.
{ packages }:
{ config, lib, pkgs, ... }:
let
  cfg = config.services.rosec;
  broker = pkgs.runCommand "rosec-uhid-units" { } ''
    units=$out/lib/systemd/system
    install -Dm644 ${../uhid/rosec-uhid.socket} "$units/rosec-uhid.socket"
    substitute ${../uhid/rosec-uhid.service} "$units/rosec-uhid.service" \
      --replace-fail /usr/bin/rosec-uhid "${cfg.package}/bin/rosec-uhid"
    install -Dm644 ${../uhid/69-rosec-uhid.rules} "$out/lib/udev/rules.d/69-rosec-uhid.rules"
  '';
in {
  options.services.rosec.uhid.enable = lib.mkEnableOption "Rosec's socket-activated FIDO2 broker";

  config = lib.mkIf cfg.enable {
    services.rosec.package = lib.mkDefault packages.${pkgs.stdenv.hostPlatform.system}.default;

    # SSH and FIDO clients may run before the first Secret Service request.
    systemd.user.services.rosecd.wantedBy = [ "default.target" ];
    # Keep the setuid fusermount3 wrapper available in the NixOS unit drop-in.
    systemd.user.services.rosecd.environment.PATH = lib.mkForce
      "${config.security.wrapperDir}:/run/current-system/sw/bin";
    programs.fuse.enable = true;

    # Enrollment checks the Unix password without invoking pam_rosec recursively.
    security.pam.services = {
      rosec-enroll.text = builtins.readFile ../pam/rosec-enroll;
    } // lib.optionalAttrs cfg.pam.enable (lib.genAttrs cfg.pam.services (_: {
      # nixpkgs otherwise hardcodes pkgs.rosec even for a custom service package.
      rules = lib.genAttrs [ "auth" "password" "session" ] (_: {
        rosec.modulePath = lib.mkForce "${cfg.package}/lib/security/pam_rosec.so";
      });
    }));

    boot.kernelModules = lib.optional cfg.uhid.enable "uhid";
    services.udev.packages = lib.optional cfg.uhid.enable broker;
    systemd.packages = lib.optional cfg.uhid.enable broker;
    systemd.sockets.rosec-uhid = lib.mkIf cfg.uhid.enable {
      wantedBy = [ "sockets.target" ];
    };
  };
}
