# This VM uses the default settings, including no login hook and no broker.
{ pkgs, module, rosec }:
{ ... }:
{
  imports = [ module ];
  services.rosec.enable = true;
  services.getty.autologinUser = "alice";
  users.users.alice = {
    isNormalUser = true;
    uid = 1000;
    password = "fixture-login";
  };
  environment.systemPackages = with pkgs; [ libsecret openssh python3 ];
  environment.variables.DBUS_SESSION_BUS_ADDRESS = "unix:path=/run/user/1000/bus";
  systemd.user.services.rosecd.environment.SSH_ASKPASS = "/etc/rosec/test-askpass";
  environment.etc = {
    "rosec/previous-rosecd".source = "${pkgs.rosec}/bin/rosecd";
    "rosec/test-askpass".source = pkgs.writeShellScript "askpass" ''
      echo fixture-login
    '';
    "rosec/label-key".source = pkgs.writeShellScript "label-key" ''
      ${pkgs.gnused}/bin/sed -i 's/^label = ""$/label = "SmokeKey"/' "$1"
    '';
    "rosec/local.toml".text = ''
      [[provider]]
      id = "local"
      kind = "local"
      path = "/home/alice/.local/share/rosec/providers/local.vault"
    '';
    "rosec/cached.toml".text = ''
      [[provider]]
      id = "cached"
      kind = "bitwarden-pm"
      offline_cache = true
      allowed_hosts = ["127.0.0.1", "http://127.0.0.1:18743"]
      [provider.options]
      email = "sync@example.invalid"
      base_url = "http://127.0.0.1:18743"
      device_id = "00000000-0000-0000-0000-000000000001"
    '';
    "rosec/enrollment".source = pkgs.runCommand "rosec-enrollment" { } ''
      mkdir -p "$out"
      cp ${../../tests/support/bitwarden-enrollment.json} "$out/bitwarden-enrollment.json"
      substitute ${../../tests/support/cli_enrollment.py} "$out/cli_enrollment.py" \
        --replace-fail /opt/rosec/bin/rosec ${rosec}/bin/rosec
    '';
  };
}
