{ pkgs, nixpkgs, module, rosec }:
let
  upstreamTest = import "${nixpkgs}/nixos/tests/rosec.nix" {
    inherit pkgs;
    inherit (pkgs) lib;
  };
in
# Reuse the contributor's real D-Bus/PAM login test with our checkout.
pkgs.testers.runNixOSTest {
  imports = [ upstreamTest ];
  nodes.machine = {
    imports = [ module ];
    services.rosec.uhid.enable = true;
  };
  testScript = pkgs.lib.mkForce ({ nodes, ... }:
    upstreamTest.testScript { inherit nodes; } + ''
      with subtest("Login and enrollment use the selected package"):
          stack = machine.succeed("cat /etc/pam.d/login")
          assert stack.count("${rosec}/lib/security/pam_rosec.so") == 3, stack
          machine.succeed("grep -F pam_unix.so /etc/pam.d/rosec-enroll")
          machine.succeed("busctl --system call org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus StartServiceByName su org.rosec.PamIdentity1 0")
          machine.wait_for_unit("rosec-pam-identity.service")
      with subtest("The user daemon obtains a private virtual authenticator"):
          machine.wait_for_unit("rosec-uhid.socket")
          machine.succeed("test -c /dev/uhid && test -S /run/rosec/uhid.sock")
          machine.succeed("printf '\\n[service]\\nfido2 = true\\n' >> /home/alice/.config/rosec/config.toml")
          machine.succeed("su - alice -c 'systemctl --user restart rosecd'")
          machine.wait_for_unit("rosec-uhid.service")
          machine.wait_until_succeeds("journalctl --no-pager | grep -F 'fido2: virtual authenticator ready'")
          machine.wait_until_succeeds("find /dev -name 'hidraw*' -user alice -perm 0600 | grep .")
      with subtest("Source-built providers retain required verification"):
          report = machine.succeed("su - alice -c 'rosec provider validate'")
          kinds = machine.succeed("su - alice -c 'rosec provider kinds'")
          for kind in ["bitwarden-pm", "bitwarden-sm", "gnome-keyring", "keepassxc-file", "protonpass"]:
              assert kind + " (" in report, report
              assert kind in kinds.split(), kinds
          assert report.count("embedded package hashes") == 5
    '');
}
