{
  description = "rosec source packaging and NixOS regression tests";
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" ];
      forSystems = nixpkgs.lib.genAttrs systems;
      builds = forSystems (system: import ./contrib/nix/package.nix {
        pkgs = import nixpkgs { inherit system; };
        revision = self.rev or (self.dirtyRev or "local source");
      });
    in {
      nixosModules.default = import ./contrib/nix/module.nix { inherit (self) packages; };
      packages = forSystems (system:
        let
          build = builds.${system};
        in {
          default = build.rosec;
          inherit (build) rosec providers;
        } // nixpkgs.lib.optionalAttrs (system == "x86_64-linux") {
          # Keep KVM opt-in, including for local nix flake check.
          nixos-smoke = import ./contrib/nix/smoke.nix {
            inherit nixpkgs;
            pkgs = import nixpkgs { inherit system; };
            module = self.nixosModules.default;
            inherit (build) rosec;
          };
        });
      checks = forSystems (system: {
        package = builds.${system}.rosec;
        providers = builds.${system}.smoke;
      });
    };
}
