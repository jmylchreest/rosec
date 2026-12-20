{ pkgs, revision }:
let
  inherit (pkgs) lib;
  src = lib.cleanSourceWith {
    src = ../..;
    filter = path: type:
      !(builtins.elem (baseNameOf path) [ "target" ".git" ".aide" ".agents" ".codex" "node_modules" "doc" ".github" "flake.nix" "flake.lock" "nix" ])
      && lib.cleanSourceFilter path type;
  };
  version = (builtins.fromTOML (builtins.readFile ../../Cargo.toml)).workspace.package.version;
  names = [ "bitwarden-pm" "bitwarden-sm" "gnome-keyring" "keepassxc-file" "protonpass" ];
  guests = map (name:
    let
      crate = "rosec-${name}";
      wasm = "${builtins.replaceStrings [ "-" ] [ "_" ] crate}.wasm";
    in pkgs.pkgsCross.wasi32.rustPlatform.buildRustPackage {
      pname = crate;
      inherit version;
      # Each WASI crate has an independent lockfile. Proton Pass also needs
      # its native dev-dependency manifests for offline Cargo metadata.
      src = lib.fileset.toSource {
        root = ../..;
        fileset = lib.fileset.unions ([
          (../../. + "/${crate}")
        ] ++ lib.optionals (name == "protonpass") [
          ../../Cargo.toml
          ../../rosec-core/Cargo.toml
          ../../rosec-core/src/lib.rs
          ../../rosec-wasm/Cargo.toml
          ../../rosec-wasm/src/lib.rs
          ../protonpass-notices.py
        ]);
      };
      sourceRoot = "source/${crate}";
      cargoLock.lockFile = ../../. + "/${crate}/Cargo.lock";
      nativeBuildInputs = [ pkgs.lld ] ++ lib.optional (name == "protonpass") pkgs.python3;
      env.RUSTFLAGS = "-C linker=wasm-ld";
      # WASI guests cannot run native cargo tests. Host loading is tested below.
      doCheck = false;
      postInstall = ''
        mkdir -p $out/lib/rosec/providers
        mv $out/bin/${wasm} $out/lib/rosec/providers/
        cp ${wasm}.policy.toml $out/lib/rosec/providers/
        ${lib.optionalString (name == "protonpass") ''
          python ../contrib/protonpass-notices.py --omit-source \
            "$out/share/doc/rosec-protonpass"
        ''}
      '';
    }) names;
  # The checkout revision changes even when the guest sources are identical.
  # Record it when assembling the bundle so guest compilation stays cacheable.
  providers = pkgs.symlinkJoin {
    name = "rosec-providers-${version}";
    paths = guests;
    postBuild = ''
      printf 'Source commit: %s\nRepository: https://github.com/jmylchreest/rosec\n' \
        ${lib.escapeShellArg revision} > "$out/share/doc/rosec-protonpass/SOURCE.txt"
    '';
  };
  rosec = pkgs.rustPlatform.buildRustPackage {
    pname = "rosec";
    inherit version src;
    cargoLock.lockFile = ../../Cargo.lock;
    nativeBuildInputs = with pkgs; [ pkg-config dbus autoPatchelfHook cmake ];
    dontUseCmakeConfigure = true;
    nativeCheckInputs = with pkgs; [ python3 util-linux ];
    postPatch = ''
      # NixOS and sandboxed builds have no conventional /usr/bin.
      substituteInPlace rosec/src/hardware{.rs,/dialog.rs} \
        --replace-fail /usr/bin/fido2- ${lib.getBin pkgs.libfido2}/bin/fido2-
      substituteInPlace rosec/src/status.rs \
        --replace-fail /usr/lib/security/pam_rosec.so "$out/lib/security/pam_rosec.so" \
        --replace-fail /usr/lib/rosec/rosec-pam-unlock "$out/libexec/rosec/rosec-pam-unlock"
      # true and false can resolve to the same multicall coreutils inode.
      substituteInPlace rosec-pam/src/lib.rs \
        --replace-fail /usr/bin/false ${pkgs.coreutils}/bin/false \
        --replace-fail /usr/bin/true ${pkgs.bash}/bin/bash
      substituteInPlace rosec-secret-service/tests/prompt_target.rs \
        --replace-fail /usr/bin/env ${pkgs.coreutils}/bin/env
      # Built-in prompts clear the environment, including the build PATH.
      substituteInPlace rosec-secret-service/src/prompt_env.rs \
        --replace-fail '/run/current-system/sw/bin:' '${pkgs.coreutils}/bin:/run/current-system/sw/bin:'
      # The test fixtures start isolated buses. /etc/dbus-1 is absent in Nix builds.
      session="--config-file=${pkgs.dbus}/share/dbus-1/session.conf"
      substituteInPlace tests/support/private_bus.rs rosec-secret-service/tests/{session,prompt}_ownership.rs \
        --replace-fail '"--session"' "\"$session\""
      substituteInPlace rosec-secret-service/tests/prompt_target.rs \
        --replace-fail '"dbus-run-session", "--"' "\"dbus-run-session\", \"$session\", \"--\""
      substituteInPlace rosec-secret-service/tests/askpass.rs \
        --replace-fail '.arg("--")' ".arg(\"$session\").arg(\"--\")"
      for cmd in cat sleep false; do
        substituteInPlace rosec/src/hardware/dialog.rs \
          --replace-fail "/bin/$cmd" "${pkgs.coreutils}/bin/$cmd"
      done
    '';
    buildInputs = with pkgs; [ pam stdenv.cc.cc.lib zstd ];
    runtimeDependencies = with pkgs; [ wayland libxkbcommon libX11 libXcursor libXi libXrandr ];
    cargoBuildFlags = [ "--bin" "rosec" "--bin" "rosecd" "--bin" "rosec-prompt"
      "--bin" "rosec-pam-unlock" "--bin" "rosec-uhid" ];
    preBuild = ''
      # Build the Cargo.lock version of AWS-LC with the vendored sources.
      unset AWS_LC_SYS_USE_SYSTEM
      export ROSEC_PAM_VERIFY_LOGIN_PATH="$out/lib/rosec/rosec-verify-login"
      export ROSEC_PACKAGED_PROVIDERS="$TMPDIR/providers.json"
      bundles=()
      for guest in ${lib.escapeShellArgs guests}; do
        for module in "$guest"/lib/rosec/providers/*.wasm; do
          bundles+=(--bundle "$module" "$module.policy.toml" "$module")
        done
      done
      cargo run --offline --locked --target host-tuple -p rosec-tools \
        --no-default-features --bin rosec-package-wasm -- manifest \
        "''${bundles[@]}" > "$ROSEC_PACKAGED_PROVIDERS"
    '';
    preCheck = ''
      # The gendoc test reads examples and provider descriptions from the manual.
      mkdir -p doc
      cp -r ${../../doc/manual} doc/manual
      export HOME=$TMPDIR/home XDG_DATA_HOME=$TMPDIR/xdg-data
      mkdir -p "$HOME" "$XDG_DATA_HOME"
      export $(dbus-launch --config-file=${pkgs.dbus}/share/dbus-1/session.conf)
      mkdir -p rosec-keepassxc-file/target/wasm32-wasip1/release
      ln -s ${providers}/lib/rosec/providers/rosec_keepassxc_file.wasm \
        rosec-keepassxc-file/target/wasm32-wasip1/release/rosec_keepassxc_file.wasm
    '';
    postCheck = ''
      cargo test --release --locked --offline --target ${pkgs.stdenv.hostPlatform.rust.rustcTarget} \
        --workspace --lib keepassxc_totp -- --ignored
    '';
    postBuild = ''
      make -C contrib/pam ROSEC_PAM_UNLOCK_PATH=$out/libexec/rosec/rosec-pam-unlock
    '';
    postInstall = ''
      mkdir -p $out/libexec/rosec $out/lib/security $out/lib/rosec
      mv $out/bin/rosec-pam-unlock $out/libexec/rosec/
      cp contrib/pam/pam_rosec.so $out/lib/security/
      install -Dm755 contrib/pam/rosec-verify-login "$ROSEC_PAM_VERIFY_LOGIN_PATH"
      install -Dm644 LICENSE "$out/share/doc/rosec/LICENSE"
      cp -r ${providers}/share/doc/rosec-protonpass "$out/share/doc/"
      make -C contrib/pam install-identity PREFIX="$out" \
        ROSEC_PAM_UNLOCK_PATH="$out/libexec/rosec/rosec-pam-unlock"
      ln -s ${providers}/lib/rosec/providers $out/lib/rosec/providers
      XDG_CONFIG_HOME=$out/lib XDG_DATA_HOME=$out/share $out/bin/rosec enable
    '';
    meta.license = [ lib.licenses.mit lib.licenses.gpl3Plus ];
    meta.platforms = lib.platforms.linux;
    meta.mainProgram = "rosec";
  };
  smoke = pkgs.runCommand "rosec-provider-smoke" { nativeBuildInputs = [ rosec ]; } ''
    export HOME=$TMPDIR/home XDG_CONFIG_HOME=$TMPDIR/config XDG_DATA_HOME=$TMPDIR/data
    mkdir -p "$HOME" "$XDG_CONFIG_HOME" "$XDG_DATA_HOME/rosec/providers"
    # This performs discovery, manifest execution and authenticity validation.
    # No config disables verification and no release/private keys are supplied.
    # Validation intentionally discovers unverified files for diagnostics.
    # Exercise normal discovery with the default Required policy separately.
    rosec provider kinds > kinds
    rosec provider validate > report
    for kind in ${lib.escapeShellArgs names}; do
      grep -E "^  $kind(  |$)" kinds
      grep -F "$kind (" report
    done
    test "$(grep -c 'authenticity: .*embedded package hashes' report)" = ${toString (builtins.length names)}
    test -x ${rosec}/lib/rosec/rosec-verify-login
    grep -F "${rosec}/bin/rosecd" ${rosec}/lib/systemd/user/rosecd.service
    # An identical unsigned copy at a user-controlled path must not gain trust.
    wasm=${providers}/lib/rosec/providers/rosec_gnome_keyring.wasm
    cp "$wasm" "$wasm.policy.toml" "$XDG_DATA_HOME/rosec/providers/"
    if rosec provider validate --wasm "$XDG_DATA_HOME/rosec/providers/rosec_gnome_keyring.wasm"; then
      echo 'Unsigned user copy unexpectedly accepted' >&2
      exit 1
    fi
    mkdir -p $out
    cp report kinds $out/
  '';
in { inherit rosec providers smoke; }
