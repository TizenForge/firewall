{
  description = "TizenForge Firewall: choose which TV apps can connect to the internet";

  inputs = {
    loader.url = "git+https://github.com/TizenForge/loader.git";
    platform = {
      url = "git+https://github.com/TizenForge/platform.git";
      inputs.loader.follows = "loader";
    };
  };

  outputs =
    {
      self,
      loader,
      platform,
    }:
    let
      pkgs = loader.inputs.nixpkgs.legacyPackages.x86_64-linux;
      fonts = pkgs.runCommand "firewall-fonts" { } ''
        install -Dm444 -t $out ${pkgs.lexend}/share/fonts/truetype/lexend/deca/LexendDeca-{Regular,SemiBold}.ttf
      '';
      package =
        { prefix }:
        let
          ui = loader.lib.nativeApp {
            workspace = ./.;
            package = "tizenforge-firewall-ui";
            inherit platform;
            id = "firewall";
            name = "Firewall";
            inherit prefix;
          };
        in
        loader.lib.nativeApp {
          workspace = ./.;
          package = "tizenforge-firewall-service";
          inherit platform;
          id = "firewall";
          name = "Firewall Service";
          # The launcher finds the banner beside the square icon.
          icon = ./icon.png;
          service = true;
          onBoot = true;
          autoRestart = true;
          extraFiles = [
            {
              source = fonts;
              target = "res/app/fonts";
            }
            {
              source = ./banner.png;
              target = "shared/res/firewall-banner.png";
            }
          ];
          repository = "https://github.com/TizenForge/firewall";
          licenses = {
            "LexendDeca-OFL.txt" = "${pkgs.lexend.src}/OFL.txt";
            "THIRD-PARTY-ui.txt" = "${ui.licenseFolder}/THIRD-PARTY.txt";
          };
          context = "root";
          # Without this key, AMD shows a network error for a launch while the TV has no network.
          metadata = {
            "http://samsung.com/tv/metadata/use.network" = "false";
            # System shows this text before the user turns off the service.
            "http://tizenforge.github.io/metadata/off-warning" = "After the next start of the TV, all apps can use the network";
          };
          privileges = [ "appmanager.launch" ];
          # The UI must be the first entry: Tizen can start another app of the package instead of a service in this place.
          extraApps = [
            {
              appId = "${prefix}.firewall.ui";
              name = "Firewall";
              icon = "firewall.png";
              library = "${ui.native}/libtizenforge_firewall_ui.so";
              metadata."http://samsung.com/tv/metadata/use.network" = "false";
            }
            {
              appId = "${prefix}.firewall.ask";
              name = "Firewall";
              nodisplay = true;
              shared = true;
              library = "libtizenforge_firewall_ui.so";
              metadata."http://samsung.com/tv/metadata/use.network" = "false";
            }
          ];
          inherit prefix;
        };
      app = package { prefix = "io.github.tizenforge"; };
    in
    {
      lib.package = package;
      packages.x86_64-linux = {
        default = app;
        inherit (app) debug;
      };
      checks.x86_64-linux = app.checks;
      apps.x86_64-linux = app.apps;
      devShells.x86_64-linux.default = loader.devShells.x86_64-linux.default;
      formatter.x86_64-linux = loader.formatter.x86_64-linux;
    };
}
