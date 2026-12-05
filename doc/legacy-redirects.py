"""Keep public guide URLs from the original Pages site usable after the move."""
import json
import os
import sys
from pathlib import Path

GUIDES = """
cli configuration developers/packagers developers/wasm-policy-sidecar
developers/wasm-provider-guide faq fido2-passkeys installation pam portal
providers/bitwarden-sm providers/bitwarden providers/capabilities
providers/gnome-keyring providers/keepassxc-file providers/local providers/protonpass
quickstart ssh-agent totp troubleshooting
""".split()


# Sections of the original installation guide now have their own pages.
MOVED_SECTIONS = {
    "installation": {
        "#build-from-source": "from-source/",
        "#fido2": "passkeys/",
        "#what-runs-where": "components/",
    },
}


def main(public):
    for guide in GUIDES:
        destination = public / "docs/branches/dev" / guide
        if not (destination / "index.html").is_file():
            raise SystemExit(f"Missing replacement for {guide}")
        directory = public / guide
        directory.mkdir(parents=True, exist_ok=True)
        url = os.path.relpath(destination, directory) + "/"
        sections = MOVED_SECTIONS.get(guide, {})
        for subpage in sections.values():
            if not (destination / subpage / "index.html").is_file():
                raise SystemExit(f"Missing replacement for {guide}/{subpage}")
        with (directory / "index.html").open("x") as page:
            page.write(f"""<!doctype html><meta charset="utf-8"><title>Guide moved</title>
<link rel="canonical" href="{url}">
<script>
const sections = {json.dumps(sections)};
const section = Object.hasOwn(sections, location.hash) ? sections[location.hash] : "";
location.replace({json.dumps(url)} + section + location.search + (section ? "" : location.hash));
</script>
<meta http-equiv="refresh" content="0;url={url}"><a href="{url}">Open guide</a>
""")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
