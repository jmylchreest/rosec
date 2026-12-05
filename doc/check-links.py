"""Check Pages links, fragment targets and assets under the project URL."""
import os
import sys
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urljoin, urlsplit


class Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids = set()
        self.links = []

    def handle_starttag(self, tag, attributes):
        attrs = dict(attributes)
        if "id" in attrs:
            self.ids.add(attrs["id"])
        if tag in ("a", "link", "script", "img"):
            url = attrs.get("href") or attrs.get("src")
            if url:
                self.links.append(url)


def main(public, base):
    base = base.rstrip("/") + "/"
    site = urlsplit(base)
    pages = {}
    for path in public.rglob("*.html"):
        page = Page()
        page.feed(path.read_text())
        pages[path] = page

    if public / "docs/branches/dev/commands/index.html" not in pages:
        raise SystemExit("Missing generated command reference")
    errors = set()
    for path, page in pages.items():
        relative = path.relative_to(public).as_posix().removesuffix("index.html")
        for link in page.links:
            target = urlsplit(urljoin(base + relative, link))
            if target.netloc != site.netloc or target.scheme not in ("http", "https"):
                continue
            if not target.path.startswith(site.path):
                errors.add(f"{relative}: outside project path: {link}")
                continue
            local = public / unquote(target.path[len(site.path):])
            if local.is_dir():
                local = local / "index.html"
            if not local.is_file() or (
                target.fragment and local in pages and unquote(target.fragment) not in pages[local].ids
            ):
                errors.add(f"{relative}: missing target for {link}")
    if errors:
        raise SystemExit("\n".join(sorted(errors)))
    print(f"Verified links and assets across {len(pages)} pages at {base}")


if __name__ == "__main__":
    main(Path(sys.argv[1]), os.environ["ROSEC_DOCS_BASE_URL"])
