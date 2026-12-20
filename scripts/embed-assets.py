import gzip
import re
from pathlib import Path
import sys


root = Path(__file__).resolve().parents[1]
output, version = Path(sys.argv[1]), sys.argv[2].encode()
types = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".webp": "image/webp",
}


def array(name, data, public=False):
    storage = "" if public else "static "
    lines = [f"{storage}const unsigned char {name}[] = {{"]
    for offset in range(0, len(data), 24):
        lines.append(",".join(str(value) for value in data[offset:offset + 24]) + ",")
    return [*lines, "};"]


text = ['#include <stddef.h>', '#include <string.h>']
assets = []
web = root / "manager/web"
files = {p.name: p.read_bytes() for p in web.iterdir() if p.is_file()}

# Keep the development page directly usable. On the router, serve the tab
# scripts in document order in one response, with explicit ASI boundaries.
tab_script = re.compile(rb'<script src="/([a-z0-9-]+\.js)" defer data-tab></script>')
tabs = [name.decode("ascii") for name in tab_script.findall(files["index.html"])]
if not tabs or len(tabs) != len(set(tabs)):
    raise ValueError("Missing or duplicate panel tab scripts")
files["observe.js"] = b"\n;\n".join([files["observe.js"], *(files.pop(name) for name in tabs)])
files["index.html"] = tab_script.sub(b"", files["index.html"])

for number, filename in enumerate(sorted(files)):
    path = web / filename
    raw = files[filename]
    if path.suffix in (".html", ".css", ".js"):
        raw = raw.replace(b"{{MANAGER_VERSION}}", version)
    data = gzip.compress(raw, compresslevel=9, mtime=0)
    name = f"asset_{number}"
    text.extend(array(name, data))
    assets.append((path.name, name, len(raw), types.get(path.suffix, "application/octet-stream")))
text.append("const unsigned char *m_asset(const char *name, size_t *size, size_t *plain, const char **type) {")
for path, name, length, mime in assets:
    text.append(f'if (!strcmp(name, "{path}")) {{ *size=sizeof({name}); *plain={length}; *type="{mime}"; return {name}; }}')
text.extend(["return NULL;", "}"])

default = (root / "manager/default.json").read_bytes()
text.extend(array("smartdns_default_config", default, public=True))
text.append("const size_t smartdns_default_config_size = sizeof(smartdns_default_config);")
output.write_text("\n".join(text) + "\n", encoding="ascii")
