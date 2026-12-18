"""Version shared by packaging and local verification, as built by CMake."""
from pathlib import Path
import re

cmake = Path(__file__).resolve().parents[1] / "core/CMakeLists.txt"
VERSION = re.search(r'^set\(SMARTDNS_VERSION "([0-9]+\.[0-9]+\.[0-9]+(?:-test\.[1-9][0-9]*)?)"\)$',
                    cmake.read_text(encoding="utf-8"), re.MULTILINE)[1]
