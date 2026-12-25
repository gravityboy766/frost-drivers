import json
import re
from pathlib import Path

root = Path(__file__).resolve().parent.parent
profiles = json.loads((root / "profiles.json").read_text())

ids = set()
for profile in profiles:
    ident = profile.get("id", "")
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", ident):
        raise SystemExit(f"Invalid profile id: {ident!r}")
    if ident in ids:
        raise SystemExit(f"Duplicate profile id: {ident}")
    ids.add(ident)
    mode = profile.get("mode")
    if mode not in ("series", "kmi", "exact"):
        raise SystemExit(f"Unsupported profile mode: {ident}")
    if mode == "kmi":
        if not re.fullmatch(r"[0-9]+", str(profile.get("symvers_build_id", ""))):
            raise SystemExit(f"Invalid pinned KMI build: {ident}")
        if not re.fullmatch(r"[A-Za-z0-9_.-]+", str(profile.get("symvers_target", ""))):
            raise SystemExit(f"Invalid pinned KMI target: {ident}")
    if mode == "exact":
        mr = str(profile.get("match_release", ""))
        if not mr or re.search(r"\s", mr):
            raise SystemExit(f"Exact profile needs whitespace-free match_release: {ident}")
    config = profile.get("config")
    if config and not (root / config).is_file():
        raise SystemExit(f"Missing profile config: {config}")

source = (root / "src/frost.c").read_text()
loader = (root / "loader/frost_load.c").read_text()
selftest = (root / "loader/frost_test.c").read_text()
if "#define FROST_VERSION 32" not in source:
    raise SystemExit("Driver version mismatch")
if "#define FROST_VERSION 32" not in loader or "#define FROST_LB 374" not in loader:
    raise SystemExit("Loader version mismatch")
if "c.version == 32" not in selftest or "=== v0.32 test ===" not in selftest:
    raise SystemExit("Self-test version mismatch")

for forbidden in (
    "Frost_KLog.txt",
    "frost_progress",
    "frost_diag",
    "channel_kmsg",
    "g_d_build",
    "g_d_armed",
):
    if forbidden in source + loader + selftest:
        raise SystemExit(f"Production debug artifact returned: {forbidden}")

if "(void)write(" in loader:
    raise SystemExit("Unchecked write(2) result returned to production loader")

build_profile = (root / "tools/build_profile.py").read_text()
if "HOSTCFLAGS=-Wno-error=incompatible-pointer-types-discards-qualifiers" not in build_profile:
    raise SystemExit("Pinned GKI libbpf host-tool compatibility flag is missing")
if "-fno-pic -fno-pie" not in build_profile or "unsupported GOT relocations" not in build_profile:
    raise SystemExit("ARM64 relocation compatibility guard is missing")

print(f"Validated {len(profiles)} Frost build profiles")
