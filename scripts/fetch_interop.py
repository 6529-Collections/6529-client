"""Install the two pinned public web test modules. No account required."""
from hashlib import sha256
from pathlib import Path
from urllib.request import urlopen

VENDOR = Path(__file__).resolve().parents[1] / "vendor"
BUILDS = [
    ("mls-wasm-web", "1f1fcc91bb31a8264777fe6674b278502f51ce32",
     "c5dc4d96a05d6406b85dfa8c6a5836a0727da067c437216502a93c783595f5c8"),
    ("mls-wasm-web-next", "32100014c1f7857f1f1e34fd44feb2c20e5ce5fd",
     "530b38d27f8207451ce64e6ab29acec3cbadceb9ae1102f824b5c85fea06e682"),
]

for folder, revision, digest in BUILDS:
    name = f"mls-wasm-{digest[:16]}.wasm"
    path = VENDOR / folder / name
    url = f"https://raw.githubusercontent.com/6529-Collections/6529seize-frontend/{revision}/public/e2ee/{name}"
    if path.exists():
        data = path.read_bytes()
    else:
        with urlopen(url, timeout=60) as response:
            data = response.read(2_000_000)
    if sha256(data).hexdigest() != digest:
        raise SystemExit(f"Unexpected module digest for {name}")
    if not path.exists():
        with path.open("xb") as output:
            output.write(data)
    print(f"Verified {name}")
