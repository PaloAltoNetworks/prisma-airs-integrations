"""Build the function's deployment zip: prisma_airs_gateway.py at the zip root, nothing else.

Lambda takes a zip, and "aws cloudformation package" uploads a single .py file as it is, so the template points at
the zip this script writes (deploy/dist/prisma_airs_gateway.zip by default). Standard library only.

usage: python3 deploy/make_zip.py [--out PATH]
"""
import argparse
import pathlib
import zipfile

HERE = pathlib.Path(__file__).resolve().parent
MODULE = HERE.parent / "prisma_airs_gateway.py"


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", default=str(HERE / "dist" / "prisma_airs_gateway.zip"))
    out = pathlib.Path(ap.parse_args().out)
    out.parent.mkdir(parents=True, exist_ok=True)
    info = zipfile.ZipInfo("prisma_airs_gateway.py", date_time=(2026, 1, 1, 0, 0, 0))
    info.external_attr = 0o644 << 16
    info.compress_type = zipfile.ZIP_DEFLATED
    with zipfile.ZipFile(out, "w") as z:
        z.writestr(info, MODULE.read_bytes())
    print("wrote", out)


if __name__ == "__main__":
    main()
