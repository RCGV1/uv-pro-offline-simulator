"""Download and assemble the pinned, unmodified v147 image from the vendor CDN."""
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import sys
from urllib.request import urlopen
from zipfile import ZipFile

import bsdiff4

CDN = "https://pubdatas.oss-cn-shenzhen.aliyuncs.com"


def fetch(name, expected, size):
    url = f"{CDN}/{name}"
    with urlopen(url, timeout=30) as response:
        if response.geturl() != url:
            raise ValueError("Vendor redirected the pinned download.")
        data = response.read(size + 1)
    if len(data) != size or sha256(data).hexdigest() != expected:
        raise ValueError(f"Vendor download changed: {name}. Supply a local v147 image instead.")
    return data


def main(output):
    patch = fetch("firmware/v147/patch_base_to_vr_n76_m.bin",
                  "7b5d6e79e3e4309b66fd81b028a0ab683485b4e5a6e9c2114eba3ae8670384ca", 86076)
    archive = fetch("upgrade_base_v1.bin.zip",
                    "53b6a1972f76d5a022f2937b7cc27e002b3a8ab161e064a4c79e57505f81f979", 674730)
    with ZipFile(BytesIO(archive)) as zipped:
        names = [name for name in zipped.namelist() if name.rsplit("/", 1)[-1] == "upgrade_base.bin"]
        if len(names) != 1:
            raise ValueError("Unexpected vendor base archive contents.")
        base = zipped.read(names[0])
    image = bsdiff4.patch(base, patch)
    if sha256(image).hexdigest() != "7fa32533d2c974a8c5d57371a25aac4a9c204c5060359b76950f2bd1e602c97c":
        raise ValueError("Assembled stock v147 SHA-256 mismatch.")
    with Path(output).open("xb") as destination:
        destination.write(image)


if __name__ == "__main__":
    try:
        main(sys.argv[1])
    except (OSError, ValueError) as error:
        sys.exit(f"Stock download: {error}")
