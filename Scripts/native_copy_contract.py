"""Original GCC BC2 data-effect contract, not enhanced-silicon verification."""
import hashlib
import io
import tarfile


ARCHIVE_SHA256 = "536afd448980e0b873302f9b7bfb303ec6d756d6cd686d20eaf5f6274d910492"
MEMBERS = {
    "xap.c": ("0738999a2704e0a30742e619469b06c5d1d5224519115e2d86dc3acc9c34d8ca", "gcc/gcc/config/xap/xap.c"),
    "xap.md": ("b7a5f97998c046fe53ffd68244ded317dcc465724775bd22357fa23720a6ac09", "gcc/gcc/config/xap/xap.md"),
}
SOURCE_URL = "https://github.com/rensanshi/ADK_CSR867x.WIN4.3.1.5/blob/328b39fb3fa322fff40dba1bff09bb9a386eca4d/src/gcc/csr-gcc-3.3.3-xap-patch.tar.gz"


class CompilerBlockCopyContract:
    __slots__ = ()
    MAX_WORDS = 4096

    def __init__(self, raw):
        if type(raw) is not bytes or len(raw) > 2 << 20 or hashlib.sha256(raw).hexdigest() != ARCHIVE_SHA256:
            raise ValueError("BC2 compiler contract requires the pinned original GCC archive")
        texts = {}
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as archive:
            for label, (digest, suffix) in MEMBERS.items():
                name = "csr-gcc-3.3.3-31-xap-patch/" + suffix
                member = archive.getmember(name)
                if not member.isfile() or member.size > 1 << 20:
                    raise ValueError("unexpected compiler source member")
                content = archive.extractfile(member).read((1 << 20) + 1)
                if hashlib.sha256(content).hexdigest() != digest:
                    raise ValueError("BC2 compiler member hash mismatch")
                texts[label] = content.decode("utf-8")
        if ("operands[4] = gen_rtx_REG (Pmode, RAH);" not in texts["xap.c"]
                or "operands[5] = gen_rtx_REG (Pmode, RXL);" not in texts["xap.c"]
                or "operands[6] = gen_rtx_REG (QImode, RAL);" not in texts["xap.c"]
                or '(set (reg:QI RAL) (const_int 0))' not in texts["xap.md"]
                or '(clobber (reg:QI RAH))' not in texts["xap.md"]
                or 'return \\"bc2\\";' not in texts["xap.md"]):
            raise ValueError("original BC2 compiler contract changed")

    def to_report(self):
        return {"kind": "ORIGINAL_GCC_BC2_DATA_EFFECT_CONTRACT", "archiveSHA256": ARCHIVE_SHA256,
            "sourceURL": SOURCE_URL, "memberSHA256": {name: value[0] for name, value in MEMBERS.items()},
            "sourceRegister": "X", "destinationRegister": "AH", "countRegister": "AL",
            "definedALAfter": 0, "unknownRegistersAfter": ["AH", "X"],
            "unknownFlagsAfter": ["C", "S", "N", "Z"], "maximumWords": self.MAX_WORDS,
            "zeroCountSupported": False, "overlapSupported": False,
            "atomicFailurePolicy": "model validates all input and output spans before copying",
            "nativeOpcodeSemanticsVerified": False,
            "scope": "Compiler-defined nonoverlapping copy effect; clobbers remain unknown until overwritten"}
