"""Generate an XOR-packed Go source: sensitive literals become ordered hex
blobs decoded at runtime; template references use numeric indices, so no
intent-revealing names survive in the binary."""
import sys
import re

XK = 0x5A


def pack(s: str) -> str:
    raw = s.encode("utf-8")
    return "".join(f"{b ^ XK:02x}" for b in raw)


def gen(literals: dict, template: str) -> str:
    names = list(literals.keys())
    idx = {n: i for i, n in enumerate(names)}
    lines = ["var enc = []string{"]
    for n in names:
        lines.append(f'\t"{pack(literals[n])}",')
    lines.append("}")
    decoder = (
        "var enc = []string{\n"
        + "\n".join(lines[1:-1]) + "\n"
        + "}\n"
        "\n"
        "func S(i int) string {\n"
        "\tif i < 0 || i >= len(enc) {\n"
        "\t\treturn \"\"\n"
        "\t}\n"
        "\tb, err := hex.DecodeString(enc[i])\n"
        "\tif err != nil {\n"
        "\t\treturn \"\"\n"
        "\t}\n"
        "\tfor j := range b {\n"
        "\t\tb[j] ^= 0x5A\n"
        "\t}\n"
        "\treturn string(b)\n"
        "}\n"
    )
    out = re.sub(r'S\("([A-Za-z0-9_]+)"\)',
                 lambda m: f'S({idx[m.group(1)]})', template)
    out = out.replace("@PACKS@", decoder)
    return out


if __name__ == "__main__":
    literals_path, template_path, out_path = sys.argv[1:4]
    ns = {}
    exec(open(literals_path, encoding="utf-8").read(), ns)
    template = open(template_path, encoding="utf-8").read()
    open(out_path, "w", encoding="utf-8", newline="\n").write(
        gen(ns["LITERALS"], template))
    print(f"generated {out_path}: {len(ns['LITERALS'])} packed literals")
