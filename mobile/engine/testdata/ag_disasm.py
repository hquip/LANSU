"""用 androguard 生成参考反汇编，与 Go 解码器对拍。

输出格式与 cmd/disasm 完全一致：
    === <class>-><name><proto>
    <addr:04x> <opcode-name>
"""
import sys
import os

os.environ["LOGURU_LEVEL"] = "ERROR"
try:
    from loguru import logger as _lg
    _lg.remove()
except Exception:
    pass

from androguard.core.dex import DEX


def main():
    path = sys.argv[1]
    d = DEX(open(path, "rb").read())
    recs = []
    for c in d.get_classes():
        for m in c.get_methods():
            code = m.get_code()
            if code is None:
                continue
            key = "%s->%s%s" % (
                c.get_name(), m.get_name(), m.get_descriptor().replace(" ", ""))
            body = []
            off = 0
            for ins in code.get_bc().get_instructions():
                body.append("%04x %s" % (off // 2, ins.get_name()))
                off += ins.get_length()
            recs.append((key, body))
    recs.sort(key=lambda x: x[0])
    lines = []
    for k, b in recs:
        lines.append("=== " + k)
        lines.extend(b)
    sys.stdout.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
