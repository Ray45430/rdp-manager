# -*- coding: utf-8 -*-
"""给 windres 当预处理器：原样透传 .rc 文件内容（我们的 rc 没有 #include/#define，
不需要真正的 C 预处理；本机缺 cc1，windres 默认调 gcc 预处理会失败）。
用法：windres --preprocessor=python --preprocessor-arg=<本脚本> ..."""
import sys

args = sys.argv[1:]
inp = None
out = None
i = 0
while i < len(args):
    a = args[i]
    if a == "-o" and i + 1 < len(args):
        out = args[i + 1]
        i += 2
        continue
    if not a.startswith("-"):
        inp = a
    i += 1

if inp is None:
    sys.exit(0)
data = open(inp, "rb").read()
if out:
    open(out, "wb").write(data)
else:
    sys.stdout.buffer.write(data)
