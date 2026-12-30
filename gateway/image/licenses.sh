#!/bin/bash
# licenses.sh PROGRAM OUTPUT: gathers the licences of everything in the image, reading from the program itself which modules it contains
set -euo pipefail
HERE=$(cd "$(dirname "$0")/.." && pwd); T=${WORK_DIR:?}; cd "$HERE"
python3 -I - "$1" "$2" "$T" <<'P'
import hashlib, os, re, subprocess, sys
prog, out, t = sys.argv[1:]
go = lambda *a: subprocess.run(["go", *a], check=True, capture_output=True, text=True).stdout
root, mods = go("env", "GOROOT").strip(), []
for l in go("version", "-m", prog).splitlines():
    p = l.split("\t")
    if len(p) > 3 and p[1] in ("dep", "=>"):
        if p[1] == "=>": mods.pop()
        mods.append((p[2], p[3]))
cache = go("env", "GOMODCACHE").strip()
esc = lambda s: re.sub("[A-Z]", lambda m: "!" + m[0].lower(), s)
texts, order = {}, []
def put(name, f):
    x = open(f, encoding="utf-8", errors="replace").read().strip(); k = hashlib.sha256(re.sub(r"\s+", " ", x).encode()).hexdigest()
    if k not in texts: texts[k] = ([], x); order.append(k)
    if name not in texts[k][0]: texts[k][0].append(name)
def of(name, d):
    l = sorted(f for f in os.listdir(d) if re.match(r"(LICEN[CS]E|COPYING|NOTICE|UNLICENSE)", f, re.I) and os.path.isfile(f"{d}/{f}"))
    if not l: raise SystemExit(f"No licence: {name} in {d}")
    for f in l: put(name, f"{d}/{f}")
for m, v in mods:
    d = m if m.startswith("./") else f"{cache}/{esc(m)}@{esc(v)}"
    if m.startswith("./.work/rclone"): m, d = "github.com/rclone/rclone (modified)", go("list", "-m", "-f", "{{.Dir}}", "github.com/rclone/rclone").strip()
    if m == "./go-nfs": m = "github.com/willscott/go-nfs (modified)"
    try: of(f"{m} {v}".strip(), d)
    except SystemExit:
        p = d
        while p != cache and not any(re.match("LICEN", f, re.I) for f in os.listdir(p)): p = os.path.dirname(p)
        if p == cache: raise
        of(f"{m} {v}", p)
of("Go, standard library", root)
put("Linux", f"{t}/linux/COPYING"); put("Linux, GNU General Public License 2", f"{t}/linux/LICENSES/preferred/GPL-2.0"); put("Linux, system call exception", f"{t}/linux/LICENSES/exceptions/Linux-syscall-note")
put("e2fsprogs", f"{t}/e2/NOTICE")
put("glibc, GNU Lesser General Public License 2.1", f"{t}/linux/LICENSES/preferred/LGPL-2.1")
with open(out, "w") as f:
    f.write(open("image/LICENSES.txt").read().rstrip() + "\n")
    for k in order: f.write("\n" + "=" * 78 + "\n" + "\n".join(texts[k][0]) + "\n" + "=" * 78 + "\n\n" + texts[k][1] + "\n")
P
