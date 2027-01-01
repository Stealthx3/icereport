import subprocess, pathlib, re
K='bindings/kotlin/Icereport.kt'; P='bindings/kotlin/IcereportPlatform.kt'; C='include/icereport_platform.hpp'
sh=pathlib.Path('scripts/check-bindings.sh').read_text()
a=sh.index('echo "== C++'); b=sh.index('# Kotlin and JNA in')
pathlib.Path('scripts/k-tmp.sh').write_text(sh[:a]+sh[b:])
B=[("use after close",K,"        pointer = null\n","        pointer = pointer\n"),
("bool",K,"added == 0.toByte()","false"),
]
for n,f,x,y in B:
    p=pathlib.Path(f); s=p.read_text()
    assert not x or s.count(x)==1,(n,s.count(x))
    p.write_text(s.replace(x,y) if x else s)
    r=subprocess.run(["bash","scripts/k-tmp.sh"],capture_output=True,text=True)
    out=(r.stdout+r.stderr).strip().split("\n")
    why=[l for l in out if re.search("rror|never freed|Exception",l)][-1:] or out[-1:]
    print("B",n,"->",r.returncode,why[0][:150],flush=True)
    p.write_text(s)
