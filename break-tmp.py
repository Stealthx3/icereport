import subprocess, pathlib, re
K='bindings/kotlin/Icereport.kt'; P='bindings/kotlin/IcereportPlatform.kt'; C='include/icereport_platform.hpp'
sh=pathlib.Path('scripts/check-bindings.sh').read_text()
a=sh.index('echo "== C++'); b=sh.index('# Kotlin and JNA in')
pathlib.Path('scripts/k-tmp.sh').write_text(sh[:a]+sh[b:])
B=[("none",K,"",""),
("leak string",K,"    } finally {\n        icereport_string_free(p)\n    }","    } finally {\n    }"),
("leak handle",K,"        pointer?.let(free)\n",""),
("use after close",K,"        pointer = null\n",""),
("no wipe",K,"        input.fill(0)\n",""),
("nul",K,"if (value.contains(0))","if (false)"),
("surrogate",K,"throwOnInvalidSequence = true","throwOnInvalidSequence = false"),
("abi",K,"f.icereport_abi_version() != ABI_VERSION","false"),
("missing",K,"Functions::class.java.declaredMethods.map { it.name }.sorted().forEach(::need)",""),
("latin1 text",K,'return p.getString(0, "UTF-8")','return p.getString(0, "ISO-8859-1")'),
("runtime os",P,'if (inFlatpak(c)) "/run/host/os-release" else "/etc/os-release"','"/etc/os-release"'),
("reads too much",P,'"os.family" -> "linux"','"os.family" -> "linux".also { computer.read("/etc/hostname") }'),
("two gpus",P,".singleOrNull()",".firstOrNull()"),
("serial",P,"digits >= 4 && part.length >= 8","false"),
("offset",P,"if (offset < 0) '-' else '+'","'+'"),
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
