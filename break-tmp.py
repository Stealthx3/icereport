import subprocess, pathlib
H='include/icereport.hpp'; P='include/icereport_platform.hpp'
B=[("none",H,"",""),
("leak string",H,"owned(p, f.string_free);","owned(nullptr, f.string_free);"),
("leak handle",H,"void operator()(H *h) const { ((*f).*Free)(h); }","void operator()(H *) const {}"),
("no wipe",H,"    wipe(input);\n",""),
("nul",H,"text->find('\\0') != std::string::npos","false"),
("abi number",H,"f->abi_version() != ICEREPORT_ABI_VERSION","false"),
("missing",H,"if (missing) return","if (false) return"),
("runtime os",P,'in_flatpak(s) ? "/run/host/os-release" : "/etc/os-release"','"/etc/os-release"'),
("reads too much",P,'if (id == "os.family") text = "linux";','if (id == "os.family") { system.read("/etc/hostname"); text = "linux"; }'),
("two gpus",P,"|| (found && *found != *vendor)",""),
("no token check",P,"text = token(*v);","text = *v;"),
("offset sign",P,"*offset < 0 ? '-' : '+'","'+'"),
("connector card",P,"!std::all_of(name.begin() + 4, name.end(), is_digit)","false"),
("function gone",H,"  X(draft_text)                                                                                    \\\n",""),
]
for n,f,a,b in B:
    p=pathlib.Path(f); s=p.read_text()
    assert not a or s.count(a)==1,(n,s.count(a))
    p.write_text(s.replace(a,b) if a else s)
    r=subprocess.run(["bash","scripts/check-bindings.sh"],capture_output=True,text=True)
    out=(r.stdout+r.stderr).strip().split("\n")
    why=[l for l in out if "rror" in l or "SUMMARY" in l][-1:] or out[-1:]
    print("B",n,"->",r.returncode,why[0][:170],flush=True)
    p.write_text(s)
