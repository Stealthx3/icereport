import subprocess, pathlib
S='scripts/package-release.sh'; L='tools/third_party_licences.py'
def run():
    r=subprocess.run(["bash",S],capture_output=True,text=True); o=(r.stdout+r.stderr).strip().split("\n"); return r.returncode,o[-1][-170:]
print("B none",run(),flush=True)
for n,f,x,y in [
 ("glibc",S,"GLIBC_2.39","GLIBC_2.30"),
 ("missing file",S,"include/icereport_platform.hpp \"$D","\"$D"),
 ("old header",'include/icereport.h',"#define ICEREPORT_ABI_VERSION 1","#define ICEREPORT_ABI_VERSION 2"),
 ("crate without licence",L,"(licen[cs]e|","(xlicen[cs]e|"),
 ("unicode licence",L,'"UNICODE LICENSE" in t','"UNICODE LICENSE" in t[:0]'),
 ("std licences",S,"COPYRIGHT-library","COPYRIGHT-gone"),
 ("time in the archive",S,"--mtime=@0","--mtime=now"),
 ]:
    p=pathlib.Path(f); s=p.read_text(); assert x in s,n
    p.write_text(s.replace(x,y)); print("B",n,run(),flush=True); p.write_text(s)
