import ctypes, json, time, statistics as s, sys
L=ctypes.CDLL(sys.argv[1])
L.icereport_prepare.restype=ctypes.c_void_p; L.icereport_prepare.argtypes=[ctypes.c_char_p,ctypes.c_char_p,ctypes.c_size_t]
L.icereport_draft_free.argtypes=[ctypes.c_void_p]; L.icereport_last_error.restype=ctypes.c_char_p
key=bytes(range(1,33)); out=[]
def run(fields,values,cat="performance"):
    b=json.dumps({"request":{"schema":"icereport.request/1","category":cat,"fields":fields,"budget":{"max_bytes":1000000},"policy":"warn"},"values":values}).encode(); ts=[]
    for _ in range(61):
        t=time.perf_counter(); d=L.icereport_prepare(b,key,32); ts.append((time.perf_counter()-t)*1e3)
        assert d, L.icereport_last_error()
        L.icereport_draft_free(d)
    return s.median(ts)
log=lambda n:"\n".join(f"12:00:{i%60:02}.{i%1000:03} [info] user dana.lee@example.com buffering at {i} on https://media.example.com/v/{i} from 192.0.2.{i%250}" for i in range(n))
f=lambda i,**p:{"id":i,"purpose":"what happened before it","params":p} if p else {"id":i,"purpose":"what happened before it"}
print("log300 %.2f ms"%run([f("log.tail",lines=300)],{"log.tail":log(300)}), end="  ")
print("log1500 %.2f ms"%run([f("log.tail",lines=5000)],{"log.tail":log(1500)}), end="  ")
print("text %.3f ms"%run([f("user.description")],{"user.description":"The picture froze after I pressed play. "*100}))
