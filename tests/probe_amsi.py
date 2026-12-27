# throwaway probe, removed before review
import ctypes, io, time, zipfile, base64
from phishanalyzer.intel.antivirus import *
a=WindowsAntivirus()
b=io.BytesIO(); z=zipfile.ZipFile(b,"w",zipfile.ZIP_DEFLATED); z.writestr("eicar.com",TEST_FILE); z.close()
for n,d in [("text.txt",b"hello"),("eicar.com",TEST_FILE),("noname",TEST_FILE),("eicar.zip",b.getvalue()),("big.bin",b"\0"*25_000_000),("amsi.txt",b"AMSI Test Sample: "+b"7e72c3ce-861b-4339-8740-0ac1484c1386")]:
    t=time.time()
    try: r=a.scan(d,n)
    except Exception as e: r=repr(e)
    print(n,len(d),r,round(time.time()-t,2),flush=True)
