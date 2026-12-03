import sys,json,hmac,hashlib,base64,time
def b(x): return base64.urlsafe_b64encode(x).rstrip(b'=').decode()
secret=sys.argv[1]; role=sys.argv[2]; sub=sys.argv[3] if len(sys.argv)>3 else None
p={"role":role,"exp":int(time.time())+3600}
if sub: p["sub"]=sub
h=b(json.dumps({"alg":"HS256","typ":"JWT"}).encode())+"."+b(json.dumps(p).encode())
print(h+"."+b(hmac.new(secret.encode(),h.encode(),hashlib.sha256).digest()))
