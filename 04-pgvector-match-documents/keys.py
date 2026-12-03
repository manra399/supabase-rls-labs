import hmac,hashlib,base64,json,sys
S=b"super-secret-jwt-token-with-at-least-32-characters-long"
def b(x): return base64.urlsafe_b64encode(x).rstrip(b"=").decode()
def tok(p): h=b(json.dumps({"alg":"HS256","typ":"JWT"}).encode()); pl=b(json.dumps(p).encode()); s=b(hmac.new(S,f"{h}.{pl}".encode(),hashlib.sha256).digest()); return f"{h}.{pl}.{s}"
r=sys.argv[1]
if r=="anon": print(tok({"role":"anon","iss":"supabase","exp":4102444800}))
elif r=="service": print(tok({"role":"service_role","iss":"supabase","exp":4102444800}))
else: print(tok({"role":"authenticated","sub":r,"aud":"authenticated","exp":4102444800}))
