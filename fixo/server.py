"""Stateless SFTP audit and reviewed metadata changes for Vercel."""
import base64, os, secrets, json, hashlib, re, posixpath, stat, io, html, difflib
from pathlib import Path
from html.parser import HTMLParser
from fastapi import FastAPI, Request, HTTPException, Form, File, UploadFile
from fastapi.responses import FileResponse, Response, JSONResponse
from cryptography.fernet import Fernet, InvalidToken
from pydantic import BaseModel, Field
from .agent import recommend
from .remote import RemoteSite, RemoteError

app = FastAPI(title='Fixo', docs_url=None, redoc_url=None, openapi_url=None)
MAX_BYTES=120_000
TTL=3600
STATIC=Path(__file__).parent/'static'

@app.middleware('http')
async def protect(request: Request, call_next):
    expected=os.getenv('FIXO_PASSWORD','')
    if not expected: return Response('Configure FIXO_PASSWORD',503)
    try:
        h=request.headers.get('authorization','')
        supplied=base64.b64decode(h[6:],validate=True).decode().partition(':')[2] if h.lower().startswith('basic ') else ''
    except Exception: supplied=''
    if not secrets.compare_digest(supplied.encode(),expected.encode()):
        return Response('Fixo: password required',401,headers={'WWW-Authenticate':'Basic realm="Fixo"'})
    if request.method not in ('GET','HEAD'):
        # Custom header blocks simple cross-origin form submissions with cached Basic auth.
        if request.headers.get('x-fixo-request')!='1': return Response('Missing request header',403)
        if request.headers.get('sec-fetch-site')=='cross-site': return Response('Cross-site request blocked',403)
    response=await call_next(request)
    response.headers['Cache-Control']='no-store'
    response.headers['X-Content-Type-Options']='nosniff'
    response.headers['X-Frame-Options']='DENY'
    response.headers['Referrer-Policy']='no-referrer'
    return response

def cipher():
    try: return Fernet(os.environ['FIXO_STATE_KEY'].encode())
    except (KeyError,ValueError): raise HTTPException(503,'Set a valid FIXO_STATE_KEY (Fernet key).') from None

def seal(data): return cipher().encrypt(json.dumps(data,ensure_ascii=False).encode()).decode()
def unseal(token):
    if len(token)>500_000: raise HTTPException(400,'Invalid proposal token.')
    try: return json.loads(cipher().decrypt(token.encode(),ttl=TTL))
    except (InvalidToken,ValueError): raise HTTPException(400,'Proposal expired or invalid. Start a new audit.') from None

def validate_path(path):
    if len(path)>250 or not re.fullmatch(r'[A-Za-z0-9_./ -]+',path) or any(p in ('','.','..') or p.startswith('.') for p in path.split('/')) or not path.lower().endswith(('.html','.htm')):
        raise ValueError('Enter a relative HTML file path such as index.html or pages/pricing.html.')
    return path

def connection(host,port,user,password,root,fingerprint):
    if not all((host.strip(),user.strip(),password,root.strip(),fingerprint.strip())): raise ValueError('Complete the SFTP connection fields and trusted fingerprint.')
    if not root.startswith('/') or any(x in ('.','..') for x in root.split('/')) or '\\' in root: raise ValueError('Use the exact absolute website directory.')
    return RemoteSite('sftp',host,user,password,int(port or 22),root,'',fingerprint)

def target(remote,path):
    """Reject symlinks in every component; require existing regular file."""
    c=remote.conn.c
    full=remote._full(validate_path(path))
    cur='/'
    for part in full.strip('/').split('/'):
        cur=posixpath.join(cur,part)
        mode=c.lstat(cur).st_mode
        if stat.S_ISLNK(mode): raise ValueError('Symlink paths are not supported.')
        if cur!=full and not stat.S_ISDIR(mode): raise ValueError('Invalid website directory.')
    if not stat.S_ISREG(mode): raise ValueError('Target is not a regular file.')
    return full

def read_file(remote,path):
    full=target(remote,path)
    with remote.conn.c.open(full,'rb') as f: raw=f.read(MAX_BYTES+1)
    if len(raw)>MAX_BYTES: raise ValueError('File exceeds 120 KB. Select a smaller HTML file.')
    return raw.decode('utf-8')

class Page(HTMLParser):
    def __init__(self,source):
        super().__init__(convert_charrefs=True); self.source=source; self.offsets=[0]; self.head=False; self.title_start=None; self.title=None; self.meta=None; self.head_end=None; self.skip=0; self.visible=[]; self.invalid=False
        for line in source.splitlines(keepends=True): self.offsets.append(self.offsets[-1]+len(line))
        self.feed(source); self.close()
    def pos(self):
        l,c=self.getpos(); return self.offsets[l-1]+c
    def handle_starttag(self,tag,attrs):
        if tag=='head':
            if self.head or self.head_end is not None: self.invalid=True
            self.head=True
        if tag in ('script','style','template','noscript'): self.skip+=1
        if self.skip: return
        if self.head and tag=='title':
            if self.title_start is not None or self.title is not None: self.invalid=True
            self.title_start=self.pos()
        if self.head and tag=='meta' and (dict(attrs).get('name') or '').lower()=='description':
            if self.meta is not None: self.invalid=True
            self.meta=(self.pos(),self.pos()+len(self.get_starttag_text()),dict(attrs).get('content') or '')
    def handle_endtag(self,tag):
        if tag in ('script','style','template','noscript'):
            self.skip=max(0,self.skip-1); return
        if self.skip: return
        if self.head and tag=='title' and self.title_start is not None:
            end=self.source.find('>',self.pos())+1
            self.title=(self.title_start,end); self.title_start=None
        if tag=='head': self.head_end=self.pos(); self.head=False
    def handle_data(self,data):
        if not self.skip and not self.head and len(self.visible)<200: self.visible.append(data.strip())

def patch(source,result):
    p=Page(source)
    if p.invalid or p.head_end is None or p.title_start is not None: raise ValueError('HTML head is missing or ambiguous. Developer review required.')
    edits=[]; additions=[]
    for field,limit in [('title',100),('description',240)]:
        value=result.get(field)
        if not isinstance(value,str) or not value.strip() or len(value)>limit or any(ord(c)<32 for c in value): continue
        value=value.strip()
        if field=='title':
            markup='<title>'+html.escape(value)+'</title>'; span=p.title
        else:
            markup='<meta name="description" content="'+html.escape(value,quote=True)+'">'; span=p.meta
        if span: edits.append((span[0],span[1],markup))
        else: additions.append(markup)
    if additions: edits.append((p.head_end,p.head_end,'\n'+'\n'.join(additions)+'\n'))
    after=source
    for a,b,v in sorted(edits,reverse=True): after=after[:a]+v+after[b:]
    return after

@app.get('/')
def index(): return FileResponse(STATIC/'index.html')
@app.get('/api/config')
def config(): return {'allow_local':False}

@app.post('/api/jobs')
def audit(host:str=Form(...),port:str=Form('22'),user:str=Form(...),password:str=Form(...),remote_root:str=Form(...),fingerprint:str=Form(...),file_path:str=Form(...),text:str=Form(''),instructions:str=Form(''),consent:str=Form(''),pdf:UploadFile|None=File(None)):
    cipher()
    if consent!='yes': raise HTTPException(400,'Confirm you are authorized to send selected audit text and page content to Gemini.')
    remote=None
    try:
        path=validate_path(file_path.strip())
        report=(text+'\n'+instructions).strip()
        if pdf and pdf.filename:
            from pypdf import PdfReader
            data=pdf.file.read(1_000_001)
            if len(data)>1_000_000 or not data.startswith(b'%PDF'): raise ValueError('Use a PDF under 1 MB.')
            reader=PdfReader(io.BytesIO(data))
            if reader.is_encrypted or len(reader.pages)>10: raise ValueError('Use an unencrypted PDF of at most 10 pages.')
            report+='\n'+'\n'.join((page.extract_text() or '')[:4000] for page in reader.pages)
        if len(report)>20_000: raise ValueError('Audit text exceeds 20,000 characters. Use a shorter extract.')
        if not report.strip(): raise ValueError('Add an audit or instructions.')
        remote=connection(host,port,user,password,remote_root,fingerprint)
        before=read_file(remote,path)
        remote.close(); remote=None
        p=Page(before)
        context={'title':before[p.title[0]:p.title[1]] if p.title else '', 'description':p.meta[2] if p.meta else '', 'visible_text':' '.join(p.visible)[:5000]}
        # Basic screening only; explicit consent required for any externally transmitted text.
        if re.search(r'(?i)(-----BEGIN .*PRIVATE KEY-----|(?:password|api[_ -]?key|secret|token)\s*[:=]\s*\S+)',json.dumps([context,report])): raise ValueError('Potential secret detected. Remove sensitive information before analysis.')
        result=recommend(context,report)
        after=patch(before,result)
        notes=[{'title':'Manual review','reason':s[:500]} for s in result.get('notes',[])[:15] if isinstance(s,str)] if isinstance(result.get('notes'),list) else []
        props=[]
        if before!=after:
            state={'host':host.strip(),'port':int(port or 22),'user':user,'root':remote_root,'fingerprint':fingerprint.strip(),'path':path,'before':before,'after':after}
            props=[{'id':'F1','title':'Update page title / meta description','file':path,'severity':'medium','action':'edit','status':'pending','audit_finding':'Review requested SEO metadata changes','explanation':'Only supported metadata changes are generated by Fixo. Review the diff before applying.','diff':''.join(difflib.unified_diff(before.splitlines(True),after.splitlines(True),fromfile=path,tofile=path)),'token':seal(state)}]
        return {'id':secrets.token_hex(8),'status':'ready','logs':['SFTP verified; selected file retrieved; Gemini analysis completed.'],'proposals':props,'notes':notes,'summary':'One selected HTML file analyzed. Other findings require manual review.','error':''}
    except HTTPException: raise
    except (ValueError,RemoteError,OSError,UnicodeError) as e: raise HTTPException(400,str(e)) from None
    except Exception: raise HTTPException(502,'Audit failed. Check SFTP path, server availability and PDF format.') from None
    finally:
        if remote: remote.close()

class Change(BaseModel):
    token:str=Field(max_length=500000)
    password:str=Field(min_length=1,max_length=2048)
    decision:str

@app.post('/api/backup')
def backup(body:dict):
    state=unseal(str(body.get('token','')))
    return Response(state['before'],media_type='application/octet-stream',headers={'Content-Disposition':'attachment; filename="fixo-original.html"'})

@app.post('/api/change')
def change(body:Change):
    s=unseal(body.token)
    if body.decision not in ('yes','undo'): raise HTTPException(400,'Invalid decision.')
    old,new=(s['before'],s['after']) if body.decision=='yes' else (s['after'],s['before'])
    remote=None; tmp=None
    try:
        remote=connection(s['host'],s['port'],s['user'],body.password,s['root'],s['fingerprint'])
        if read_file(remote,s['path'])!=old: raise ValueError('Remote file changed since review. Start a new audit; nothing was overwritten.')
        full=target(remote,s['path']); c=remote.conn.c
        mode=stat.S_IMODE(c.lstat(full).st_mode)
        tmp=posixpath.join(posixpath.dirname(full),'.fixo-'+secrets.token_hex(16)+'.tmp')
        with c.open(tmp,'wxb') as f: f.write(new.encode('utf-8'))
        c.chmod(tmp,mode & 0o777)
        if read_file(remote,s['path'])!=old: raise ValueError('Remote file changed during deployment. No replacement made.')
        c.posix_rename(tmp,full); tmp=None
        if read_file(remote,s['path'])!=new: raise ValueError('Post-write verification failed. Inspect the website and restore your downloaded backup if needed.')
        return {'status':'applied' if body.decision=='yes' else 'pending'}
    except (ValueError,RemoteError,OSError) as e: raise HTTPException(409,str(e)) from None
    except Exception: raise HTTPException(502,'Write could not be confirmed. Check the website and downloaded backup before retrying.') from None
    finally:
        if remote:
            if tmp:
                try: remote.conn.c.remove(tmp)
                except Exception: pass
            remote.close()
