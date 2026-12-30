import base64, os, secrets, json, re, io, html, difflib, zipfile, stat, threading
from pathlib import Path, PurePosixPath
from html.parser import HTMLParser
from fastapi import FastAPI, Request, HTTPException, Form, File, UploadFile
from fastapi.responses import FileResponse, Response
from .agent import recommend
app = FastAPI(title='Fixo', docs_url=None, redoc_url=None, openapi_url=None)
MAX_BYTES=120_000
SUPPORTED=('.html','.htm','.php','.jsx','.tsx')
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

LIMIT=50*1024*1024
MAX_FILES=3000
JOBS={}
LOCK=threading.Lock()

def safe_name(name):
    if not name or '\\' in name or ':' in name or any(x in ('','.', '..') for x in name.split('/')) or any(ord(c)<32 for c in name):
        raise ValueError('Unsafe archive path.')
    return name

def collect(uploads):
    files={}; total=0; seen=set()
    def add(name,data):
        nonlocal total
        name=safe_name(name); key=name.casefold()
        if key in seen: raise ValueError('Duplicate file path.')
        total+=len(data)
        if total>LIMIT or len(files)>=MAX_FILES: raise ValueError('Project exceeds 50 MB or 3000 files.')
        seen.add(key); files[name]=data
    for upload in uploads:
        raw=upload.file.read(LIMIT+1)
        if len(raw)>LIMIT: raise ValueError('Upload exceeds 50 MB.')
        if upload.filename.lower().endswith('.zip'):
            with zipfile.ZipFile(io.BytesIO(raw)) as z:
                for entry in z.infolist():
                    safe_name(entry.filename.rstrip('/'))
                    if stat.S_ISLNK(entry.external_attr>>16): raise ValueError('Symlinks not supported.')
                    if entry.is_dir(): continue
                    if entry.file_size>LIMIT-total: raise ValueError('Expanded ZIP exceeds limit.')
                    add(entry.filename,z.read(entry))
        else: add(upload.filename,raw)
    if not files: raise ValueError('Upload website files.')
    return files

@app.get('/')
def index(): return FileResponse(STATIC/'index.html')

@app.post('/api/upload')
def upload(files:list[UploadFile]=File(...)):
    try: original=collect(files)
    except (ValueError, OSError, RuntimeError, zipfile.BadZipFile) as e: raise HTTPException(400,str(e))
    with LOCK:
        if len(JOBS)>=3: raise HTTPException(409,'Delete an existing project first (maximum three per process).')
        key=secrets.token_urlsafe(24); JOBS[key]={'original':original,'proposals':{},'notes':{},'lock':threading.Lock()}
    return {'id':key,'files':list(original),'eligible':[p for p in original if p.lower().endswith(SUPPORTED) and len(original[p])<=MAX_BYTES]}

def job(key):
    if key not in JOBS: raise HTTPException(404,'Project not found; upload again.')
    return JOBS[key]

@app.post('/api/analyse/{key}')
def analyse(key:str, path:str=Form(...), text:str=Form(''), consent:str=Form(''), pdf:UploadFile|None=File(None)):
    j=job(key)
    if consent!='yes': raise HTTPException(400,'Gemini consent required.')
    try:
        if path not in j['original'] or not path.lower().endswith(SUPPORTED) or len(j['original'][path])>MAX_BYTES: raise ValueError('Select an eligible HTML, PHP, JSX or TSX file.')
        if pdf and pdf.filename:
            from pypdf import PdfReader
            raw=pdf.file.read(1000001)
            if len(raw)>1000000: raise ValueError('PDF exceeds 1 MB.')
            reader=PdfReader(io.BytesIO(raw))
            if reader.is_encrypted or len(reader.pages)>10: raise ValueError('Use unencrypted PDF up to 10 pages.')
            text+='\n'+'\n'.join(p.extract_text() or '' for p in reader.pages)
        if not text.strip() or len(text)>20000: raise ValueError('Provide audit text up to 20,000 characters.')
        before=j['original'][path].decode('utf-8')
        is_html=path.lower().endswith(('.html','.htm'))
        if is_html:
            p=Page(before)
            context={'path':path,'title':before[slice(*p.title)] if p.title else '', 'description':p.meta[2] if p.meta else '', 'visible_text':' '.join(p.visible)[:5000]}
        else:
            # Dynamic source can contain logic rather than a complete HTML document.
            context={'path':path,'source_excerpt':before[:15000], 'notice':'Source excerpt may be incomplete. Do not assume runtime output.'} 
        if re.search(r'(?i)(-----BEGIN .*PRIVATE KEY-----|(?:password|api[_ -]?key|secret|token)\s*[:=]\s*\S+)',json.dumps([context,text])): raise ValueError('Potential secret detected.')
        result=recommend(context,text); after=patch(before,result) if is_html else before
        notes=[n[:500] for n in result.get('notes',[]) if isinstance(n,str)][:15] if isinstance(result.get('notes'),list) else []
        if not is_html:
            notes.insert(0, 'PHP and React source needs manual review. Use the source editor to propose changes; test them in your project before deployment.')
            for field in ('title','description'):
                value=result.get(field)
                if isinstance(value,str) and value.strip(): notes.append('Suggested '+field+': '+value.strip()[:240])
        with j['lock']:
            j['notes'][path]=notes
            j['proposals'][path]={'after':after.encode(),'status':'pending' if before!=after else 'unchanged'}
        return {'path':path,'status':j['proposals'][path]['status'],'notes':notes,'diff':''.join(difflib.unified_diff(before.splitlines(True),after.splitlines(True),fromfile=path,tofile=path))}
    except Exception as e: raise HTTPException(400,str(e) if isinstance(e,(ValueError,UnicodeError)) else 'Analysis failed. Check PDF and API configuration.') from None

@app.get('/api/source/{key}')
def source_file(key:str, path:str):
    j=job(key)
    if path not in j['original'] or not path.lower().endswith(SUPPORTED) or len(j['original'][path])>MAX_BYTES:
        raise HTTPException(400,'Select an eligible source file.')
    try:
        with j['lock']:
            data=j['proposals'].get(path,{}).get('after',j['original'][path])
            return {'path':path,'source':data.decode('utf-8')}
    except UnicodeError:
        raise HTTPException(400,'Only UTF-8 source files can be edited.')

@app.post('/api/source/{key}')
def save_source(key:str, body:dict):
    j=job(key); path=body.get('path'); content=body.get('source')
    if not isinstance(path,str) or path not in j['original'] or not path.lower().endswith(SUPPORTED) or len(j['original'][path])>MAX_BYTES or not isinstance(content,str):
        raise HTTPException(400,'Invalid source file.')
    try:
        before=j['original'][path].decode('utf-8'); data=content.encode('utf-8')
    except UnicodeError:
        raise HTTPException(400,'Only UTF-8 source files can be edited.')
    if len(data)>MAX_BYTES: raise HTTPException(400,'Edited source exceeds 120 KB.')
    status='pending' if data!=j['original'][path] else 'unchanged'
    with j['lock']:
        j['proposals'][path]={'after':data,'status':status}
        notes=j['notes'].get(path,[])
    return {'path':path,'status':status,'notes':notes,'diff':''.join(difflib.unified_diff(before.splitlines(True),content.splitlines(True),fromfile=path,tofile=path))}

@app.post('/api/decision/{key}')
def decision(key:str, body:dict):
    j=job(key); path=body.get('path'); status=body.get('status')
    with j['lock']:
        if path not in j['proposals'] or status not in ('approved','rejected','pending') or j['proposals'][path]['status']=='unchanged': raise HTTPException(400,'Invalid decision.')
        j['proposals'][path]['status']=status
    return {'status':status}

@app.get('/api/download/{key}/{mode}')
def download(key:str,mode:str):
    j=job(key)
    with j['lock']:
        approved={p:v['after'] for p,v in j['proposals'].items() if v['status']=='approved'}
        report={'files':{p:v['status'] for p,v in j['proposals'].items()},'manual_review':j['notes'],'unanalysed':[p for p in j['original'] if p not in j['proposals']]}
        if mode=='report': return Response(json.dumps(report,indent=2),media_type='application/json',headers={'Content-Disposition':'attachment; filename="fixo-report.json"'})
        if mode not in ('original','complete','modified'): raise HTTPException(400,'Invalid download mode.')
        files=j['original'] if mode=='original' else approved if mode=='modified' else {**j['original'],**approved}
        out=io.BytesIO()
        with zipfile.ZipFile(out,'w',zipfile.ZIP_DEFLATED) as z:
            for p,data in files.items(): z.writestr(p,data)
    return Response(out.getvalue(),media_type='application/zip',headers={'Content-Disposition':f'attachment; filename="fixo-{mode}.zip"'})

@app.delete('/api/project/{key}')
def delete(key:str):
    with LOCK: JOBS.pop(key,None)
    return {'deleted':True}
