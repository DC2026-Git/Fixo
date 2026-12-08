"""Fixo URL-first audit API. Stateless, no remote credentials or production writes."""
import base64, os, secrets
from pathlib import Path
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, Response
from pydantic import BaseModel, Field
from .public_audit import AuditError, fetch_html, inspect_html
from .source_patch import preview
from .safe_ai import recommendations

app=FastAPI(title='Fixo',docs_url=None,redoc_url=None,openapi_url=None)
STATIC=Path(__file__).parent/'static'

@app.middleware('http')
async def security(request: Request, call_next):
    password=os.environ.get('FIXO_PASSWORD','')
    local=os.environ.get('FIXO_LOCAL_ONLY')=='1' and not os.environ.get('VERCEL')
    if not password and not local:
        return Response('Set FIXO_PASSWORD on the server before use.',status_code=503)
    if password:
        try:
            kind, token=request.headers.get('authorization','').split(' ',1)
            supplied=base64.b64decode(token,validate=True).decode().partition(':')[2]
            ok=kind.lower()=='basic' and secrets.compare_digest(supplied.encode(),password.encode())
        except (ValueError,UnicodeError): ok=False
        if not ok: return Response('Password required',status_code=401,headers={'WWW-Authenticate':'Basic realm="Fixo"','Cache-Control':'no-store'})
    if request.method=='POST':
        if request.headers.get('sec-fetch-site') in ('cross-site','same-site'):
            return Response('Cross-origin requests are forbidden',status_code=403)
        if request.headers.get('content-type','').split(';')[0].strip().lower()!='application/json':
            return Response('JSON required',status_code=415)
    response=await call_next(request)
    response.headers['Cache-Control']='no-store'
    response.headers['X-Content-Type-Options']='nosniff'
    response.headers['Referrer-Policy']='no-referrer'
    response.headers['X-Frame-Options']='DENY'
    response.headers['Content-Security-Policy']="default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
    return response

class AuditRequest(BaseModel):
    url:str=Field(max_length=2000)
    audit_text:str=Field(default='',max_length=20000)
    use_ai:bool=False

class PatchRequest(BaseModel):
    source:str=Field(max_length=400000)
    title:str=Field(default='',max_length=120)
    description:str=Field(default='',max_length=320)

@app.get('/')
def index(): return FileResponse(STATIC/'index.html')

@app.get('/api/config')
def config(): return {'ai_available':bool(os.environ.get('GEMINI_API_KEY')),'mode':'read-only'}

@app.post('/api/audit')
def audit(req:AuditRequest):
    try: result=inspect_html(fetch_html(req.url))
    except AuditError as exc: raise HTTPException(400,str(exc)) from exc
    result['url']=req.url
    result['audit_text']=req.audit_text # local reference, never sent to Gemini
    result['ai']=''; result['ai_error']=''
    if req.use_ai:
        try: result['ai']=recommendations(result)
        except ValueError as exc: result['ai_error']=str(exc)
    return result

@app.post('/api/patch')
def patch(req:PatchRequest):
    try: return preview(req.source,req.title.strip(),req.description.strip())
    except AuditError as exc: raise HTTPException(400,str(exc)) from exc


class BodyLimit:
    def __init__(self, app): self.app=app
    async def __call__(self, scope, receive, send):
        if scope['type']!='http' or scope['method']!='POST':
            return await self.app(scope,receive,send)
        data=bytearray()
        while True:
            message=await receive()
            if message['type']=='http.disconnect': return
            data.extend(message.get('body',b''))
            if len(data)>500_000:
                return await Response('Request too large',status_code=413)(scope,receive,send)
            if not message.get('more_body'): break
        delivered=False
        async def replay():
            nonlocal delivered
            if delivered: return await receive()
            delivered=True
            return {'type':'http.request','body':bytes(data),'more_body':False}
        await self.app(scope,replay,send)

app.add_middleware(BodyLimit)
