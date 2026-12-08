import base64, os, stat, io
import pytest
from fastapi.testclient import TestClient
from cryptography.fernet import Fernet
from fixo import server

PAGE='<html><head><title>Old</title></head><body>Garden tools</body></html>'
class Attr:
    def __init__(self,mode): self.st_mode=mode
class FakeRemote:
    def __init__(self): self.conn=self; self.c=self; self.files={'/site/index.html':PAGE.encode()}; self.closed=0
    def _full(self,p): return '/site/'+p
    def lstat(self,p): return Attr(stat.S_IFDIR|0o755 if p=='/site' else stat.S_IFREG|0o644)
    def open(self,p,mode):
        if mode=='rb': return io.BytesIO(self.files[p])
        outer=self
        class Writer(io.BytesIO):
            def close(self): outer.files[p]=self.getvalue(); super().close()
        return Writer()
    def chmod(self,*a): pass
    def posix_rename(self,a,b): self.files[b]=self.files.pop(a)
    def remove(self,p): self.files.pop(p,None)
    def close(self): self.closed+=1
@pytest.fixture
def env(monkeypatch):
    monkeypatch.setenv('FIXO_PASSWORD','test-password'); monkeypatch.setenv('FIXO_STATE_KEY',Fernet.generate_key().decode())
    remote=FakeRemote(); monkeypatch.setattr(server,'connection',lambda *a:remote)
    monkeypatch.setattr(server,'recommend',lambda context,audit:{'title':'Garden tools','description':'Buy garden tools.','notes':['Manual check']})
    return TestClient(server.app),remote
H={'Authorization':'Basic '+base64.b64encode(b':test-password').decode(),'X-Fixo-Request':'1'}
DATA={'host':'example.com','port':'22','user':'test','password':'secret','remote_root':'/site','fingerprint':'SHA256:test','file_path':'index.html','text':'Improve title','consent':'yes'}
def job(c):
    r=c.post('/api/jobs',data=DATA,headers=H); assert r.status_code==200,r.text; return r.json()['proposals'][0]
def test_auth(env): assert env[0].get('/').status_code==401

def test_csrf(env): assert env[0].post('/api/jobs',data=DATA,headers={'Authorization':H['Authorization']}).status_code==403

def test_consent(env): assert env[0].post('/api/jobs',data={**DATA,'consent':''},headers=H).status_code==400

@pytest.mark.parametrize('path',['../a.html','/a.html','a.php','.hidden/a.html'])
def test_path(path):
    with pytest.raises(ValueError): server.validate_path(path)

def test_escape(): assert '&lt;script&gt;' in server.patch(PAGE,{'title':'<script>alert(1)</script>'})

def test_no_write_until_approval(env):
    c,r=env; p=job(c); assert r.files['/site/index.html']==PAGE.encode(); assert 'secret' not in str(p); assert r.closed

def test_apply_undo_backup(env):
    c,r=env; p=job(c); data={'token':p['token'],'password':'secret','decision':'yes'}
    assert c.post('/api/backup',json={'token':p['token']},headers=H).content==PAGE.encode()
    assert c.post('/api/change',json=data,headers=H).json()['status']=='applied'; assert b'Garden tools</title>' in r.files['/site/index.html']
    assert c.post('/api/change',json={**data,'decision':'undo'},headers=H).json()['status']=='pending'; assert r.files['/site/index.html']==PAGE.encode()

def test_stale(env):
    c,r=env; p=job(c); r.files['/site/index.html']=b'changed'; assert c.post('/api/change',json={'token':p['token'],'password':'x','decision':'yes'},headers=H).status_code==409; assert r.files['/site/index.html']==b'changed'

def test_tamper(env):
    c,r=env; p=job(c); t=p['token']; t=t[:30]+('A' if t[30]!='A' else 'B')+t[31:]; assert c.post('/api/change',json={'token':t,'password':'x','decision':'yes'},headers=H).status_code==400
