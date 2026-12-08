import pytest
from fastapi.testclient import TestClient
from fixo import server
from fixo.public_audit import inspect_html, validate_url, public_ip, AuditError
from fixo.source_patch import preview

@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv('FIXO_PASSWORD','test-secret')
    return TestClient(server.app,headers={'Authorization':'Basic OnRlc3Qtc2VjcmV0'})

def test_auth(client):
    assert TestClient(server.app).get('/').status_code==401
    assert client.get('/').status_code==200

def test_private():
    with pytest.raises(AuditError): public_ip('127.0.0.1',80)
    for u in ['file:///etc/passwd','https://user:pass@example.com','http://example.com:22','https://example.com/?secret=1']:
        with pytest.raises(AuditError): validate_url(u)

def test_scan(client,monkeypatch):
    monkeypatch.setattr(server,'fetch_html',lambda u:b'<html><head><title>Sample</title></head><body><img src="x"></body></html>')
    r=client.post('/api/audit',json={'url':'https://example.com','audit_text':'reference'})
    assert r.status_code==200, r.text
    j=r.json(); assert j['title']=='Sample' and j['audit_text']=='reference' and j['counts']['missing_alt']==1
    assert 'description_missing' in [f['id'] for f in j['findings']]

def test_patch(client):
    r=client.post('/api/patch',json={'source':'<html><head><title>Old</title></head><body>keep</body></html>','title':'<script>alert(1)</script>','description':'a " b'})
    assert r.status_code==200,r.text
    j=r.json(); assert '&lt;script&gt;' in j['html'] and '<body>keep</body>' in j['html'] and '&quot;' in j['html'] and j['diff']

def test_complex():
    with pytest.raises(AuditError): preview('<head><script>1</script></head>','new','')

def test_legacy_disabled(client):
    assert client.post('/api/jobs',json={}).status_code==404

def test_cross_site(client):
    assert client.post('/api/audit',json={'url':'https://example.com'},headers={'sec-fetch-site':'cross-site'}).status_code==403

def test_ai_data_minimization(monkeypatch):
    from fixo import safe_ai
    monkeypatch.setenv('GEMINI_API_KEY','fake')
    class Fake:
        def __init__(self,**kw): pass
        def __enter__(self): return self
        def __exit__(self,*args): pass
        def post(self,url,**kw):
            assert 'SECRET' not in str(kw['json']); assert 'title_missing' in str(kw['json'])
            class R:
                status_code=200
                def json(self): return {'candidates':[{'content':{'parts':[{'text':'Advice'}]}}]}
            return R()
    monkeypatch.setattr(safe_ai.httpx,'Client',Fake)
    assert safe_ai.recommendations({'url':'SECRET','audit_text':'SECRET','title':'SECRET','findings':[{'id':'title_missing'}],'counts':{}})=='Advice'

def test_no_password_fails_closed(monkeypatch):
    monkeypatch.delenv('FIXO_PASSWORD',raising=False)
    monkeypatch.delenv('FIXO_LOCAL_ONLY',raising=False)
    assert TestClient(server.app).get('/').status_code==503

def test_body_limit(client):
    assert client.post('/api/patch',json={'source':'x'*500001,'title':'x'}).status_code==413
