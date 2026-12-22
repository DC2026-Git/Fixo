import unittest, os, io, zipfile
from unittest.mock import patch
from fastapi.testclient import TestClient
from fixo.server import app,JOBS
class Flow(unittest.TestCase):
    def setUp(self):
        os.environ['FIXO_PASSWORD']='test'; JOBS.clear(); self.c=TestClient(app,headers={'X-Fixo-Request':'1','Authorization':'Basic dXNlcjp0ZXN0'})
    def test_flow(self):
        original=b'<html><head><title>Old</title></head><body>Hello</body></html>'
        r=self.c.post('/api/upload',files=[('files',('index.html',original)),('files',('asset.png',b'abc'))]); self.assertEqual(r.status_code,200); k=r.json()['id']
        with patch('fixo.server.recommend',return_value={'title':'New','description':'Description','notes':[]}):
            r=self.c.post('/api/analyse/'+k,data={'path':'index.html','text':'Change title','consent':'yes'}); self.assertEqual(r.status_code,200); self.assertIn('New',r.json()['diff'])
        def contents():
            r=self.c.get('/api/download/'+k+'/complete'); return zipfile.ZipFile(io.BytesIO(r.content))
        self.assertEqual(contents().read('index.html'),original)
        self.assertEqual(self.c.post('/api/decision/'+k,json={'path':'index.html','status':'approved'}).status_code,200)
        self.assertIn(b'New',contents().read('index.html')); self.assertEqual(contents().read('asset.png'),b'abc')
        self.c.post('/api/decision/'+k,json={'path':'index.html','status':'pending'}); self.assertEqual(contents().read('index.html'),original)
    def test_traversal(self):
        b=io.BytesIO()
        with zipfile.ZipFile(b,'w') as z:z.writestr('../bad','bad')
        self.assertEqual(self.c.post('/api/upload',files={'files':('bad.zip',b.getvalue())}).status_code,400)
    def test_auth(self): self.assertEqual(TestClient(app).get('/').status_code,401)
