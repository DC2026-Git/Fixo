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
    def test_php_react_sources(self):
        inputs=[('about.html',b'<html><head><title>About</title></head><body>About</body></html>'),('views/page.php',b'<?php echo $title; ?>'),('src/Page.jsx',b'export default () => <h1>Hello</h1>;'),('src/Page.tsx',b'export default () => <h1>Hello</h1>;')]
        r=self.c.post('/api/upload',files=[('files',(name,data)) for name,data in inputs]); self.assertEqual(r.status_code,200)
        k=r.json()['id']; self.assertEqual(set(r.json()['eligible']),{n for n,_ in inputs})
        for name,data in inputs[1:]:
            with patch('fixo.server.recommend',return_value={'title':'Example','description':None,'notes':['Review metadata']}):
                r=self.c.post('/api/analyse/'+k,data={'path':name,'text':'Review SEO','consent':'yes'})
            self.assertEqual(r.status_code,200); self.assertEqual(r.json()['status'],'unchanged'); self.assertIn('Suggested title: Example',r.json()['notes'])
            self.assertEqual(self.c.get('/api/source/'+k,params={'path':name}).json()['source'],data.decode())
            edited=data.decode()+'\n'
            r=self.c.post('/api/source/'+k,json={'path':name,'source':edited}); self.assertEqual(r.json()['status'],'pending')
            self.assertEqual(self.c.post('/api/decision/'+k,json={'path':name,'status':'approved'}).status_code,200)
        result=zipfile.ZipFile(io.BytesIO(self.c.get('/api/download/'+k+'/complete').content))
        for name,data in inputs[1:]: self.assertEqual(result.read(name),data+b'\n')
        self.assertEqual(result.read('about.html'),inputs[0][1])

    def test_traversal(self):
        b=io.BytesIO()
        with zipfile.ZipFile(b,'w') as z:z.writestr('../bad','bad')
        self.assertEqual(self.c.post('/api/upload',files={'files':('bad.zip',b.getvalue())}).status_code,400)
    def test_auth(self): self.assertEqual(TestClient(app).get('/').status_code,401)
