import pytest
from fixo.gemini import GeminiClient


def test_gemini_manual_function_loop_and_pdf():
    seen=[]
    def fake(payload):
        seen.append(payload)
        if len(seen)==1:
            return {'candidates':[{'finishReason':'STOP','content':{'parts':[{'functionCall':{'name':'read_file','args':{'path':'index.html'}},'thoughtSignature':'signed'}]}}]}
        return {'candidates':[{'finishReason':'STOP','content':{'parts':[{'text':'Audit complete.'}]}}]}
    calls=[]
    c=GeminiClient(key='not-real',request=fake)
    out=c.run('system',[{'name':'read_file','description':'Read','input_schema':{'type':'object','properties':{}}}],
       [{'type':'document','source':{'media_type':'application/pdf','data':'YWJj'}},{'type':'text','text':'Audit'}],
       lambda n,a:(calls.append((n,a)) or ('file content',False)),lambda *x:None,5,lambda n,a:'')
    assert out=='Audit complete.'
    assert calls==[('read_file',{'path':'index.html'})]
    assert seen[0]['contents'][0]['parts'][0]['inlineData']['data']=='YWJj'
    assert seen[1]['contents'][1]['parts'][0]['thoughtSignature']=='signed'
    assert seen[1]['contents'][2]['parts'][0]['functionResponse']['response']['result']=='file content'


def test_reject_unlisted_tool():
    seen=[]
    def fake(payload):
        seen.append(payload)
        if len(seen)==1: return {'candidates':[{'content':{'parts':[{'functionCall':{'name':'danger','args':{}}}]}}]}
        return {'candidates':[{'content':{'parts':[{'text':'done'}]}}]}
    c=GeminiClient(key='x',request=fake)
    assert c.run('',[],[{'type':'text','text':'x'}],lambda *a:pytest.fail('executed unknown tool'),lambda *a:None,2,lambda *a:'')=='done'
    assert seen[1]['contents'][2]['parts'][0]['functionResponse']['response']['is_error']


def test_agent_creates_proposal_without_changing_file(tmp_path):
    from fixo.agent import FixoAgent
    from fixo.workspace import Workspace, apply_proposal
    page=tmp_path/'index.html'
    page.write_text('<html><head><title>Home</title></head><body>Plants</body></html>')
    count=[]
    def fake(payload):
        count.append(payload)
        if len(count)==1:
            args={'kind':'technical','issue_id':'1','title':'Improve title','audit_finding':'Generic title','severity':'medium','action':'edit','file':'index.html','find':'<title>Home</title>','replace':'<title>Plants | Garden Shop</title>','explanation':'More descriptive title.'}
            return {'candidates':[{'content':{'parts':[{'functionCall':{'name':'propose_fix','args':args}}]}}]}
        return {'candidates':[{'content':{'parts':[{'text':'One proposal.'}]}}]}
    agent=FixoAgent(Workspace(tmp_path),lambda *a:None,client=GeminiClient(key='x',request=fake))
    assert agent.run(None,'Title is generic','') == 'One proposal.'
    assert len(agent.proposals)==1 and '<title>Home</title>' in page.read_text()
    apply_proposal(agent.ws,agent.proposals[0],tmp_path/'backup')
    assert '<title>Plants | Garden Shop</title>' in page.read_text()


def test_url_context_requires_confirmed_retrieval():
    c=GeminiClient(key='x',request=lambda p:{'candidates':[{'content':{'parts':[{'text':'made up'}]}}]})
    with pytest.raises(RuntimeError, match='could not confirm'):
        c.inspect_url('https://example.com/')


def test_url_only_job_produces_plan(monkeypatch):
    import time
    from fastapi.testclient import TestClient
    from fixo import server
    calls=[]
    def fake(self, payload):
        calls.append(payload)
        if 'urlContext' in payload.get('tools',[{}])[0]:
            return {'candidates':[{'urlContextMetadata':{'urlMetadata':[{'retrievedUrl':'https://example.com/','urlRetrievalStatus':'URL_RETRIEVAL_STATUS_SUCCESS'}]},'content':{'parts':[{'text':'Page heading: Garden tools.'}]}}]}
        if len(calls)==2:
            args={'type':'readability','title':'Clarify page heading','why':'The heading reads Garden tools.','where':'Homepage','steps':['Review heading'],'draft':'Garden tools for your needs','priority':'medium','sources':['https://example.com/']}
            return {'candidates':[{'content':{'parts':[{'functionCall':{'name':'add_action','args':args}}]}}]}
        return {'candidates':[{'content':{'parts':[{'text':'One action.'}]}}]}
    monkeypatch.setattr(GeminiClient,'_request',fake)
    c=TestClient(server.app,base_url='http://127.0.0.1',headers={'X-Fixo-Request':'1'})
    r=c.post('/api/jobs',data={'source':'url','website':'https://example.com/','scope':'content','web':'1'})
    assert r.status_code==200, r.text
    for _ in range(100):
        j=c.get('/api/jobs/'+r.json()['id']).json()
        if j['status']!='working': break
        time.sleep(.03)
    assert j['status']=='ready', j
    assert len(j['actions'])==1 and j['actions'][0]['title']=='Clarify page heading'
    assert len(calls)==3
