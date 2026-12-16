import os,tempfile
os.environ['DATABASE_PATH']=tempfile.mktemp(suffix='.db')
from fastapi.testclient import TestClient
from app import app,init
init(); client=TestClient(app)
def test_health(): assert client.get('/health').json()['status']=='ok'
def test_ingest():
 r=client.post('/ingest',json={'source':'test','event':'PROCESS_SAMPLE','pid':4321,'name':'sample.exe','working_set_bytes':1000});assert r.status_code==200;assert client.get('/events').json()[0]['pid']==4321

def send(event,aid,pid=99,tag='buf'):
 client.post('/ingest',json={'source':'allocator','event':event,'pid':pid,'extra':{'allocation_id':aid,'bytes':64,'tag':tag,'status':'ok'}})
def test_leak_classes():
 for i in range(1,13): send('ALLOC',i)
 send('FREE',1)
 p=client.get('/leaks').json()[0]
 assert p['outstanding_count']==11 and p['severity']=='high'
def test_unfreed_at_exit():
 send('ALLOC',1,pid=77); client.post('/ingest',json={'event':'PROCESS_STOP','pid':77})
 p=[x for x in client.get('/leaks').json() if x['pid']==77][0]
 assert p['by_tag'][0]['class']=='UNFREED_AT_EXIT'
