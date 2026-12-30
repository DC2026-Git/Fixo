import argparse
import os
import uvicorn
p=argparse.ArgumentParser(prog='fixo')
p.add_argument('--host',default='127.0.0.1')
p.add_argument('--port',type=int,default=int(os.environ.get('PORT','8787')))
a=p.parse_args()
uvicorn.run('fixo.server:app',host=a.host,port=a.port)
