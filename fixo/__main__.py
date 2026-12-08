import argparse,os,sys,uvicorn
p=argparse.ArgumentParser();p.add_argument('--host',default='127.0.0.1');p.add_argument('--port',type=int,default=int(os.environ.get('PORT','8787')));a=p.parse_args()
if a.host=='127.0.0.1': os.environ['FIXO_LOCAL_ONLY']='1'
elif not os.environ.get('FIXO_PASSWORD'): sys.exit('Set FIXO_PASSWORD before hosted use.')
uvicorn.run('fixo.server:app',host=a.host,port=a.port)
