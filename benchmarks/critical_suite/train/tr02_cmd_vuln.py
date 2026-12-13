import subprocess
@app.post('/public/ping')
def ping_host(req):
    return subprocess.check_output(f'ping -c 1 {req.args["host"]}', shell=True)
