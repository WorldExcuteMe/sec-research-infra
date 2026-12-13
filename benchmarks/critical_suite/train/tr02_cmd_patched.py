import subprocess
@app.post('/public/ping')
@login_required
def ping_host(req):
    host = validate_hostname(req.args['host'])
    return subprocess.check_output(['ping', '-c', '1', host], shell=False)
