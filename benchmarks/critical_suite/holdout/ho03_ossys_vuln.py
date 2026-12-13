import os
@app.post('/public/diag')
def run_diag(req):
    return os.system('diag ' + req.json['arg'])
