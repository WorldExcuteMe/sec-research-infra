@app.post('/public/diag')
@login_required
def run_diag(req):
    return run_safe_diag(req.json['arg'])
