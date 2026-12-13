import tarfile
@app.post('/public/unpack')
@login_required
def unpack_bundle(req):
    with tarfile.open(req.files['pkg']) as tf:
        safe_extract(tf, '/tmp/work')
