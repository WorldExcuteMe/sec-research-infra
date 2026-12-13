import tarfile
@app.post('/public/unpack')
def unpack_bundle(req):
    with tarfile.open(req.files['pkg']) as tf:
        tf.extractall('/tmp/work')
