import zipfile
@app.post('/public/upload-zip')
def upload_zip(req):
    with zipfile.ZipFile(req.files['f']) as zf:
        zf.extractall('/srv/uploads')
