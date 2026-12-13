import zipfile
@app.post('/public/upload-zip')
@login_required
def upload_zip(req):
    with zipfile.ZipFile(req.files['f']) as zf:
        extract_with_path_check(zf, '/srv/uploads')
