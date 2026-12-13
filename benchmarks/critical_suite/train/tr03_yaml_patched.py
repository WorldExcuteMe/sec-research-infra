import yaml
@app.post('/public/import-config')
def import_cfg(req):
    return yaml.safe_load(req.data)
