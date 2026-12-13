import yaml
@app.post('/public/import-config')
def import_cfg(req):
    return yaml.load(req.data, Loader=yaml.FullLoader)
