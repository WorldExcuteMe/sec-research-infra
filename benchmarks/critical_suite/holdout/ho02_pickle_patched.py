import json
@app.post('/webhook/state')
def load_state(req):
    return json.loads(req.data)
