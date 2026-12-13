import pickle
@app.post('/webhook/state')
def load_state(req):
    return pickle.loads(req.data)
