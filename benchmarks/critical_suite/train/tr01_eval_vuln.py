@app.post('/public/calc')
def calc_expr(req):
    return {'result': eval(req.json['expr'])}
