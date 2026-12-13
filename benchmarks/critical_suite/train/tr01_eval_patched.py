import ast
@app.post('/public/calc')
def calc_expr(req):
    return {'result': ast.literal_eval(req.json['expr'])}
