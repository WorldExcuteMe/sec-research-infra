import jwt
@app.get('/public/session')
def parse_session(req):
    return jwt.decode(req.headers['Authorization'], options={'verify_signature': False})
