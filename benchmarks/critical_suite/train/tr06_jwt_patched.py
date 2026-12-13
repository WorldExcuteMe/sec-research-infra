import jwt
@app.get('/public/session')
def parse_session(req):
    return jwt.decode(req.headers['Authorization'], PUBLIC_KEY, algorithms=['RS256'])
