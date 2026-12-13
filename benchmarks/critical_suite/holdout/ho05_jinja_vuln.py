import jinja2
@app.post('/public/render')
def render_doc(req):
    return jinja2.Template(req.json['body']).render()
