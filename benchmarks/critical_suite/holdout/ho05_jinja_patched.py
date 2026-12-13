from jinja2.sandbox import ImmutableSandboxedEnvironment
@app.post('/public/render')
@login_required
def render_doc(req):
    env = ImmutableSandboxedEnvironment(autoescape=True)
    return env.get_template('safe_doc.html').render(body=req.json['body'])
