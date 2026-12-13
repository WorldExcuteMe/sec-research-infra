from flask import render_template_string
@app.post('/public/preview')
def preview(req):
    return render_template_string(req.json['tpl'])
