from flask import render_template
@app.post('/public/preview')
def preview(req):
    return render_template('preview.html', text=req.json['tpl'])
