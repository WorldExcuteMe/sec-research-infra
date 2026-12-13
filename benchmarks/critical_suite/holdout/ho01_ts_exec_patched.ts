router.post('/public/convert', requireAuth, (req, res) => {
  child_process.execFile('/usr/bin/convert', [sanitizeName(req.body.filename)]);
});
