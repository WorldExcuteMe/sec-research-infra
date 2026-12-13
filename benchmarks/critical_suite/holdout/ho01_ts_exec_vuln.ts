router.post('/public/convert', (req, res) => {
  child_process.exec('convert ' + req.body.filename);
});
