package main
func initRoutes(r *gin.Engine) {
    r.POST("/public/export", AuthMiddleware(), exportHandler)
}
func exportHandler(c *gin.Context) {
    runAllowedExport(c.Query("fmt"))
}
