package main

import (
	routes "github.com/Xiaoyunnn/golang-jwt/routes"
	"github.com/gin-gonic/gin"
	"github.com/joho/godotenv"
	"log"
	"os"
)

func main() {
	err := godotenv.Load(".env")
	if err != nil {
		log.Fatal("Error loading .env file")
	}
	port := os.Getenv("PORT")
	if port == "" {
		port = "8000"
	}

	router := gin.New()
	router.Use(gin.Logger())
	routes.AuthRoutes(router)
	routes.UserRoutes(router)

	// c *gin.Context gives you access to the request, query params, body, and response writer.
	// gin.H{} is an empty JSON object (Gin shorthand for a map[string]interface{}).
	// map[string]interface{} is a map with key = string and value can be any type, e.g.
	// data := map[string]interface{}{
	//    "name": "Alice",
	//    "age":  30,
	//    "active": true,
	//    "skills": []string{"Go", "Python"},
	//}
	router.GET("/api-1", func(c *gin.Context) {
		c.JSON(200, gin.H{
			"success": "Access granted for api-1",
		})
	})

	router.GET("/api-2", func(c *gin.Context) {
		c.JSON(200, gin.H{
			"success": "Access granted for api-2",
		})
	})

	router.Run(":" + port)
}
