package main

import (
	"bytes"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestAccessLog_OmitsQueryString(t *testing.T) {
	var buf bytes.Buffer
	prev := gin.DefaultWriter
	gin.DefaultWriter = &buf
	t.Cleanup(func() { gin.DefaultWriter = prev })

	router := newRouter()
	for _, target := range []string{
		"/version?token=CANARYTOKEN",
		"/getprofile?name=profiles/none.ini&token=CANARYTOKEN",
	} {
		router.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", target, nil))
	}

	out := buf.String()
	for _, path := range []string{"/version", "/getprofile"} {
		if !strings.Contains(out, path) {
			t.Fatalf("access log lost request path %s:\n%s", path, out)
		}
	}
	if strings.Contains(out, "CANARYTOKEN") {
		t.Fatalf("access log leaked the query token:\n%s", out)
	}
}
