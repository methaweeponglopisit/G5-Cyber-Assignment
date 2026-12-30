// Command server runs the whole project: the landing page plus every stage module.
//
// Secrets come from environment variables. Put them in a .env file in the project root
// (see .env.example). The file is git-ignored and never committed.
package main

import (
	"embed"
	"io/fs"
	"log"
	"net/http"
	"os"

	"impostor/internal/envfile"
	"impostor/internal/stage"
	"impostor/stage2"
)

//go:embed web
var landingFS embed.FS

func main() {
	if err := envfile.Load(".env"); err != nil && !os.IsNotExist(err) {
		log.Fatalf("อ่าน .env ไม่ได้: %v", err)
	}

	cfg2, err := stage2.LoadConfig()
	if err != nil {
		log.Fatalf("%v (ดูตัวอย่างได้ใน .env.example)", err)
	}

	mux := http.NewServeMux()

	modules := []stage.Module{
		stage2.New(cfg2),
		// stage1.New(...), stage3.New(...) go here when those modules exist.
	}
	for _, m := range modules {
		m.Register(mux)
		prefix := "/" + m.Name()
		mux.Handle(prefix+"/", http.StripPrefix(prefix, http.FileServer(http.FS(m.Assets()))))
	}

	landing, err := fs.Sub(landingFS, "web")
	if err != nil {
		log.Fatal(err)
	}
	mux.Handle("/", http.FileServer(http.FS(landing)))

	addr := ":8083"
	if p := os.Getenv("PORT"); p != "" {
		addr = ":" + p
	}
	log.Printf("The Impostor listening on %s", addr)
	log.Fatal(http.ListenAndServe(addr, mux))
}
