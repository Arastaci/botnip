// Command shop is a small JSON API to try botnip on. It has no planted weakness.
package main

import (
	"encoding/json"
	"flag"
	"io"
	"log"
	"net/http"
	"strconv"
)

type product struct {
	ID    int     `json:"id"`
	Name  string  `json:"name"`
	Price float64 `json:"price"`
	Stock int     `json:"stock"`
}

var products = []product{
	{1, "Enamel mug", 12.5, 48}, {2, "Wool blanket", 79, 12}, {3, "Desk lamp", 44.9, 7},
	{4, "Notebook, dotted", 8.2, 230}, {5, "Cast iron pan", 39, 19}, {6, "Linen apron", 27.5, 33},
}

const page = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Shop</title><script defer src="/app.js"></script></head>
<body><div id="root"></div></body></html>
`

func main() {
	listen := flag.String("listen", "127.0.0.1:8080", "`address` to serve on")
	spa := flag.Bool("spa", false, "answer unknown paths with a page, like a single-page app")
	flag.Parse()

	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		if *spa {
			sendPage(w)
			return
		}
		send(w, http.StatusOK, map[string]string{"name": "shop", "products": "/api/products"})
	})
	mux.HandleFunc("GET /api/products", func(w http.ResponseWriter, r *http.Request) {
		send(w, http.StatusOK, products)
	})
	mux.HandleFunc("GET /api/products/{id}", func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.Atoi(r.PathValue("id"))
		if err != nil || id < 1 || id > len(products) {
			send(w, http.StatusNotFound, map[string]string{"error": "Not Found"})
			return
		}
		send(w, http.StatusOK, products[id-1])
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if *spa && r.Method == http.MethodGet {
			sendPage(w)
			return
		}
		send(w, http.StatusNotFound, map[string]string{"error": "Not Found"})
	})
	log.Printf("shop on http://%s", *listen)
	log.Fatal(http.ListenAndServe(*listen, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Powered-By", "Express")
		mux.ServeHTTP(w, r)
	})))
}

func send(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func sendPage(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	io.WriteString(w, page)
}
