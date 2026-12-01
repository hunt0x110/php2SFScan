// Command labserver starts one synthetic lab fixture so the scanner can be
// exercised safely. Every fixture is a loopback HTTP server that imitates a
// specific PHP or WordPress condition. Nothing here is a real vulnerable host:
// the responses are synthetic and no public target is contacted.
//
//	go run ./cmd/labserver --scenario wordpress_vulnerable
//
// The command prints the loopback URL to scan, for example:
//
//	php2SFScan http://127.0.0.1:43217/ --authorized --allow-private
package main

import (
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
)

const syntheticBanner = "SYNTHETIC LAB FIXTURE - not a real vulnerability"

var scenarios = []string{
	"clean",
	"php_vulnerable",
	"php_patched",
	"wordpress_vulnerable",
	"wordpress_patched",
}

func escapeHTML(value string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;").Replace(value)
}

func wordpressHome(version string) string {
	return `<!doctype html><html><head><meta name="generator" content="WordPress ` + version +
		`"></head><body><a href="/wp-content/">wp-content</a>` +
		`<script src="/wp-includes/js/jquery.js?ver=3.7.1"></script></body></html>`
}

func handler(scenario string) http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("/wp-login.php", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.Method != http.MethodPost {
			fmt.Fprint(w, `<!doctype html><html><body><form id="loginform"><input name="log"></form></body></html>`)
			return
		}
		if err := r.ParseForm(); err != nil {
			fmt.Fprint(w, "bad request")
			return
		}
		username := r.FormValue("log")
		if scenario == "wordpress_vulnerable" &&
			strings.Contains(username, "area") && strings.Contains(username, "ajaxurl") {
			fmt.Fprint(w, `<html><body><div id="login_error">Error: <area id="ajaxurl" href="/?rest_route=/" /></div></body></html>`)
			return
		}
		fmt.Fprintf(w, `<html><body><div id="login_error">Error: unknown username %s</div></body></html>`,
			escapeHTML(username))
	})

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" && r.URL.Path != "/index.php" {
			http.NotFound(w, r)
			return
		}
		switch scenario {
		case "php_vulnerable":
			w.Header().Set("X-Powered-By", "PHP/8.3.14")
			w.Header().Set("Server", "Apache/2.4.58 (Debian) mod_php")
			w.Header().Set("Content-Type", "text/html")
			if r.Method == http.MethodPost && r.ContentLength >= 100_000 {
				// The Python fixture returns HTTP 200 with the memory-exhaustion text;
				// a bare 500 is not a CVE-specific signature.
				fmt.Fprint(w, "Allowed memory size of 134217728 bytes exhausted (tried to allocate 20480 bytes) in Unknown on line 0")
				return
			}
			fmt.Fprint(w, "<html><body>index.php</body></html>")
		case "php_patched":
			w.Header().Set("X-Powered-By", "PHP/8.4.27")
			w.Header().Set("Server", "Apache/2.4.58 (Debian) mod_php")
			w.Header().Set("Content-Type", "text/html")
			if r.Method == http.MethodPost {
				fmt.Fprint(w, "<html><body>index.php submitted</body></html>")
				return
			}
			fmt.Fprint(w, "<html><body>index.php</body></html>")
		case "wordpress_vulnerable":
			w.Header().Set("X-Powered-By", "PHP/8.4.27")
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, wordpressHome("6.9.4"))
		case "wordpress_patched":
			w.Header().Set("X-Powered-By", "PHP/8.4.27")
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, wordpressHome("7.0.3"))
		default:
			w.Header().Set("Content-Type", "text/plain")
			fmt.Fprint(w, "ok")
		}
	})

	return mux
}

func main() {
	scenario := flag.String("scenario", "clean", "fixture scenario: "+strings.Join(scenarios, ", "))
	addr := flag.String("addr", "127.0.0.1:0", "listen address (loopback only)")
	list := flag.Bool("list", false, "list fixture scenarios and exit")
	flag.Parse()

	if *list {
		for _, name := range scenarios {
			fmt.Println(name)
		}
		return
	}

	known := false
	for _, name := range scenarios {
		if name == *scenario {
			known = true
		}
	}
	if !known {
		fmt.Fprintf(os.Stderr, "unknown scenario %q; use --list\n", *scenario)
		os.Exit(2)
	}
	host, _, err := net.SplitHostPort(*addr)
	if err != nil || (host != "127.0.0.1" && host != "localhost") {
		fmt.Fprintf(os.Stderr, "refusing to listen on %q: loopback only\n", *addr)
		os.Exit(2)
	}

	listener, err := net.Listen("tcp", *addr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "listen failed: %v\n", err)
		os.Exit(2)
	}

	server := &http.Server{Handler: handler(*scenario)}
	go func() {
		signals := make(chan os.Signal, 1)
		signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
		<-signals
		fmt.Println("\nstopped")
		_ = server.Close()
	}()

	fmt.Printf("scenario: %s\n", *scenario)
	fmt.Printf("target:   http://%s/\n", listener.Addr().String())
	fmt.Printf("%s\n", syntheticBanner)
	fmt.Println("press Ctrl-C to stop")

	if err := server.Serve(listener); err != nil && err != http.ErrServerClosed {
		fmt.Fprintf(os.Stderr, "serve failed: %v\n", err)
		os.Exit(1)
	}
}
