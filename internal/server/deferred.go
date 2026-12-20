package server

import "net/http"

// loadID is the id of the placeholder that loads a deferred page. htmx sends
// it in the HX-Trigger header of that request.
const loadID = "page-load"

// deferred answers a click on a link (an htmx-boosted GET) at once with
// grey placeholders, without asking headscale. The placeholders then load
// the page from h and swap in its <main>. Each headscale request costs tens
// of milliseconds or more (the API key check), so the page would otherwise
// stand still after the click. Other requests (the first page load, a
// reload, the browser's history) go to h directly.
func (s *Server) deferred(nav, title string, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Header.Get("HX-Trigger") == loadID:
			h(&loadWriter{ResponseWriter: w}, r)
		case r.Header.Get("HX-Boosted") == "true" && s.client() != nil:
			s.renderPage(w, r, http.StatusOK, "loading", pageData{
				Title: title,
				Nav:   nav,
				Live:  true,
				Load:  r.URL.RequestURI(),
			})
		default:
			h(w, r)
		}
	}
}

// loadWriter answers the placeholders' request in a way htmx swaps: a
// redirect becomes HX-Redirect (a full page load of its target), and an
// error page is sent as 200, since htmx does not swap error responses.
type loadWriter struct {
	http.ResponseWriter
	wrote bool
}

func (w *loadWriter) WriteHeader(code int) {
	if w.wrote {
		return
	}
	w.wrote = true
	if code >= 300 && code < 400 {
		if loc := w.Header().Get("Location"); loc != "" {
			w.Header().Del("Location")
			w.Header().Set("HX-Redirect", loc)
		}
	}
	w.ResponseWriter.WriteHeader(http.StatusOK)
}

func (w *loadWriter) Write(b []byte) (int, error) {
	if !w.wrote {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(b)
}
