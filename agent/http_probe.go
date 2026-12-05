package agent

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/Autumn-27/artex/internal/httpidentity"
	actool "github.com/Autumn-27/norma/tool"
)

// http_probe is the DETERMINISTIC recon bridge (owner's "quitarle al modelo lo que
// una regla puede hacer"). A small/local model reliably reasons about WHAT to fetch
// but often fails to EMIT the structured record_fact call. This tool shrinks the
// model's job to a single trivial call —http_probe(url)— and lets Go do the part
// the model keeps dropping: fetch, fingerprint, and WRITE THE FACT by code.
//
// It performs ONE read-only GET, parses status line + server/stack + security
// headers + <title> deterministically, and persists a record_fact node chained to
// the worker's claimed intent (t.ownerNode) — no record_fact emission required from
// the model. Returns the fact id so the loop closes even on a weak model.

var reProbeTitle = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

// probeClient is a direct, InsecureSkipVerify HTTP client (pentest probe; targets
// are often self-signed / behind a MITM proxy). Redirects are not followed so the
// fact reflects exactly what the given URL returned.
var probeClient = &http.Client{
	Transport: &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: 15 * time.Second,
	},
	Timeout:       20 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// securityHeaders are the response headers we report present/absent in the fact.
var securityHeaders = []string{
	"Content-Security-Policy",
	"Strict-Transport-Security",
	"X-Frame-Options",
	"X-Content-Type-Options",
	"Referrer-Policy",
	"Permissions-Policy",
}

// corsTestOrigin is a clearly-fake origin sent as the request's Origin header so a
// reflected Access-Control-Allow-Origin (CORS misconfig) is detectable deterministically.
// Read-only: it only sets a header on the same GET; it sends no payload.
const corsTestOrigin = "https://cors-probe.invalid"

func (t *ToolSet) httpProbe() actool.CoreTool {
	return t.writeExpTool("http_probe",
		"Reconocimiento HTTP de SOLO LECTURA: hace UN GET a la url y REGISTRA EL FACT por ti (servidor web, stack/fingerprint, cabeceras de seguridad, título, código de estado). "+
			"Úsalo en vez de curl para identificar un sitio: tú solo decides la url; la herramienta escribe el record_fact conectado a tu intención automáticamente. No sigue redirecciones, no envía payloads. "+
			"intent_id es opcional (por defecto usa la intención que tienes asignada).",
		obj(map[string]any{
			"url":       str("URL completa a sondear con un único GET de solo lectura, p.ej. https://ejemplo.com/"),
			"intent_id": idp("opcional: id de la intención que produce este fact; por defecto la intención asignada a este worker"),
		}, "url"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				URL      string          `json:"url"`
				IntentID json.RawMessage `json:"intent_id"`
			}
			_ = json.Unmarshal(in, &a)
			raw := strings.TrimSpace(a.URL)
			if raw == "" {
				return actool.Errorf("url no puede estar vacía"), nil
			}
			u, err := url.Parse(raw)
			if err != nil || u.Host == "" {
				return actool.Errorf(fmt.Sprintf("url inválida: %s", raw)), nil
			}

			intent := pid(a.IntentID)
			if intent <= 0 {
				intent = t.ownerNode // la intención que este worker reclamó
			}

			req, err := http.NewRequestWithContext(ctx, "GET", raw, nil)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("no se pudo construir la petición: %v", err)), nil
			}
			httpidentity.Apply(req)
			req.Header.Set("Origin", corsTestOrigin) // sonda CORS de solo lectura (ver corsTestOrigin)

			resp, err := probeClient.Do(req)
			if err != nil {
				// resultado NEGATIVO también es un fact válido (red/bloqueo).
				it := factItem{
					Summary:    fmt.Sprintf("%s no respondió al GET (%v)", u.Host, err),
					Detail:     fmt.Sprintf("GET %s falló: %v", raw, err),
					Evidence:   fmt.Sprintf("GET %s -> error: %v", raw, err),
					Confidence: "observed",
				}
				id, werr := t.recordOneFact(it, intent)
				if werr != nil {
					return actool.Errorf(fmt.Sprintf("probe falló y no se pudo registrar el fact: %v", werr)), nil
				}
				return actool.Text(fmt.Sprintf("fact recorded: %d (negativo: sin respuesta)", id)), nil
			}
			defer resp.Body.Close()
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20)) // tope 1 MiB

			server := resp.Header.Get("Server")
			poweredBy := resp.Header.Get("X-Powered-By")
			title := extractProbeTitle(body)
			stack := detectStack(resp.Header, body)

			var present, absent []string
			for _, h := range securityHeaders {
				if resp.Header.Get(h) != "" {
					present = append(present, h)
				} else {
					absent = append(absent, h)
				}
			}

			// summary: una frase. detail: todo lo observado. evidence: una línea.
			stackPart := stack
			if stackPart == "" {
				if server != "" {
					stackPart = server
				} else {
					stackPart = "stack no identificado"
				}
			}
			summary := fmt.Sprintf("%s: %s; GET / -> HTTP %d%s",
				u.Host, stackPart, resp.StatusCode, titleSuffix(title))

			var d strings.Builder
			fmt.Fprintf(&d, "URL: %s\nHTTP: %d\n", raw, resp.StatusCode)
			if server != "" {
				fmt.Fprintf(&d, "Server: %s\n", server)
			}
			if poweredBy != "" {
				fmt.Fprintf(&d, "X-Powered-By: %s\n", poweredBy)
			}
			if stack != "" {
				fmt.Fprintf(&d, "Stack/fingerprint: %s\n", stack)
			}
			if title != "" {
				fmt.Fprintf(&d, "Title: %s\n", title)
			}
			fmt.Fprintf(&d, "Body length: %d bytes\n", len(body))
			fmt.Fprintf(&d, "Security headers presentes: %s\n", joinOrNone(present))
			fmt.Fprintf(&d, "Security headers ausentes: %s\n", joinOrNone(absent))
			fmt.Fprintf(&d, "%s\n", analyzeCookies(resp))
			fmt.Fprintf(&d, "%s", analyzeCORS(resp))

			evidence := fmt.Sprintf("GET %s -> HTTP %d", raw, resp.StatusCode)
			if server != "" {
				evidence += "; Server: " + server
			}
			if poweredBy != "" {
				evidence += "; X-Powered-By: " + poweredBy
			}

			it := factItem{
				Summary:    summary,
				Detail:     d.String(),
				Evidence:   evidence,
				Confidence: "observed",
			}
			id, werr := t.recordOneFact(it, intent)
			if werr != nil {
				return actool.Errorf(fmt.Sprintf("probe ok pero no se pudo registrar el fact: %v", werr)), nil
			}

			// Descubrimiento de superficie (caja negra): si es una página HTML, extraer
			// del cuerpo los endpoints con parámetros del MISMO host y sembrar intents de
			// inyección sobre ellos (dedup por URL evita repetir). Cierra el lazo
			// recon -> inyección sin que nadie nos dé los endpoints a mano.
			seeded := 0
			if resp.StatusCode == 200 && strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "html") {
				for _, ep := range extractParamEndpoints(body, u) {
					if _, e := t.addOneIntent(intentItem{
						Summary:  "injection_probe en " + ep + " - probar XSS reflejado y SQLi en sus parámetros",
						Priority: 6,
					}); e == nil {
						seeded++
					}
				}
			}
			out := fmt.Sprintf("fact recorded: %d\n%s", id, summary)
			if seeded > 0 {
				out += fmt.Sprintf("\n%d endpoint(s) con parámetros descubiertos -> intents de inyección sembrados", seeded)
			}
			return actool.Text(out), nil
		})
}

// reParamURL saca URLs con query de atributos href/src/action; reAbsParamURL saca
// URLs absolutas con query embebidas en el HTML/JS.
var reParamURL = regexp.MustCompile(`(?:href|src|action)\s*=\s*["']([^"']+\?[^"']+)["']`)
var reAbsParamURL = regexp.MustCompile(`https?://[^\s"'<>]+\?[^\s"'<>]+`)

// extractParamEndpoints saca del cuerpo HTML endpoints del MISMO host que llevan
// query params (candidatos a inyección), resolviendo relativas contra base, sin
// repetir y con tope. Determinista y de solo lectura (no hace peticiones).
func extractParamEndpoints(body []byte, base *url.URL) []string {
	s := string(body)
	seen := map[string]bool{}
	var out []string
	add := func(raw string) {
		if len(out) >= 8 || strings.TrimSpace(raw) == "" {
			return
		}
		ref, err := url.Parse(strings.TrimSpace(html.UnescapeString(raw)))
		if err != nil {
			return
		}
		abs := base.ResolveReference(ref)
		if abs.Host != base.Host || abs.RawQuery == "" {
			return
		}
		if abs.Scheme != "http" && abs.Scheme != "https" {
			return
		}
		key := abs.Scheme + "://" + abs.Host + abs.Path + "?" + abs.RawQuery
		if !seen[key] {
			seen[key] = true
			out = append(out, abs.String())
		}
	}
	for _, m := range reParamURL.FindAllStringSubmatch(s, -1) {
		add(m[1])
	}
	for _, m := range reAbsParamURL.FindAllString(s, -1) {
		add(m)
	}
	return out
}

func extractProbeTitle(body []byte) string {
	m := reProbeTitle.FindSubmatch(body)
	if m == nil {
		return ""
	}
	return strings.TrimSpace(html.UnescapeString(string(m[1])))
}

func titleSuffix(title string) string {
	if title == "" {
		return ""
	}
	return "; title=" + title
}

func joinOrNone(s []string) string {
	if len(s) == 0 {
		return "(ninguna)"
	}
	return strings.Join(s, ", ")
}

// analyzeCookies revisa, de forma determinista, los flags de endurecimiento de cada
// cookie Set-Cookie de la respuesta (Secure, HttpOnly, SameSite). Solo lectura.
func analyzeCookies(resp *http.Response) string {
	cs := resp.Cookies()
	if len(cs) == 0 {
		return "Cookies: (ninguna)"
	}
	var issues []string
	for _, c := range cs {
		var miss []string
		if !c.Secure {
			miss = append(miss, "Secure")
		}
		if !c.HttpOnly {
			miss = append(miss, "HttpOnly")
		}
		// SameSiteDefaultMode = atributo ausente; NoneMode = cross-site permitido.
		if c.SameSite == http.SameSiteDefaultMode || c.SameSite == http.SameSiteNoneMode {
			miss = append(miss, "SameSite")
		}
		if len(miss) > 0 {
			issues = append(issues, fmt.Sprintf("%s sin %s", c.Name, strings.Join(miss, "/")))
		}
	}
	if len(issues) == 0 {
		return fmt.Sprintf("Cookies: %d, todas con Secure/HttpOnly/SameSite", len(cs))
	}
	return "Cookies con flags débiles: " + strings.Join(issues, "; ")
}

// analyzeCORS evalúa Access-Control-Allow-Origin frente al Origin falso enviado
// (corsTestOrigin): comodín, reflejo de origen arbitrario y la combinación con
// Allow-Credentials son misconfiguraciones. Solo lectura.
func analyzeCORS(resp *http.Response) string {
	acao := resp.Header.Get("Access-Control-Allow-Origin")
	if acao == "" {
		return "CORS: sin Access-Control-Allow-Origin"
	}
	creds := strings.EqualFold(resp.Header.Get("Access-Control-Allow-Credentials"), "true")
	switch {
	case acao == "*" && creds:
		return "CORS: RIESGO — ACAO '*' con Allow-Credentials true (inválido/inseguro)"
	case acao == "*":
		return "CORS: ACAO '*' (permisivo; revisar si expone datos sensibles)"
	case acao == corsTestOrigin && creds:
		return "CORS: RIESGO — refleja Origin arbitrario con Allow-Credentials true"
	case acao == corsTestOrigin:
		return "CORS: refleja Origin arbitrario (revisar whitelist de orígenes)"
	default:
		return "CORS: ACAO = " + acao
	}
}

// detectStack hace un fingerprint determinista mínimo a partir de cabeceras y cuerpo.
func detectStack(h http.Header, body []byte) string {
	var hits []string
	add := func(s string) {
		for _, x := range hits {
			if x == s {
				return
			}
		}
		hits = append(hits, s)
	}
	xpb := strings.ToLower(h.Get("X-Powered-By"))
	server := strings.ToLower(h.Get("Server"))
	bodyStr := strings.ToLower(string(body))

	switch {
	case strings.Contains(xpb, "next") || h.Get("X-Nextjs-Cache") != "" || h.Get("X-Nextjs-Prerender") != "" || strings.Contains(bodyStr, "__next_data__") || strings.Contains(bodyStr, "/_next/"):
		add("Next.js")
	}
	if strings.Contains(xpb, "express") {
		add("Express")
	}
	if strings.Contains(xpb, "php") || strings.Contains(h.Get("Set-Cookie"), "PHPSESSID") {
		add("PHP")
	}
	if strings.Contains(bodyStr, "wp-content") || strings.Contains(bodyStr, "wp-includes") {
		add("WordPress")
	}
	if strings.Contains(server, "nginx") {
		add("nginx")
	}
	if strings.Contains(server, "apache") {
		add("Apache")
	}
	if strings.Contains(server, "cloudflare") || h.Get("CF-Ray") != "" {
		add("Cloudflare (edge)")
	}
	if strings.Contains(bodyStr, "data-reactroot") || strings.Contains(bodyStr, "react") {
		add("React")
	}
	return strings.Join(hits, " / ")
}
