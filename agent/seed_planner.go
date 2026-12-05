package agent

// Deterministic recon seeder (PR #4).
//
// Problema de raíz: el modelo pequeño (planner) a veces NO logra emitir el primer
// add_intent estructurado, así que el worker se queda sin direcciones y el task se
// estanca en 0 intents (visto en Task #6). Mismo patrón que http_probe: lo que una
// regla puede hacer, se le quita al modelo. Aquí sembramos por código las
// direcciones de recon base (un GET por superficie común) sobre cada host autorizado
// del objetivo, de modo que el worker (http_probe) siempre tenga qué ejecutar aunque
// el modelo falle. El planner-modelo sigue añadiendo profundidad encima; el dedup por
// URL de addOneIntent impide que duplique lo ya sembrado.

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// seedReconPaths son superficies de SOLO LECTURA sembradas en cada host autorizado.
// Quedan sobre el MISMO host del objetivo (dentro del alcance autorizado: el
// principio de mínimo alcance es sobre hosts/dominios, no sobre rutas del mismo
// host). Es el único punto a tunear para ampliar/reducir cobertura base.
var seedReconPaths = []string{
	// Superficie visible
	"/", "/login", "/api/health",
	// Descubrimiento / exposición (si responden 200 => hallazgo real). Todo GET de solo lectura.
	"/robots.txt", "/sitemap.xml", "/openapi.json", "/swagger.json",
	"/.env", "/.git/HEAD",
}

// urlRe extrae URLs http(s) del texto libre del objetivo/descripción.
var urlRe = regexp.MustCompile(`https?://[^\s"'()<>]+`)

// SeedReconIntents crea, por código y sin LLM, los intents de recon base por cada
// host http(s) hallado en el objetivo/descripción del task. Devuelve cuántos creó.
// Depende del dedup por URL de addOneIntent para que el planner-modelo no duplique
// luego una dirección ya sembrada. Si no hay URLs (p. ej. task no-web), no siembra.
func SeedReconIntents(ts *db.ExplorationStore, as *db.AssetStore, taskID int64, goalText, desc string) int {
	if ts == nil {
		return 0
	}
	origins := distinctOrigins(goalText + "\n" + desc)
	if len(origins) == 0 {
		return 0
	}
	t := &ToolSet{as: as, ts: ts, taskID: taskID, worker: "planner"}
	created := 0
	for _, origin := range origins {
		for _, p := range seedReconPaths {
			u := origin + p
			priority := 5
			if p == "/" {
				priority = 6 // la raíz primero
			}
			summary := fmt.Sprintf("GET %s - identify web server, technology stack and security headers", u)
			if _, err := t.addOneIntent(intentItem{Summary: summary, Priority: priority}); err == nil {
				created++
			}
		}
	}
	return created
}

// distinctOrigins extrae orígenes scheme://host (sin ruta) del texto, sin repetir y
// conservando el orden de aparición. Solo http/https; conserva el puerto si lo hay.
func distinctOrigins(text string) []string {
	seen := map[string]bool{}
	var out []string
	for _, m := range urlRe.FindAllString(text, -1) {
		u, err := url.Parse(strings.TrimRight(m, "/.,);"))
		if err != nil || u.Host == "" {
			continue
		}
		origin := u.Scheme + "://" + u.Host
		if !seen[origin] {
			seen[origin] = true
			out = append(out, origin)
		}
	}
	return out
}
