package agent

// injection_probe (PR #6) — capa determinista ACTIVA pero NO DESTRUCTIVA.
//
// Mismo espíritu que http_probe: al modelo chico se le deja decidir QUÉ url probar,
// y Go hace la prueba y ESCRIBE EL FACT por código. Aquí la prueba es activa (envía
// payloads benignos) pero no destructiva: NO usa consultas apiladas, NO escribe ni
// borra datos. Solo una comilla (para provocar un error de BD) y un marcador de
// reflexión (para XSS). Detecta de forma determinista:
//   - XSS reflejado: el canario con < > " vuelve SIN escapar en el cuerpo.
//   - SQLi basado en errores: una comilla dispara una firma de error de BD que NO
//     estaba en la respuesta base (comparación contra baseline).

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/Autumn-27/artex/internal/httpidentity"
	actool "github.com/Autumn-27/norma/tool"
)

const xssMarker = "artxQA9k73" // marcador único, fácil de buscar en el cuerpo

// payloads benignos: reflejo (XSS) y comilla (SQLi error-based). No destructivos.
var (
	xssPayload = xssMarker + `"'<svg/onload=1>`
	sqlPayload = "'" + xssMarker
)

// reSQLError: firmas de error de BD comunes (indican SQLi basado en errores).
var reSQLError = regexp.MustCompile(`(?i)(you have an error in your sql|sql syntax|mysql_fetch|ORA-\d{5}|postgresql.{0,40}error|sqlstate\[|sqlite3?::|unclosed quotation mark|quoted string not properly terminated|odbc sql|syntax error at or near|warning: pg_|warning: mysqli?_)`)

func (t *ToolSet) injectionProbe() actool.CoreTool {
	return t.writeExpTool("injection_probe",
		"Prueba ACTIVA pero NO destructiva de inyección sobre los parámetros de query de la url: envía canarios benignos y REGISTRA EL FACT por ti. "+
			"Detecta XSS reflejado (el canario vuelve sin escapar) y SQLi basado en errores (una comilla dispara un error de BD, comparado contra una respuesta base). "+
			"NO usa consultas apiladas, NO escribe ni borra nada. Si la url no trae parámetros, prueba uno genérico (?q=). "+
			"intent_id es opcional (por defecto la intención asignada a este worker).",
		obj(map[string]any{
			"url":       str("URL con parámetros de query a probar, p.ej. https://ejemplo.com/buscar?q=hola. Si no trae parámetros se prueba ?q="),
			"intent_id": idp("opcional: id de la intención que produce este fact; por defecto la asignada a este worker"),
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
				intent = t.ownerNode
			}

			q := u.Query()
			var params []string
			for k := range q {
				params = append(params, k)
			}
			if len(params) == 0 {
				q.Set("q", "")
				params = []string{"q"}
			}

			// baseline (sin payload): firmas de error que ya existen sin provocar nada.
			baseErr := false
			{
				bu := *u
				bu.RawQuery = q.Encode()
				if body, _, berr := probeGET(ctx, bu.String()); berr == nil {
					baseErr = reSQLError.Match(body)
				}
			}

			type hit struct{ Param, Kind, Note string }
			var hits []hit
			var tested []string
			for _, p := range params {
				if len(tested) >= 8 { // cota defensiva de parámetros
					break
				}
				tested = append(tested, p)
				orig := q.Get(p)

				// XSS reflejado
				q.Set(p, xssPayload)
				xu := *u
				xu.RawQuery = q.Encode()
				if body, _, xerr := probeGET(ctx, xu.String()); xerr == nil {
					s := string(body)
					if strings.Contains(s, xssMarker) && strings.Contains(s, "<svg/onload=1>") {
						hits = append(hits, hit{p, "XSS reflejado", "el payload vuelve sin escapar"})
					}
				}

				// SQLi basado en errores
				q.Set(p, sqlPayload)
				su := *u
				su.RawQuery = q.Encode()
				if body, _, serr := probeGET(ctx, su.String()); serr == nil {
					if !baseErr && reSQLError.Match(body) {
						hits = append(hits, hit{p, "SQLi (error-based)", "firma de error de BD: " + reSQLError.FindString(string(body))})
					}
				}

				q.Set(p, orig) // restaurar valor original
			}

			var summary string
			var d strings.Builder
			fmt.Fprintf(&d, "URL: %s\nParámetros probados: %s\n", raw, strings.Join(tested, ", "))
			if len(hits) == 0 {
				summary = fmt.Sprintf("%s: sin XSS reflejado ni SQLi por errores en %d parámetro(s)", u.Host, len(tested))
				d.WriteString("Resultado: sin indicios (prueba no destructiva: canario de reflexión + comilla).")
			} else {
				var parts []string
				for _, h := range hits {
					parts = append(parts, fmt.Sprintf("%s en '%s'", h.Kind, h.Param))
				}
				summary = fmt.Sprintf("VULN %s: %s", u.Host, strings.Join(parts, "; "))
				d.WriteString("Indicios encontrados:\n")
				for _, h := range hits {
					fmt.Fprintf(&d, " - %s en parámetro '%s': %s\n", h.Kind, h.Param, h.Note)
				}
				d.WriteString("Nota: verificar manualmente; la prueba fue no destructiva.")
			}

			it := factItem{
				Summary:    summary,
				Detail:     d.String(),
				Evidence:   fmt.Sprintf("injection_probe %s -> %d indicio(s)", raw, len(hits)),
				Confidence: "observed",
			}
			id, werr := t.recordOneFact(it, intent)
			if werr != nil {
				return actool.Errorf(fmt.Sprintf("prueba ok pero no se pudo registrar el fact: %v", werr)), nil
			}
			return actool.Text(fmt.Sprintf("fact recorded: %d\n%s", id, summary)), nil
		})
}

// probeGET hace un GET de solo lectura (reusa probeClient de http_probe) y devuelve
// el cuerpo (tope 1 MiB) y el status.
func probeGET(ctx context.Context, rawURL string) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", rawURL, nil)
	if err != nil {
		return nil, 0, err
	}
	httpidentity.Apply(req)
	resp, err := probeClient.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return body, resp.StatusCode, nil
}
