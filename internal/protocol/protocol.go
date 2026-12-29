// Package protocol beschreibt die Nachrichten zwischen Panel und Agent.
// Pro Verbindung wird genau eine JSON-Anfrage gesendet und eine JSON-Antwort gelesen.
package protocol

import (
	"encoding/json"
	"fmt"
	"io"
)

// MaxMessageSize begrenzt Anfragen, damit der Agent nicht mit Daten geflutet werden kann.
const MaxMessageSize = 64 * 1024

// Request ist eine Aktion, die der Agent ausführen soll.
type Request struct {
	Action string            `json:"action"`
	Params map[string]string `json:"params,omitempty"`
}

// Response ist die Antwort des Agenten.
type Response struct {
	OK     bool              `json:"ok"`
	Result map[string]string `json:"result,omitempty"`
	Error  string            `json:"error,omitempty"`
}

// Write kodiert v als eine JSON-Zeile.
func Write(w io.Writer, v any) error {
	return json.NewEncoder(w).Encode(v)
}

// Read liest eine JSON-Nachricht mit Größenbegrenzung und lehnt unbekannte Felder ab.
func Read(r io.Reader, v any) error {
	dec := json.NewDecoder(io.LimitReader(r, MaxMessageSize))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("ungültige Nachricht: %w", err)
	}
	return nil
}
