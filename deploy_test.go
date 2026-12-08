package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/certimate-go/certimate/pkg/plugin"
)

func TestRetryPfRESTAssignmentAfterCertificateCreation(t *testing.T) {
	var calls []string
	created := false
	failedAssignment := false
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-Key") != "test-token" {
			t.Error("pfREST API key missing")
		}
		if !strings.HasPrefix(r.URL.Path, "/api/v2/") {
			t.Errorf("unexpected API path: %s", r.URL.Path)
		}
		command := r.Method + " " + strings.TrimPrefix(r.URL.Path, "/api/v2")
		calls = append(calls, command)
		w.Header().Set("Content-Type", "application/json")
		reply := func(s string) { fmt.Fprintf(w, `{"code":200,"status":"ok","data":%s}`, s) }
		body := func() map[string]any {
			var data map[string]any
			if err := json.NewDecoder(r.Body).Decode(&data); err != nil {
				t.Error(err)
			}
			return data
		}
		switch command {
		case "GET /system/certificates":
			if r.URL.Query().Get("descr") != "Target cert" {
				t.Error("certificate filter is missing")
			}
			if created {
				reply(`[{"id":7,"refid":"other","descr":"Target cert backup"},{"id":0,"refid":"target-ref","descr":"Target cert"}]`)
			} else {
				reply(`[{"id":7,"refid":"other","descr":"Target cert backup"}]`)
			}
		case "POST /system/certificate":
			data := body()
			if created || data["crt"] != "full-chain" || data["prv"] != "private-key" || data["descr"] != "Target cert" || data["type"] != "server" {
				t.Error("invalid certificate creation")
			}
			created = true
			reply(`{"id":0,"refid":"target-ref"}`)
		case "PATCH /system/certificate":
			data := body()
			if data["id"] != float64(0) || data["crt"] != "full-chain" || data["prv"] != "private-key" {
				t.Error("selected the wrong certificate for replacement")
			}
			reply(`{"id":0,"refid":"target-ref"}`)
		case "GET /services/dns_resolver/settings":
			reply(`{"enablessl":true}`)
		case "PATCH /services/dns_resolver/settings":
			if body()["sslcertref"] != "target-ref" {
				t.Error("Unbound received the wrong certificate")
			}
			reply(`{}`)
		case "POST /services/dns_resolver/apply":
			if !failedAssignment {
				failedAssignment = true
				http.Error(w, "private-key", http.StatusServiceUnavailable)
				return
			}
			reply(`{}`)
		case "PATCH /system/webgui/settings":
			if body()["sslcertref"] != "target-ref" {
				t.Error("WebGUI received the wrong certificate")
			}
			reply(`{}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	request := &plugin.Request{
		AccessConfigJSON:   fmt.Sprintf(`{"serverUrl":%q,"apiKey":"test-token","allowInsecureConnections":true}`, server.URL),
		ExtendedConfigJSON: `{"certificateName":"Target cert","assignUnbound":true}`,
		Deploy:             &plugin.DeployPayload{CertificatePEM: "full-chain", PrivateKeyPEM: "private-key"},
	}
	result, err := (&deployer{}).Process(t.Context(), request, nil)
	if result != nil || err == nil || strings.Contains(err.Error(), "private-key") {
		t.Fatalf("expected sanitized failure: %v", err)
	}
	result, err = (&deployer{}).Process(t.Context(), request, nil)
	if err != nil || result == nil || result.Deploy == nil {
		t.Fatalf("retry failed: %v", err)
	}
	want := []string{
		"GET /system/certificates", "POST /system/certificate", "GET /services/dns_resolver/settings", "PATCH /services/dns_resolver/settings", "POST /services/dns_resolver/apply",
		"GET /system/certificates", "PATCH /system/certificate", "GET /services/dns_resolver/settings", "PATCH /services/dns_resolver/settings", "POST /services/dns_resolver/apply", "PATCH /system/webgui/settings",
	}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("calls = %v", calls)
	}
}
