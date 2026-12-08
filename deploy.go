package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/certimate-go/certimate/pkg/plugin"
)

type certificate struct {
	ID          *int   `json:"id"`
	RefID       string `json:"refid"`
	Description string `json:"descr"`
}

func (*deployer) Process(ctx context.Context, input *plugin.Request, logger *slog.Logger) (*plugin.Result, error) {
	if input == nil || input.Deploy == nil || strings.TrimSpace(input.Deploy.CertificatePEM) == "" || strings.TrimSpace(input.Deploy.PrivateKeyPEM) == "" {
		return nil, errors.New("certificate and private key are required")
	}
	var access struct {
		ServerURL                string `json:"serverUrl"`
		APIKey                   string `json:"apiKey"`
		AllowInsecureConnections bool   `json:"allowInsecureConnections"`
	}
	if err := json.Unmarshal([]byte(input.AccessConfigJSON), &access); err != nil || strings.TrimSpace(access.APIKey) == "" {
		return nil, errors.New("pfREST API key is required")
	}
	server, err := url.Parse(strings.TrimSpace(access.ServerURL))
	if err != nil || server.Scheme != "https" || server.Hostname() == "" || server.User != nil || server.RawQuery != "" || server.Fragment != "" {
		return nil, errors.New("pfSense server URL must be an HTTPS URL")
	}
	options := struct {
		CertificateName string `json:"certificateName"`
		AssignWebGUI    bool   `json:"assignWebGUI"`
		AssignUnbound   bool   `json:"assignUnbound"`
	}{AssignWebGUI: true}
	if input.ExtendedConfigJSON != "" && json.Unmarshal([]byte(input.ExtendedConfigJSON), &options) != nil {
		return nil, errors.New("invalid pfSense deployment options")
	}
	name := strings.TrimSpace(options.CertificateName)
	if name == "" {
		name, err = certificateDNSName(input.Deploy.CertificatePEM)
		if err != nil {
			return nil, err
		}
	}
	if name == "" || strings.ContainsAny(name, "?><&/\\\"'") {
		return nil, errors.New("invalid pfSense certificate description")
	}

	transport := http.DefaultTransport.(*http.Transport).Clone()
	defer transport.CloseIdleConnections()
	if access.AllowInsecureConnections {
		transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}
	client := pfRESTClient{
		server: server.JoinPath("api", "v2"), apiKey: access.APIKey,
		http: &http.Client{Transport: transport, Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	}
	refID, err := client.upsert(ctx, name, input.Deploy)
	if err != nil {
		return nil, err
	}
	if options.AssignUnbound {
		if err := client.assignUnbound(ctx, refID, logger); err != nil {
			return nil, fmt.Errorf("could not assign certificate to pfSense DNS Resolver: %w", err)
		}
	}
	if options.AssignWebGUI {
		address := client.server.JoinPath("system", "webgui", "settings")
		if err := client.request(ctx, http.MethodPatch, address, map[string]string{"sslcertref": refID}, nil); err != nil {
			return nil, fmt.Errorf("could not assign certificate to pfSense WebGUI: %w", err)
		}
	}
	if logger != nil {
		logger.Info("pfSense certificate deployed")
	}
	return &plugin.Result{Deploy: &plugin.DeployResult{}}, nil
}

func certificateDNSName(certificatePEM string) (string, error) {
	block, _ := pem.Decode([]byte(certificatePEM))
	if block == nil || block.Type != "CERTIFICATE" {
		return "", errors.New("invalid leaf certificate")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", errors.New("invalid leaf certificate")
	}
	if len(leaf.DNSNames) > 0 {
		return leaf.DNSNames[0], nil
	}
	return leaf.Subject.CommonName, nil
}

type pfRESTClient struct {
	http   *http.Client
	server *url.URL
	apiKey string
}

func (c pfRESTClient) upsert(ctx context.Context, name string, payload *plugin.DeployPayload) (string, error) {
	var matches []certificate
	address := c.server.JoinPath("system", "certificates")
	address.RawQuery = url.Values{"descr": {name}, "limit": {"0"}}.Encode()
	if err := c.request(ctx, http.MethodGet, address, nil, &matches); err != nil {
		return "", fmt.Errorf("could not list pfSense certificates: %w", err)
	}

	var existing *certificate
	for i := range matches {
		if matches[i].Description != name {
			continue
		}
		if existing != nil {
			return "", errors.New("multiple pfSense certificates have the configured description")
		}
		existing = &matches[i]
	}

	address = c.server.JoinPath("system", "certificate")
	material := map[string]any{"crt": payload.CertificatePEM, "prv": payload.PrivateKeyPEM}
	if existing != nil {
		if existing.ID == nil || existing.RefID == "" {
			return "", errors.New("pfREST did not identify the existing certificate")
		}
		material["id"] = *existing.ID
		if err := c.request(ctx, http.MethodPatch, address, material, nil); err != nil {
			return "", fmt.Errorf("could not update pfSense certificate: %w", err)
		}
		return existing.RefID, nil
	}

	material["descr"] = name
	material["type"] = "server"
	var created certificate
	if err := c.request(ctx, http.MethodPost, address, material, &created); err != nil {
		return "", fmt.Errorf("could not create pfSense certificate: %w", err)
	}
	if created.RefID == "" {
		return "", errors.New("pfREST did not return the created certificate reference")
	}
	return created.RefID, nil
}

func (c pfRESTClient) assignUnbound(ctx context.Context, refID string, logger *slog.Logger) error {
	address := c.server.JoinPath("services", "dns_resolver", "settings")
	var settings struct {
		EnableTLS bool `json:"enablessl"`
	}
	if err := c.request(ctx, http.MethodGet, address, nil, &settings); err != nil {
		return err
	}
	if !settings.EnableTLS {
		if logger != nil {
			logger.Info("pfSense DNS Resolver TLS is disabled")
		}
		return nil
	}
	if err := c.request(ctx, http.MethodPatch, address, map[string]string{"sslcertref": refID}, nil); err != nil {
		return err
	}
	return c.request(ctx, http.MethodPost, c.server.JoinPath("services", "dns_resolver", "apply"), map[string]string{}, nil)
}

func (c pfRESTClient) request(ctx context.Context, method string, address *url.URL, body, result any) error {
	var payload io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return errors.New("could not encode pfREST request")
		}
		payload = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, address.String(), payload)
	if err != nil {
		return errors.New("could not construct pfREST request")
	}
	req.Header.Set("X-API-Key", c.apiKey)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	res, err := c.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errors.New("pfREST request failed")
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return fmt.Errorf("pfREST returned HTTP %d", res.StatusCode)
	}
	if res.StatusCode == http.StatusNoContent && result == nil {
		return nil
	}
	envelope := struct {
		Code int             `json:"code"`
		Data json.RawMessage `json:"data"`
	}{}
	if err := json.NewDecoder(io.LimitReader(res.Body, 10<<20)).Decode(&envelope); err != nil {
		return errors.New("invalid pfREST response")
	}
	if envelope.Code < 200 || envelope.Code >= 300 {
		return errors.New("pfREST did not confirm the operation")
	}
	if result != nil && (len(envelope.Data) == 0 || string(envelope.Data) == "null" || json.Unmarshal(envelope.Data, result) != nil) {
		return errors.New("invalid pfREST response data")
	}
	return nil
}
