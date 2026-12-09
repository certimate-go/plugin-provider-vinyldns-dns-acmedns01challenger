package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"time"

	"github.com/certimate-go/certimate/pkg/core"
	upstream "github.com/go-acme/lego/v5/providers/dns/vinyldns"
)

const (
	providerType = "vinyldns-dns"
	accessType   = "vinyldns-dns"
)

type accessConfig struct {
	AccessKey setting `json:"accessKey"`
	SecretKey setting `json:"secretKey"`
	Host      setting `json:"host"`
}

func (c accessConfig) validate() error {
	if c.AccessKey == "" {
		return fmt.Errorf("DNS access config requires %s", "accessKey")
	}
	if c.SecretKey == "" {
		return fmt.Errorf("DNS access config requires %s", "secretKey")
	}
	if c.Host == "" {
		return fmt.Errorf("DNS access config requires %s", "host")
	}
	return nil
}

type providerConfig struct {
	dnsSettings
	QuoteValue  setting `json:"quoteValue"`
	HttpTimeout setting `json:"httpTimeout"`
}

func newChallenger(access accessConfig, opts providerConfig) (core.ACMEChallenger, error) {
	if err := access.validate(); err != nil {
		return nil, err
	}
	values := map[string]string{
		"VINYLDNS_ACCESS_KEY":   string(access.AccessKey),
		"VINYLDNS_SECRET_KEY":   string(access.SecretKey),
		"VINYLDNS_HOST":         string(access.Host),
		"VINYLDNS_QUOTE_VALUE":  string(opts.QuoteValue),
		"VINYLDNS_HTTP_TIMEOUT": string(opts.HttpTimeout),
	}
	if opts.TTL > 0 {
		values["VINYLDNS_TTL"] = strconv.Itoa(opts.TTL)
	}
	restore, err := withEnvironment(values)
	if err != nil {
		return nil, err
	}
	defer restore()
	return upstream.NewDNSProvider()
}

func (*server) RuntimeConfig(context.Context) (json.RawMessage, error) {
	defaults := upstream.NewDefaultConfig()
	return json.Marshal(map[string]any{
		"propagation_timeout_seconds":          defaults.PropagationTimeout / time.Second,
		"propagation_polling_interval_seconds": defaults.PollingInterval / time.Second,
		"sequential":                           false,
		"sequence_interval_seconds":            0,
	})
}
