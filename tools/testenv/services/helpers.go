package services

// Helpers that the go-library-tools services package keeps beside its
// RabbitMQ Streams and OpenSearch fixtures, which this copy leaves out.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const httpRequestTimeout = time.Duration(5_000_000_000)

func secretGenerator(secret Secret) Secret {
	switch secret {
	case nil:
		return randomHex
	default:
		return secret
	}
}

func shouldRetry(attempt, attempts int) bool { return attempt+1 < attempts }

func (manager Manager) containerPort(ctx context.Context, container string, port int) (string, error) {
	var output boundedWriter
	if err := manager.Process(ctx, "docker", []string{"port", container, fmt.Sprintf("%d/tcp", port)}, nil, &output, io.Discard); err != nil {
		return "", err
	}
	return publishedPort(strings.NewReader(output.String()))
}

func randomHex(size int) (string, error) {
	return randomHexFrom(rand.Reader, size)
}

func randomHexFrom(reader io.Reader, size int) (string, error) {
	if size < 1 {
		return "", errors.New("secret size must be between 1 and 64 bytes")
	}
	if size > 64 {
		return "", errors.New("secret size must be between 1 and 64 bytes")
	}
	value := make([]byte, size)
	if _, err := io.ReadFull(reader, value); err != nil {
		return "", err
	}
	return hex.EncodeToString(value), nil
}

func hexSecret(value string) bool {
	if len(value) < 2 {
		return false
	}
	if len(value)%2 != 0 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func httpProbe(ctx context.Context, url string) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	client := fixtureHTTPClient()
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		return fmt.Errorf("readiness returned HTTP %d", response.StatusCode)
	}
	return nil
}
