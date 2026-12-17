package services

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/big"
	"net"
	"path/filepath"
	"strings"
	"time"
)

const (
	valkeyTLSServerName    = "localhost"
	valkeyTLSMountPoint    = "/fixture"
	valkeyTLSServerBinary  = "/usr/local/bin/valkey-server"
	valkeyTLSConfiguration = "/etc/valkey.conf"
	valkeyTLSCertificate   = 24 * time.Hour
)

// valkeyTLSTopology names one task's TLS primary, its replica and their files.
type valkeyTLSTopology struct {
	network   string
	primary   string
	replica   string
	directory string
}

func newValkeyTLSTopology(workspace, token string) valkeyTLSTopology {
	base := "golib-valkey-tls-" + token
	return valkeyTLSTopology{
		network: base, primary: base + "-primary", replica: base + "-replica",
		directory: filepath.Join(workspace, "valkey-tls-"+token),
	}
}

// startValkeyTLS starts a TLS-only, password-protected Valkey primary and one
// replica that follows it over TLS. Both trust a CA generated for this lease;
// the primary allows DEBUG so tests can restart the server process in place.
func startValkeyTLS(ctx context.Context, manager Manager, lease *Lease, token string) error {
	if manager.Workspace == "" || !filepath.IsAbs(manager.Workspace) {
		return errors.New("TLS Valkey requires an absolute task workspace")
	}
	password, err := secretGenerator(manager.Secret)(24)
	if err != nil {
		return fmt.Errorf("create TLS Valkey password: %w", err)
	}
	if len(password) != 48 || !hexSecret(password) {
		return errors.New("TLS Valkey secret generator returned malformed data")
	}
	topology := newValkeyTLSTopology(manager.Workspace, token)
	if err := writeValkeyTLSFiles(manager, topology, password); err != nil {
		return err
	}
	if err := manager.Process(ctx, "docker", []string{"network", "create", "--label", "golib.task=" + token, topology.network}, nil, io.Discard, io.Discard); err != nil {
		return fmt.Errorf("create TLS Valkey network: %w", err)
	}
	lease.networks = append(lease.networks, topology.network)
	ports := make(map[string]string, 2)
	for _, node := range []struct{ name, config string }{
		{topology.primary, "primary.conf"}, {topology.replica, "replica.conf"},
	} {
		// DEBUG RESTART rewrites the server's configuration file, so each node
		// gets a writable copy instead of reading it from the read-only mount.
		diagnostic := newBoundedDiagnosticWriter(password)
		if err := manager.Process(ctx, "docker", []string{
			"create", "--name", node.name, "--network", topology.network, "--network-alias", node.name,
			"-p", "127.0.0.1::6379", "--mount", "type=tmpfs,destination=/data",
			"--mount", "type=bind,source=" + topology.directory + ",target=" + valkeyTLSMountPoint + ",readonly",
			valkeyImage, valkeyTLSServerBinary, valkeyTLSConfiguration,
		}, nil, io.Discard, &diagnostic); err != nil {
			return fmt.Errorf("create TLS Valkey %s: %w", node.config, serviceProcessError(err, &diagnostic))
		}
		lease.containers = append(lease.containers, node.name)
		if err := manager.Process(ctx, "docker", []string{
			"cp", filepath.Join(topology.directory, node.config), node.name + ":" + valkeyTLSConfiguration,
		}, nil, io.Discard, &diagnostic); err != nil {
			return fmt.Errorf("copy TLS Valkey %s: %w", node.config, serviceProcessError(err, &diagnostic))
		}
		if err := manager.Process(ctx, "docker", []string{"start", node.name}, nil, io.Discard, &diagnostic); err != nil {
			return fmt.Errorf("start TLS Valkey %s: %w", node.config, serviceProcessError(err, &diagnostic))
		}
		port, err := manager.containerPort(ctx, node.name, 6379)
		if err != nil {
			return fmt.Errorf("read TLS Valkey %s port: %w", node.config, err)
		}
		ports[node.name] = port
	}
	identity, err := manager.imageIdentity(ctx, topology.primary, valkeyImage)
	if err != nil {
		return fmt.Errorf("read TLS Valkey image identity: %w", err)
	}
	if err := manager.waitValkeyTLS(ctx, topology.primary, password, []string{"PING"}, "PONG"); err != nil {
		return fmt.Errorf("TLS Valkey primary did not become ready: %w", err)
	}
	if err := manager.waitValkeyTLS(ctx, topology.replica, password, []string{"INFO", "replication"}, "master_link_status:up"); err != nil {
		return fmt.Errorf("TLS Valkey replica did not follow its primary: %w", err)
	}
	primary := net.JoinHostPort("127.0.0.1", ports[topology.primary])
	replica := net.JoinHostPort("127.0.0.1", ports[topology.replica])
	lease.environment["VALKEY_TLS_ADDRESS"] = primary
	lease.environment["VALKEY_TLS_ENDPOINT"] = "rediss://" + net.JoinHostPort(valkeyTLSServerName, ports[topology.primary])
	lease.environment["VALKEY_TLS_REPLICA_ADDRESS"] = replica
	lease.environment["VALKEY_TLS_REPLICA_ENDPOINT"] = "rediss://" + net.JoinHostPort(valkeyTLSServerName, ports[topology.replica])
	lease.environment["VALKEY_TLS_SERVER_NAME"] = valkeyTLSServerName
	lease.environment["VALKEY_TLS_CA_FILE"] = filepath.Join(topology.directory, "ca.crt")
	lease.environment["VALKEY_TLS_PASSWORD_FILE"] = filepath.Join(topology.directory, "password")
	lease.identities["valkey-tls"] = identity
	return nil
}

// waitValkeyTLS runs one authenticated TLS command inside the container until
// its output contains want. The password reaches valkey-cli only through its
// environment, never through arguments or diagnostics.
func (manager Manager) waitValkeyTLS(ctx context.Context, container, password string, command []string, want string) error {
	attempts := manager.Attempts
	if attempts == 0 {
		attempts = defaultAttempts
	}
	if attempts < 1 {
		return errors.New("service readiness attempts must be positive")
	}
	wait := manager.Wait
	if wait == nil {
		wait = waitContext
	}
	arguments := append([]string{
		"exec", "-e", "REDISCLI_AUTH", container, "valkey-cli", "--tls",
		"--cacert", valkeyTLSMountPoint + "/ca.crt", "--sni", valkeyTLSServerName,
	}, command...)
	environment := map[string]string{"REDISCLI_AUTH": password}
	var last error
	for attempt := range attempts {
		var output boundedWriter
		last = manager.Process(ctx, "docker", arguments, environment, &output, io.Discard)
		if last == nil && !strings.Contains(output.String(), want) {
			last = fmt.Errorf("response lacks %q", want)
		}
		if last == nil {
			return nil
		}
		if shouldRetry(attempt, attempts) {
			if err := wait(ctx, defaultWait); err != nil {
				return err
			}
		}
	}
	return last
}

func writeValkeyTLSFiles(manager Manager, topology valkeyTLSTopology, password string) error {
	files := manager.Files
	if files == nil {
		files = operatingFiles{}
	}
	material, err := newValkeyTLSMaterial(time.Now())
	if err != nil {
		return err
	}
	if err := files.MkdirAll(topology.directory, 0o700); err != nil {
		return fmt.Errorf("create TLS Valkey workspace: %w", err)
	}
	common := strings.Join([]string{
		"port 0", "tls-port 6379",
		"tls-cert-file " + valkeyTLSMountPoint + "/server.crt",
		"tls-key-file " + valkeyTLSMountPoint + "/server.key",
		"tls-ca-cert-file " + valkeyTLSMountPoint + "/ca.crt",
		"tls-auth-clients no", "requirepass " + password, "dir /data",
	}, "\n") + "\n"
	primary := common + "enable-debug-command yes\n"
	replica := common + strings.Join([]string{
		"tls-replication yes", "masterauth " + password,
		"replicaof " + topology.primary + " 6379",
	}, "\n") + "\n"
	// The server runs as the image's root user, so private files stay owner-only.
	for _, file := range []struct {
		name string
		data []byte
		mode fs.FileMode
	}{
		{"ca.crt", material.authority, 0o644}, {"server.crt", material.certificate, 0o644},
		{"server.key", material.key, 0o600}, {"password", []byte(password), 0o600},
		{"primary.conf", []byte(primary), 0o600}, {"replica.conf", []byte(replica), 0o600},
	} {
		path := filepath.Join(topology.directory, file.name)
		if err := files.WriteFile(path, file.data, file.mode); err != nil {
			return fmt.Errorf("write TLS Valkey %s: %w", file.name, err)
		}
		if err := files.Chmod(path, file.mode); err != nil {
			return fmt.Errorf("set TLS Valkey %s mode: %w", file.name, err)
		}
	}
	return nil
}

type valkeyTLSMaterial struct {
	authority   []byte
	certificate []byte
	key         []byte
}

// newValkeyTLSMaterial creates a one-day CA and a server certificate valid only
// for localhost. Leaving 127.0.0.1 off the certificate lets tests prove that a
// client verifies the server name instead of only the trust chain.
func newValkeyTLSMaterial(now time.Time) (valkeyTLSMaterial, error) {
	authorityKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return valkeyTLSMaterial{}, fmt.Errorf("create TLS Valkey CA key: %w", err)
	}
	serverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return valkeyTLSMaterial{}, fmt.Errorf("create TLS Valkey server key: %w", err)
	}
	authority := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "golib Valkey fixture CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(valkeyTLSCertificate),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	authorityDER, err := x509.CreateCertificate(rand.Reader, authority, authority, &authorityKey.PublicKey, authorityKey)
	if err != nil {
		return valkeyTLSMaterial{}, fmt.Errorf("create TLS Valkey CA: %w", err)
	}
	server := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: valkeyTLSServerName},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(valkeyTLSCertificate),
		DNSNames:    []string{valkeyTLSServerName},
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	serverDER, err := x509.CreateCertificate(rand.Reader, server, authority, &serverKey.PublicKey, authorityKey)
	if err != nil {
		return valkeyTLSMaterial{}, fmt.Errorf("create TLS Valkey server certificate: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(serverKey)
	if err != nil {
		return valkeyTLSMaterial{}, fmt.Errorf("encode TLS Valkey server key: %w", err)
	}
	return valkeyTLSMaterial{
		authority:   pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: authorityDER}),
		certificate: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: serverDER}),
		key:         pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
	}, nil
}
