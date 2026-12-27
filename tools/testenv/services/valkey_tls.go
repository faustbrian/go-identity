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

// valkeyTLSTopology names one task's TLS primary, its second node and their
// files. The second node is a replica, or an empty cluster primary peer when
// cluster is set; a standalone topology has no second node.
type valkeyTLSTopology struct {
	network    string
	primary    string
	replica    string
	directory  string
	cluster    bool
	standalone bool
}

func newValkeyTLSTopology(workspace, token string, cluster, standalone bool) valkeyTLSTopology {
	if standalone {
		base := "golib-valkey-tls-standalone-" + token
		return valkeyTLSTopology{
			network: base, primary: base + "-primary",
			directory: filepath.Join(workspace, "valkey-tls-standalone-"+token), standalone: true,
		}
	}
	if cluster {
		base := "golib-valkey-tls-cluster-" + token
		return valkeyTLSTopology{
			network: base, primary: base + "-primary", replica: base + "-peer",
			directory: filepath.Join(workspace, "valkey-tls-cluster-"+token), cluster: true,
		}
	}
	base := "golib-valkey-tls-" + token
	return valkeyTLSTopology{
		network: base, primary: base + "-primary", replica: base + "-replica",
		directory: filepath.Join(workspace, "valkey-tls-"+token),
	}
}

func (topology valkeyTLSTopology) secondConfig() string {
	if topology.cluster {
		return "peer.conf"
	}
	return "replica.conf"
}

// startValkeyTLS starts a TLS-only, password-protected Valkey primary and one
// replica that follows it over TLS. Both trust a CA generated for this lease;
// the primary allows DEBUG so tests can restart the server process in place.
func startValkeyTLS(ctx context.Context, manager Manager, lease *Lease, token string) error {
	return startValkeyTLSTopology(ctx, manager, lease, token, false, false)
}

// startValkeyTLSStandalone starts one TLS-only, password-protected Valkey
// primary with no replica, for clients that require a replica-free primary.
// Its certificate also names 127.0.0.1 for clients that dial it by address.
// It exports VALKEY_TLS_STANDALONE_* so it can share a lease with valkey-tls.
func startValkeyTLSStandalone(ctx context.Context, manager Manager, lease *Lease, token string) error {
	return startValkeyTLSTopology(ctx, manager, lease, token, false, true)
}

// startValkeyTLSCluster starts the same TLS-only, password-protected pair in
// cluster mode: the primary owns all 16384 slots and the second node is an
// empty connected primary peer with no slots and no replicas. It exports the
// primary under the VALKEY_TLS_* names and the peer as VALKEY_TLS_PEER_*, so
// it cannot share a lease with valkey-tls.
func startValkeyTLSCluster(ctx context.Context, manager Manager, lease *Lease, token string) error {
	return startValkeyTLSTopology(ctx, manager, lease, token, true, false)
}

func startValkeyTLSTopology(ctx context.Context, manager Manager, lease *Lease, token string, cluster, standalone bool) error {
	if _, taken := lease.environment["VALKEY_TLS_ENDPOINT"]; taken && !standalone {
		return errors.New("valkey-tls and valkey-tls-cluster cannot share one lease")
	}
	if _, taken := lease.environment["VALKEY_TLS_STANDALONE_ENDPOINT"]; taken && standalone {
		return errors.New("valkey-tls-standalone can appear only once in a lease")
	}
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
	topology := newValkeyTLSTopology(manager.Workspace, token, cluster, standalone)
	if err := writeValkeyTLSFiles(manager, topology, password); err != nil {
		return err
	}
	if err := manager.Process(ctx, "docker", []string{"network", "create", "--label", "golib.task=" + token, topology.network}, nil, io.Discard, io.Discard); err != nil {
		return fmt.Errorf("create TLS Valkey network: %w", err)
	}
	lease.networks = append(lease.networks, topology.network)
	ports := make(map[string]string, 2)
	nodes := []struct{ name, config string }{{topology.primary, "primary.conf"}}
	if !topology.standalone {
		nodes = append(nodes, struct{ name, config string }{topology.replica, topology.secondConfig()})
	}
	for _, node := range nodes {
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
	if topology.standalone {
		primary := net.JoinHostPort("127.0.0.1", ports[topology.primary])
		lease.environment["VALKEY_TLS_STANDALONE_ADDRESS"] = primary
		lease.environment["VALKEY_TLS_STANDALONE_ENDPOINT"] = "rediss://" + net.JoinHostPort(valkeyTLSServerName, ports[topology.primary])
		lease.environment["VALKEY_TLS_STANDALONE_SERVER_NAME"] = valkeyTLSServerName
		lease.environment["VALKEY_TLS_STANDALONE_CA_FILE"] = filepath.Join(topology.directory, "ca.crt")
		lease.environment["VALKEY_TLS_STANDALONE_PASSWORD_FILE"] = filepath.Join(topology.directory, "password")
		// Fixtures that simulate an outage pause and unpause this container.
		lease.environment["VALKEY_TLS_STANDALONE_CONTAINER"] = topology.primary
		lease.identities["valkey-tls-standalone"] = identity
		return nil
	}
	if topology.cluster {
		if err := manager.formValkeyTLSCluster(ctx, topology, password); err != nil {
			return err
		}
		primary := net.JoinHostPort("127.0.0.1", ports[topology.primary])
		peer := net.JoinHostPort("127.0.0.1", ports[topology.replica])
		lease.environment["VALKEY_TLS_ADDRESS"] = primary
		lease.environment["VALKEY_TLS_ENDPOINT"] = "rediss://" + net.JoinHostPort(valkeyTLSServerName, ports[topology.primary])
		lease.environment["VALKEY_TLS_PEER_ADDRESS"] = peer
		lease.environment["VALKEY_TLS_PEER_ENDPOINT"] = "rediss://" + net.JoinHostPort(valkeyTLSServerName, ports[topology.replica])
		lease.environment["VALKEY_TLS_SERVER_NAME"] = valkeyTLSServerName
		lease.environment["VALKEY_TLS_CA_FILE"] = filepath.Join(topology.directory, "ca.crt")
		lease.environment["VALKEY_TLS_PASSWORD_FILE"] = filepath.Join(topology.directory, "password")
		lease.identities["valkey-tls-cluster"] = identity
		return nil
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
	return manager.waitValkeyTLSPort(ctx, container, password, "6379", command, want)
}

// waitValkeyTLSPort is waitValkeyTLS against the container's TLS port. A
// failure names the last response it saw, bounded, so a convergence failure
// says what the node reported instead of only what it lacked.
func (manager Manager) waitValkeyTLSPort(ctx context.Context, container, password, port string, command []string, want string) error {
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
		"exec", "-e", "REDISCLI_AUTH", container, "valkey-cli", "--tls", "-p", port,
		"--cacert", valkeyTLSMountPoint + "/ca.crt", "--sni", valkeyTLSServerName,
	}, command...)
	environment := map[string]string{"REDISCLI_AUTH": password}
	var last error
	for attempt := range attempts {
		var output boundedWriter
		last = manager.Process(ctx, "docker", arguments, environment, &output, io.Discard)
		if last == nil && !strings.Contains(output.String(), want) {
			seen := strings.ReplaceAll(output.String(), password, "[redacted]")
			if len(seen) > 512 {
				seen = seen[:512]
			}
			last = fmt.Errorf("response lacks %q; last response: %q", want, seen)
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
	material, err := newValkeyTLSMaterial(time.Now(), topology.standalone)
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
	if topology.cluster {
		// Both nodes are cluster primaries; the bus also uses TLS.
		clusterMode := strings.Join([]string{
			"cluster-enabled yes", "tls-cluster yes", "cluster-config-file /data/nodes.conf",
		}, "\n") + "\n"
		primary = common + clusterMode + "enable-debug-command yes\n"
		replica = common + clusterMode
	}
	// The server runs as the image's root user, so private files stay owner-only.
	for _, file := range []struct {
		name string
		data []byte
		mode fs.FileMode
	}{
		{"ca.crt", material.authority, 0o644}, {"server.crt", material.certificate, 0o644},
		{"server.key", material.key, 0o600}, {"password", []byte(password), 0o600},
		{"primary.conf", []byte(primary), 0o600}, {topology.secondConfig(), []byte(replica), 0o600},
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
// client verifies the server name instead of only the trust chain. A loopback
// certificate also names 127.0.0.1, for clients that dial the published port
// by address and verify it as an IP name.
func newValkeyTLSMaterial(now time.Time, loopback bool) (valkeyTLSMaterial, error) {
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
	if loopback {
		server.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1)}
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

// formValkeyTLSCluster gives the primary config epoch 1 and the peer 2,
// assigns every slot to the primary, then joins the empty peer over the task
// network and waits until both nodes see a healthy two-member, one-shard
// cluster with current epoch 2.
func (manager Manager) formValkeyTLSCluster(ctx context.Context, topology valkeyTLSTopology, password string) error {
	if err := manager.waitValkeyTLS(ctx, topology.replica, password, []string{"PING"}, "PONG"); err != nil {
		return fmt.Errorf("TLS Valkey cluster peer did not become ready: %w", err)
	}
	// Fixed distinct config epochs, set while each node is still alone, make
	// the epochs deterministic: the peer holds the highest, so tests can bump
	// the primary's epoch on purpose instead of depending on collision order.
	for _, epoch := range []struct{ node, value string }{{topology.primary, "1"}, {topology.replica, "2"}} {
		if err := manager.waitValkeyTLS(ctx, epoch.node, password, []string{"CLUSTER", "SET-CONFIG-EPOCH", epoch.value}, "OK"); err != nil {
			return fmt.Errorf("set TLS Valkey cluster config epoch: %w", err)
		}
	}
	if err := manager.waitValkeyTLS(ctx, topology.primary, password, []string{"CLUSTER", "ADDSLOTSRANGE", "0", "16383"}, "OK"); err != nil {
		return fmt.Errorf("assign TLS Valkey cluster slots: %w", err)
	}
	var output boundedWriter
	format := `--format={{(index .NetworkSettings.Networks "` + topology.network + `").IPAddress}}`
	if err := manager.Process(ctx, "docker", []string{"inspect", format, topology.replica}, nil, &output, io.Discard); err != nil {
		return fmt.Errorf("read TLS Valkey cluster peer address: %w", err)
	}
	address := net.ParseIP(strings.TrimSpace(output.String()))
	if address == nil || address.To4() == nil {
		return errors.New("TLS Valkey cluster peer address is malformed")
	}
	if err := manager.waitValkeyTLS(ctx, topology.primary, password, []string{"CLUSTER", "MEET", address.String(), "6379", "16379"}, "OK"); err != nil {
		return fmt.Errorf("join TLS Valkey cluster peer: %w", err)
	}
	for _, check := range []struct{ node, want string }{
		{topology.primary, "cluster_state:ok"}, {topology.primary, "cluster_known_nodes:2"},
		{topology.primary, "cluster_current_epoch:2"}, {topology.primary, "cluster_my_epoch:1"},
		{topology.replica, "cluster_known_nodes:2"}, {topology.replica, "cluster_state:ok"},
	} {
		if err := manager.waitValkeyTLS(ctx, check.node, password, []string{"CLUSTER", "INFO"}, check.want); err != nil {
			return fmt.Errorf("TLS Valkey cluster did not converge: %w", err)
		}
	}
	return nil
}
