package services

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"strings"
)

// valkeyTLSCluster3Ranges are the three primaries' slot ranges, with config
// epochs 1, 2 and 3 in the same order.
var valkeyTLSCluster3Ranges = [3][2]string{{"0", "5460"}, {"5461", "10922"}, {"10923", "16383"}}

// startValkeyTLSCluster3 starts three TLS-only, password-protected cluster
// primaries without replicas, one per third of the slot space. Each node
// announces the hostname localhost and its published TLS port, so a client
// on the host reaches every shard through the announced endpoint and
// verifies it against the lease CA. It exports VALKEY_TLS_CLUSTER3_* and can
// share a lease with the other Valkey fixtures.
func startValkeyTLSCluster3(ctx context.Context, manager Manager, lease *Lease, token string) error {
	if _, taken := lease.environment["VALKEY_TLS_CLUSTER3_ENDPOINT"]; taken {
		return errors.New("valkey-tls-cluster3 can appear only once in a lease")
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
	base := "golib-valkey-tls-cluster3-" + token
	topology := valkeyTLSTopology{
		network: base, primary: base + "-a", replica: base + "-b",
		directory: filepath.Join(manager.Workspace, "valkey-tls-cluster3-"+token), cluster: true,
	}
	if err := writeValkeyTLSFiles(manager, topology, password); err != nil {
		return err
	}
	if err := manager.Process(ctx, "docker", []string{"network", "create", "--label", "golib.task=" + token, topology.network}, nil, io.Discard, io.Discard); err != nil {
		return fmt.Errorf("create TLS Valkey network: %w", err)
	}
	lease.networks = append(lease.networks, topology.network)
	nodes := []string{base + "-a", base + "-b", base + "-c"}
	ports := make([]string, len(nodes))
	addresses := make([]string, len(nodes))
	for i, node := range nodes {
		diagnostic := newBoundedDiagnosticWriter(password)
		if err := manager.Process(ctx, "docker", []string{
			"create", "--name", node, "--network", topology.network, "--network-alias", node,
			"-p", "127.0.0.1::6379", "--mount", "type=tmpfs,destination=/data",
			"--mount", "type=bind,source=" + topology.directory + ",target=" + valkeyTLSMountPoint + ",readonly",
			valkeyImage, valkeyTLSServerBinary, valkeyTLSConfiguration,
		}, nil, io.Discard, &diagnostic); err != nil {
			return fmt.Errorf("create TLS Valkey cluster node: %w", serviceProcessError(err, &diagnostic))
		}
		lease.containers = append(lease.containers, node)
		if err := manager.Process(ctx, "docker", []string{
			"cp", filepath.Join(topology.directory, "primary.conf"), node + ":" + valkeyTLSConfiguration,
		}, nil, io.Discard, &diagnostic); err != nil {
			return fmt.Errorf("copy TLS Valkey cluster configuration: %w", serviceProcessError(err, &diagnostic))
		}
		if err := manager.Process(ctx, "docker", []string{"start", node}, nil, io.Discard, &diagnostic); err != nil {
			return fmt.Errorf("start TLS Valkey cluster node: %w", serviceProcessError(err, &diagnostic))
		}
		if ports[i], err = manager.containerPort(ctx, node, 6379); err != nil {
			return fmt.Errorf("read TLS Valkey cluster node port: %w", err)
		}
		if err := manager.waitValkeyTLS(ctx, node, password, []string{"PING"}, "PONG"); err != nil {
			return fmt.Errorf("TLS Valkey cluster node did not become ready: %w", err)
		}
		var output boundedWriter
		format := `--format={{(index .NetworkSettings.Networks "` + topology.network + `").IPAddress}}`
		if err := manager.Process(ctx, "docker", []string{"inspect", format, node}, nil, &output, io.Discard); err != nil {
			return fmt.Errorf("read TLS Valkey cluster node address: %w", err)
		}
		address := net.ParseIP(strings.TrimSpace(output.String()))
		if address == nil || address.To4() == nil {
			return errors.New("TLS Valkey cluster node address is malformed")
		}
		addresses[i] = address.String()
		// Each node announces the host-published TLS port under the hostname
		// the lease certificate names; the cluster bus stays on the network.
		for _, setting := range [][]string{
			{"CONFIG", "SET", "cluster-announce-hostname", valkeyTLSServerName},
			{"CONFIG", "SET", "cluster-announce-tls-port", ports[i]},
			{"CONFIG", "SET", "cluster-preferred-endpoint-type", "hostname"},
			{"CLUSTER", "SET-CONFIG-EPOCH", fmt.Sprint(i + 1)},
			{"CLUSTER", "ADDSLOTSRANGE", valkeyTLSCluster3Ranges[i][0], valkeyTLSCluster3Ranges[i][1]},
		} {
			if err := manager.waitValkeyTLS(ctx, node, password, setting, "OK"); err != nil {
				return fmt.Errorf("configure TLS Valkey cluster node: %w", err)
			}
		}
	}
	identity, err := manager.imageIdentity(ctx, nodes[0], valkeyImage)
	if err != nil {
		return fmt.Errorf("read TLS Valkey image identity: %w", err)
	}
	for _, address := range addresses[1:] {
		if err := manager.waitValkeyTLS(ctx, nodes[0], password, []string{"CLUSTER", "MEET", address, "6379", "16379"}, "OK"); err != nil {
			return fmt.Errorf("join TLS Valkey cluster node: %w", err)
		}
	}
	for _, node := range nodes {
		for _, want := range []string{"cluster_state:ok", "cluster_known_nodes:3", "cluster_size:3", "cluster_current_epoch:3"} {
			if err := manager.waitValkeyTLS(ctx, node, password, []string{"CLUSTER", "INFO"}, want); err != nil {
				return fmt.Errorf("TLS Valkey cluster did not converge: %w", err)
			}
		}
	}
	lease.environment["VALKEY_TLS_CLUSTER3_ENDPOINT"] = "rediss://" + net.JoinHostPort(valkeyTLSServerName, ports[0])
	lease.environment["VALKEY_TLS_CLUSTER3_SERVER_NAME"] = valkeyTLSServerName
	lease.environment["VALKEY_TLS_CLUSTER3_CA_FILE"] = filepath.Join(topology.directory, "ca.crt")
	lease.environment["VALKEY_TLS_CLUSTER3_PASSWORD_FILE"] = filepath.Join(topology.directory, "password")
	for i, node := range nodes {
		suffix := string(rune('A' + i))
		lease.environment["VALKEY_TLS_CLUSTER3_"+suffix+"_ADDRESS"] = net.JoinHostPort("127.0.0.1", ports[i])
		lease.environment["VALKEY_TLS_CLUSTER3_"+suffix+"_CONTAINER"] = node
	}
	lease.identities["valkey-tls-cluster3"] = identity
	return nil
}
