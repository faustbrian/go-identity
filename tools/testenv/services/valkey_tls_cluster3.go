package services

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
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
	return startValkeyTLSClusterShards(ctx, manager, lease, token, false)
}

// startValkeyTLSCluster3Replicas is valkey-tls-cluster3 with one TLS replica
// per primary, each following its primary over TLS and announcing localhost
// and its own published port. It exports VALKEY_TLS_CLUSTER3R_*.
func startValkeyTLSCluster3Replicas(ctx context.Context, manager Manager, lease *Lease, token string) error {
	return startValkeyTLSClusterShards(ctx, manager, lease, token, true)
}

func startValkeyTLSClusterShards(ctx context.Context, manager Manager, lease *Lease, token string, replicas bool) error {
	prefix, name := "VALKEY_TLS_CLUSTER3_", "cluster3"
	if replicas {
		prefix, name = "VALKEY_TLS_CLUSTER3R_", "cluster3r"
	}
	if _, taken := lease.environment[prefix+"ENDPOINT"]; taken {
		return errors.New("valkey-tls-" + name + " can appear only once in a lease")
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
	base := "golib-valkey-tls-" + name + "-" + token
	topology := valkeyTLSTopology{
		network: base, primary: base + "-a", replica: base + "-b",
		directory: filepath.Join(manager.Workspace, "valkey-tls-"+name+"-"+token), cluster: true,
	}
	if err := writeValkeyTLSFiles(manager, topology, password); err != nil {
		return err
	}
	if err := manager.Process(ctx, "docker", []string{"network", "create", "--label", "golib.task=" + token, topology.network}, nil, io.Discard, io.Discard); err != nil {
		return fmt.Errorf("create TLS Valkey network: %w", err)
	}
	lease.networks = append(lease.networks, topology.network)
	nodes := []string{base + "-a", base + "-b", base + "-c"}
	if replicas {
		nodes = append(nodes, base+"-ra", base+"-rb", base+"-rc")
	}
	// Each node listens on its own free host port P inside its container too,
	// published as 127.0.0.1:P:P. The port it announces is then reachable both
	// from the host and from the other nodes, so replicas can follow over the
	// task network and host clients can reach every announced endpoint.
	ports := make([]string, len(nodes))
	addresses := make([]string, len(nodes))
	baseConfig, err := os.ReadFile(filepath.Join(topology.directory, "primary.conf"))
	if err != nil {
		return fmt.Errorf("read TLS Valkey cluster configuration: %w", err)
	}
	for i := range nodes {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return fmt.Errorf("reserve TLS Valkey cluster port: %w", err)
		}
		_, ports[i], _ = net.SplitHostPort(listener.Addr().String())
		_ = listener.Close()
	}
	files := manager.Files
	if files == nil {
		files = operatingFiles{}
	}
	for i, node := range nodes {
		// The bus port stays fixed at 16379 inside each container: it is not
		// published, and deriving it from an ephemeral P (P+10000) could
		// exceed 65535 and stop the node from starting.
		config := string(baseConfig) + "tls-port " + ports[i] + "\ncluster-port 16379\ncluster-announce-hostname " + valkeyTLSServerName + "\n"
		// Every node can follow: a failover demotes a primary into the
		// replica of the node it promoted, over TLS with the shared password.
		if replicas {
			config += "tls-replication yes\nmasterauth " + password + "\n"
		}
		file := fmt.Sprintf("node-%d.conf", i)
		if err := files.WriteFile(filepath.Join(topology.directory, file), []byte(config), 0o600); err != nil {
			return fmt.Errorf("write TLS Valkey cluster node configuration: %w", err)
		}
		diagnostic := newBoundedDiagnosticWriter(password)
		if err := manager.Process(ctx, "docker", []string{
			"create", "--name", node, "--network", topology.network, "--network-alias", node,
			"-p", "127.0.0.1:" + ports[i] + ":" + ports[i], "--mount", "type=tmpfs,destination=/data",
			"--mount", "type=bind,source=" + topology.directory + ",target=" + valkeyTLSMountPoint + ",readonly",
			valkeyImage, valkeyTLSServerBinary, valkeyTLSConfiguration,
		}, nil, io.Discard, &diagnostic); err != nil {
			return fmt.Errorf("create TLS Valkey cluster node: %w", serviceProcessError(err, &diagnostic))
		}
		lease.containers = append(lease.containers, node)
		if err := manager.Process(ctx, "docker", []string{
			"cp", filepath.Join(topology.directory, file), node + ":" + valkeyTLSConfiguration,
		}, nil, io.Discard, &diagnostic); err != nil {
			return fmt.Errorf("copy TLS Valkey cluster configuration: %w", serviceProcessError(err, &diagnostic))
		}
		if err := manager.Process(ctx, "docker", []string{"start", node}, nil, io.Discard, &diagnostic); err != nil {
			return fmt.Errorf("start TLS Valkey cluster node: %w", serviceProcessError(err, &diagnostic))
		}
		if err := manager.waitValkeyTLSPort(ctx, node, password, ports[i], []string{"PING"}, "PONG"); err != nil {
			return fmt.Errorf("TLS Valkey cluster node did not become ready: %w; node log: %s", err, manager.valkeyNodeLog(ctx, node, password))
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
		// Distinct config epochs, set while each node is still alone, keep the
		// cluster's current epoch deterministic: a replica is an empty primary
		// until it replicates, and equal epochs would trigger collision handling.
		settings := [][]string{{"CLUSTER", "SET-CONFIG-EPOCH", fmt.Sprint(i + 1)}}
		if i < 3 {
			settings = append(settings, []string{"CLUSTER", "ADDSLOTSRANGE", valkeyTLSCluster3Ranges[i][0], valkeyTLSCluster3Ranges[i][1]})
		}
		for _, setting := range settings {
			if err := manager.waitValkeyTLSPort(ctx, node, password, ports[i], setting, "OK"); err != nil {
				return fmt.Errorf("configure TLS Valkey cluster node: %w", err)
			}
		}
	}
	identity, err := manager.imageIdentity(ctx, nodes[0], valkeyImage)
	if err != nil {
		return fmt.Errorf("read TLS Valkey image identity: %w", err)
	}
	for i, address := range addresses[1:] {
		if err := manager.waitValkeyTLSPort(ctx, nodes[0], password, ports[0], []string{"CLUSTER", "MEET", address, ports[i+1], "16379"}, "OK"); err != nil {
			return fmt.Errorf("join TLS Valkey cluster node: %w", err)
		}
	}
	members := fmt.Sprint(len(nodes))
	for n, node := range nodes {
		for _, want := range []string{"cluster_known_nodes:" + members, "cluster_current_epoch:" + members} {
			if err := manager.waitValkeyTLSPort(ctx, node, password, ports[n], []string{"CLUSTER", "INFO"}, want); err != nil {
				return fmt.Errorf("TLS Valkey cluster did not converge: %w", err)
			}
		}
	}
	if replicas {
		var primaries []string
		for i, replica := range nodes[3:] {
			var output boundedWriter
			if err := manager.Process(ctx, "docker", []string{
				"exec", "-e", "REDISCLI_AUTH", nodes[i], "valkey-cli", "--tls", "-p", ports[i],
				"--cacert", valkeyTLSMountPoint + "/ca.crt", "--sni", valkeyTLSServerName, "CLUSTER", "MYID",
			}, map[string]string{"REDISCLI_AUTH": password}, &output, io.Discard); err != nil {
				return fmt.Errorf("read TLS Valkey cluster primary identity: %w", err)
			}
			id := strings.TrimSpace(output.String())
			if len(id) != 40 {
				return errors.New("TLS Valkey cluster primary identity is malformed")
			}
			primaries = append(primaries, id)
			if err := manager.waitValkeyTLSPort(ctx, replica, password, ports[i+3], []string{"CLUSTER", "REPLICATE", id}, "OK"); err != nil {
				return fmt.Errorf("attach TLS Valkey cluster replica: %w", err)
			}
		}
		for n, primary := range nodes[:3] {
			// connected_slaves counts a replica still syncing; online means
			// the initial sync finished and the replica acknowledges offsets.
			for _, want := range []string{"connected_slaves:1", "state=online"} {
				if err := manager.waitValkeyTLSPort(ctx, primary, password, ports[n], []string{"INFO", "replication"}, want); err != nil {
					return fmt.Errorf("TLS Valkey cluster replica did not follow: %w", err)
				}
			}
		}
		// Every node must see every replica's role before a profile reads
		// CLUSTER NODES; gossip spreads it after REPLICATE.
		for n, node := range nodes {
			for _, id := range primaries {
				if err := manager.waitValkeyTLSPort(ctx, node, password, ports[n], []string{"CLUSTER", "NODES"}, "slave "+id); err != nil {
					return fmt.Errorf("TLS Valkey cluster replica role did not converge: %w", err)
				}
			}
		}
	}
	for n, node := range nodes {
		for _, want := range []string{"cluster_state:ok", "cluster_size:3"} {
			if err := manager.waitValkeyTLSPort(ctx, node, password, ports[n], []string{"CLUSTER", "INFO"}, want); err != nil {
				return fmt.Errorf("TLS Valkey cluster did not converge: %w", err)
			}
		}
	}
	lease.environment[prefix+"ENDPOINT"] = "rediss://" + net.JoinHostPort(valkeyTLSServerName, ports[0])
	lease.environment[prefix+"SERVER_NAME"] = valkeyTLSServerName
	lease.environment[prefix+"CA_FILE"] = filepath.Join(topology.directory, "ca.crt")
	lease.environment[prefix+"PASSWORD_FILE"] = filepath.Join(topology.directory, "password")
	for i, node := range nodes {
		suffix := string(rune('A' + i))
		if i >= 3 {
			suffix = "R" + string(rune('A'+i-3))
		}
		lease.environment[prefix+suffix+"_ADDRESS"] = net.JoinHostPort("127.0.0.1", ports[i])
		lease.environment[prefix+suffix+"_CONTAINER"] = node
	}
	lease.identities["valkey-tls-"+name] = identity
	return nil
}

// valkeyNodeLog is the tail of a node's server log, bounded and with the
// password redacted, for a startup failure's diagnostic.
func (manager Manager) valkeyNodeLog(ctx context.Context, node, password string) string {
	diagnostic := newBoundedDiagnosticWriter(password)
	_ = manager.Process(ctx, "docker", []string{"logs", "--tail", "40", node}, nil, &diagnostic, &diagnostic)
	return fmt.Sprintf("%q", diagnostic.String())
}
