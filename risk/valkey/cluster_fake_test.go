package valkey

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// clusterFakeNode is one cluster member behind an in-process TLS pipe. Its
// scriptDB runs the production Lua for every EVAL, so profiles, the slot map
// read and decisions see exactly the facts set here.
type clusterFakeNode struct {
	mu   sync.Mutex
	db   *scriptDB
	hook func(request []string) string // a reply overriding EVAL, when set
}

func (n *clusterFakeNode) eval(request []string) string {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.hook != nil {
		if reply := n.hook(request); reply != "" {
			return reply
		}
	}
	keys, err := strconv.Atoi(request[2])
	if err != nil || keys < 0 || 3+keys > len(request) {
		return "-ERR bad EVAL\r\n"
	}
	values, err := n.db.executeScript(request[1], request[3:3+keys], request[3+keys:])
	if err != nil {
		return "-ERR " + strings.ReplaceAll(err.Error(), "\n", " ") + "\r\n"
	}
	return nativeArray(values)
}

// clusterFake serves the named nodes, keyed by "host:port", and returns a
// cluster seed transport dialling them in process.
type clusterFake struct {
	nodes   map[string]*clusterFakeNode
	seed    *nativeTransport
	mu      sync.Mutex
	dials   map[string]int
	workers sync.WaitGroup
}

func clusterFakeTLS(t *testing.T, hosts []string) (*tls.Config, *tls.Config) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: hosts[0]}, DNSNames: hosts, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	return &tls.Config{RootCAs: roots, ServerName: hosts[0], MinVersion: tls.VersionTLS12}, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS12}
}

// newClusterFake builds a seed for topology at seedAddress over nodes; hosts
// are the ClusterHosts and the certificate names.
func newClusterFake(t *testing.T, topology, seedAddress string, hosts []string, nodes map[string]*clusterFakeNode) *clusterFake {
	t.Helper()
	clientTLS, serverTLS := clusterFakeTLS(t, hosts)
	credential, err := newNativeCredential("default", []byte("fixture-password"))
	if err != nil {
		t.Fatal(err)
	}
	seed, err := newNativeTransport(nativeTransportConfig{endpoint: "rediss://" + seedAddress, tls: clientTLS, credential: credential, timeout: time.Second, poolSize: 2, topology: topology, clusterHosts: hosts})
	if err != nil {
		t.Fatal(err)
	}
	f := &clusterFake{nodes: nodes, seed: seed, dials: map[string]int{}}
	hello := "+OK\r\n*6\r\n$7\r\nversion\r\n$5\r\n8.0.0\r\n$5\r\nproto\r\n:2\r\n$4\r\nmode\r\n$7\r\ncluster\r\n"
	seed.dial = func(ctx context.Context, address string) (net.Conn, error) {
		node := f.nodes[address]
		if node == nil {
			return nil, errors.New("no such fake node")
		}
		f.mu.Lock()
		f.dials[address]++
		f.mu.Unlock()
		client, server := net.Pipe()
		f.workers.Add(1)
		go func() {
			defer f.workers.Done()
			defer server.Close()
			// The server outlives the seed's own operation bound, so the
			// owner's timeout, not the fake's, ends a slow exchange.
			_ = server.SetDeadline(time.Now().Add(seed.config.timeout + 2*time.Second))
			secured := tls.Server(server, serverTLS)
			defer secured.Close()
			if secured.HandshakeContext(ctx) != nil {
				return
			}
			reader := bufio.NewReader(secured)
			auth, err := readNativeRequest(reader)
			if err != nil || !reflect.DeepEqual(auth, []string{"AUTH", "default", "fixture-password"}) {
				return
			}
			if hello2, err := readNativeRequest(reader); err != nil || !reflect.DeepEqual(hello2, []string{"HELLO", "2"}) {
				return
			}
			if _, err := io.WriteString(secured, hello); err != nil {
				return
			}
			for {
				request, err := readNativeRequest(reader)
				if err != nil {
					return
				}
				if request[0] != "EVAL" || len(request) < 3 {
					return
				}
				if _, err := io.WriteString(secured, node.eval(request)); err != nil {
					return
				}
			}
		}()
		return client, nil
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if returned, _ := closeWithin(func() error { return seed.close(ctx) }); !returned {
			t.Error("the fake cluster's seed did not close")
			return
		}
		f.workers.Wait()
	})
	return f
}

// threeShardNodes is clusterThreeShardNodes as seen from the node whose ID
// repeats self, with each node's config epoch from epochs.
func threeShardNodes(self byte, epochs [3]int) string {
	var lines []string
	for i, line := range strings.Split(strings.TrimSuffix(clusterThreeShardNodes(), "\n"), "\n") {
		line = strings.Replace(line, "myself,master", "master", 1)
		if line[0] == self {
			line = strings.Replace(line, " master ", " myself,master ", 1)
		}
		words := strings.Fields(line)
		words[6] = strconv.Itoa(epochs[i])
		lines = append(lines, strings.Join(words, " "))
	}
	return strings.Join(lines, "\n") + "\n"
}

// threeShardFake serves a healthy three-primary cluster whose members
// announce valkey-a.test, valkey-b.test and valkey-c.test.
func threeShardFake(t *testing.T) (*clusterFake, map[byte]*clusterFakeNode) {
	t.Helper()
	byID := map[byte]*clusterFakeNode{}
	nodes := map[string]*clusterFakeNode{}
	for i, id := range []byte{'a', 'b', 'c'} {
		db := newScriptDB()
		db.info = strings.Replace(strings.Replace(replicatedPrimaryInfo(), "connected_slaves:1", "connected_slaves:0", 1), strings.Repeat("b", 40), strings.Repeat(string(rune('d'+i)), 40), 1)
		db.clusterInfo = strings.Replace(clusterThreeShardInfo(), "cluster_my_epoch:1", "cluster_my_epoch:"+strconv.Itoa(i+1), 1)
		db.clusterID = strings.Repeat(string(id), 40)
		db.clusterNodes = threeShardNodes(id, [3]int{1, 2, 3})
		node := &clusterFakeNode{db: db}
		byID[id] = node
		nodes["valkey-"+string(id)+".test:700"+strconv.Itoa(i+1)] = node
	}
	return newClusterFake(t, TopologyCluster, "valkey-a.test:7001", []string{"valkey-a.test", "valkey-b.test", "valkey-c.test"}, nodes), byID
}

// probesPerShard returns one single-key slot probe for each shard index.
func probesPerShard(t *testing.T, m *clusterMap) map[int]string {
	t.Helper()
	probes := map[int]string{}
	for i := 0; len(probes) < len(m.shards) && i < 1000; i++ {
		key := "irv2:{tenant-" + strconv.Itoa(i) + "}:probe"
		if shard := int(m.owner[clusterHashSlot(key)]); probes[shard] == "" {
			probes[shard] = key
		}
	}
	if len(probes) != len(m.shards) {
		t.Fatal("no probe for every shard")
	}
	return probes
}

const clusterWhoami = "return {redis.call('CLUSTER','MYID'), 'routed'}"
