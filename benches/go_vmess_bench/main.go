// Go VMess production data-path benchmark (GH #452 / bd nuolo).
//
// Mirrors benches/vmess_bench.rs: real loopback TCP socket, production Go VMess
// client data path (encoding.ClientSession + common/crypto AuthenticationWriter /
// AuthenticationReader via EncodeRequestBody / DecodeResponseBody), and a
// lightweight echo peer driven by production encoding.ServerSession.
//
// Usage (from this directory):
//
//	go run . [--quick] [--transports tcp,udp] [--ciphers aes128gcm,chacha20]
//	         [--sizes 64,1024,8192,65536,1048576] [--concurrency 1,32,128]
//	         [--duration-ms 500] [--warmup-ms 250] [--repeats 3] [--out csv]
package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/uuid"
	"github.com/xtls/xray-core/proxy/vmess"
	"github.com/xtls/xray-core/proxy/vmess/encoding"
)

const (
	sampleUUID        = "66ad4540-b58c-4ad2-9926-ea63445a9b57"
	udpSingleChunkCap = 8110 // Go AuthenticationWriter: buf.Size(8192)-tag(16)-size(2)-maxPad(64)
	latencyRing       = 4096
	readChunkSize     = 16 * 1024
)

type transport int

const (
	transportTCP transport = iota
	transportUDP
)

func (t transport) name() string {
	if t == transportUDP {
		return "udp"
	}
	return "tcp"
}

func parseTransport(s string) (transport, error) {
	switch s {
	case "tcp":
		return transportTCP, nil
	case "udp":
		return transportUDP, nil
	default:
		return 0, fmt.Errorf("unknown transport %q (expected tcp|udp)", s)
	}
}

type cipherKind int

const (
	cipherAES128GCM cipherKind = iota
	cipherChaCha20
)

func (c cipherKind) name() string {
	if c == cipherChaCha20 {
		return "chacha20"
	}
	return "aes128gcm"
}

func (c cipherKind) security() protocol.SecurityType {
	if c == cipherChaCha20 {
		return protocol.SecurityType_CHACHA20_POLY1305
	}
	return protocol.SecurityType_AES128_GCM
}

func parseCipher(s string) (cipherKind, error) {
	switch s {
	case "aes128gcm", "aes-128-gcm":
		return cipherAES128GCM, nil
	case "chacha20", "chacha20-poly1305":
		return cipherChaCha20, nil
	default:
		return 0, fmt.Errorf("unknown cipher %q (expected aes128gcm|chacha20)", s)
	}
}

type options struct {
	transports  []transport
	ciphers     []cipherKind
	payloads    []int
	concurrency []int
	durationMs  int
	warmupMs    int
	repeats     int
	out         string
	quick       bool
}

func fullOptions() options {
	return options{
		transports:  []transport{transportTCP, transportUDP},
		ciphers:     []cipherKind{cipherAES128GCM, cipherChaCha20},
		payloads:    []int{64, 1024, 8192, 65536, 1048576},
		concurrency: []int{1, 32, 128},
		durationMs:  500,
		warmupMs:    250,
		repeats:     3,
	}
}

func quickOptions() options {
	return options{
		transports:  []transport{transportTCP, transportUDP},
		ciphers:     []cipherKind{cipherAES128GCM, cipherChaCha20},
		payloads:    []int{64, 1024, 8192},
		concurrency: []int{1, 32},
		durationMs:  100,
		warmupMs:    50,
		repeats:     1,
		quick:       true,
	}
}

func parseIntList(s, what string) ([]int, error) {
	parts := strings.Split(s, ",")
	out := make([]int, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		v, err := strconv.Atoi(p)
		if err != nil {
			return nil, fmt.Errorf("invalid %s value %q", what, p)
		}
		out = append(out, v)
	}
	return out, nil
}

func parseArgs() (options, error) {
	opts := fullOptions()
	args := os.Args[1:]
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--help", "-h":
			printHelp()
			os.Exit(0)
		case "--quick":
			opts = quickOptions()
		case "--transports":
			i++
			if i >= len(args) {
				return opts, errors.New("--transports needs a value")
			}
			opts.transports = nil
			for _, s := range strings.Split(args[i], ",") {
				t, err := parseTransport(s)
				if err != nil {
					return opts, err
				}
				opts.transports = append(opts.transports, t)
			}
		case "--ciphers":
			i++
			if i >= len(args) {
				return opts, errors.New("--ciphers needs a value")
			}
			opts.ciphers = nil
			for _, s := range strings.Split(args[i], ",") {
				c, err := parseCipher(s)
				if err != nil {
					return opts, err
				}
				opts.ciphers = append(opts.ciphers, c)
			}
		case "--sizes":
			i++
			if i >= len(args) {
				return opts, errors.New("--sizes needs a value")
			}
			v, err := parseIntList(args[i], "size")
			if err != nil {
				return opts, err
			}
			opts.payloads = v
		case "--concurrency":
			i++
			if i >= len(args) {
				return opts, errors.New("--concurrency needs a value")
			}
			v, err := parseIntList(args[i], "concurrency")
			if err != nil {
				return opts, err
			}
			opts.concurrency = v
		case "--duration-ms":
			i++
			if i >= len(args) {
				return opts, errors.New("--duration-ms needs a value")
			}
			v, err := strconv.Atoi(args[i])
			if err != nil {
				return opts, fmt.Errorf("invalid --duration-ms %q", args[i])
			}
			opts.durationMs = v
		case "--warmup-ms":
			i++
			if i >= len(args) {
				return opts, errors.New("--warmup-ms needs a value")
			}
			v, err := strconv.Atoi(args[i])
			if err != nil {
				return opts, fmt.Errorf("invalid --warmup-ms %q", args[i])
			}
			opts.warmupMs = v
		case "--repeats":
			i++
			if i >= len(args) {
				return opts, errors.New("--repeats needs a value")
			}
			v, err := strconv.Atoi(args[i])
			if err != nil {
				return opts, fmt.Errorf("invalid --repeats %q", args[i])
			}
			opts.repeats = v
		case "--out":
			i++
			if i >= len(args) {
				return opts, errors.New("--out needs a path")
			}
			opts.out = args[i]
		default:
			return opts, fmt.Errorf("unknown argument %q (try --help)", args[i])
		}
	}
	if len(opts.concurrency) == 0 || len(opts.payloads) == 0 {
		return opts, errors.New("concurrency and payload lists must not be empty")
	}
	if opts.repeats < 1 {
		return opts, errors.New("--repeats must be >= 1")
	}
	return opts, nil
}

func printHelp() {
	fmt.Printf(`vmess_bench (Go) — VMess production client data-path benchmark (GH #452)

USAGE:
  go run . [OPTIONS]

OPTIONS:
  --quick                 small smoke matrix (short duration, 1 repeat)
  --transports LIST       tcp,udp (default: tcp,udp)
  --ciphers LIST          aes128gcm,chacha20 (default: both)
  --sizes LIST            payload bytes (default: 64,1024,8192,65536,1048576)
  --concurrency LIST      connections (default: 1,32,128; 512 allowed)
  --duration-ms N         measured window per repeat (default: 500)
  --warmup-ms N           warm-up window per combo (default: 250)
  --repeats N             measured repeats per combo (default: 3)
  --out FILE              write detailed per-repeat CSV rows to FILE
  -h, --help              show this help

NOTES:
  UDP datagrams > %d B exceed the Go VMess single-chunk capacity and are
  reported as skipped rows.
`, udpSingleChunkCap)
}

// ============================================================================
// Production encoding client / peer server
// ============================================================================

type clientConn struct {
	raw        net.Conn
	session    *encoding.ClientSession
	bodyWriter buf.Writer
	bodyReader buf.Reader
}

func newBenchRequest(cmd protocol.RequestCommand, sec protocol.SecurityType, destPort uint16) (*protocol.RequestHeader, error) {
	id, err := uuid.ParseString(sampleUUID)
	if err != nil {
		return nil, err
	}
	account := &vmess.MemoryAccount{ID: protocol.NewID(id), Security: sec}
	user := &protocol.MemoryUser{Account: account, Email: "bench@example.com"}
	return &protocol.RequestHeader{
		Version:  encoding.Version,
		User:     user,
		Command:  cmd,
		Address:  xnet.LocalHostIP,
		Port:     xnet.Port(destPort),
		Security: sec,
		Option:   protocol.RequestOptionChunkStream | protocol.RequestOptionChunkMasking | protocol.RequestOptionGlobalPadding,
	}, nil
}

func setupClient(addr string, cmd protocol.RequestCommand, sec protocol.SecurityType) (*clientConn, error) {
	raw, err := net.Dial("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("dial: %w", err)
	}
	request, err := newBenchRequest(cmd, sec, 80)
	if err != nil {
		raw.Close()
		return nil, err
	}
	session := encoding.NewClientSession(context.Background(), 0)
	if err := session.EncodeRequestHeader(request, raw); err != nil {
		raw.Close()
		return nil, fmt.Errorf("encode request header: %w", err)
	}
	bodyWriter, err := session.EncodeRequestBody(request, raw)
	if err != nil {
		raw.Close()
		return nil, fmt.Errorf("encode request body: %w", err)
	}
	reader := &buf.BufferedReader{Reader: buf.NewReader(raw)}
	if _, err := session.DecodeResponseHeader(reader); err != nil {
		raw.Close()
		return nil, fmt.Errorf("decode response header: %w", err)
	}
	bodyReader, err := session.DecodeResponseBody(request, reader)
	if err != nil {
		raw.Close()
		return nil, fmt.Errorf("decode response body: %w", err)
	}
	return &clientConn{raw: raw, session: session, bodyWriter: bodyWriter, bodyReader: bodyReader}, nil
}

func writePayload(w buf.Writer, payload []byte) error {
	mb := buf.MultiBuffer{buf.FromBytes(payload)}
	return w.WriteMultiBuffer(mb)
}

func readPayload(r buf.Reader, payload []byte, fullVerify bool) error {
	payloadLen := len(payload)
	got := 0
	for got < payloadLen {
		mb, err := r.ReadMultiBuffer()
		if !mb.IsEmpty() {
			for _, b := range mb {
				data := b.Bytes()
				n := len(data)
				if got+n > payloadLen {
					buf.ReleaseMulti(mb)
					return fmt.Errorf("echo overrun: got=%d chunk=%d want=%d", got, n, payloadLen)
				}
				expect := payload[got : got+n]
				if n > 0 {
					if fullVerify {
						if !bytes.Equal(data, expect) {
							buf.ReleaseMulti(mb)
							return errors.New("echo payload mismatch")
						}
					} else if data[0] != expect[0] || data[n-1] != expect[n-1] {
						buf.ReleaseMulti(mb)
						return errors.New("echo payload mismatch (head/tail)")
					}
				}
				got += n
			}
			buf.ReleaseMulti(mb)
		}
		if got >= payloadLen {
			return nil
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func echoRoundConcurrent(w buf.Writer, r buf.Reader, payload []byte, fullVerify bool) error {
	werrCh := make(chan error, 1)
	go func() {
		werrCh <- writePayload(w, payload)
	}()
	rerr := readPayload(r, payload, fullVerify)
	werr := <-werrCh
	if werr != nil {
		return werr
	}
	return rerr
}

// servePeer conn: production ServerSession decode header, encode response header,
// then echo body chunks until client EOF/termination.
func servePeer(conn net.Conn, validator *vmess.TimedUserValidator, history *encoding.SessionHistory) {
	defer conn.Close()
	reader := &buf.BufferedReader{Reader: buf.NewReader(conn)}
	session := encoding.NewServerSession(validator, history)
	request, err := session.DecodeRequestHeader(reader, false)
	if err != nil {
		return
	}
	response := &protocol.ResponseHeader{Option: request.Option, Command: nil}
	session.EncodeResponseHeader(response, conn)
	bodyWriter, err := session.EncodeResponseBody(request, conn)
	if err != nil {
		return
	}
	bodyReader, err := session.DecodeRequestBody(request, reader)
	if err != nil {
		return
	}
	for {
		mb, err := bodyReader.ReadMultiBuffer()
		if !mb.IsEmpty() {
			if werr := bodyWriter.WriteMultiBuffer(mb); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func runAcceptLoop(ln net.Listener, validator *vmess.TimedUserValidator, history *encoding.SessionHistory, liveConns *atomic.Int64) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		liveConns.Add(1)
		go func(c net.Conn) {
			defer liveConns.Add(-1)
			servePeer(c, validator, history)
		}(conn)
	}
}

// ============================================================================
// Workers
// ============================================================================

type workerCfg struct {
	addr    string
	cmd     protocol.RequestCommand
	sec     protocol.SecurityType
	payload []byte
	start   <-chan struct{}
	stop    <-chan struct{}
}

type workerResult struct {
	latencies []int64
	bytes     int64
	rounds    int64
	err       error
}

func recordLatency(ring []int64, count int64, ns int64) {
	ring[count%int64(len(ring))] = ns
}

func runWorker(cfg workerCfg, readyCh chan<- error, wg *sync.WaitGroup, resCh chan<- workerResult) {
	defer wg.Done()
	out := workerResult{latencies: make([]int64, latencyRing)}
	cc, err := setupClient(cfg.addr, cfg.cmd, cfg.sec)
	if err != nil {
		readyCh <- err
		out.err = err
		resCh <- out
		return
	}

	if err := echoRoundConcurrent(cc.bodyWriter, cc.bodyReader, cfg.payload, true); err != nil {
		cc.raw.Close()
		readyCh <- fmt.Errorf("warmup: %w", err)
		out.err = err
		resCh <- out
		return
	}

	if cfg.cmd == protocol.RequestCommandTCP {
		readyCh <- nil
		runTCPMeasured(cfg, cc, &out)
		resCh <- out
		return
	}
	readyCh <- nil
	runUDPMeasured(cfg, cc, &out)
	resCh <- out
}

func runTCPMeasured(cfg workerCfg, cc *clientConn, out *workerResult) {
	writeReq := make(chan struct{})
	writeDone := make(chan error)
	readDone := make(chan error)
	done := make(chan struct{})
	var gwg sync.WaitGroup
	gwg.Add(2)

	go func() {
		defer gwg.Done()
		for {
			select {
			case <-done:
				return
			case <-writeReq:
				err := writePayload(cc.bodyWriter, cfg.payload)
				select {
				case writeDone <- err:
				case <-done:
					return
				}
				if err != nil {
					return
				}
			}
		}
	}()
	go func() {
		defer gwg.Done()
		for {
			err := readPayload(cc.bodyReader, cfg.payload, false)
			select {
			case readDone <- err:
			case <-done:
				return
			}
			if err != nil {
				return
			}
		}
	}()

	<-cfg.start
loop:
	for {
		select {
		case <-cfg.stop:
			break loop
		default:
		}
		t0 := nowNs()
		select {
		case writeReq <- struct{}{}:
		case <-cfg.stop:
			break loop
		}
		rerr := <-readDone
		werr := <-writeDone
		if rerr != nil {
			out.err = rerr
			break loop
		}
		if werr != nil {
			out.err = werr
			break loop
		}
		recordLatency(out.latencies, out.rounds, int64(nowNs()-t0))
		out.bytes += int64(len(cfg.payload))
		out.rounds++
	}
	close(done)
	cc.raw.Close()
	gwg.Wait()
}

func runUDPMeasured(cfg workerCfg, cc *clientConn, out *workerResult) {
	<-cfg.start
loop:
	for {
		select {
		case <-cfg.stop:
			break loop
		default:
		}
		t0 := nowNs()
		if err := writePayload(cc.bodyWriter, cfg.payload); err != nil {
			out.err = err
			break loop
		}
		if err := readPayload(cc.bodyReader, cfg.payload, false); err != nil {
			out.err = err
			break loop
		}
		recordLatency(out.latencies, out.rounds, int64(nowNs()-t0))
		out.bytes += int64(len(cfg.payload))
		out.rounds++
	}
	cc.raw.Close()
}

// ============================================================================
// Measurement / output
// ============================================================================

type runMetrics struct {
	elapsedMs        float64
	totalBytes       int64
	totalRounds      int64
	p50Us            float64
	p95Us            float64
	p99Us            float64
	maxUs            float64
	allocCount       int64
	allocBytes       int64
	allocsPerGiB     float64
	allocBytesPerGiB float64
	heapBeforeMb     float64
	heapPeakMb       float64
	heapAfterMb      float64
	rssBeforeMb      float64
	rssPeakMb        float64
	rssAfterMb       float64
}

func percentileUs(sorted []int64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(float64(len(sorted))*p+0.999999999) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return float64(sorted[idx]) / 1000.0
}

type loadEnv struct {
	addr      string
	cmd       protocol.RequestCommand
	sec       protocol.SecurityType
	payload   []byte
	liveConns *atomic.Int64
}

func runLoad(env *loadEnv, concurrency int, durationMs int) (runMetrics, error) {
	var m runMetrics
	startCh := make(chan struct{})
	stopCh := make(chan struct{})
	readyCh := make(chan error, concurrency)
	resCh := make(chan workerResult, concurrency)
	var wg sync.WaitGroup
	for range concurrency {
		wg.Add(1)
		go runWorker(workerCfg{
			addr:    env.addr,
			cmd:     env.cmd,
			sec:     env.sec,
			payload: env.payload,
			start:   startCh,
			stop:    stopCh,
		}, readyCh, &wg, resCh)
	}

	var firstSetupErr error
	for range concurrency {
		if err := <-readyCh; err != nil && firstSetupErr == nil {
			firstSetupErr = err
		}
	}
	if firstSetupErr != nil {
		close(startCh)
		close(stopCh)
		wg.Wait()
		return m, firstSetupErr
	}

	var memBefore runtime.MemStats
	runtime.ReadMemStats(&memBefore)
	rssBefore := currentRSSMiB()
	t0 := nowNs()
	close(startCh)
	deadline := t0 + uint64(durationMs)*1_000_000
	heapPeak := memBefore.HeapAlloc
	rssPeak := rssBefore
	for nowNs() < deadline {
		remain := time.Duration(int64(deadline-nowNs())) * time.Nanosecond
		if remain > 20*time.Millisecond {
			remain = 20 * time.Millisecond
		}
		if remain > 0 {
			time.Sleep(remain)
		}
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		if ms.HeapAlloc > heapPeak {
			heapPeak = ms.HeapAlloc
		}
		if rss := currentRSSMiB(); rss > rssPeak {
			rssPeak = rss
		}
	}
	close(stopCh)
	wg.Wait()
	elapsedNs := nowNs() - t0
	var memDataAfter runtime.MemStats
	runtime.ReadMemStats(&memDataAfter)

	var totalBytes, totalRounds int64
	var latAll []int64
	var firstRunErr error
	for range concurrency {
		out := <-resCh
		if out.err != nil && firstRunErr == nil {
			firstRunErr = out.err
		}
		totalBytes += out.bytes
		totalRounds += out.rounds
		latAll = append(latAll, out.latencies[:min(len(out.latencies), int(out.rounds))]...)
	}
	if firstRunErr != nil {
		return m, firstRunErr
	}

	sort.Slice(latAll, func(i, j int) bool { return latAll[i] < latAll[j] })

	cleanupDeadline := time.Now().Add(3 * time.Second)
	for env.liveConns.Load() != 0 && time.Now().Before(cleanupDeadline) {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(10 * time.Millisecond)
	runtime.GC()
	var memAfter runtime.MemStats
	runtime.ReadMemStats(&memAfter)
	rssAfter := currentRSSMiB()

	allocCount := int64(memDataAfter.Mallocs - memBefore.Mallocs)
	allocBytes := int64(memDataAfter.TotalAlloc - memBefore.TotalAlloc)
	gib := float64(totalBytes) / (1024 * 1024 * 1024)
	perGiB := func(v int64) float64 {
		if gib <= 0 {
			return 0
		}
		return float64(v) / gib
	}
	m = runMetrics{
		elapsedMs:   float64(elapsedNs) / 1e6,
		totalBytes:  totalBytes,
		totalRounds: totalRounds,
		p50Us:       percentileUs(latAll, 0.50),
		p95Us:       percentileUs(latAll, 0.95),
		p99Us:       percentileUs(latAll, 0.99),
		maxUs: func() float64 {
			if len(latAll) == 0 {
				return 0
			}
			return float64(latAll[len(latAll)-1]) / 1000.0
		}(),
		allocCount:       allocCount,
		allocBytes:       allocBytes,
		allocsPerGiB:     perGiB(allocCount),
		allocBytesPerGiB: perGiB(allocBytes),
		heapBeforeMb:     float64(memBefore.HeapAlloc) / 1024 / 1024,
		heapPeakMb:       float64(heapPeak) / 1024 / 1024,
		heapAfterMb:      float64(memAfter.HeapAlloc) / 1024 / 1024,
		rssBeforeMb:      rssBefore,
		rssPeakMb:        rssPeak,
		rssAfterMb:       rssAfter,
	}
	return m, nil
}

const csvHeader = "status,transport,cipher,payload,concurrency,repeat,payload_mib,elapsed_ms,throughput_mib_s,rounds,p50_us,p95_us,p99_us,max_us,alloc_count,alloc_bytes,allocs_per_gib,alloc_bytes_per_gib,heap_before_mb,heap_peak_mb,heap_after_mb,rss_before_mb,rss_peak_mb,rss_after_mb,note"

func okRow(tr transport, ci cipherKind, payload, conc, repeat int, m runMetrics) string {
	thr := 0.0
	if m.elapsedMs > 0 {
		thr = (float64(m.totalBytes) / (1024 * 1024)) / (m.elapsedMs / 1000)
	}
	return fmt.Sprintf(
		"ok,%s,%s,%d,%d,%d,%.4f,%.2f,%.2f,%d,%.1f,%.1f,%.1f,%.1f,%d,%d,%.1f,%.2f,%.3f,%.3f,%.3f,%.2f,%.2f,%.2f,",
		tr.name(), ci.name(), payload, conc, repeat,
		float64(m.totalBytes)/(1024*1024),
		m.elapsedMs, thr, m.totalRounds,
		m.p50Us, m.p95Us, m.p99Us, m.maxUs,
		m.allocCount, m.allocBytes, m.allocsPerGiB, m.allocBytesPerGiB,
		m.heapBeforeMb, m.heapPeakMb, m.heapAfterMb,
		m.rssBeforeMb, m.rssPeakMb, m.rssAfterMb,
	)
}

func skippedRow(tr transport, ci cipherKind, payload, conc int, note string) string {
	return fmt.Sprintf("skipped,%s,%s,%d,%d,0,,,,,,,,,,,,,,,,,,,%s", tr.name(), ci.name(), payload, conc, note)
}

func median(v []float64) float64 {
	if len(v) == 0 {
		return 0
	}
	sort.Float64s(v)
	return v[len(v)/2]
}

func summarize(tr transport, ci cipherKind, payload, conc int, ms []runMetrics, idleHeap, idleRss float64) {
	thr := make([]float64, len(ms))
	p50 := make([]float64, len(ms))
	p95 := make([]float64, len(ms))
	p99 := make([]float64, len(ms))
	allocs := make([]float64, len(ms))
	allocB := make([]float64, len(ms))
	peakRss := 0.0
	for i, m := range ms {
		if m.elapsedMs > 0 {
			thr[i] = (float64(m.totalBytes) / (1024 * 1024)) / (m.elapsedMs / 1000)
		}
		p50[i], p95[i], p99[i] = m.p50Us, m.p95Us, m.p99Us
		allocs[i], allocB[i] = m.allocsPerGiB, m.allocBytesPerGiB
		if m.rssPeakMb > peakRss {
			peakRss = m.rssPeakMb
		}
	}
	minThr, maxThr := thr[0], thr[0]
	for _, v := range thr {
		if v < minThr {
			minThr = v
		}
		if v > maxThr {
			maxThr = v
		}
	}
	last := ms[len(ms)-1]
	fmt.Printf(
		"[%s/%s/%dB/c%d] thr=%.1f MiB/s (n=%d min=%.1f max=%.1f) p50/p95/p99=%.1f/%.1f/%.1f us | allocs=%.0f/GiB alloc=%.1f MiB/GiB | rss idle=%.1f peak=%.1f after=%.1f MB | heap idle=%.1f active=%.1f peak=%.1f after=%.1f MB | rounds=%d\n",
		ci.name(), tr.name(), payload, conc,
		median(thr), len(ms), minThr, maxThr,
		median(p50), median(p95), median(p99),
		median(allocs), median(allocB)/(1024*1024),
		idleRss, peakRss, last.rssAfterMb,
		idleHeap, last.heapBeforeMb, last.heapPeakMb, last.heapAfterMb,
		last.totalRounds,
	)
}

func runCombo(opts options, tr transport, ci cipherKind, payloadLen, conc int, writer *bufWriter) error {
	if tr == transportUDP && payloadLen > udpSingleChunkCap {
		note := fmt.Sprintf("payload exceeds Go VMess single-chunk capacity %dB", udpSingleChunkCap)
		fmt.Printf("[skip %s/udp/%dB/c%d] %s\n", ci.name(), payloadLen, conc, note)
		if writer != nil {
			if err := writer.row(skippedRow(tr, ci, payloadLen, conc, note)); err != nil {
				return err
			}
		}
		return nil
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	validator := vmess.NewTimedUserValidator()
	id, err := uuid.ParseString(sampleUUID)
	if err != nil {
		ln.Close()
		return err
	}
	account := &vmess.MemoryAccount{ID: protocol.NewID(id), Security: ci.security()}
	if err := validator.Add(&protocol.MemoryUser{Account: account, Email: "bench@example.com"}); err != nil {
		ln.Close()
		return err
	}
	history := encoding.NewSessionHistory()
	var liveConns atomic.Int64
	go runAcceptLoop(ln, validator, history, &liveConns)

	cmd := protocol.RequestCommandTCP
	if tr == transportUDP {
		cmd = protocol.RequestCommandUDP
	}
	payload := make([]byte, payloadLen)
	for i := range payload {
		payload[i] = byte(i % 251)
	}

	time.Sleep(5 * time.Millisecond)
	var memIdle runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&memIdle)
	idleHeap := float64(memIdle.HeapAlloc) / 1024 / 1024
	idleRss := currentRSSMiB()

	env := &loadEnv{
		addr:      ln.Addr().String(),
		cmd:       cmd,
		sec:       ci.security(),
		payload:   payload,
		liveConns: &liveConns,
	}

	if opts.warmupMs > 0 {
		if _, err := runLoad(env, conc, opts.warmupMs); err != nil {
			ln.Close()
			history.Close()
			return fmt.Errorf("warmup %s %dB c%d: %w", tr.name(), payloadLen, conc, err)
		}
	}
	measured := make([]runMetrics, 0, opts.repeats)
	for repeat := range opts.repeats {
		m, err := runLoad(env, conc, opts.durationMs)
		if err != nil {
			ln.Close()
			history.Close()
			return fmt.Errorf("run %s %dB c%d repeat %d: %w", tr.name(), payloadLen, conc, repeat, err)
		}
		measured = append(measured, m)
		if writer != nil {
			if err := writer.row(okRow(tr, ci, payloadLen, conc, repeat, m)); err != nil {
				ln.Close()
				history.Close()
				return err
			}
		}
	}
	summarize(tr, ci, payloadLen, conc, measured, idleHeap, idleRss)
	ln.Close()
	_ = history.Close()
	return nil
}

type bufWriter struct {
	f *os.File
}

func (b *bufWriter) row(line string) error {
	_, err := io.WriteString(b.f, line+"\n")
	return err
}

func main() {
	opts, err := parseArgs()
	if err != nil {
		fmt.Fprintf(os.Stderr, "vmess_bench(go): %v\n", err)
		os.Exit(2)
	}

	var writer *bufWriter
	if opts.out != "" {
		f, err := os.Create(opts.out)
		if err != nil {
			fmt.Fprintf(os.Stderr, "vmess_bench(go): create %s: %v\n", opts.out, err)
			os.Exit(2)
		}
		defer f.Close()
		writer = &bufWriter{f: f}
		if _, err := io.WriteString(f, csvHeader+"\n"); err != nil {
			fmt.Fprintf(os.Stderr, "vmess_bench(go): write header: %v\n", err)
			os.Exit(2)
		}
	}

	fmt.Printf(
		"vmess_bench(go): go=%s os=%s arch=%s cpus=%d transports=%v ciphers=%v payloads=%v concurrency=%v duration_ms=%d warmup_ms=%d repeats=%d quick=%v\n",
		runtime.Version(), runtime.GOOS, runtime.GOARCH, runtime.NumCPU(),
		opts.transports, opts.ciphers, opts.payloads, opts.concurrency,
		opts.durationMs, opts.warmupMs, opts.repeats, opts.quick,
	)

	for _, tr := range opts.transports {
		for _, ci := range opts.ciphers {
			for _, payload := range opts.payloads {
				for _, conc := range opts.concurrency {
					if err := runCombo(opts, tr, ci, payload, conc, writer); err != nil {
						fmt.Fprintf(os.Stderr, "vmess_bench(go): FAILED: %v\n", err)
						os.Exit(1)
					}
				}
			}
		}
	}
}
