package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/md5"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestDebPackageStructureAndIntegrity(t *testing.T) {
	fakeELF := append([]byte{0x7f, 'E', 'L', 'F', 2, 1, 1, 0}, bytes.Repeat([]byte{0x90}, 2048)...)
	service := []byte("[Unit]\nDescription=Test\n")
	readme := []byte("# LocalDNS\n")

	debPath := filepath.Join(t.TempDir(), "local-dns_1.0.0_amd64.deb")
	if err := writeDeb(debPath, "1.0.0", "amd64", fakeELF, service, readme, time.Unix(1700000000, 0).UTC()); err != nil {
		t.Fatalf("writeDeb failed: %v", err)
	}

	raw, err := os.ReadFile(debPath)
	if err != nil {
		t.Fatalf("read deb: %v", err)
	}

	if !bytes.HasPrefix(raw, []byte("!<arch>\n")) {
		t.Fatalf("missing ar magic header")
	}

	// Parse ar archive members strictly according to deb(5)
	pos := 8
	members := make(map[string][]byte)
	var order []string
	for pos < len(raw) {
		if pos+60 > len(raw) {
			t.Fatalf("truncated ar member header at offset %d", pos)
		}
		hdr := raw[pos : pos+60]
		if hdr[58] != '`' || hdr[59] != '\n' {
			t.Fatalf("invalid ar header trailer at offset %d: %q", pos, hdr[58:60])
		}
		name := strings.TrimSpace(string(hdr[0:16]))
		sizeStr := strings.TrimSpace(string(hdr[48:58]))
		size, err := strconv.Atoi(sizeStr)
		if err != nil {
			t.Fatalf("invalid size %q for %s: %v", sizeStr, name, err)
		}
		pos += 60
		if pos+size > len(raw) {
			t.Fatalf("truncated payload for %s", name)
		}
		members[name] = raw[pos : pos+size]
		order = append(order, name)
		pos += size
		if size%2 == 1 {
			if pos >= len(raw) || raw[pos] != '\n' {
				t.Fatalf("missing odd-size padding newline after %s", name)
			}
			pos++
		}
	}

	wantOrder := []string{"debian-binary", "control.tar.gz", "data.tar.gz"}
	if strings.Join(order, ",") != strings.Join(wantOrder, ",") {
		t.Fatalf("unexpected member order: got %v, want %v", order, wantOrder)
	}
	if string(members["debian-binary"]) != "2.0\n" {
		t.Fatalf("unexpected debian-binary: %q", string(members["debian-binary"]))
	}

	// Verify control.tar.gz entries & permissions & LF-only scripts
	ctrlFiles := readTarGzMap(t, members["control.tar.gz"])
	for _, script := range []string{"./postinst", "./prerm", "./postrm"} {
		info, ok := ctrlFiles[script]
		if !ok {
			t.Fatalf("missing control script %s", script)
		}
		if info.mode != 0o755 {
			t.Errorf("%s expected mode 0755, got %o", script, info.mode)
		}
		if bytes.Contains(info.data, []byte("\r\n")) {
			t.Errorf("%s contains CRLF line endings", script)
		}
	}
	if !bytes.Contains(ctrlFiles["./postinst"].data, []byte("99-local-dns.conf")) {
		t.Errorf("postinst should configure systemd-resolved drop-in")
	}
	if !bytes.Contains(ctrlFiles["./postrm"].data, []byte("99-local-dns.conf")) {
		t.Errorf("postrm should clean up systemd-resolved drop-in on remove/purge")
	}

	// Verify data.tar.gz entries, ELF header, and md5sums match
	dataFiles := readTarGzMap(t, members["data.tar.gz"])
	binEntry, ok := dataFiles["./usr/bin/local-dns"]
	if !ok {
		t.Fatalf("missing ./usr/bin/local-dns in data.tar.gz")
	}
	if binEntry.mode != 0o755 {
		t.Errorf("binary mode expected 0755, got %o", binEntry.mode)
	}
	if !bytes.HasPrefix(binEntry.data, []byte{0x7f, 'E', 'L', 'F'}) {
		t.Errorf("binary does not start with ELF magic")
	}

	// Cross-check md5sums against actual data.tar.gz payloads
	md5Lines := strings.Split(strings.TrimSpace(string(ctrlFiles["./md5sums"].data)), "\n")
	if len(md5Lines) == 0 {
		t.Fatalf("md5sums is empty")
	}
	for _, line := range md5Lines {
		parts := strings.SplitN(line, "  ", 2)
		if len(parts) != 2 {
			t.Fatalf("malformed md5sums line: %q", line)
		}
		entry, ok := dataFiles["./"+parts[1]]
		if !ok {
			t.Fatalf("md5sums references missing file %q", parts[1])
		}
		sum := md5.Sum(entry.data)
		if hex.EncodeToString(sum[:]) != parts[0] {
			t.Errorf("md5 mismatch for %s", parts[1])
		}
	}
}

type tarInfo struct {
	mode int64
	data []byte
}

func readTarGzMap(t *testing.T, gzBytes []byte) map[string]tarInfo {
	t.Helper()
	gzr, err := gzip.NewReader(bytes.NewReader(gzBytes))
	if err != nil {
		t.Fatalf("gzip open: %v", err)
	}
	defer gzr.Close()
	tr := tar.NewReader(gzr)
	out := make(map[string]tarInfo)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("tar read: %v", err)
		}
		var data []byte
		if hdr.Typeflag == tar.TypeReg {
			data, err = io.ReadAll(tr)
			if err != nil {
				t.Fatalf("tar read body %s: %v", hdr.Name, err)
			}
		}
		out[hdr.Name] = tarInfo{mode: hdr.Mode, data: data}
	}
	return out
}
