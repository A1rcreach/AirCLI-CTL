package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/A1rcreach/AirCLI-CTL/internal/api"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/bounded"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/clock"
	"github.com/A1rcreach/AirCLI-CTL/internal/primitive/ids"
	"github.com/spf13/cobra"
)

const backupMagic = "AIRCTL-BKP1"

func adminBackupCmd() *cobra.Command {
	var passFile, outPath string
	bkp := &cobra.Command{
		Use:   "backup",
		Short: "Create an AES-256-GCM encrypted backup of the control-plane database and master key",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			pass, err := readPassphrase(passFile)
			if err != nil {
				return err
			}
			l := installLayout()
			files := []string{
				l.ControlDB(),
				l.DB(),
				l.CredFile(api.CTLMasterKeyOwner, api.CTLMasterKey),
			}
			if err := createEncryptedBackup(outPath, pass, l.Root, files); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "backup written to %s\n", outPath)
			return nil
		},
	}
	bkp.Flags().StringVar(&outPath, "out", "", "output encrypted backup path")
	bkp.Flags().StringVar(&passFile, "passphrase-file", "", "file containing encryption passphrase")
	_ = bkp.MarkFlagRequired("out")
	return bkp
}

func adminRestoreCmd() *cobra.Command {
	var passFile, inPath, destDir string
	rst := &cobra.Command{
		Use:   "restore",
		Short: "Restore an AES-256-GCM encrypted control-plane backup",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			pass, err := readPassphrase(passFile)
			if err != nil {
				return err
			}
			if destDir == "" {
				destDir = installLayout().Root
			}
			if err := restoreEncryptedBackup(inPath, pass, destDir); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "backup restored into %s\n", destDir)
			return nil
		},
	}
	rst.Flags().StringVar(&inPath, "in", "", "input encrypted backup path")
	rst.Flags().StringVar(&destDir, "dest", "", "destination root directory (default install root)")
	rst.Flags().StringVar(&passFile, "passphrase-file", "", "file containing decryption passphrase")
	_ = rst.MarkFlagRequired("in")
	return rst
}

func readPassphrase(path string) ([]byte, error) {
	if path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		p := bytes.TrimSpace(b)
		if len(p) < 12 {
			return nil, errors.New("passphrase must be at least 12 bytes")
		}
		return p, nil
	}
	return nil, errors.New("--passphrase-file is required")
}

func pbkdf2SHA256(password, salt []byte, iter, keyLen int) []byte {
	prf := func(key, data []byte) []byte {
		h := hmac.New(sha256.New, key)
		h.Write(data)
		return h.Sum(nil)
	}
	numBlocks := (keyLen + 31) / 32
	var dk []byte
	for block := 1; block <= numBlocks; block++ {
		u := make([]byte, len(salt)+4)
		copy(u, salt)
		u[len(salt)] = byte(block >> 24)
		u[len(salt)+1] = byte(block >> 16)
		u[len(salt)+2] = byte(block >> 8)
		u[len(salt)+3] = byte(block)
		u = prf(password, u)
		t := append([]byte(nil), u...)
		for i := 1; i < iter; i++ {
			u = prf(password, u)
			for j := range t {
				t[j] ^= u[j]
			}
		}
		dk = append(dk, t...)
	}
	return dk[:keyLen]
}

func createEncryptedBackup(outPath string, pass []byte, baseDir string, files []string) error {
	var tarBuf bytes.Buffer
	gz := gzip.NewWriter(&tarBuf)
	tw := tar.NewWriter(gz)
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return err
		}
		entryName := filepath.Base(f)
		if baseDir != "" {
			rel, err := filepath.Rel(baseDir, f)
			if err != nil || rel == "." || strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
				return fmt.Errorf("backup source %q is outside root %q", f, baseDir)
			}
			entryName = filepath.ToSlash(rel)
		}
		hdr := &tar.Header{
			Name: entryName,
			Mode: 0o600,
			Size: int64(len(b)),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if _, err := tw.Write(b); err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	if err := gz.Close(); err != nil {
		return err
	}

	idgen := ids.Random{Clock: clock.System{}}
	salt := idgen.Secret(16)
	key := pbkdf2SHA256(pass, salt, 100000, 32)
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	nonce := idgen.Secret(gcm.NonceSize())
	sealed := gcm.Seal(nil, nonce, tarBuf.Bytes(), []byte(backupMagic))

	var out bytes.Buffer
	out.WriteString(backupMagic)
	out.Write(salt)
	out.Write(nonce)
	out.Write(sealed)
	return os.WriteFile(outPath, out.Bytes(), 0o600)
}

func restoreEncryptedBackup(inPath string, pass []byte, destDir string) error {
	raw, err := os.ReadFile(inPath)
	if err != nil {
		return err
	}
	if len(raw) < len(backupMagic)+16+12+16 || string(raw[:len(backupMagic)]) != backupMagic {
		return errors.New("invalid backup header")
	}
	off := len(backupMagic)
	salt := raw[off : off+16]
	off += 16
	key := pbkdf2SHA256(pass, salt, 100000, 32)
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	nonce := raw[off : off+gcm.NonceSize()]
	off += gcm.NonceSize()
	plain, err := gcm.Open(nil, nonce, raw[off:], []byte(backupMagic))
	if err != nil {
		return fmt.Errorf("decrypt backup: %w", err)
	}

	gz, err := gzip.NewReader(bytes.NewReader(plain))
	if err != nil {
		return err
	}
	defer gz.Close()
	return restoreTarArchive(gz, destDir, 256<<20)
}

const (
	defaultMaxBackupEntryBytes int64 = 256 << 20 // 256 MiB
	defaultMaxBackupTotalBytes int64 = 4 << 30   // 4 GiB
	defaultMaxBackupEntries          = 100_000
)

func restoreTarArchive(r io.Reader, destDir string, maxEntryBytes int64) error {
	return restoreTarArchiveBounded(r, destDir, maxEntryBytes, defaultMaxBackupTotalBytes, defaultMaxBackupEntries)
}

func restoreTarArchiveBounded(r io.Reader, destDir string, maxEntryBytes, maxTotalBytes int64, maxEntries int) error {
	_, destStatErr := os.Lstat(destDir)
	destCreated := errors.Is(destStatErr, os.ErrNotExist)
	if err := os.MkdirAll(destDir, 0o700); err != nil {
		if destCreated {
			_ = os.RemoveAll(destDir)
		}
		return err
	}
	root, err := os.OpenRoot(destDir)
	if err != nil {
		if destCreated {
			_ = os.RemoveAll(destDir)
		}
		return err
	}
	defer root.Close()

	// Track what this extraction creates so a mid-stream failure leaves no
	// half-extracted files behind and never removes pre-existing content.
	var created []string
	extractErr := error(nil)
	defer func() {
		if extractErr == nil {
			return
		}
		if destCreated {
			_ = os.RemoveAll(destDir)
			return
		}
		for i := len(created) - 1; i >= 0; i-- {
			_ = root.RemoveAll(created[i])
		}
	}()
	ensureDir := func(rel string) error {
		cur := ""
		for _, part := range strings.Split(rel, string(filepath.Separator)) {
			if cur == "" {
				cur = part
			} else {
				cur = filepath.Join(cur, part)
			}
			st, lerr := root.Lstat(cur)
			if lerr == nil {
				if !st.IsDir() {
					return fmt.Errorf("%q exists and is not a directory", cur)
				}
				continue
			}
			if !errors.Is(lerr, os.ErrNotExist) {
				return lerr
			}
			if merr := root.Mkdir(cur, 0o700); merr != nil {
				return merr
			}
			created = append(created, cur)
		}
		return nil
	}

	tr := tar.NewReader(r)
	seenFiles := make(map[string]struct{})
	var entries int
	var totalBytes int64
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			extractErr = err
			return extractErr
		}
		entries++
		if entries > maxEntries {
			extractErr = fmt.Errorf("backup archive exceeds maximum entry count (%d)", maxEntries)
			return extractErr
		}
		if hdr.Name == "" || strings.ContainsRune(hdr.Name, '\x00') || strings.Contains(hdr.Name, "\\") || strings.HasPrefix(hdr.Name, "/") {
			extractErr = fmt.Errorf("unsafe backup entry %q", hdr.Name)
			return extractErr
		}
		rel := filepath.Clean(filepath.FromSlash(hdr.Name))
		if rel == ".." || filepath.IsAbs(rel) || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			extractErr = fmt.Errorf("unsafe backup entry %q", hdr.Name)
			return extractErr
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if rel == "." {
				continue
			}
			if err := ensureDir(rel); err != nil {
				extractErr = fmt.Errorf("mkdir %q: %w", rel, err)
				return extractErr
			}
			continue
		case tar.TypeReg:
			if rel == "." {
				extractErr = fmt.Errorf("unsafe backup entry %q", hdr.Name)
				return extractErr
			}
			if _, dup := seenFiles[rel]; dup {
				extractErr = fmt.Errorf("duplicate backup entry %q", rel)
				return extractErr
			}
			seenFiles[rel] = struct{}{}
			if dir := filepath.Dir(rel); dir != "." {
				if err := ensureDir(dir); err != nil {
					extractErr = fmt.Errorf("mkdir %q: %w", dir, err)
					return extractErr
				}
			}
			remaining := maxTotalBytes - totalBytes
			if remaining < 0 {
				remaining = 0
			}
			limit := maxEntryBytes
			if remaining < limit {
				limit = remaining
			}
			f, err := root.OpenFile(rel, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
			if err != nil {
				extractErr = fmt.Errorf("open %q: %w", rel, err)
				return extractErr
			}
			created = append(created, rel)
			n, cerr := bounded.Copy(f, tr, limit)
			closeErr := f.Close()
			if cerr != nil {
				_ = root.Remove(rel)
				if errors.Is(cerr, bounded.ErrLimitExceeded) && remaining < maxEntryBytes {
					extractErr = fmt.Errorf("backup archive exceeds maximum total decompressed bytes (%d): %w", maxTotalBytes, cerr)
					return extractErr
				}
				extractErr = fmt.Errorf("read backup entry %q: %w", hdr.Name, cerr)
				return extractErr
			}
			if closeErr != nil {
				extractErr = fmt.Errorf("close %q: %w", rel, closeErr)
				return extractErr
			}
			totalBytes += n
		default:
			extractErr = fmt.Errorf("unsafe backup entry %q: unsupported tar type %q", hdr.Name, hdr.Typeflag)
			return extractErr
		}
	}
	return nil
}
