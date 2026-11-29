package plugin

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	// MaxPackageFileBytes 限制单个上传/解压文件大小（50MB），防内存耗尽。
	MaxPackageFileBytes = 50 * 1024 * 1024
)

// ValidateEntrypoint 检查插件入口文件是否符合 CentOS 7 (x86_64) 运行要求。
func ValidateEntrypoint(path string, runtimeType string) (sha256Hex string, err error) {
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("打开入口文件失败: %w", err)
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", fmt.Errorf("计算入口文件校验和失败: %w", err)
	}
	sha256Hex = hex.EncodeToString(h.Sum(nil))

	if runtimeType == "shell" {
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return "", err
		}
		buf := make([]byte, 256)
		n, _ := f.Read(buf)
		firstLine := string(buf[:n])
		if !strings.HasPrefix(firstLine, "#!") {
			return "", errors.New("shell 类型插件入口文件首行必须包含 Shebang（例如 #!/bin/bash 或 #!/bin/sh）")
		}
		return sha256Hex, nil
	}

	// binary 类型：使用 debug/elf 验证必须是 64 位 x86-64 静态可执行文件
	ef, err := elf.Open(path)
	if err != nil {
		return "", fmt.Errorf("入口文件不是合法的 Linux ELF 二进制（请确认已使用 GOOS=linux GOARCH=amd64 CGO_ENABLED=0 编译）: %w", err)
	}
	defer ef.Close()

	if ef.Class != elf.ELFCLASS64 || ef.Machine != elf.EM_X86_64 {
		return "", fmt.Errorf("目标架构不匹配: 仅支持 linux/amd64 (ELF64 x86-64)，当前为 %s/%s", ef.Class, ef.Machine)
	}
	if ef.Type != elf.ET_EXEC && ef.Type != elf.ET_DYN {
		return "", fmt.Errorf("入口文件不是可执行 ELF 类型: %s", ef.Type)
	}
	for _, prog := range ef.Progs {
		if prog.Type == elf.PT_INTERP {
			return "", errors.New("检测到动态链接器依赖 (PT_INTERP)，为兼容 CentOS 7 必须使用 CGO_ENABLED=0 纯静态编译")
		}
	}
	return sha256Hex, nil
}

// PackTarGz 将插件目录（含 manifest.yaml 与可执行入口）打包为标准 .tar.gz。
func PackTarGz(srcDir, outPath string) error {
	manifestPath := filepath.Join(srcDir, "manifest.yaml")
	rawManifest, err := os.ReadFile(manifestPath)
	if err != nil {
		return fmt.Errorf("读取 manifest.yaml 失败: %w", err)
	}
	m, err := ParseManifest(rawManifest)
	if err != nil {
		return err
	}

	entryPath := filepath.Join(srcDir, filepath.FromSlash(m.Entrypoint))
	if _, err := ValidateEntrypoint(entryPath, m.Runtime); err != nil {
		return err
	}

	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		return err
	}
	outFile, err := os.Create(outPath)
	if err != nil {
		return err
	}

	gw := gzip.NewWriter(outFile)
	tw := tar.NewWriter(gw)

	files := []struct {
		name string
		path string
		mode int64
	}{
		{name: "manifest.yaml", path: manifestPath, mode: 0o644},
		{name: m.Entrypoint, path: entryPath, mode: 0o755},
	}

	writeErr := func() error {
		for _, item := range files {
			info, err := os.Stat(item.path)
			if err != nil {
				return err
			}
			hdr := &tar.Header{
				Name: item.name,
				Mode: item.mode,
				Size: info.Size(),
			}
			if err := tw.WriteHeader(hdr); err != nil {
				return err
			}
			f, err := os.Open(item.path)
			if err != nil {
				return err
			}
			_, copyErr := io.Copy(tw, f)
			_ = f.Close()
			if copyErr != nil {
				return copyErr
			}
		}
		if err := tw.Close(); err != nil {
			return err
		}
		if err := gw.Close(); err != nil {
			return err
		}
		return outFile.Close()
	}()
	if writeErr != nil {
		_ = outFile.Close()
		_ = os.Remove(outPath)
		return writeErr
	}
	return nil
}

// ExtractAndValidate 从字节切片校验并解压插件包（兼容旧接口与测试）。
func ExtractAndValidate(pkgBytes []byte, filename, destDir string) (*Manifest, string, error) {
	tmpFile, err := os.CreateTemp("", "tc-pkg-*")
	if err != nil {
		return nil, "", err
	}
	tmpPath := tmpFile.Name()
	defer os.Remove(tmpPath)

	if _, err := tmpFile.Write(pkgBytes); err != nil {
		_ = tmpFile.Close()
		return nil, "", err
	}
	if err := tmpFile.Close(); err != nil {
		return nil, "", err
	}
	return ExtractAndValidateFile(tmpPath, filename, destDir)
}

// ExtractAndValidateFile 直接基于磁盘文件流式解压并校验插件包，避免大文件占满 512MB 内存。
func ExtractAndValidateFile(pkgPath, filename, destDir string) (*Manifest, string, error) {
	if err := os.MkdirAll(destDir, 0o750); err != nil {
		return nil, "", err
	}
	lower := strings.ToLower(filename)
	switch {
	case strings.HasSuffix(lower, ".tar.gz") || strings.HasSuffix(lower, ".tgz"):
		f, err := os.Open(pkgPath)
		if err != nil {
			return nil, "", err
		}
		extractErr := extractTarGz(f, destDir)
		_ = f.Close()
		if extractErr != nil {
			return nil, "", extractErr
		}
	case strings.HasSuffix(lower, ".zip"):
		if err := extractZipFile(pkgPath, destDir); err != nil {
			return nil, "", err
		}
	default:
		return nil, "", fmt.Errorf("不支持的插件包格式 %q（仅支持 .tar.gz / .tgz / .zip）", filename)
	}

	rawManifest, err := os.ReadFile(filepath.Join(destDir, "manifest.yaml"))
	if err != nil {
		return nil, "", fmt.Errorf("插件包缺少根目录 manifest.yaml: %w", err)
	}
	m, err := ParseManifest(rawManifest)
	if err != nil {
		return nil, "", err
	}

	entryPath := filepath.Join(destDir, filepath.FromSlash(m.Entrypoint))
	if err := os.Chmod(entryPath, 0o750); err != nil {
		return nil, "", fmt.Errorf("入口文件不存在或无法设置执行权限: %w", err)
	}
	shaHex, err := ValidateEntrypoint(entryPath, m.Runtime)
	if err != nil {
		return nil, "", err
	}
	return m, shaHex, nil
}

func safeJoin(base, rel string) (string, error) {
	clean := filepath.Clean(filepath.FromSlash(strings.TrimPrefix(rel, "./")))
	if clean == "." || clean == "" || filepath.IsAbs(clean) || strings.HasPrefix(clean, "..") {
		return "", fmt.Errorf("非法压缩包路径 %q", rel)
	}
	target := filepath.Join(base, clean)
	absBase, _ := filepath.Abs(base)
	absTarget, _ := filepath.Abs(target)
	if !strings.HasPrefix(absTarget, absBase+string(os.PathSeparator)) {
		return "", fmt.Errorf("路径穿越被拦截: %q", rel)
	}
	return target, nil
}

func extractTarGz(r io.Reader, destDir string) error {
	gr, err := gzip.NewReader(r)
	if err != nil {
		return fmt.Errorf("解压 gzip 失败: %w", err)
	}
	defer gr.Close()

	tr := tar.NewReader(gr)
	var totalBytes int64
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("读取 tar 失败: %w", err)
		}
		if hdr.Typeflag == tar.TypeDir {
			continue
		}
		if hdr.Typeflag != tar.TypeReg {
			return fmt.Errorf("不允许压缩包中包含非普通文件条目 %q", hdr.Name)
		}
		target, err := safeJoin(destDir, hdr.Name)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o750); err != nil {
			return err
		}
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
		if err != nil {
			return err
		}
		n, copyErr := io.Copy(out, io.LimitReader(tr, MaxPackageFileBytes-totalBytes+1))
		_ = out.Close()
		if copyErr != nil {
			return copyErr
		}
		totalBytes += n
		if totalBytes > MaxPackageFileBytes {
			return fmt.Errorf("插件包解压后体积超出 %d 字节上限", MaxPackageFileBytes)
		}
	}
	return nil
}

func extractZipFile(zipPath, destDir string) error {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return fmt.Errorf("读取 zip 失败: %w", err)
	}
	defer zr.Close()

	var totalBytes int64
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		if f.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("不允许压缩包中包含符号链接 %q", f.Name)
		}
		target, err := safeJoin(destDir, f.Name)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o750); err != nil {
			return err
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
		if err != nil {
			_ = rc.Close()
			return err
		}
		n, copyErr := io.Copy(out, io.LimitReader(rc, MaxPackageFileBytes-totalBytes+1))
		_ = out.Close()
		_ = rc.Close()
		if copyErr != nil {
			return copyErr
		}
		totalBytes += n
		if totalBytes > MaxPackageFileBytes {
			return fmt.Errorf("插件包解压后体积超出 %d 字节上限", MaxPackageFileBytes)
		}
	}
	return nil
}
