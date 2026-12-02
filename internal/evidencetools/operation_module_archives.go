package evidencetools

// This file owns the bounded capture half of the rooted-operation source
// attachment. It reads only the exact module-cache download ZIPs named by the
// independently planned effective coordinates, plus, for the versioned legacy
// case, the matching module-only .mod download file, and the snapshot-anchored
// release go.sum. It verifies the whole attachment with the same planner and
// verifier offline replay uses. Extracted module-cache trees are never read.

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"golang.org/x/mod/module"

	"github.com/davniy/izyan/internal/affected"
	"github.com/davniy/izyan/internal/goanalysis"
	"github.com/davniy/izyan/internal/repository"
)

const (
	// operationModuleArchiveMaxRawBytes bounds the cumulative raw ZIP and
	// module-only .mod bytes in one attachment. Base64 and the fixed receipt
	// fields still have to fit the typed payload bound, which the exact
	// encoded checks decide.
	operationModuleArchiveMaxRawBytes = 88 << 10
	// operationModuleArchiveJSONOverhead reserves the path/version/key
	// framing of one module object inside the typed payload.
	operationModuleArchiveJSONOverhead = 512
	// operationModuleArchiveLegacyJSONOverhead reserves the versioned case
	// and module-only go.mod framing added to a legacy module object.
	operationModuleArchiveLegacyJSONOverhead = 256
)

// captureOperationModuleArchives plans, captures and verifies the optional
// source attachment. It returns the raw attachment, the in-memory verified
// module sources that feed the same census derivation, and whether an
// attachment was required by remote module ownership. The caller keeps the
// operation open instead of emitting a downgraded v1 receipt when a required
// archive is unavailable.
func (s *Session) captureOperationModuleArchives(
	ctx context.Context,
	binding affected.ReleasePackageScopeBinding,
	inventory affected.PackageInventoryMeasurement,
	selection *affected.ModuleSelectionMeasurement,
	source goanalysis.OperationSourceBundle,
) (*goanalysis.OperationModuleArchiveCapture, *goanalysis.VerifiedOperationModuleSources, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, false, fmt.Errorf("module source capture canceled: %w", err)
	}
	remoteOwnership := false
	for i := range inventory.Packages {
		p := &inventory.Packages[i]
		if p.Standard || (p.Module != nil && p.Module.Main) {
			continue
		}
		if p.Module == nil {
			remoteOwnership = true
			break
		}
		// A local replacement is not remote-owned source. It needs neither
		// an archive nor go.sum, so the local-only v1 receipt stays
		// byte-for-byte on its historical path.
		if replacement := p.Module.Replace; replacement != nil && replacement.Path != "" &&
			replacement.Version == "" {
			continue
		}
		remoteOwnership = true
		break
	}
	if !remoteOwnership {
		return nil, nil, false, nil
	}
	if selection == nil {
		return nil, nil, true, fmt.Errorf("remote module source capture requires the pass-one selected-module measurement")
	}
	// The planner consumes the same local source bundle the census holds,
	// with the snapshot-anchored release go.sum added for module-file
	// authority. The census bundle itself is never modified.
	goSum, err := s.readOperationModuleReleaseGoSum(ctx, binding, source)
	if err != nil {
		return nil, nil, true, err
	}
	local, err := OperationModuleArchiveLocalWithGoSum(binding, source, goSum)
	if err != nil {
		return nil, nil, true, err
	}
	plan, err := goanalysis.PlanOperationModuleArchives(ctx, binding, inventory, selection, local)
	if err != nil {
		return nil, nil, true, fmt.Errorf("module source plan: %w", err)
	}
	coords := plan.Coordinates()
	if len(coords) == 0 {
		// Every remote declaration is locally replaced, so there is no
		// remote-owned source to archive.
		return nil, nil, false, nil
	}

	capture := goanalysis.OperationModuleArchiveCapture{
		SelectionReference: "sha256:" + selection.RawSHA256,
		GoSum:              goSum,
	}
	baseline, err := json.Marshal(capture)
	if err != nil {
		return nil, nil, true, fmt.Errorf("module source capture encoding: %w", err)
	}
	sourceBaseline, err := json.Marshal(source)
	if err != nil {
		return nil, nil, true, fmt.Errorf("module source capture encoding: %w", err)
	}
	remaining := operationCensusCaptureMaxPayloadBytes - len(baseline) - len(sourceBaseline)
	if remaining <= 0 {
		return nil, nil, true, fmt.Errorf("module source capture baseline exceeds the %d-byte payload bound",
			operationCensusCaptureMaxPayloadBytes)
	}

	var rawTotal int64
	for _, coord := range coords {
		if err := ctx.Err(); err != nil {
			return nil, nil, true, fmt.Errorf("module source capture canceled: %w", err)
		}
		rel, err := operationModuleArchiveRelative(coord)
		if err != nil {
			return nil, nil, true, err
		}
		rawLimit := operationModuleArchiveMaxRawBytes - rawTotal
		if wire := int64(remaining-operationModuleArchiveJSONOverhead) * 3 / 4; wire < rawLimit {
			rawLimit = wire
		}
		if rawLimit <= 0 {
			return nil, nil, true, fmt.Errorf(
				"module archive %s@%s has no remaining receipt payload allowance",
				coord.Path, coord.Version)
		}
		file, size, err := openConfinedRegular(strings.TrimSpace(s.ModCacheRoot), rel, rawLimit)
		if err != nil {
			return nil, nil, true, fmt.Errorf("module archive %s@%s: %w", coord.Path, coord.Version, err)
		}
		encoded := int64(base64.StdEncoding.EncodedLen(int(size)))
		if encoded+operationModuleArchiveJSONOverhead > int64(remaining) {
			_ = file.Close()
			return nil, nil, true, fmt.Errorf(
				"module archive %s@%s needs %d encoded bytes; only %d remain in the receipt payload bound",
				coord.Path, coord.Version, encoded, remaining)
		}
		raw, readErr := readOperationModuleArchive(ctx, file, size, rawLimit)
		closeErr := file.Close()
		if readErr != nil {
			return nil, nil, true, fmt.Errorf("module archive %s@%s: %w", coord.Path, coord.Version, readErr)
		}
		if closeErr != nil {
			return nil, nil, true, fmt.Errorf("module archive %s@%s: %w", coord.Path, coord.Version, closeErr)
		}
		remaining -= int(encoded + operationModuleArchiveJSONOverhead)
		rawTotal += int64(len(raw))

		archive := goanalysis.OperationModuleArchive{
			Path:    coord.Path,
			Version: coord.Version,
			ZIP:     raw,
		}
		hasRootGoMod, err := goanalysis.OperationModuleArchiveHasRootGoMod(coord, raw)
		if err != nil {
			return nil, nil, true, fmt.Errorf("module archive %s@%s: %w", coord.Path, coord.Version, err)
		}
		if !hasRootGoMod {
			modRel, err := operationModuleArchiveModuleFileRelative(coord)
			if err != nil {
				return nil, nil, true, err
			}
			modLimit := operationModuleArchiveMaxRawBytes - rawTotal
			if wire := int64(remaining-operationModuleArchiveLegacyJSONOverhead) * 3 / 4; wire < modLimit {
				modLimit = wire
			}
			if modLimit <= 0 {
				return nil, nil, true, fmt.Errorf(
					"module archive %s@%s has no remaining receipt payload allowance for the module-only go.mod",
					coord.Path, coord.Version)
			}
			modFile, modSize, err := openConfinedRegular(strings.TrimSpace(s.ModCacheRoot), modRel, modLimit)
			if err != nil {
				return nil, nil, true, fmt.Errorf("module archive %s@%s module-only go.mod: %w", coord.Path, coord.Version, err)
			}
			modEncoded := int64(base64.StdEncoding.EncodedLen(int(modSize)))
			if modEncoded+operationModuleArchiveLegacyJSONOverhead > int64(remaining) {
				_ = modFile.Close()
				return nil, nil, true, fmt.Errorf(
					"module archive %s@%s module-only go.mod needs %d encoded bytes; only %d remain in the receipt payload bound",
					coord.Path, coord.Version, modEncoded, remaining)
			}
			modRaw, readErr := readOperationModuleArchive(ctx, modFile, modSize, modLimit)
			closeErr := modFile.Close()
			if readErr != nil {
				return nil, nil, true, fmt.Errorf("module archive %s@%s module-only go.mod: %w", coord.Path, coord.Version, readErr)
			}
			if closeErr != nil {
				return nil, nil, true, fmt.Errorf("module archive %s@%s module-only go.mod: %w", coord.Path, coord.Version, closeErr)
			}
			remaining -= int(modEncoded + operationModuleArchiveLegacyJSONOverhead)
			rawTotal += int64(len(modRaw))
			archive.Legacy = &goanalysis.OperationModuleArchiveLegacy{
				Case:  goanalysis.OperationModuleArchiveLegacyCaseV1,
				GoMod: modRaw,
			}
		}
		capture.Modules = append(capture.Modules, archive)
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, true, fmt.Errorf("module source capture canceled: %w", err)
	}
	verified, err := plan.Verify(ctx, capture)
	if err != nil {
		return nil, nil, true, fmt.Errorf("module source attachment: %w", err)
	}
	return &capture, &verified, true, nil
}

// operationModuleArchiveSumFile names the release module go.sum inside the
// pinned snapshot.
func operationModuleArchiveSumFile(binding affected.ReleasePackageScopeBinding) string {
	moduleRoot := path.Clean(binding.Scope.ModuleRoot)
	if moduleRoot == "." || moduleRoot == "" {
		return "go.sum"
	}
	return path.Join(moduleRoot, "go.sum")
}

// readOperationModuleReleaseGoSum reads the one fixed release go.sum under
// the snapshot root and verifies its exact bytes against the anchored content
// manifest before any archive is read.
func (s *Session) readOperationModuleReleaseGoSum(ctx context.Context,
	binding affected.ReleasePackageScopeBinding, source goanalysis.OperationSourceBundle) ([]byte, error) {
	sumFile := operationModuleArchiveSumFile(binding)
	entries, err := repository.ValidateContentManifest(source.Manifest, binding.Build.ContentHash)
	if err != nil {
		return nil, fmt.Errorf("module source local manifest: %w", err)
	}
	var entry repository.ContentManifestEntry
	found := false
	for _, candidate := range entries {
		if candidate.Path == sumFile {
			entry = candidate
			found = true
			break
		}
	}
	if !found || entry.Kind != "file" {
		return nil, fmt.Errorf("release module go.sum %q is not an anchored regular snapshot file", sumFile)
	}
	// The go.sum shares the encoded receipt budget; the raw read bound is
	// the wire cap converted back from base64, and the exact encoded size is
	// checked again after capture.
	goSumLimit := int64(operationCensusCaptureMaxPayloadBytes) * 3 / 4
	file, size, err := openConfinedRegular(strings.TrimSpace(binding.Build.Repository), sumFile, goSumLimit)
	if err != nil {
		return nil, fmt.Errorf("release module go.sum %q: %w", sumFile, err)
	}
	raw, readErr := readOperationModuleArchive(ctx, file, size, goSumLimit)
	closeErr := file.Close()
	if readErr != nil {
		return nil, fmt.Errorf("release module go.sum %q: %w", sumFile, readErr)
	}
	if closeErr != nil {
		return nil, fmt.Errorf("release module go.sum %q: %w", sumFile, closeErr)
	}
	if int64(len(raw)) != entry.Size {
		return nil, fmt.Errorf("release module go.sum %q length disagrees with the snapshot manifest", sumFile)
	}
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != entry.Payload {
		return nil, fmt.Errorf("release module go.sum %q bytes disagree with the snapshot manifest", sumFile)
	}
	return raw, nil
}

// OperationModuleArchiveLocalWithGoSum derives the planner's local bundle
// from the censused bundle plus the anchored go.sum bytes. The census bundle
// is copied, never mutated, so its derivation output stays byte-identical.
func OperationModuleArchiveLocalWithGoSum(binding affected.ReleasePackageScopeBinding,
	source goanalysis.OperationSourceBundle, goSum []byte) (goanalysis.OperationSourceBundle, error) {
	if len(goSum) == 0 {
		return goanalysis.OperationSourceBundle{}, fmt.Errorf("module source plan requires anchored release go.sum bytes")
	}
	if len(source.Packages) == 0 {
		return goanalysis.OperationSourceBundle{}, fmt.Errorf("module source plan requires a captured local package for go.sum")
	}
	sumFile := operationModuleArchiveSumFile(binding)
	local := source
	local.Packages = make([]goanalysis.OperationSourcePackage, len(source.Packages))
	hasSum := false
	for i := range source.Packages {
		local.Packages[i] = source.Packages[i]
		local.Packages[i].Files = append([]goanalysis.OperationSourceFile(nil), source.Packages[i].Files...)
		for _, file := range local.Packages[i].Files {
			if file.Path == sumFile {
				hasSum = true
			}
		}
	}
	if hasSum {
		return local, nil
	}
	target := -1
	moduleFile := path.Join(path.Dir(sumFile), "go.mod")
	if path.Dir(sumFile) == "." {
		moduleFile = "go.mod"
	}
	for i := range local.Packages {
		for _, file := range local.Packages[i].Files {
			if file.Path == moduleFile {
				target = i
				break
			}
		}
		if target >= 0 {
			break
		}
	}
	if target < 0 {
		target = 0
	}
	local.Packages[target].Files = append(local.Packages[target].Files,
		goanalysis.OperationSourceFile{Path: sumFile, Bytes: append([]byte(nil), goSum...)})
	return local, nil
}

// operationModuleArchiveRelative names the one conventional module-cache
// download ZIP for the effective coordinate. The path is relative to the
// declared cache root and is opened through a pinned directory descriptor;
// no cache-directory walk, .ziphash file or extracted tree participates.
func operationModuleArchiveRelative(coord module.Version) (string, error) {
	return operationModuleArchiveDownloadRelative(coord, ".zip")
}

// operationModuleArchiveModuleFileRelative names the one conventional
// module-cache download .mod file for the effective coordinate. It is read
// only for the versioned legacy case where the ZIP has no root go.mod.
func operationModuleArchiveModuleFileRelative(coord module.Version) (string, error) {
	return operationModuleArchiveDownloadRelative(coord, ".mod")
}

func operationModuleArchiveDownloadRelative(coord module.Version, extension string) (string, error) {
	escapedPath, err := module.EscapePath(coord.Path)
	if err != nil {
		return "", fmt.Errorf("module archive coordinate: %w", err)
	}
	escapedVersion, err := module.EscapeVersion(coord.Version)
	if err != nil {
		return "", fmt.Errorf("module archive coordinate: %w", err)
	}
	return path.Join("cache", "download", escapedPath, "@v", escapedVersion+extension), nil
}

// operationConfinedPathParts splits one canonical relative path into the
// components a pinned-directory open walks. Escapes, empty components and
// backslashes are refused before any descriptor is opened.
func operationConfinedPathParts(rel string) ([]string, error) {
	if rel == "" || rel != strings.TrimSpace(rel) || filepath.IsAbs(rel) ||
		strings.HasPrefix(rel, "/") || strings.ContainsAny(rel, "\\\x00") {
		return nil, fmt.Errorf("confined path %q is not canonical and relative", rel)
	}
	parts := strings.Split(rel, "/")
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return nil, fmt.Errorf("confined path %q contains a non-canonical component", rel)
		}
	}
	return parts, nil
}

// readOperationModuleArchive reads exactly size bytes, checking cancellation
// between bounded chunks and rejecting growth after the descriptor stat.
func readOperationModuleArchive(ctx context.Context, file *os.File, size, limit int64) ([]byte, error) {
	if size < 0 || size > limit {
		return nil, fmt.Errorf("archive size %d is outside the read bound", size)
	}
	out := make([]byte, 0, int(size))
	buf := make([]byte, 32<<10)
	var read int64
	for read < size {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("archive read canceled: %w", err)
		}
		chunk := int64(len(buf))
		if remaining := size - read; remaining < chunk {
			chunk = remaining
		}
		n, err := file.Read(buf[:chunk])
		if n > 0 {
			out = append(out, buf[:n]...)
			read += int64(n)
		}
		if err != nil {
			if err == io.EOF && read == size {
				break
			}
			return nil, fmt.Errorf("archive read at %d bytes: %w", read, err)
		}
	}
	var extra [1]byte
	n, err := file.Read(extra[:])
	if n > 0 {
		return nil, fmt.Errorf("archive grew after its descriptor size was checked")
	}
	if err != nil && err != io.EOF {
		return nil, fmt.Errorf("archive size check: %w", err)
	}
	if int64(len(out)) != size {
		return nil, fmt.Errorf("archive read %d bytes; descriptor reported %d", len(out), size)
	}
	return out, nil
}
