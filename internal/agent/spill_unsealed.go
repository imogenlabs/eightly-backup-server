package agent

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/imogenlabs/eightly-backup-server/internal/chunkfmt"
)

// streamManifestSource is implemented by RestoreSource types (such as *client)
// that can stream ManifestFile entries one at a time without materializing the
// whole manifest in RAM.
type streamManifestSource interface {
	StreamManifest(datastore, typ, id, ts string, onFile func(chunkfmt.ManifestFile) error) (*chunkfmt.Manifest, error)
}

// ---------------------------------------------------------------------------
// Generic fixed-width byte-value on-disk map backed by diskKV (O(1) RAM)
// ---------------------------------------------------------------------------

type diskBytesMap struct {
	tempDir string
	valSize int
	mem     map[string][statRecordWireSize]byte
	kv      *diskKV
	spilled bool
}

func newDiskBytesMap(tempDir string, valSize int) (*diskBytesMap, error) {
	if valSize < 0 || valSize > statRecordWireSize {
		return nil, fmt.Errorf("diskBytesMap valSize %d outside 0..%d", valSize, statRecordWireSize)
	}
	return &diskBytesMap{
		tempDir: tempDir,
		valSize: valSize,
		mem:     make(map[string][statRecordWireSize]byte),
	}, nil
}

func (m *diskBytesMap) Put(key string, val []byte) error {
	if len(key) > maxDiskKVKeyBytes {
		return fmt.Errorf("diskBytesMap key length %d exceeds limit %d", len(key), maxDiskKVKeyBytes)
	}
	if len(val) != m.valSize {
		return fmt.Errorf("diskBytesMap value length %d != %d", len(val), m.valSize)
	}
	var fixed [statRecordWireSize]byte
	copy(fixed[:], val)
	if !m.spilled {
		if _, exists := m.mem[key]; exists || len(m.mem) < diskStatMapMemCap {
			m.mem[key] = fixed
			return nil
		}
		if err := m.flushMem(); err != nil {
			return err
		}
		m.spilled = true
	}
	m.mem[key] = fixed
	if len(m.mem) >= diskStatMapMemCap {
		return m.flushMem()
	}
	return nil
}

func (m *diskBytesMap) flushMem() error {
	if len(m.mem) == 0 {
		return nil
	}
	if m.kv == nil {
		var err error
		m.kv, err = newDiskKV(m.tempDir, "ebs-kvbytes-", m.valSize)
		if err != nil {
			return err
		}
	}
	items := make([]kvMemItem, 0, len(m.mem))
	for k, v := range m.mem {
		items = append(items, kvMemItem{hash: hashKey64(k), key: k, val: v})
	}
	if err := m.kv.flushSlice(items); err != nil {
		return err
	}
	clear(m.mem)
	return nil
}

func (m *diskBytesMap) Freeze() error {
	if !m.spilled {
		return nil
	}
	if err := m.flushMem(); err != nil {
		return err
	}
	if m.kv != nil {
		return m.kv.compactAll()
	}
	return nil
}

func (m *diskBytesMap) Get(key string) ([]byte, bool, error) {
	if v, ok := m.mem[key]; ok {
		out := make([]byte, m.valSize)
		copy(out, v[:m.valSize])
		return out, true, nil
	}
	if !m.spilled || m.kv == nil {
		return nil, false, nil
	}
	var raw [statRecordWireSize]byte
	ok, err := m.kv.get(key, raw[:m.valSize])
	if err != nil || !ok {
		return nil, false, err
	}
	out := make([]byte, m.valSize)
	copy(out, raw[:m.valSize])
	return out, true, nil
}

func (m *diskBytesMap) Close() error {
	if m == nil {
		return nil
	}
	m.mem = nil
	if m.kv != nil {
		err := m.kv.close()
		m.kv = nil
		return err
	}
	return nil
}

// ---------------------------------------------------------------------------
// Manifest file list spill (O(1) RAM regardless of manifest size)
// ---------------------------------------------------------------------------

type manifestFileSpill struct {
	dir            string
	path           string
	count          int64
	filesNonNull   bool
	firstSealed    *chunkfmt.ManifestFile
	firstNonSealed *chunkfmt.ManifestFile
}

func (s *manifestFileSpill) Close() error {
	if s == nil || s.dir == "" {
		return nil
	}
	err := os.RemoveAll(s.dir)
	s.dir = ""
	s.path = ""
	return err
}

func writeManifestFileRec(w io.Writer, mf chunkfmt.ManifestFile) error {
	var hdr [16]byte
	binary.LittleEndian.PutUint32(hdr[0:4], uint32(len(mf.Filename)))
	binary.LittleEndian.PutUint64(hdr[4:12], uint64(mf.Size))
	binary.LittleEndian.PutUint32(hdr[12:16], uint32(len(mf.CSum)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if _, err := io.WriteString(w, mf.Filename); err != nil {
		return err
	}
	_, err := io.WriteString(w, mf.CSum)
	return err
}

func readManifestFileRec(br *bufio.Reader, scratch *[]byte) (chunkfmt.ManifestFile, bool, error) {
	var hdr [16]byte
	_, err := io.ReadFull(br, hdr[:])
	if err == io.EOF {
		return chunkfmt.ManifestFile{}, false, nil
	}
	if err != nil {
		return chunkfmt.ManifestFile{}, false, err
	}
	fnLenU := binary.LittleEndian.Uint32(hdr[0:4])
	sz := int64(binary.LittleEndian.Uint64(hdr[4:12]))
	csLenU := binary.LittleEndian.Uint32(hdr[12:16])
	if fnLenU > uint32(maxManifestRecordBytes) || csLenU > uint32(maxManifestRecordBytes) {
		return chunkfmt.ManifestFile{}, false, fmt.Errorf("spilled manifest record lengths (%d,%d) exceed limit", fnLenU, csLenU)
	}
	tot := int(fnLenU) + int(csLenU)
	if cap(*scratch) < tot {
		*scratch = make([]byte, tot)
	}
	buf := (*scratch)[:tot]
	if _, err := io.ReadFull(br, buf); err != nil {
		return chunkfmt.ManifestFile{}, false, err
	}
	return chunkfmt.ManifestFile{
		Filename: string(buf[:fnLenU]),
		Size:     sz,
		CSum:     string(buf[fnLenU:tot]),
	}, true, nil
}

func (s *manifestFileSpill) Iter(emit func(chunkfmt.ManifestFile) error) error {
	if s == nil || s.count == 0 {
		return nil
	}
	f, err := os.Open(s.path)
	if err != nil {
		return err
	}
	defer f.Close()
	br := bufio.NewReaderSize(f, 64<<10)
	var scratch []byte
	var seen int64
	for {
		mf, ok, rerr := readManifestFileRec(br, &scratch)
		if rerr != nil {
			return rerr
		}
		if !ok {
			break
		}
		seen++
		if err := emit(mf); err != nil {
			return err
		}
	}
	if seen != s.count {
		return fmt.Errorf("spilled manifest truncated: read %d of %d entries", seen, s.count)
	}
	return nil
}

// materializeSealedFiles populates m.Files for a sealed manifest (path_format 3
// or 4) from the spilled records with no total cap, then closes the spill.
func (s *manifestFileSpill) materializeSealedFiles(m *chunkfmt.Manifest) error {
	defer s.Close()
	if s.firstNonSealed != nil {
		m.Files = []chunkfmt.ManifestFile{*s.firstNonSealed}
		return nil
	}
	if s.count == 0 {
		return nil
	}
	files := make([]chunkfmt.ManifestFile, 0, s.count)
	if err := s.Iter(func(mf chunkfmt.ManifestFile) error {
		files = append(files, mf)
		return nil
	}); err != nil {
		return err
	}
	m.Files = files
	return nil
}

// streamAndClassifyManifest resolves ts (latest if empty) and streams the
// manifest's file list into an on-disk spill in O(1) RAM.
func streamAndClassifyManifest(src RestoreSource, ds, typ, id, ts, spillParent string) (*chunkfmt.Manifest, string, *manifestFileSpill, error) {
	if src == nil {
		return nil, "", nil, errors.New("refusing to restore: restore source is nil")
	}
	if ts == "" {
		snaps, err := src.ListSnapshots(ds, typ, id)
		if err != nil {
			return nil, "", nil, fmt.Errorf("list snapshots: %w", err)
		}
		if len(snaps) == 0 {
			return nil, "", nil, fmt.Errorf("no snapshots for %s/%s", typ, id)
		}
		ts = snaps[len(snaps)-1]
	}

	dir, err := os.MkdirTemp(spillParent, "ebs-manifest-*")
	if err != nil {
		return nil, "", nil, err
	}
	spill := &manifestFileSpill{
		dir:  dir,
		path: filepath.Join(dir, "manifest_files.bin"),
	}
	f, err := os.Create(spill.path)
	if err != nil {
		_ = spill.Close()
		return nil, "", nil, err
	}
	bw := bufio.NewWriterSize(f, 64<<10)

	onFile := func(mf chunkfmt.ManifestFile) error {
		if chunkfmt.IsSealedLayoutName(mf.Filename) {
			if spill.firstSealed == nil {
				cp := mf
				spill.firstSealed = &cp
			}
		} else if spill.firstNonSealed == nil {
			cp := mf
			spill.firstNonSealed = &cp
		}
		if err := writeManifestFileRec(bw, mf); err != nil {
			return err
		}
		spill.count++
		return nil
	}

	var manifest *chunkfmt.Manifest
	if ss, ok := src.(streamManifestSource); ok {
		manifest, err = ss.StreamManifest(ds, typ, id, ts, onFile)
		if err == nil {
			spill.filesNonNull = manifest.Files != nil || spill.count > 0
			manifest.Files = nil
		}
	} else {
		var raw *chunkfmt.Manifest
		raw, err = src.GetManifest(ds, typ, id, ts)
		if err == nil {
			cp := *raw
			spill.filesNonNull = raw.Files != nil
			cp.Files = nil
			manifest = &cp
			for _, mf := range raw.Files {
				if werr := onFile(mf); werr != nil {
					err = werr
					break
				}
			}
		}
	}

	ferr := bw.Flush()
	cerr := f.Close()
	if err != nil {
		_ = spill.Close()
		return nil, "", nil, fmt.Errorf("get manifest: %w", err)
	}
	if ferr != nil {
		_ = spill.Close()
		return nil, "", nil, fmt.Errorf("flush spilled manifest: %w", ferr)
	}
	if cerr != nil {
		_ = spill.Close()
		return nil, "", nil, fmt.Errorf("close spilled manifest: %w", cerr)
	}
	return manifest, ts, spill, nil
}

type spilledUnsealedArchive struct {
	dir              string
	timestamp        string
	backupType       string
	manifest         *chunkfmt.Manifest
	verified         bool
	filesPath        string
	fileCount        int64
	hasMeta          bool
	hdr              metaHeader
	metaPath         string
	metaWrittenCount int64
	metaEntryCount   int64
	fileMetaOffPath  string
	fileRolePath     string
	deferredPath     string
	deferredCount    int64
	leaderSet        *diskPathSet
	leaderGroupKV    *diskBytesMap
	linksPath        string
	linksCount       int64
	dirSorter        *pathKindSorter
	planSorter       *pathKindSorter
	clashSorter      *strPairSorter
	metaProblemCount int64
	metaProblems     []string
	winSDFiles       int
	winSDFolders     int
	skippedLinks     int
	skippedLinkPaths []string
}

func (a *spilledUnsealedArchive) Close() error {
	if a == nil {
		return nil
	}
	if a.dirSorter != nil {
		_ = a.dirSorter.Close()
		a.dirSorter = nil
	}
	if a.planSorter != nil {
		_ = a.planSorter.Close()
		a.planSorter = nil
	}
	if a.clashSorter != nil {
		_ = a.clashSorter.Close()
		a.clashSorter = nil
	}
	if a.leaderSet != nil {
		_ = a.leaderSet.Close()
		a.leaderSet = nil
	}
	if a.leaderGroupKV != nil {
		_ = a.leaderGroupKV.Close()
		a.leaderGroupKV = nil
	}
	if a.dir != "" {
		err := os.RemoveAll(a.dir)
		a.dir = ""
		return err
	}
	return nil
}

// spillAndValidateUnsealed validates a normal (unsealed) backup's manifest
// signature, file names, metadata stream, tree structure, and hard-link chains
// in O(1) RAM by spilling intermediate state to spillParent. It always closes
// ms before returning.
func spillAndValidateUnsealed(src RestoreSource, manifest *chunkfmt.Manifest, ms *manifestFileSpill, typ, ts string, opts prepareOptions, spillParent string, needDiskPlan bool) (*spilledUnsealedArchive, error) {
	defer ms.Close()

	verified := false
	if opts.RequireKey && len(opts.MasterKey) == 0 {
		return nil, fmt.Errorf("refusing to restore: master key is required")
	}
	if len(opts.MasterKey) > 0 {
		if len(opts.MasterKey) != 32 {
			return nil, fmt.Errorf("invalid master key: expected 32 bytes, got %d", len(opts.MasterKey))
		}
		var mk chunkfmt.MasterKey
		copy(mk[:], opts.MasterKey)
		if verr := chunkfmt.EnforceManifestSignatureStream(manifest, ms.filesNonNull, ms.Iter, mk.HMACKey(), true); verr != nil {
			return nil, fmt.Errorf("refusing to restore: manifest signature invalid: %w", verr)
		}
		verified = true
	}

	if manifest.PathFormat != 0 && manifest.PathFormat != chunkfmt.PathFormatEscaped {
		return nil, fmt.Errorf("this backup uses path format %d, which this agent is too old to restore", manifest.PathFormat)
	}
	if ms.firstSealed != nil {
		return nil, fmt.Errorf("refusing to restore: manifest contains sealed backup file %q under path format %d", ms.firstSealed.Filename, manifest.PathFormat)
	}

	dir, err := os.MkdirTemp(spillParent, "ebs-unsealed-restore-*")
	if err != nil {
		return nil, err
	}
	out := &spilledUnsealedArchive{
		dir:             dir,
		timestamp:       ts,
		backupType:      typ,
		manifest:        manifest,
		verified:        verified,
		filesPath:       filepath.Join(dir, "ufiles.bin"),
		fileMetaOffPath: filepath.Join(dir, "file_meta_off.bin"),
		fileRolePath:    filepath.Join(dir, "file_role.bin"),
		deferredPath:    filepath.Join(dir, "deferred_hardlinks.bin"),
		metaPath:        filepath.Join(dir, "meta.bin"),
		linksPath:       filepath.Join(dir, "links.bin"),
	}
	fail := func(e error) (*spilledUnsealedArchive, error) {
		_ = out.Close()
		return nil, e
	}

	treeSorter, err := newPathKindSorter(dir)
	if err != nil {
		return fail(err)
	}
	defer treeSorter.Close()

	out.clashSorter, err = newStrPairSorter(dir)
	if err != nil {
		return fail(err)
	}

	if needDiskPlan {
		out.dirSorter, err = newDepthPathSorter(dir)
		if err != nil {
			return fail(err)
		}
		out.planSorter, err = newDepthPathSorter(dir)
		if err != nil {
			return fail(err)
		}
	}

	hardEdges, err := newStrPairSorter(dir)
	if err != nil {
		return fail(err)
	}
	defer hardEdges.Close()
	var hardEdgeCount int64

	filesF, err := os.Create(out.filesPath)
	if err != nil {
		return fail(err)
	}
	filesBW := bufio.NewWriterSize(filesF, 64<<10)

	// Bounded cache of recently added implied parent directories so millions of
	// files sharing the same parent folder do not emit millions of duplicate
	// parent entries into dirSorter / planSorter / clashSorter.
	recentDirs := make(map[string]struct{}, 4096)
	addPlanned := func(p string, kind byte, metaOff uint64) error {
		if needDiskPlan {
			if err := out.planSorter.AddVal(p, kind, metaOff); err != nil {
				return err
			}
		}
		return out.clashSorter.Add(path.Dir(p)+"\x00"+foldName(path.Base(p)), p, 0)
	}
	addImpliedParents := func(p string) error {
		return addParentDirs(p, func(d string) error {
			if _, seen := recentDirs[d]; seen {
				return nil
			}
			if len(recentDirs) >= 4096 {
				clear(recentDirs)
			}
			recentDirs[d] = struct{}{}
			if needDiskPlan {
				if err := out.dirSorter.AddVal(d, pathKindDir, noMetaOffset); err != nil {
					return err
				}
			}
			return addPlanned(d, pathKindDir, noMetaOffset)
		})
	}

	metaParts := map[int]chunkfmt.ManifestFile{}
	iterErr := ms.Iter(func(mf chunkfmt.ManifestFile) error {
		if chunkfmt.IsSealedLayoutName(mf.Filename) {
			return fmt.Errorf("refusing to restore: manifest contains sealed backup file %q under path format %d", mf.Filename, manifest.PathFormat)
		}
		if i, ok := metaPartIndex(mf.Filename); ok {
			metaParts[i] = mf
			return nil
		}
		if !strings.HasSuffix(strings.ToLower(mf.Filename), ".didx") {
			return nil
		}
		if !validManifestFilename(mf.Filename) {
			return fmt.Errorf("refusing to restore: unsafe manifest filename %q", mf.Filename)
		}
		rel := legacyIndexName(mf.Filename)
		if manifest.PathFormat == chunkfmt.PathFormatEscaped {
			var derr error
			if rel, derr = decodeIndexName(mf.Filename); derr != nil {
				return fmt.Errorf("refusing to restore: %w", derr)
			}
		}
		rel = filepath.ToSlash(rel)
		if !validRestorePath(rel) {
			return fmt.Errorf("refusing to restore %q: the path leaves the restore folder", mf.Filename)
		}
		if verified && mf.CSum == "" {
			return fmt.Errorf("refusing to restore: %s has no checksum in the signed manifest", mf.Filename)
		}
		idx := out.fileCount
		if _, werr := writeSpilledUnsealedFileRec(filesBW, spilledUnsealedFileRec{
			idx:  idx,
			name: mf.Filename,
			csum: mf.CSum,
			rel:  rel,
		}); werr != nil {
			return werr
		}
		if err := treeSorter.AddVal(rel, pathKindFile, uint64(idx)); err != nil {
			return err
		}
		if err := addImpliedParents(rel); err != nil {
			return err
		}
		if err := addPlanned(rel, pathKindFile, noMetaOffset); err != nil {
			return err
		}
		out.fileCount++
		return nil
	})
	ferr := filesBW.Flush()
	cerr := filesF.Close()
	// Release manifest spill disk space immediately before streaming metadata.
	_ = ms.Close()
	if iterErr != nil {
		return fail(iterErr)
	}
	if ferr != nil {
		return fail(fmt.Errorf("flush spilled file list: %w", ferr))
	}
	if cerr != nil {
		return fail(fmt.Errorf("close spilled file list: %w", cerr))
	}

	recordSkippedLink := func(p string) {
		out.skippedLinks++
		if len(out.skippedLinkPaths) < MaxLeftOffPaths {
			out.skippedLinkPaths = append(out.skippedLinkPaths, p)
		}
	}

	if len(metaParts) > 0 {
		out.hasMeta = true
		var (
			metaF   *os.File
			metaBW  *bufio.Writer
			linksF  *os.File
			linksBW *bufio.Writer
			metaOff uint64
		)
		if needDiskPlan {
			metaF, err = os.Create(out.metaPath)
			if err != nil {
				return fail(err)
			}
			metaBW = bufio.NewWriterSize(metaF, 64<<10)
			linksF, err = os.Create(out.linksPath)
			if err != nil {
				_ = metaF.Close()
				return fail(err)
			}
			linksBW = bufio.NewWriterSize(linksF, 64<<10)
		}

		pr, perr := newMetaPartStreamReader(metaParts, func(filename string) ([]byte, error) {
			if c, ok := src.(*client); ok {
				return c.GetFileCapped(opts.Datastore, typ, opts.BackupID, ts, filename, maxMetaPartDownload)
			}
			return src.GetFile(opts.Datastore, typ, opts.BackupID, ts, filename)
		})
		if perr != nil {
			if metaF != nil {
				_ = metaF.Close()
			}
			if linksF != nil {
				_ = linksF.Close()
			}
			return fail(fmt.Errorf("refusing to restore: the list of folders, links and permissions: %w", perr))
		}

		hdr, merr := decodeMetaStreamForOS(pr, runtime.GOOS, func(e metaEntry) error {
			out.metaEntryCount++
			recOff := noMetaOffset
			var mHdr [4]byte
			var raw []byte
			if needDiskPlan {
				var jerr error
				raw, jerr = marshalNoEscapeHTML(e.toWire())
				if jerr != nil {
					return jerr
				}
				if len(raw) > maxMetaLine {
					return errMetaTooLarge
				}
				binary.LittleEndian.PutUint32(mHdr[:], uint32(len(raw)))
				recOff = metaOff
				if _, err := metaBW.Write(mHdr[:]); err != nil {
					return err
				}
				if _, err := metaBW.Write(raw); err != nil {
					return err
				}
				metaOff += uint64(4 + len(raw))
				out.metaWrittenCount++
			}

			switch e.Kind {
			case kindDir:
				if len(e.SD) > 0 {
					out.winSDFolders++
				}
				if err := treeSorter.AddVal(e.Path, pathKindDir, recOff); err != nil {
					return err
				}
				if needDiskPlan {
					if err := out.dirSorter.AddVal(e.Path, pathKindDir, recOff); err != nil {
						return err
					}
				}
				if err := addPlanned(e.Path, pathKindDir, recOff); err != nil {
					return err
				}
				return addImpliedParents(e.Path)
			case kindLink:
				if !opts.KeepLinks {
					recordSkippedLink(e.Path)
					return treeSorter.Add(e.Path, pathKindSkippedLink)
				}
				if err := treeSorter.AddVal(e.Path, pathKindLink, recOff); err != nil {
					return err
				}
				if err := addImpliedParents(e.Path); err != nil {
					return err
				}
				if err := addPlanned(e.Path, pathKindLink, recOff); err != nil {
					return err
				}
				if needDiskPlan {
					if _, err := linksBW.Write(mHdr[:]); err != nil {
						return err
					}
					if _, err := linksBW.Write(raw); err != nil {
						return err
					}
					out.linksCount++
				}
				return nil
			default:
				if len(e.SD) > 0 {
					out.winSDFiles++
				}
				if err := treeSorter.AddVal(e.Path, pathKindMetaFile, recOff); err != nil {
					return err
				}
				if e.Hard != "" {
					if err := treeSorter.Add(e.Path, pathKindHardFollower); err != nil {
						return err
					}
					if err := treeSorter.Add(e.Hard, pathKindHardTarget); err != nil {
						return err
					}
					if err := hardEdges.Add(e.Path, e.Hard, 0); err != nil {
						return err
					}
					hardEdgeCount++
				}
				return nil
			}
		})

		var metaFlushErr, linksFlushErr error
		if metaF != nil {
			f1 := metaBW.Flush()
			c1 := metaF.Close()
			if f1 != nil {
				metaFlushErr = f1
			} else {
				metaFlushErr = c1
			}
		}
		if linksF != nil {
			f2 := linksBW.Flush()
			c2 := linksF.Close()
			if f2 != nil {
				linksFlushErr = f2
			} else {
				linksFlushErr = c2
			}
		}
		if merr != nil {
			return fail(fmt.Errorf("refusing to restore: the list of folders, links and permissions: %w", merr))
		}
		if metaFlushErr != nil {
			return fail(fmt.Errorf("flush spilled metadata: %w", metaFlushErr))
		}
		if linksFlushErr != nil {
			return fail(fmt.Errorf("flush spilled links: %w", linksFlushErr))
		}
		out.hdr = hdr
		// Merge links skipped during decodeMetaStreamForOS (e.g. bad Windows names).
		out.skippedLinks += hdr.SkippedLinks
		for _, p := range hdr.SkippedLinkPaths {
			if len(out.skippedLinkPaths) < MaxLeftOffPaths {
				out.skippedLinkPaths = append(out.skippedLinkPaths, p)
			}
		}
	}

	var fileMetaSorter *uint64PairSorter
	var onFileMeta func(fileIdx, metaOff uint64) error
	if needDiskPlan {
		fileMetaSorter, err = newUint64PairSorter(dir)
		if err != nil {
			return fail(err)
		}
		defer fileMetaSorter.Close()
		onFileMeta = func(fileIdx, mOff uint64) error {
			return fileMetaSorter.Add(fileIdx, mOff)
		}
	}

	onMetaProblem := func(msg string) {
		if len(out.metaProblems) < MaxLeftOffPaths {
			out.metaProblems = append(out.metaProblems, msg)
		}
	}

	tv, err := validateSortedTreeWithMetaCheck(treeSorter, out.hasMeta, onFileMeta, onMetaProblem)
	_ = treeSorter.Close()
	if err != nil {
		return fail(fmt.Errorf("refusing to restore: %w", err))
	}
	sort.Strings(out.metaProblems)
	out.metaProblemCount = tv.metaProblemCount

	if needDiskPlan {
		if err := writeFlatFileMetaOffsets(out.fileMetaOffPath, out.fileCount, fileMetaSorter); err != nil {
			return fail(err)
		}
		_ = fileMetaSorter.Close()
	}

	resolvedPath, err := resolveHardLinksExternal(dir, hardEdges, hardEdgeCount, tv.hasMultiHopHardLinks)
	_ = hardEdges.Close()
	if err != nil {
		return fail(fmt.Errorf("refusing to restore: %w", err))
	}
	if resolvedPath != "" {
		defer os.Remove(resolvedPath)
		if needDiskPlan {
			if err := buildSpilledUnsealedHardLinkPlan(out, resolvedPath); err != nil {
				return fail(err)
			}
		}
	}

	return out, nil
}
