package nfs // Modified for AllVisor, 2026: see THIRD-PARTY.md

import (
	"bytes"
	"context"
	"os"
	"sync"

	"github.com/go-git/go-billy/v5"
	"github.com/willscott/go-nfs-client/nfs/xdr"
)

const (
	createModeUnchecked = 0
	createModeGuarded   = 1
	createModeExclusive = 2
)

func onCreate(ctx context.Context, w *response, userHandle Handler) error {
	w.errorFmt = wccDataErrorFormatter
	obj := DirOpArg{}
	err := xdrRead(w.req.Body, &obj)
	if err != nil {
		return &NFSStatusError{NFSStatusInval, err}
	}
	how, err := xdr.ReadUint32(w.req.Body)
	if err != nil {
		return &NFSStatusError{NFSStatusInval, err}
	}
	var attrs *SetFileAttributes
	var verifier [8]byte
	exclusive := false
	switch how {
	case createModeUnchecked, createModeGuarded:
		sattr, err := ReadSetFileAttributes(w.req.Body)
		if err != nil {
			return &NFSStatusError{NFSStatusInval, err}
		}
		attrs = sattr
	case createModeExclusive:
		// read createverf3
		var verf [8]byte
		if err := xdrRead(w.req.Body, &verf); err != nil {
			return &NFSStatusError{NFSStatusInval, err}
		}
		// gateway: an exclusive create that is repeated must succeed; the verifier tells a retry from another client.
		verifier, exclusive = verf, true
	default:
		// invalid
		return &NFSStatusError{NFSStatusNotSupp, os.ErrInvalid}
	}

	fs, path, err := userHandle.FromHandle(obj.Handle)
	if err != nil {
		return &NFSStatusError{NFSStatusStale, err}
	}
	if !billy.CapabilityCheck(fs, billy.WriteCapability) {
		return &NFSStatusError{NFSStatusROFS, os.ErrPermission}
	}

	if len(string(obj.Filename)) > PathNameMax {
		return &NFSStatusError{NFSStatusNameTooLong, nil}
	}

	newFile := append(path, string(obj.Filename))
	newFilePath := fs.Join(newFile...)
	createMu.Lock()
	defer createMu.Unlock()
	if s, err := fs.Stat(newFilePath); err == nil {
		if v, ok := createVerifiers[newFilePath]; exclusive && ok && v == verifier && !s.IsDir() {
			return createReply(w, userHandle, fs, path, newFile, newFilePath)
		}
		if exclusive {
			return &NFSStatusError{NFSStatusExist, os.ErrExist}
		}
		if s.IsDir() {
			return &NFSStatusError{NFSStatusExist, nil}
		}
		if how == createModeGuarded {
			return &NFSStatusError{NFSStatusExist, os.ErrPermission}
		}
	} else {
		if s, err := fs.Stat(fs.Join(path...)); err != nil {
			return &NFSStatusError{NFSStatusAccess, err}
		} else if !s.IsDir() {
			return &NFSStatusError{NFSStatusNotDir, nil}
		}
	}

	file, err := fs.Create(newFilePath)
	if err != nil {
		Log.Errorf("Error Creating: %v", err)
		return &NFSStatusError{statusFromWriteError(err), err}
	}
	if err := file.Close(); err != nil {
		Log.Errorf("Error Creating: %v", err)
		return &NFSStatusError{statusFromWriteError(err), err}
	}
	if exclusive {
		if len(createVerifiers) > 10000 {
			clear(createVerifiers)
		}
		createVerifiers[newFilePath] = verifier
	} else {
		delete(createVerifiers, newFilePath)
	}

	if attrs != nil {
		changer := userHandle.Change(fs)
		if err := attrs.Apply(changer, fs, newFilePath); err != nil {
			Log.Errorf("Error applying attributes: %v\n", err)
			return &NFSStatusError{NFSStatusIO, err}
		}
	}
	return createReply(w, userHandle, fs, path, newFile, newFilePath)
}

var (
	createMu        sync.Mutex
	createVerifiers = map[string][8]byte{}
)

func createReply(w *response, userHandle Handler, fs billy.Filesystem, path, newFile []string, newFilePath string) error {
	fp := userHandle.ToHandle(fs, newFile)
	writer := bytes.NewBuffer([]byte{})
	if err := xdr.Write(writer, uint32(NFSStatusOk)); err != nil {
		return &NFSStatusError{NFSStatusServerFault, err}
	}

	// "handle follows"
	if err := xdr.Write(writer, uint32(1)); err != nil {
		return &NFSStatusError{NFSStatusServerFault, err}
	}
	if err := xdr.Write(writer, fp); err != nil {
		return &NFSStatusError{NFSStatusServerFault, err}
	}
	if err := WritePostOpAttrs(writer, tryStat(fs, []string{newFilePath})); err != nil {
		return &NFSStatusError{NFSStatusServerFault, err}
	}

	// dir_wcc (we don't include pre_op_attr)
	if err := xdr.Write(writer, uint32(0)); err != nil {
		return &NFSStatusError{NFSStatusServerFault, err}
	}
	if err := WritePostOpAttrs(writer, tryStat(fs, path)); err != nil {
		return &NFSStatusError{NFSStatusServerFault, err}
	}

	if err := w.Write(writer.Bytes()); err != nil {
		return &NFSStatusError{NFSStatusServerFault, err}
	}
	return nil
}
