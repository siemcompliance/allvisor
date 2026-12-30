package nfs // Modified for AllVisor, 2026: see THIRD-PARTY.md

import (
	"bytes"
	"context"

	"github.com/willscott/go-nfs-client/nfs/xdr"
)

const (
	mountServiceID = 100005
)

func init() {
	_ = RegisterVersionedMessageHandler(mountServiceID, 3, uint32(MountProcNull), onMountNull)
	_ = RegisterVersionedMessageHandler(mountServiceID, 3, uint32(MountProcMount), onMount)
	_ = RegisterVersionedMessageHandler(mountServiceID, 3, uint32(MountProcUmnt), onUMount)
	// gateway: showmount uses DUMP and EXPORT
	_ = RegisterVersionedMessageHandler(mountServiceID, 3, 2, func(ctx context.Context, w *response, h Handler) error { return w.Write([]byte{0, 0, 0, 0}) })
	_ = RegisterVersionedMessageHandler(mountServiceID, 3, 4, func(ctx context.Context, w *response, h Handler) error { return w.writeHeader(ResponseCodeSuccess) })
	_ = RegisterVersionedMessageHandler(mountServiceID, 3, 5, onExport)
}

func onMountNull(ctx context.Context, w *response, userHandle Handler) error {
	return w.writeHeader(ResponseCodeSuccess)
}

// Exporter names the folders the EXPORT call lists. Optional.
type Exporter interface{ Exports() []string }

func onExport(ctx context.Context, w *response, userHandle Handler) error {
	writer := bytes.NewBuffer([]byte{})
	if e, ok := userHandle.(Exporter); ok {
		for _, x := range e.Exports() {
			_ = xdr.Write(writer, uint32(1))
			_ = xdr.Write(writer, []byte(x))
			_ = xdr.Write(writer, uint32(0)) // no groups: open to whoever got this far
		}
	}
	_ = xdr.Write(writer, uint32(0))
	return w.Write(writer.Bytes())
}

func onMount(ctx context.Context, w *response, userHandle Handler) error {
	// TODO: auth check.
	dirpath, err := xdrReadOpaque(w.req.Body)
	if err != nil {
		return err
	}
	mountReq := MountRequest{Header: w.req.Header, Dirpath: dirpath}
	status, handle, flavors := userHandle.Mount(ctx, w.conn, mountReq)

	if err := w.writeHeader(ResponseCodeSuccess); err != nil {
		return err
	}

	writer := bytes.NewBuffer([]byte{})
	if err := xdr.Write(writer, uint32(status)); err != nil {
		return err
	}

	rootHndl := userHandle.ToHandle(handle, []string{})

	if status == MountStatusOk {
		_ = xdr.Write(writer, rootHndl)
		_ = xdr.Write(writer, flavors)
	}
	return w.Write(writer.Bytes())
}

func onUMount(ctx context.Context, w *response, userHandle Handler) error {
	_, err := xdrReadOpaque(w.req.Body)
	if err != nil {
		return err
	}

	return w.writeHeader(ResponseCodeSuccess)
}
